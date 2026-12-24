use std::cell::Cell;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use crate::keys::Key;
use crate::messages::{InnerStreams, Kept, Message, Noted, Protocols, Room, Told};
use crate::stream_stack::Node;
use crate::stream_stack::StreamStack;
use crate::{Checksums, EventId, FieldId, Keys, Layer, LinkType, ProtocolId, Timestamp, Value};

/// A key that leads to the protocol of a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Selector {
    /// The capture's link-layer type, for the start of a packet.
    LinkType(LinkType),
    /// A number assigned by the protocol that carries the payload, such as a
    /// UDP port. Protocols that share a numbering, such as Ethernet types,
    /// agree on one of them to name here.
    Protocol(ProtocolId, u64),
}

/// Why a dissector gave up on a layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DissectError {
    /// The data ended early, because the packet is malformed or the capture
    /// cut it short.
    Truncated,
    /// The data breaks the protocol's rules, as described.
    Invalid(&'static str),
    /// The checksum is wrong, so the receiver ignores it. Only with
    /// [`Builder::verify_checksums`](crate::Builder::verify_checksums).
    BadChecksum,
    /// The dissector has a bug, and panicked. Only if
    /// [`PANICKED`](crate::PANICKED) is registered.
    Panicked,
}

impl fmt::Display for DissectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("data ended early"),
            Self::Invalid(what) => f.write_str(what),
            Self::BadChecksum => f.write_str("the checksum is wrong"),
            Self::Panicked => f.write_str("the dissector panicked"),
        }
    }
}

impl std::error::Error for DissectError {}

/// What follows a dissected layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Nothing to analyze further.
    Done,
    /// A payload, as a range of the bytes given to the dissector.
    Payload(Range<usize>),
    /// A piece of a larger payload, which the engine puts back together, as a
    /// range of the bytes given to the dissector. Return it through
    /// [`LayerContext::fragment`], which says where the piece belongs.
    /// Returned directly, the piece is treated as one that cannot be put back.
    Fragment(Range<usize>),
}

/// Where a piece of a payload that was split up on the way belongs. See
/// [`LayerContext::fragment`].
///
/// Selectors that the dissector names apply to the whole payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment {
    /// What the pieces of one payload share, or `None` if this piece cannot be
    /// put back, such as when the capture cut it short. Such a piece is
    /// treated as if reassembly were off.
    pub key: Option<FragmentKey>,
    /// Where this piece belongs in the whole payload, in bytes.
    pub offset: usize,
    /// Whether more pieces follow this one.
    pub more: bool,
}

/// Tells apart the fragmented payloads of one protocol, such as by addresses and
/// an identifier. At most [`MAX_LEN`](Self::MAX_LEN) bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    bytes: [u8; Self::MAX_LEN],
    len: u8,
}

impl FragmentKey {
    /// The most bytes a key can have: two IPv6 addresses and a few more.
    pub const MAX_LEN: usize = 40;

    /// Joins `parts` into a key, or returns `None` if they are too long.
    pub fn new(parts: &[&[u8]]) -> Option<Self> {
        let mut key = Self {
            bytes: [0; Self::MAX_LEN],
            len: 0,
        };
        for part in parts {
            let start = usize::from(key.len);
            let end = start + part.len();
            key.bytes.get_mut(start..end)?.copy_from_slice(part);
            key.len = end as u8;
        }
        Some(key)
    }

    /// The bytes of the key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for FragmentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FragmentKey({})", Value::from(self.as_bytes()))
    }
}

/// How sure a dissector is that data belongs to its protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Probe {
    /// It does not.
    No,
    /// There is too little to tell, but this could be the start of it. A stream is then
    /// judged again with more. For packets it is the same as `No`.
    TooShort,
    /// It could.
    Maybe,
    /// It almost certainly does.
    Likely,
}

/// Where a protocol may be looked for by [probing](PacketDissector::probe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probes {
    /// Nowhere: only selectors lead to it.
    Never,
    /// At the start of a packet.
    Start,
    /// In any payload, and at the start of a packet.
    Anywhere,
}

/// How a protocol may name what it carries. See
/// [`PacketDissector::carries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carries {
    /// By a number in this protocol's numbering, as in
    /// [`Selector::Protocol`].
    Numbers(ProtocolId),
    /// As whatever starts packets of this type, as in
    /// [`Selector::LinkType`].
    LinkType(LinkType),
}

impl Carries {
    /// Whether the selector is of this kind.
    pub(crate) fn covers(self, selector: Selector) -> bool {
        match (self, selector) {
            (Self::Numbers(space), Selector::Protocol(other, _)) => space == other,
            (Self::LinkType(link), Selector::LinkType(other)) => link == other,
            _ => false,
        }
    }
}

/// What surrounds data that is being probed.
#[derive(Debug, Clone, Copy)]
pub struct ProbeContext<'a> {
    /// The protocol carrying the data, or `None` at the start of a packet.
    pub parent: Option<ProtocolId>,
    /// The link-layer type of the packet.
    pub link_type: LinkType,
    /// The key fields of the layers below.
    pub keys: &'a Keys<'a>,
}

/// Dissects a protocol whose units each fit in one packet.
///
/// The work is in two parts. [`parse_frame`](Self::parse_frame) runs for every layer and
/// does only what the engine needs. [`parse_fields`](Self::parse_fields) runs if the caller
/// wants to see the fields.
///
/// One instance serves every flow, so it holds no per-flow state.
pub trait PacketDissector: Send + Sync {
    /// The protocol this dissects.
    fn protocol(&self) -> ProtocolId;

    /// Where to look for this protocol by probing. Without it,
    /// [`probe`](Self::probe) is never called.
    fn probes(&self) -> Probes {
        Probes::Never
    }

    /// Every way in which the protocol names what it carries: the selectors that
    /// [`parse_frame`](Self::parse_frame) may name. With it, the engine can stop
    /// early in packets that cannot have what it looks for. `None`, the default,
    /// means that anything may follow.
    fn carries(&self) -> Option<&'static [Carries]> {
        None
    }

    /// Judges whether `data` is this protocol. Consulted only when no selector
    /// leads to a registered dissector, and where [`probes`](Self::probes) says.
    fn probe(&self, _data: &[u8], _context: ProbeContext<'_>) -> Probe {
        Probe::No
    }

    /// Every field the protocol can have. Declare them with
    /// [`fields!`](crate::fields), which makes this table. Those with a fixed
    /// position come first.
    fn fields(&self) -> &'static [FieldId];

    /// The fields that tell the protocol's traffic apart, such as addresses or
    /// ports. [Flow keys](crate::FlowKey) and distribution keys use them, and a
    /// [`Graph`](crate::Graph) can test them.
    ///
    /// They are located in every packet, so list only what is needed.
    fn keys(&self) -> &'static [FieldId] {
        &[]
    }

    /// The [keys](Self::keys) that name the network or the tunnel that what the layer
    /// carries is in, such as a VLAN's ID or a VXLAN's VNI: with the
    /// [endpoints](Self::endpoints), what the layer adds to connections and flows above
    /// it, if it [adds](Self::adds_connection) to them.
    ///
    /// List only keys that are the same in both directions and on any path: not
    /// addresses, nor numbers that each side picks, such as an IPsec SPI.
    fn identity(&self) -> &'static [FieldId] {
        &[]
    }

    /// Whether, unless a node of a graph says otherwise, this layer tells apart the
    /// connections and flows above it, by its [endpoints](Self::endpoints) and
    /// [identity](Self::identity): yes for IP, a VLAN tag or VXLAN, no for Ethernet,
    /// whose addresses change at every router. The protocol that carries a connection,
    /// such as TCP, always tells it apart by its own endpoints, but not those above it:
    /// in a tunnel, the outer UDP's ports can differ by direction.
    fn adds_connection(&self) -> bool {
        false
    }

    /// The protocols that it names itself, by what it [selects](LayerContext::select):
    /// IPv4 for Ethernet's type 0x0800, TCP for IP's protocol 6. For a port of TCP or UDP,
    /// a strong hint: HTTP for 80. Selecting another number leaves the payload to
    /// [probing](Self::probe), or to a protocol [bound](crate::Registry::bind) to it.
    fn next_protocols(&self) -> &'static [(Selector, ProtocolId)] {
        &[]
    }

    /// The link types whose packets start with a layer of it, such as
    /// [`LinkType::ETHERNET`] for Ethernet.
    fn link_types(&self) -> &'static [LinkType] {
        &[]
    }

    /// The events that the protocol declares, such as a query in DNS. Report them
    /// from [`parse_frame`](Self::parse_frame), with [`LayerContext::event`].
    fn events(&self) -> &'static [EventId] {
        &[]
    }

    /// Checks the layer at the start of `data`, and finds what it carries.
    ///
    /// Also reports any keys that have no fixed position. `data` is never empty,
    /// and may include trailing bytes such as link-layer padding.
    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError>;

    /// Finds the fields that have no fixed position, keys included. Protocols
    /// without such fields can leave this out.
    ///
    /// Also called for layers that [`parse_frame`](Self::parse_frame) rejected, so
    /// `data` can be anything but empty. There is no need to check ranges,
    /// though: fields that do not fit are left out.
    fn parse_fields(&self, _data: &[u8], _list: &mut FieldList<'_>) {}

    /// How long to wait for the missing pieces of a payload that this protocol
    /// split up, if its standard says.
    fn fragment_timeout(&self) -> Option<Duration> {
        None
    }

    /// Pairs of keys that swap places in the reply direction, such as source
    /// and destination address. Both need fixed positions. Connections are told
    /// apart by them; see [`connection`](Self::connection).
    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        &[]
    }

    /// Whether this protocol carries connections, such as TCP or UDP, and how
    /// long one may stay idle. A connection is told apart by this protocol's
    /// [`endpoints`](Self::endpoints) and what the layers below it
    /// [add](Self::adds_connection), such as IP's addresses.
    fn connection(&self) -> Option<Connections> {
        None
    }

    /// The shape of the protocol's header in the usual case, if it has a fixed
    /// one. Distribution keys at fixed offsets need it for every protocol but the last
    /// in their stack.
    fn layout(&self) -> Option<Layout> {
        None
    }
}

/// How a protocol carries connections. See [`PacketDissector::connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connections {
    /// How long a connection may be silent before it is taken to be over, in
    /// capture time.
    pub idle: Duration,
    /// Whether it carries streams of bytes, and reports their
    /// [segments](LayerContext::segment). If not, each payload is a datagram, for
    /// [protocols that read those](crate::Form::Datagrams).
    pub streams: bool,
}

/// What a packet does to its connection, as a dissector sees it. See
/// [`LayerContext::signal`].
///
/// Only the dissector can read the flags, and only the engine remembers connections. So the
/// TCP dissector says what a segment's flags mean, and the engine uses that to tell which
/// side [opened](Direction::FromInitiator) the connection, when [it is
/// over](crate::CONNECTION_END) and why, and when the same ports are used for a new one.
/// Without signals, as in UDP, the first packet opens a connection, and only
/// [time](Connections::idle) ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signal {
    /// The sender opens the connection, as with a TCP SYN.
    Open,
    /// The sender accepts an opening, as with a TCP SYN and ACK.
    Accept,
    /// The sender is done sending, as with a TCP FIN.
    Close,
    /// The connection is aborted, as with a TCP RST.
    Reset,
}

/// The fixed shape of a protocol's header, in the usual case. See
/// [`PacketDissector::layout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The header's length in bytes.
    pub len: usize,
    /// What the header's bytes must hold for it to have that length and shape,
    /// such as IPv4's first byte being 0x45: version 4, no options.
    pub requires: &'static [Require],
    /// How the header names what it carries.
    pub next: NextProtocol,
    /// Numbers in the next-protocol field that announce a fragment, such as
    /// IPv6's fragment header. Fixed offsets cannot follow a fragment, so such
    /// packets are walked instead.
    pub fragments: &'static [u64],
}

/// A requirement of a [`Layout`]: the big-endian number at some bytes of the
/// header, masked, has a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Require {
    /// The bytes, at most 8.
    pub at: Range<usize>,
    /// Which bits count.
    pub mask: u64,
    /// What they must be.
    pub value: u64,
}

/// How a protocol names the protocol of its payload, for a [`Layout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextProtocol {
    /// As a big-endian number at these bytes of the header, in the numbering
    /// that [`Selector::Protocol`] names with this protocol.
    Number(Range<usize>, ProtocolId),
    /// Always this protocol, such as Ethernet inside VXLAN.
    Always(ProtocolId),
    /// Perhaps as one of several big-endian numbers, at these places, such as a
    /// port. Nothing else can follow. A distribution key that goes further must check
    /// something itself.
    AnyOf(&'static [Range<usize>], ProtocolId),
    /// Not in a way that a fixed offset can check. A distribution key that goes further
    /// must check something itself.
    Unknown,
}

/// What a dissector knows about the one layer it is working on, and where it
/// reports to the engine.
///
/// Holds nothing from earlier packets.
#[derive(Debug)]
pub struct LayerContext<'a, 'p> {
    pub(crate) data: &'p [u8],
    /// Where `data` starts in the packet.
    pub(crate) offset: usize,
    pub(crate) timestamp: Option<Timestamp>,
    /// Every key of the protocol, for checking.
    pub(crate) declared: &'static [FieldId],
    pub(crate) keys: &'a mut Keys<'p>,
    pub(crate) selectors: &'a mut Vec<Selector>,
    pub(crate) fragment: &'a mut Option<Fragment>,
    pub(crate) signal: &'a mut Option<Signal>,
    pub(crate) segment: &'a mut Option<crate::streams::Segment>,
    pub(crate) missing: &'a mut usize,
    pub(crate) checksums: Checksums,
    pub(crate) verify: bool,
    /// Whether nothing said so far prevents checking checksums.
    pub(crate) verifiable: &'a mut bool,
    /// Every event of the protocol, for checking.
    pub(crate) declared_events: &'static [EventId],
    /// Those that the application registered.
    pub(crate) wanted: &'a [EventId],
    pub(crate) events: &'a mut Vec<(EventId, Range<usize>)>,
}

impl<'p> LayerContext<'_, 'p> {
    /// Capture time, if known.
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.timestamp
    }

    /// The key fields found so far, in this layer and those below.
    pub fn keys(&self) -> &Keys<'p> {
        self.keys
    }

    /// Reports where a [key](PacketDissector::keys) is.
    /// Only for those without a fixed position, since the engine finds the rest.
    ///
    /// `range` is relative to the bytes given to the dissector. A key that does
    /// not fit is ignored.
    pub fn key(&mut self, id: FieldId, range: Range<usize>) {
        debug_assert!(self.declared.contains(&id), "`{id}` is not a listed key");
        debug_assert!(id.position().is_none(), "`{id}` has a fixed position");
        self.keys
            .0
            .extend(Key::new(id, self.data, self.offset, range));
    }

    /// Whether the application registered this event. Skip any work that only
    /// serves events that nobody wants.
    pub fn wants(&self, event: impl Into<EventId>) -> bool {
        let event: EventId = event.into();
        self.wanted.contains(&event)
    }

    /// Reports one of the protocol's [events](PacketDissector::events), about
    /// these bytes, as a range of those given to the dissector. Can be called
    /// several times, also for the same event. Does nothing if nobody wants it,
    /// if the range does not fit.
    pub fn event(&mut self, event: impl Into<EventId>, range: Range<usize>) {
        let event: EventId = event.into();
        debug_assert!(
            self.declared_events.contains(&event),
            "`{event}` is not a listed event"
        );
        if self.wants(event) && self.data.get(range.clone()).is_some() {
            self.events.push((event, range));
        }
    }

    /// Says what the packet does to its connection, for protocols that carry
    /// connections.
    pub fn signal(&mut self, signal: Signal) {
        *self.signal = Some(signal);
    }

    /// Says how many bytes the payload had that are not in the packet, usually
    /// because the capture cut it short. For protocols that know their length.
    /// Layers inside take it over, unless they say otherwise, so that a stream
    /// can tell where its bytes are missing. Counts at most the bytes that the
    /// capture did cut off, so a packet cannot claim bytes it never had.
    pub fn missing(&mut self, bytes: usize) {
        *self.missing = bytes.min(*self.missing);
    }

    /// What the source of the packet knows about its checksums.
    pub fn checksums(&self) -> Checksums {
        self.checksums
    }

    /// Whether the application wants [only what has no wrong
    /// checksum](crate::Builder::verify_checksums). If so, return
    /// [`DissectError::BadChecksum`] for a layer whose checksum is certainly wrong.
    pub fn verifies_checksums(&self) -> bool {
        self.verify
    }

    /// Whether a checksum over the whole layer can be checked: no bytes are missing, and
    /// no layer below said [otherwise](Self::not_verifiable).
    pub fn is_verifiable(&self) -> bool {
        *self.verifiable && *self.missing == 0
    }

    /// Says that checksums in the layers inside cannot be checked, such as when they
    /// cover an address that is not where it usually is.
    pub fn not_verifiable(&mut self) {
        *self.verifiable = false;
    }

    /// Says that the payload is the next piece of a stream, and where it goes,
    /// for protocols that carry connections. The engine puts the pieces back in
    /// order and reports the stream. The packet has no more layers: what the stream
    /// carries is read from the stream.
    pub fn segment(&mut self, segment: crate::streams::Segment) {
        *self.segment = Some(segment);
    }

    /// Says that `payload` is a piece of a larger payload, and where it belongs.
    /// Returns the [`Next`] that hands it to the engine.
    pub fn fragment(&mut self, fragment: Fragment, payload: Range<usize>) -> Next {
        *self.fragment = Some(fragment);
        Next::Fragment(payload)
    }

    /// Names a candidate for the payload's protocol. Call it again for
    /// alternatives; the first that leads to a registered dissector is used.
    pub fn select(&mut self, selector: Selector) {
        self.selectors.push(selector);
    }
}

/// Where a dissector lists the fields that have no fixed position.
pub struct FieldList<'a> {
    /// Returns whether it has seen enough.
    pub(crate) visit: &'a mut dyn FnMut(&FieldId, Range<usize>) -> bool,
    pub(crate) done: bool,
}

impl FieldList<'_> {
    /// Lists a field. `range` is relative to the bytes given to the dissector.
    ///
    /// Values are decoded only if someone reads them.
    pub fn add(&mut self, id: FieldId, range: Range<usize>) {
        debug_assert!(id.position().is_none(), "`{id}` has a fixed position");
        if !self.done {
            self.done = (self.visit)(&id, range);
        }
    }

    /// Lists what `list` lists, with each field of `from` given as the one at the same
    /// place in `to`: for a protocol that reads the same as another, such as QUIC's
    /// handshake, which is TLS's, but has fields of its own.
    pub fn renaming(
        &mut self,
        from: &[FieldId],
        to: &[FieldId],
        list: impl FnOnce(&mut FieldList<'_>),
    ) {
        debug_assert_eq!(from.len(), to.len());
        let visit = &mut *self.visit;
        let mut renamed = |id: &FieldId, range: Range<usize>| {
            let at = from.iter().position(|field| field == id);
            visit(at.map_or(id, |at| &to[at]), range)
        };
        let mut inner = FieldList {
            visit: &mut renamed,
            done: self.done,
        };
        list(&mut inner);
        self.done = inner.done;
    }

    /// Whether nobody needs any more fields. Check this now and then if finding
    /// them takes work.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

impl fmt::Debug for FieldList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldList")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

/// Which side of a connection sent the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the side that opened the connection, or that was seen first if the
    /// opening was not captured.
    FromInitiator,
    /// From the other side.
    FromResponder,
}

/// How to read what an event opens, as the nodes after the one that took its layer say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadAs {
    /// As this protocol.
    Protocol(ProtocolId),
    /// As the one that its first bytes look like, of these of the registry's stream
    /// protocols, a bit each by their place.
    Among(u64),
}

impl Connections {
    /// In what form it carries data.
    pub(crate) fn form(&self) -> Form {
        match self.streams {
            true => Form::Stream,
            false => Form::Datagrams,
        }
    }
}

/// In what form a protocol gets what it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Form {
    /// One stream of bytes each way, such as TCP's.
    Stream,
    /// Datagrams that belong together, such as UDP's. Each payload goes to
    /// [`data`](StreamDissector::data) by itself, in the order it was captured. Whatever
    /// that leaves unread is dropped, not kept for later. Offsets count what each side sent
    /// before, as if it was a stream.
    ///
    /// Some can be missing without notice, or come twice.
    Datagrams,
    /// All the streams of a connection together, such as QUIC's, for a protocol that spreads
    /// what belongs together over several. See [`StreamDissector::piece`].
    MultiStream,
}

/// What follows after a piece of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rest {
    /// More can come.
    Open,
    /// Nothing: the stream is complete.
    Ended,
    /// Something that will never be known.
    Lost,
}

/// What a stream dissector wants after data went missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resync {
    /// Keep sending it what this side sends. It can tell where a message starts.
    Continue,
    /// It cannot follow this side any more.
    GiveUp,
}

/// A protocol carried over a stream of bytes, such as TCP's, or in
/// [another form](Self::form).
///
/// Connections get one by their port, if it is [bound](crate::Registry::bind) to
/// one, or else by [probing](Self::probe). If the first bytes are clearly another
/// protocol than the port's, that one gets it. This happens only if the application
/// registered one of its events. What another protocol opens, such as a tunnel, is read
/// as a [graph](crate::GraphBuilder) says: see [`follows`](Self::follows).
pub trait StreamProtocol: Send + Sync {
    /// The protocol this dissects.
    fn protocol(&self) -> ProtocolId;

    /// Every field that its events can have, declared with
    /// [`fields!`](crate::fields). None can have a fixed position.
    fn fields(&self) -> &'static [FieldId];

    /// The events that the protocol declares.
    fn events(&self) -> &'static [EventId];

    /// Judges whether a stream whose next bytes are `data` is this protocol.
    /// The stream may have been picked up in the middle, by either side. Asked
    /// once per connection, about the first piece of data seen.
    fn probe(&self, _data: &[u8]) -> Probe {
        Probe::No
    }

    /// In what form it gets what it reads.
    fn form(&self) -> Form {
        Form::Stream
    }

    /// Whether it can [open an inner stream](StreamContext::open_inner). If the
    /// application wants [those bytes](crate::OnStreamData), it is then followed even if
    /// none of its events is registered.
    fn has_inner(&self) -> bool {
        false
    }

    /// The events that open something to read: a proxy's tunnel, an upgrade, what was
    /// decrypted, or a stream inside. See [`follows`](Self::follows).
    fn opening_events(&self) -> &'static [EventId] {
        &[]
    }

    /// Of its [opening events](Self::opening_events), those whose openings it follows, as
    /// its options say, such as `Http::new().follow_connect()`. Where a
    /// [graph](crate::GraphBuilder) has nodes after one of this protocol, what such an
    /// event opens is read as the node whose protocol its first bytes look like.
    /// All of them, by default.
    fn follows(&self) -> &'static [EventId] {
        self.opening_events()
    }

    /// Of its [opening events](Self::opening_events), those that open a stream of bytes
    /// that it does not know the protocol of, such as a tunnel's. A
    /// [graph](crate::GraphBuilder) then reads it as the nodes after a [`Raw`](crate::Raw)
    /// node after this protocol's, and the others as the nodes right after it.
    fn raw_openings(&self) -> &'static [EventId] {
        &[]
    }

    /// The protocol that what an [opening event](Self::opening_events) opens carries, if
    /// this one can tell from the event's fields, such as from a header or from the
    /// application protocol that TLS agreed on. A [graph](crate::GraphBuilder) then reads
    /// it as the node of that protocol right after this protocol's, and nothing else.
    /// `None`, as by default, if it does not know.
    fn handed_over(&self, _event: EventId, _opening: &Layer<'_>) -> Option<ProtocolId> {
        None
    }

    /// Creates the state for one connection.
    fn open(&self) -> Box<dyn StreamDissector>;

    /// The same for a stream that another protocol opened inside its own, such as one of
    /// HTTP/2, if this one wants to know about it. `opening` is the event that
    /// this protocol was chosen in. `None`, as by default, uses [`open`](Self::open).
    ///
    /// For one that reads [several streams together](Form::MultiStream), `None` also means that this
    /// does not look like it, where several nodes could read it.
    ///
    /// A stream can stay open for long, so keep no more than needed.
    fn open_inside(&self, _opening: &Layer<'_>) -> Option<Box<dyn StreamDissector>> {
        None
    }

    /// Finds the fields of an event in its bytes, if somebody wants to see them.
    /// Fields that do not fit are left out.
    fn parse_fields(&self, _event: EventId, _data: &[u8], _list: &mut FieldList<'_>) {}
}

/// Whether this protocol reports such events.
pub(crate) fn reports(protocol: &dyn StreamProtocol, event: EventId) -> bool {
    protocol.events().contains(&event)
}

/// Follows one connection, both directions included.
pub trait StreamDissector: Send {
    /// Reads the next message, which starts at `data`, and returns its length.
    ///
    /// Returns 0 if it is incomplete: the same bytes come again, followed by
    /// newer ones. Until then they are kept, so it is better not to wait for what
    /// is not needed. A length beyond the end of `data` skips what is yet to
    /// come, without keeping it.
    ///
    /// On an error, the connection is not followed any further.
    fn data(&mut self, data: &[u8], context: &mut StreamContext<'_>)
    -> Result<usize, DissectError>;

    /// The same for a protocol that reads [several streams together](Form::MultiStream), which gets
    /// this instead: the next bytes of one side of one of them, perhaps none. `rest` says what
    /// comes after them. Bytes of the same stream are in order, but those of different ones
    /// come as they were sent. What is needed later has to be copied.
    ///
    /// A stream that the application never hears of again may just stop. The offset counts
    /// what that side sent before in all of them.
    fn piece(
        &mut self,
        _stream: u64,
        _bytes: &[u8],
        _rest: Rest,
        _context: &mut StreamContext<'_>,
    ) -> Result<(), DissectError> {
        Err(DissectError::Invalid("not read from several streams"))
    }

    /// Reports that bytes went missing. The next data comes `len` bytes after the
    /// last message that was read: an incomplete one after it is lost too, as is
    /// what was [kept](StreamContext::keep). Missing bytes that were to be skipped
    /// anyway are not reported.
    fn gap(&mut self, _direction: Direction, _len: u64) -> Resync {
        Resync::GiveUp
    }

    /// Reports that one side is done sending.
    fn end(&mut self, _context: &mut StreamContext<'_>) {}
}

/// Where a stream dissector is, and where it reports events.
pub struct StreamContext<'a> {
    pub(crate) protocols: &'a Protocols,
    pub(crate) direction: Direction,
    pub(crate) offset: u64,
    pub(crate) data: &'a [u8],
    pub(crate) kept: &'a mut Kept,
    pub(crate) noted: &'a mut Noted,
    pub(crate) room: &'a mut Room,
    pub(crate) out: &'a mut (dyn FnMut(Message<'_>) + 'a),
    /// The streams that it made.
    pub(crate) inner: &'a mut InnerStreams,
    /// Which of them this is about.
    pub(crate) selected: Option<u64>,
    /// Memory that was counted for the dissector.
    pub(crate) reserved: &'a mut usize,
    /// What this protocol is in.
    pub(crate) within: StreamStack<'a>,
    /// How many protocols came before in this connection.
    pub(crate) depth: u8,
    /// The protocol's place among the registered ones.
    pub(crate) index: usize,
    pub(crate) stopped: &'a mut bool,
    /// Where callbacks leave what they ask for.
    pub(crate) choice: &'a Cell<Option<ReadAs>>,
    /// How to read what comes next, once this protocol is done.
    pub(crate) turned: &'a mut Option<ReadAs>,
    /// A field that its events have besides.
    pub(crate) known: Option<(FieldId, Arc<str>)>,
}

impl<'a> StreamContext<'a> {
    /// Which side sent this.
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Where the data starts in this side's stream.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether the application registered this event. Skip any work that only
    /// serves events that nobody wants.
    pub fn wants(&self, event: impl Into<EventId>) -> bool {
        let event: EventId = event.into();
        self.protocols.wanted(self.index).contains(&event)
    }

    /// Reports an event about some of the data. Does nothing if nobody wants it, or
    /// if the range does not fit.
    pub fn event(&mut self, event: impl Into<EventId>, range: Range<usize>) {
        let event: EventId = event.into();
        self.check(event);
        let place = self.place(range.clone());
        if let (true, Some(bytes)) = (self.wants(event), self.data.get(range)) {
            self.emit(event, bytes, place);
        }
    }

    /// This protocol, and the stream that this is about.
    fn node(&self) -> Node<'a> {
        Node {
            protocol: self.protocols.get(self.index).protocol(),
            stream: self.selected,
            within: self.within,
        }
    }

    /// Reports an event about bytes of this side.
    fn emit(&mut self, event: EventId, bytes: &[u8], place: Range<u64>) {
        let node = self.node();
        (self.out)(Message {
            direction: self.direction,
            path: StreamStack::node(&node),
            inner: self.within.is_inner(),
            what: Told::Event {
                protocol: self.protocols.get(self.index),
                event,
                place,
                bytes,
                known: self.known.as_ref().map(|(id, text)| (*id, &**text)),
                choice: self.choice,
            },
        });
    }

    /// Reports an event about bytes that come from `range` in the data but are not the
    /// same, for example since they were encrypted there.
    pub fn event_about(&mut self, event: impl Into<EventId>, bytes: &[u8], range: Range<usize>) {
        let event: EventId = event.into();
        self.check(event);
        if self.wants(event) {
            self.emit(event, bytes, self.place(range));
        }
    }

    /// Reports an event about what was kept, or what was remembered. Returns what its
    /// callbacks ask for.
    fn ask(&mut self, event: EventId, remembered: bool) -> Option<ReadAs> {
        self.check(event);
        if !self.wants(event) {
            return None;
        }
        let (kept, from) = match remembered {
            true => (&self.noted.kept, self.noted.direction),
            false => (&*self.kept, None),
        };
        // Without any, it happens here.
        let place = match kept.bytes.is_empty() {
            true => self.offset..self.offset,
            false => kept.place.clone(),
        };
        self.choice.set(None);
        let node = self.node();
        (self.out)(Message {
            direction: from.unwrap_or(self.direction),
            path: StreamStack::node(&node),
            inner: self.within.is_inner(),
            what: Told::Event {
                protocol: self.protocols.get(self.index),
                event,
                place,
                bytes: &kept.bytes,
                known: self.known.as_ref().map(|(id, text)| (*id, &**text)),
                choice: self.choice,
            },
        });
        self.choice.get()
    }

    /// Copies some of the data, after what was kept from this side before, for a
    /// message that comes in separate parts. Returns whether there was room: the
    /// [limits](crate::ConnectionLimits::stream_buffer) apply.
    #[must_use]
    pub fn keep(&mut self, range: Range<usize>) -> bool {
        let Some(bytes) = self.data.get(range.clone()) else {
            return false;
        };
        let place = self.place(range);
        self.kept.add(bytes, place, self.room)
    }

    /// The same for bytes that come from `range` in the data but are not the same.
    #[must_use]
    pub fn keep_bytes(&mut self, bytes: &[u8], range: Range<usize>) -> bool {
        let place = self.place(range);
        self.kept.add(bytes, place, self.room)
    }

    /// Copies some bytes, after what was remembered before, from either side, for an
    /// event that comes later. Their place is `range` in the data; that event gets
    /// the side and the place of what was remembered first. Returns whether there was
    /// room. If not, nothing is remembered any more.
    pub fn remember(&mut self, bytes: &[u8], range: Range<usize>) -> bool {
        let first = self.noted.kept.bytes.is_empty();
        let place = match first {
            true => self.place(range),
            false => self.noted.kept.place.clone(),
        };
        if first {
            self.noted.direction = Some(self.direction);
        }
        let fits = self.noted.kept.add(bytes, place, self.room);
        if !fits {
            self.forget();
        }
        fits
    }

    /// Forgets what was [remembered](Self::remember).
    pub fn forget(&mut self) {
        self.noted.kept.clear(self.room);
        self.noted.direction = None;
    }

    /// Reports an event about everything that was [remembered](Self::remember).
    pub fn event_remembered(&mut self, event: impl Into<EventId>) {
        let event: EventId = event.into();
        self.ask(event, true);
    }

    /// Counts memory that the dissector takes for this connection, until it ends.
    /// Returns whether there is room for it. Only needed for more than half a
    /// kilobyte.
    #[must_use]
    pub fn reserve(&mut self, bytes: usize) -> bool {
        let fits = self.room.pool.fits(bytes);
        if fits {
            self.room.pool.add(bytes);
            *self.reserved += bytes;
        }
        fits
    }

    /// Gives back some of what was [reserved](Self::reserve), before the connection ends.
    pub fn release(&mut self, bytes: usize) {
        let bytes = bytes.min(*self.reserved);
        self.room.pool.remove(bytes);
        *self.reserved -= bytes;
    }

    /// Gives the events of this message a field that is not in their bytes, such as
    /// something from before. There can be one.
    pub fn know(&mut self, field: FieldId, value: Arc<str>) {
        self.known = Some((field, value));
    }

    /// What was kept from this side.
    pub fn kept(&self) -> &[u8] {
        &self.kept.bytes
    }

    /// Reports an event about everything that was kept from this side.
    pub fn event_kept(&mut self, event: impl Into<EventId>) {
        let event: EventId = event.into();
        self.ask(event, false);
    }

    /// Forgets what was kept from this side.
    pub fn clear_kept(&mut self) {
        self.kept.clear(self.room);
    }

    fn place(&self, range: Range<usize>) -> Range<u64> {
        self.offset + range.start as u64..self.offset + range.end as u64
    }

    fn check(&self, event: EventId) {
        debug_assert!(
            reports(self.protocols.get(self.index), event),
            "`{event}` is not a listed event"
        );
    }

    /// Counts a malformed message, for a dissector that goes on looking for the next
    /// one. Returning an error counts too, but ends it for this connection.
    pub fn malformed(&mut self) {
        self.room.count_error(self.index);
    }

    /// Says that nothing more of interest comes in this connection, from either
    /// side. Unless the application wants the streams themselves, they are then
    /// no longer put in order.
    pub fn stop(&mut self) {
        *self.stopped = true;
    }

    /// Says that from here on, both sides speak another protocol. Reports `event`,
    /// about everything that was [remembered](Self::remember); the
    /// [graph](crate::GraphBuilder) says [how to read it](crate::StreamProtocol::follows). If it does not, this is the same as [`stop`](Self::stop).
    ///
    /// The other protocol starts after the length that
    /// [`data`](StreamDissector::data) then returns, and on the other side with
    /// whatever was not read yet.
    pub fn hand_over(&mut self, event: impl Into<EventId>) {
        let event: EventId = event.into();
        *self.stopped = true;
        *self.turned = self.ask(event, true);
    }

    /// Says which of the streams that the protocol carries the rest of this message is
    /// about, if it carries several. From then on, everything about inner streams is
    /// about that one, and events have its [number](crate::Notice::stream_id), even if
    /// it is not open. The next message starts without one.
    ///
    /// What was [made](Self::inner) for another one before is passed on right away,
    /// whether or not the message turns out to be good.
    pub fn select(&mut self, stream: u64) {
        if self.selected != Some(stream) {
            self.pass_on_made(true);
            self.selected = Some(stream);
        }
    }

    /// Says that what follows is about the connection as a whole again, not about the stream
    /// that was [selected](Self::select).
    pub fn unselect(&mut self) {
        self.pass_on_made(true);
        self.selected = None;
    }

    /// How many bytes to hold at most while others are missing that belong before them:
    /// [`ConnectionLimits::stream_buffer`](crate::ConnectionLimits::stream_buffer).
    pub fn buffer_limit(&self) -> usize {
        self.room.per_direction
    }

    /// Opens a stream inside this one, for what this protocol carries in a form of its
    /// own, such as encrypted. Both sides get one, which starts empty. Reports `event`,
    /// about everything that was [remembered](Self::remember); the
    /// [graph](crate::GraphBuilder) says [how to read it](crate::StreamProtocol::follows).
    ///
    /// Does nothing if the stream is already open. One whose sides both ended is not.
    /// After bytes went missing from a side, its inner streams end without notice, as
    /// nobody knows how much was in them.
    ///
    /// A protocol with several streams [selects](Self::select) one first. At most
    /// [this many](crate::ConnectionLimits::inner_streams) can be open; others are
    /// [left out](crate::ConnectionStats::inner_refused).
    ///
    /// The protocol has to [declare](StreamProtocol::has_inner) that it does this.
    pub fn open_inner(&mut self, event: impl Into<EventId>) {
        let event: EventId = event.into();
        debug_assert!(self.protocols.get(self.index).has_inner());
        if self.inner.get(self.selected).is_none() {
            let choice = self.ask(event, true);
            self.start_inner(event, choice);
        }
    }

    /// Whether anybody may read an inner stream that this event opens. If not, there is
    /// no need to open it.
    pub fn wants_opened(&self, event: impl Into<EventId>) -> bool {
        let event: EventId = event.into();
        self.wants(event) || self.protocols.wants_inner(self.index)
    }

    /// Has another protocol read all the streams of this one [together](Form::MultiStream),
    /// besides whoever reads a single one. Reports `event`, about everything that was
    /// [remembered](Self::remember); the [graph](crate::GraphBuilder) says [which
    /// one](crate::StreamProtocol::follows). From then on, whatever is added to a
    /// [selected](Self::select) stream goes there too, open or not.
    ///
    /// The protocol has to [declare](StreamProtocol::has_inner) that it has streams.
    pub fn open_streams(&mut self, event: impl Into<EventId>) {
        let event: EventId = event.into();
        debug_assert!(self.protocols.get(self.index).has_inner());
        if let Some(choice) = self.ask(event, true) {
            self.start_together(event, choice);
        }
    }

    /// Whether another protocol reads [all streams together](Self::open_streams).
    pub fn wants_streams(&self) -> bool {
        self.inner.together.is_some()
    }

    /// Ends what reads [all streams together](Self::open_streams), without notice.
    pub fn close_streams(&mut self) {
        self.pass_on_made(true);
        self.inner.close_together(self.room);
    }

    /// Whether anybody reads what this side sends in the inner stream. If not, there is
    /// no need to decode it. That does not change back.
    pub fn wants_inner(&self) -> bool {
        let inner = self.inner.get(self.selected);
        inner.is_some_and(|inner| inner.wants(self.direction))
            || self.selected.is_some() && self.wants_streams()
    }

    /// Where to add the next bytes of this side's inner stream. They are passed on when
    /// [`data`](StreamDissector::data) returns, unless that is an error. Until then,
    /// they can be changed in place.
    pub fn inner(&mut self) -> &mut Vec<u8> {
        &mut self.room.made
    }

    /// Passes on what was added right now, and the end if there was one, so that it
    /// comes before the events that follow.
    pub fn pass_on_inner(&mut self) {
        self.pass_on_made(true);
    }

    /// Says that this side's inner stream ends, after what was just added. Otherwise it
    /// ends when the side is done sending.
    pub fn end_inner(&mut self) {
        self.room.made_end = true;
    }

    /// Says that the rest of what this side sends in the inner stream is not known. What was
    /// just added is still passed on. Whoever reads it is not told that it ended.
    pub fn lose_inner(&mut self) {
        self.pass_on_made(true);
        self.inner
            .lose_side(self.selected, self.direction, self.room);
        self.pass_on_together(&[], Rest::Lost);
    }

    /// Says that the inner stream was cut off, on both sides. What was just added is
    /// still passed on. Whoever reads it is not told that it ended, so that nothing
    /// incomplete looks complete. Those who read [all of them](Self::open_streams) are not
    /// told anything.
    pub fn reset_inner(&mut self) {
        self.pass_on_made(true);
        self.inner.remove(self.selected, self.room);
    }
}

impl fmt::Debug for StreamContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamContext")
            .field("direction", &self.direction)
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}
