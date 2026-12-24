//! The Transmission Control Protocol, one segment at a time.

use std::ops::Range;
use std::time::Duration;

use mola_core::Event;
use mola_core::{
    Carries, Connections, DissectError, EventId, FieldId, FieldList, LayerContext, Layout, Next,
    NextProtocol, OnLayer, OnStreamConflict, OnStreamData, OnStreamEnd, OnStreamGap,
    OnStreamOutOfOrder, OnStreamRetransmission, PacketDissector, ProtocolId, Require, Segment,
    Selector, Signal, Test, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, checksum};

/// TCP.
pub const TCP: ProtocolId = ProtocolId::new("tcp");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Tcp> = OnLayer::of(TCP);

/// The next bytes that one side sent, in order.
///
/// ```
/// use mola_core::Tap;
/// use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, tcp};
///
/// Tap::new(0).graph(|g| {
///     g.start(Ethernet)
///         .then(Ipv4)
///         .then(tcp::Tcp)
///         .on(tcp::STREAM_DATA, |total: &mut usize, data| {
///             *total += data.bytes.len();
///         });
/// });
/// ```
pub const STREAM_DATA: OnStreamData<Tcp> = OnStreamData::of(TCP);
/// Bytes of a stream will never be seen.
pub const STREAM_GAP: OnStreamGap<Tcp> = OnStreamGap::of(TCP);
/// One side is done sending.
pub const STREAM_END: OnStreamEnd<Tcp> = OnStreamEnd::of(TCP);
/// Data arrived again, usually since it was lost on the way. See
/// [`OnStreamRetransmission`].
pub const STREAM_RETRANSMISSION: OnStreamRetransmission<Tcp> = OnStreamRetransmission::of(TCP);
/// A segment arrived before the data that goes before it.
pub const STREAM_OUT_OF_ORDER: OnStreamOutOfOrder<Tcp> = OnStreamOutOfOrder::of(TCP);
/// Data arrived again with other contents. See [`OnStreamConflict`].
pub const STREAM_CONFLICT: OnStreamConflict<Tcp> = OnStreamConflict::of(TCP);

/// The receiver has no room: its window is zero, so the other side must wait. Happens
/// for each such segment, except when it opens, closes or aborts the connection.
pub const ZERO_WINDOW: Event<Tcp> = Event::new(TCP, "zero_window");

/// The checksum is wrong, so the receiver ignores the segment. The other events about the
/// connection still count it, unless
/// [`verify_checksums`](mola_core::Builder::verify_checksums) is set.
///
/// Never happens if that is not certain: if bytes are missing, or if the capturing machine
/// sent the packet before its network card filled in the checksum. Takes reading the whole
/// message. The event's bytes are the checksum.
pub const BAD_CHECKSUM: Event<Tcp> = Event::new(TCP, "bad_checksum");

fields! {
    /// Every field of TCP.
    pub const FIELDS;

    /// Source port.
    pub const SRC_PORT = FieldId::new(TCP, "src_port", decode::unsigned).at(0..2);
    /// Destination port.
    pub const DST_PORT = FieldId::new(TCP, "dst_port", decode::unsigned).at(2..4);
    /// Sequence number, as sent.
    pub const SEQ = FieldId::new(TCP, "seq", decode::unsigned).at(4..8);
    /// Acknowledgment number, as sent. Only meaningful if [`ACK`] is set.
    pub const ACK_NUMBER = FieldId::new(TCP, "ack_number", decode::unsigned).at(8..12);
    /// Length of the header in bytes, options included.
    pub const HEADER_LENGTH =
        FieldId::new(TCP, "header_length", decode::scaled::<4, 4, 4>).at(12..13).detail();
    /// Accurate ECN flag, formerly the nonce sum.
    pub const AE = FieldId::new(TCP, "ae", decode::flag::<0>).at(12..13).detail();
    /// Congestion window reduced.
    pub const CWR = FieldId::new(TCP, "cwr", decode::flag::<7>).at(13..14).detail();
    /// Congestion was signaled along the way.
    pub const ECE = FieldId::new(TCP, "ece", decode::flag::<6>).at(13..14).detail();
    /// The urgent pointer is meaningful.
    pub const URG = FieldId::new(TCP, "urg", decode::flag::<5>).at(13..14).detail();
    /// The acknowledgment number is meaningful.
    pub const ACK = FieldId::new(TCP, "ack", decode::flag::<4>).at(13..14);
    /// The receiver should pass on the data without delay.
    pub const PSH = FieldId::new(TCP, "psh", decode::flag::<3>).at(13..14);
    /// The connection is aborted.
    pub const RST = FieldId::new(TCP, "rst", decode::flag::<2>).at(13..14);
    /// The connection is being opened.
    pub const SYN = FieldId::new(TCP, "syn", decode::flag::<1>).at(13..14);
    /// The sender has no more data.
    pub const FIN = FieldId::new(TCP, "fin", decode::flag::<0>).at(13..14);
    /// Receive window, before any scaling.
    pub const WINDOW = FieldId::new(TCP, "window", decode::unsigned).at(14..16);
    /// Checksum. See [`BAD_CHECKSUM`].
    pub const CHECKSUM = FieldId::new(TCP, "checksum", decode::unsigned).at(16..18).detail();
    /// Where urgent data ends, counted from the sequence number.
    pub const URGENT_POINTER =
        FieldId::new(TCP, "urgent_pointer", decode::unsigned).at(18..20).detail();
    /// All options and their padding, undecoded.
    pub const OPTIONS = FieldId::new(TCP, "options", decode::bytes).detail();
    /// Largest segment that the sender accepts.
    pub const MSS = FieldId::new(TCP, "mss", decode::unsigned).detail();
    /// How many bits to shift the sender's later windows by.
    pub const WINDOW_SCALE = FieldId::new(TCP, "window_scale", decode::unsigned).detail();
    /// Present, and true, if the sender supports selective acknowledgments.
    pub const SACK_PERMITTED = FieldId::new(TCP, "sack_permitted", present).detail();
    /// First sequence number of a selectively acknowledged block. Repeated for
    /// each block.
    pub const SACK_START = FieldId::new(TCP, "sack_start", decode::unsigned).detail();
    /// The sequence number after such a block.
    pub const SACK_END = FieldId::new(TCP, "sack_end", decode::unsigned).detail();
    /// The sender's timestamp.
    pub const TIMESTAMP = FieldId::new(TCP, "timestamp", decode::unsigned).detail();
    /// The timestamp that the sender last received.
    pub const TIMESTAMP_ECHO = FieldId::new(TCP, "timestamp_echo", decode::unsigned).detail();
}

const MIN_HEADER: usize = 20;

/// Flag bits in byte 13.
const FIN_BIT: u8 = 0x01;
const SYN_BIT: u8 = 0x02;
const RST_BIT: u8 = 0x04;
const ACK_BIT: u8 = 0x10;

/// For a TCP node of a [`Graph`](mola_core::Graph): from or to a port.
pub fn port(port: u16) -> Test {
    Test::Any(vec![
        Test::Is(SRC_PORT, port.into()),
        Test::Is(DST_PORT, port.into()),
    ])
}

/// Selects a payload by the port that its service uses, on either side. If both
/// ports have a protocol, the lower one decides.
pub const fn service(port: u16) -> Selector {
    Selector::Protocol(TCP, port as u64)
}

/// The protocols that ports hint at.
const NEXT: &[(Selector, mola_core::ProtocolId)] = &[
    (service(80), crate::http::HTTP),
    (service(443), crate::tls::TLS),
    (service(22), crate::ssh::SSH),
    (service(53), crate::dns::DNS),
];

/// The TCP dissector. Treats each segment on its own.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tcp;

impl Tcp {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

/// Its nodes can wait for the start, packets and end of its connections.
impl mola_core::Stateful for Tcp {}

impl Protocol for Tcp {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Tcp {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        NEXT
    }

    fn protocol(&self) -> ProtocolId {
        TCP
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(TCP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[SRC_PORT, DST_PORT]
    }

    fn events(&self) -> &'static [EventId] {
        mola_core::events![ZERO_WINDOW, BAD_CHECKSUM]
    }

    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        &[(SRC_PORT, DST_PORT)]
    }

    fn connection(&self) -> Option<Connections> {
        Some(Connections {
            idle: Duration::from_secs(5 * 60),
            streams: true,
        })
    }

    fn layout(&self) -> Option<Layout> {
        // Without options.
        Some(Layout {
            len: MIN_HEADER,
            // A data offset of 5 words.
            requires: &[Require {
                at: 12..13,
                mask: 0xf0,
                value: 0x50,
            }],
            next: NextProtocol::AnyOf(&[0..2, 2..4], TCP),
            fragments: &[],
        })
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < MIN_HEADER {
            return Err(DissectError::Truncated);
        }
        checksum::check_transport(BAD_CHECKSUM.id(), data, 16, 6, context)?;
        let header = header_bytes(data[12]);
        if header < MIN_HEADER {
            return Err(DissectError::Invalid("header length is too small"));
        }
        if header > data.len() {
            return Err(DissectError::Truncated);
        }
        // What the segment does to its connection.
        let flags = data[13];
        let signal = if flags & RST_BIT != 0 {
            Some(Signal::Reset)
        } else if flags & SYN_BIT != 0 {
            Some(if flags & ACK_BIT != 0 {
                Signal::Accept
            } else {
                Signal::Open
            })
        } else if flags & FIN_BIT != 0 {
            Some(Signal::Close)
        } else {
            None
        };
        if let Some(signal) = signal {
            context.signal(signal);
        }
        if signal.is_none() && be16(data, 14) == 0 {
            context.event(ZERO_WINDOW, 14..16);
        }
        // Where its data belongs in the stream.
        context.segment(Segment {
            seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            syn: flags & SYN_BIT != 0,
            fin: flags & FIN_BIT != 0,
        });
        let (src, dst) = (be16(data, 0), be16(data, 2));
        context.select(service(src.min(dst)));
        context.select(service(src.max(dst)));
        Ok(Next::Payload(header..data.len()))
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if data.len() <= MIN_HEADER {
            return;
        }
        let header = header_bytes(data[12]);
        if header <= MIN_HEADER {
            return;
        }
        list.add(OPTIONS, MIN_HEADER..header);
        let end = header.min(data.len());
        let mut at = MIN_HEADER;
        while at < end && !list.is_done() {
            let len = match data[at] {
                0 => return,
                1 => 1,
                kind => {
                    // A length that cannot be right hides whatever follows.
                    let Some(len) = data[at..end].get(1).map(|len| usize::from(*len)) else {
                        return;
                    };
                    if len < 2 || at + len > end {
                        return;
                    }
                    add_option(kind, at..at + len, list);
                    len
                }
            };
            at += len;
        }
    }
}

/// Lists what is in one option, if its length is as expected.
fn add_option(kind: u8, option: Range<usize>, list: &mut FieldList<'_>) {
    let value = option.start + 2;
    match (kind, option.len()) {
        (2, 4) => list.add(MSS, value..option.end),
        (3, 3) => list.add(WINDOW_SCALE, value..option.end),
        (4, 2) => list.add(SACK_PERMITTED, option),
        (5, _) => {
            for start in (value..option.end).step_by(8) {
                if start + 8 <= option.end {
                    list.add(SACK_START, start..start + 4);
                    list.add(SACK_END, start + 4..start + 8);
                }
            }
        }
        (8, 10) => {
            list.add(TIMESTAMP, value..value + 4);
            list.add(TIMESTAMP_ECHO, value + 4..option.end);
        }
        _ => {}
    }
}

/// The length that the header claims for itself.
fn header_bytes(offset_byte: u8) -> usize {
    usize::from(offset_byte >> 4) * 4
}

/// Decodes an option that says all by being there.
fn present(_layer: &[u8], _range: Range<usize>) -> Value<'_> {
    true.into()
}
