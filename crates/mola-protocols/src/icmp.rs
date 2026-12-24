//! The Internet Control Message Protocol, for IPv4.
//!
//! An error message quotes the start of the packet that caused it, as the [`QUOTE`]
//! field. The quote is only a copy, often cut short, so it is not analyzed further:
//! it changes no connection, stream or reassembly, and a
//! [`Graph`](mola_core::Graph) filter does not look inside.
//!
//! There is an event for each common kind of message:
//!
//! ```
//! use mola_core::Tap;
//! use mola_protocols::{ethernet::Ethernet, icmp, ipv4::Ipv4};
//!
//! Tap::new(Vec::new()).graph(|g| {
//!     g.start(Ethernet)
//!         .then(Ipv4)
//!         .then(icmp::Icmp)
//!         .on(icmp::UNREACHABLE, |log: &mut Vec<String>, error| {
//!             // Such as "port unreachable"
//!             log.extend(error.value(icmp::REASON).map(|reason| reason.to_string()));
//!         });
//! });
//! ```

use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Carries, DissectError, EventId, FieldId, FieldList, LayerContext, Next, OnLayer,
    PacketDissector, ProtocolId, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{checksum, names};

/// ICMP for IPv4.
pub const ICMP: ProtocolId = ProtocolId::new("icmp");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Icmp> = OnLayer::of(ICMP);

/// Somebody asks whether a host is there. The event's bytes are the message, as for the
/// others.
pub const ECHO_REQUEST: Event<Icmp> = Event::new(ICMP, "echo_request");
/// The answer, with the same [`ID`] and [`SEQ`].
pub const ECHO_REPLY: Event<Icmp> = Event::new(ICMP, "echo_reply");
/// A packet could not be delivered, for the reason in [`REASON`].
pub const UNREACHABLE: Event<Icmp> = Event::new(ICMP, "unreachable");
/// A router knows a better one: see [`GATEWAY`].
pub const REDIRECT: Event<Icmp> = Event::new(ICMP, "redirect");
/// A packet passed too many routers, as `traceroute` makes happen, or some of its
/// fragments did not arrive.
pub const TIME_EXCEEDED: Event<Icmp> = Event::new(ICMP, "time_exceeded");
/// A packet was malformed: see [`POINTER`].
pub const PARAMETER_PROBLEM: Event<Icmp> = Event::new(ICMP, "parameter_problem");

/// The checksum is wrong, so the receiver ignores the message. Does not happen if bytes are
/// missing, as then nobody can tell. The event's bytes are the checksum.
pub const BAD_CHECKSUM: Event<Icmp> = Event::new(ICMP, "bad_checksum");

const EVENTS: &[EventId] = &[
    BAD_CHECKSUM.id(),
    ECHO_REQUEST.id(),
    ECHO_REPLY.id(),
    UNREACHABLE.id(),
    REDIRECT.id(),
    TIME_EXCEEDED.id(),
    PARAMETER_PROBLEM.id(),
];

fields! {
    /// Every field of ICMP.
    pub const FIELDS;

    /// Kind of message, such as 8 for an echo request.
    pub const TYPE = FieldId::new(ICMP, "type", decode::unsigned).at(0..1).names(&names::ICMP_TYPES);
    /// Finer distinction within the type.
    pub const CODE = FieldId::new(ICMP, "code", decode::unsigned).at(1..2);
    /// Checksum. See [`BAD_CHECKSUM`].
    pub const CHECKSUM = FieldId::new(ICMP, "checksum", decode::unsigned).at(2..4).detail();
    /// What the code of an error or redirect means, such as `port unreachable`.
    pub const REASON = FieldId::new(ICMP, "reason", reason);
    /// Identifier that a reply shares with its request.
    pub const ID = FieldId::new(ICMP, "id", decode::unsigned);
    /// Sequence number that a reply shares with its request.
    pub const SEQ = FieldId::new(ICMP, "seq", decode::unsigned);
    /// The better router, in a redirect.
    pub const GATEWAY = FieldId::new(ICMP, "gateway", decode::ip);
    /// Largest packet that would have fit, if fragmentation was needed. Old
    /// routers leave it zero.
    pub const MTU = FieldId::new(ICMP, "mtu", decode::unsigned);
    /// Offset of the byte at fault, in a parameter problem.
    pub const POINTER = FieldId::new(ICMP, "pointer", decode::unsigned);
    /// When a timestamp request was sent, in milliseconds since midnight UTC.
    pub const ORIGINATE_TIME = FieldId::new(ICMP, "originate_time", decode::unsigned).detail();
    /// When it arrived, in a reply.
    pub const RECEIVE_TIME = FieldId::new(ICMP, "receive_time", decode::unsigned).detail();
    /// When the reply was sent.
    pub const TRANSMIT_TIME = FieldId::new(ICMP, "transmit_time", decode::unsigned).detail();
    /// Which addresses are in the same network, in an address mask reply.
    pub const ADDRESS_MASK = FieldId::new(ICMP, "address_mask", decode::ip);
    /// Each router, in a router advertisement.
    pub const ROUTER = FieldId::new(ICMP, "router", decode::ip);
    /// For how many seconds those can be used.
    pub const ROUTER_LIFETIME = FieldId::new(ICMP, "router_lifetime", decode::unsigned);
    /// The start of the packet that an error is about, as it was sent.
    pub const QUOTE = FieldId::new(ICMP, "quote", decode::bytes);
    /// What follows the header, if it has no other fields. Not there in error messages.
    pub const DATA = FieldId::new(ICMP, "data", decode::bytes).detail();
}

const HEADER: usize = 8;

/// Kinds of messages.
mod kind {
    pub const ECHO_REPLY: u8 = 0;
    pub const UNREACHABLE: u8 = 3;
    pub const SOURCE_QUENCH: u8 = 4;
    pub const REDIRECT: u8 = 5;
    pub const ECHO_REQUEST: u8 = 8;
    pub const ROUTER_ADVERTISEMENT: u8 = 9;
    pub const TIME_EXCEEDED: u8 = 11;
    pub const PARAMETER_PROBLEM: u8 = 12;
    pub const TIMESTAMP_REQUEST: u8 = 13;
    pub const TIMESTAMP_REPLY: u8 = 14;
    pub const MASK_REQUEST: u8 = 17;
    pub const MASK_REPLY: u8 = 18;
}

/// What a message's code means, by its type.
fn reason_of(kind: u8, code: u8) -> Option<&'static str> {
    let reasons: &[&str] = match kind {
        kind::UNREACHABLE => &[
            "network unreachable",
            "host unreachable",
            "protocol unreachable",
            "port unreachable",
            "fragmentation needed",
            "source route failed",
            "network unknown",
            "host unknown",
            "source host isolated",
            "network prohibited",
            "host prohibited",
            "network unreachable for this service",
            "host unreachable for this service",
            "communication prohibited",
            "host precedence violation",
            "precedence too low",
        ],
        kind::REDIRECT => &[
            "for the network",
            "for the host",
            "for the service and network",
            "for the service and host",
        ],
        kind::TIME_EXCEEDED => &["hop limit exceeded", "fragments missing"],
        kind::PARAMETER_PROBLEM => &["at the pointer", "option missing", "bad length"],
        _ => return None,
    };
    reasons.get(usize::from(code)).copied()
}

fn reason(message: &[u8], range: Range<usize>) -> Value<'_> {
    match message {
        [kind, code, ..] => match reason_of(*kind, *code) {
            Some(reason) => reason.into(),
            None => decode::unsigned(message, range),
        },
        _ => decode::bytes(message, range),
    }
}

/// The ICMP dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Icmp;

impl Icmp {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Icmp {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Icmp {
    fn protocol(&self) -> ProtocolId {
        ICMP
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        // Not even in errors: see `QUOTE`.
        Some(&[])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < HEADER {
            return Err(DissectError::Truncated);
        }
        checksum::check_message(BAD_CHECKSUM.id(), data, context)?;
        let event = match data[0] {
            kind::ECHO_REQUEST => Some(ECHO_REQUEST),
            kind::ECHO_REPLY => Some(ECHO_REPLY),
            kind::UNREACHABLE => Some(UNREACHABLE),
            kind::REDIRECT => Some(REDIRECT),
            kind::TIME_EXCEEDED => Some(TIME_EXCEEDED),
            kind::PARAMETER_PROBLEM => Some(PARAMETER_PROBLEM),
            _ => None,
        };
        if let Some(event) = event {
            context.event(event, 0..data.len());
        }
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        let &[kind, code, ..] = data else {
            return;
        };
        if reason_of(kind, code).is_some() {
            list.add(REASON, 1..2);
        }
        match kind {
            // Echo, timestamp, information and address mask, with their replies.
            0 | 8 | 13..=18 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..8);
            }
            // Extended echo has a shorter one.
            42 | 43 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..7);
            }
            kind::UNREACHABLE if code == 4 => list.add(MTU, 6..8),
            kind::REDIRECT => list.add(GATEWAY, 4..8),
            kind::PARAMETER_PROBLEM => list.add(POINTER, 4..5),
            _ => {}
        }
        match kind {
            kind::UNREACHABLE | kind::TIME_EXCEEDED | kind::PARAMETER_PROBLEM => {
                // How long the quote is, in words, if extensions follow it.
                let words = data.get(5).map_or(0, |words| usize::from(*words));
                if let Some(range) = quote(data, words * 4) {
                    list.add(QUOTE, range);
                }
            }
            kind::SOURCE_QUENCH | kind::REDIRECT => {
                if let Some(range) = quote(data, 0) {
                    list.add(QUOTE, range);
                }
            }
            kind::TIMESTAMP_REQUEST | kind::TIMESTAMP_REPLY => {
                list.add(ORIGINATE_TIME, 8..12);
                list.add(RECEIVE_TIME, 12..16);
                list.add(TRANSMIT_TIME, 16..20);
            }
            kind::MASK_REQUEST | kind::MASK_REPLY => list.add(ADDRESS_MASK, 8..12),
            kind::ROUTER_ADVERTISEMENT => {
                list.add(ROUTER_LIFETIME, 6..8);
                // Each with how much to prefer it. Says how long one is, in words.
                let size = data.get(5).map_or(0, |words| usize::from(*words) * 4);
                if size >= 4 {
                    let count = data.get(4).map_or(0, |count| usize::from(*count));
                    for at in (HEADER..data.len()).step_by(size).take(count) {
                        list.add(ROUTER, at..at + 4);
                    }
                }
            }
            _ if data.len() > HEADER => list.add(DATA, HEADER..data.len()),
            _ => {}
        }
    }
}

/// Where the quoted packet is in an error message, if anything is there. `len` is zero
/// if the message does not say where the quote ends and extensions begin.
pub(crate) fn quote(data: &[u8], len: usize) -> Option<Range<usize>> {
    let end = match len {
        0 => data.len(),
        len => data.len().min(HEADER + len),
    };
    (end > HEADER).then_some(HEADER..end)
}
