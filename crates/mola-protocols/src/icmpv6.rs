//! The Internet Control Message Protocol for IPv6, with neighbor discovery.
//!
//! As in [`crate::icmp`], error messages quote a packet, as the [`QUOTE`] field,
//! which is not analyzed further.
//!
//! Machines learn much from it that DHCP and ARP tell them for IPv4:
//!
//! ```
//! use std::collections::HashMap;
//!
//! use mola_core::Tap;
//! use mola_protocols::{ethernet::Ethernet, icmpv6, ipv6::Ipv6};
//!
//! // Who has which address.
//! Tap::new(HashMap::new()).graph(|g| {
//!     g.start(Ethernet).then(Ipv6).then(icmpv6::Icmpv6).on(
//!         icmpv6::NEIGHBOR_ADVERTISEMENT,
//!         |neighbors: &mut HashMap<String, String>, message| {
//!             if let (Some(address), Some(mac)) =
//!                 (message.value(icmpv6::TARGET), message.value(icmpv6::TARGET_MAC))
//!             {
//!                 neighbors.insert(address.to_string(), mac.to_string());
//!             }
//!         },
//!     );
//! });
//! ```

use std::net::Ipv6Addr;
use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Carries, DissectError, EventId, FieldId, FieldList, LayerContext, Next, OnLayer,
    PacketDissector, ProtocolId, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, checksum, dns, icmp, names};

/// ICMP for IPv6.
pub const ICMPV6: ProtocolId = ProtocolId::new("icmpv6");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Icmpv6> = OnLayer::of(ICMPV6);

/// A packet could not be delivered, for the reason in [`REASON`]. The event's bytes are the
/// message, as for the others.
pub const UNREACHABLE: Event<Icmpv6> = Event::new(ICMPV6, "unreachable");
/// A packet did not fit: see [`MTU`].
pub const PACKET_TOO_BIG: Event<Icmpv6> = Event::new(ICMPV6, "packet_too_big");
/// A packet passed too many routers, as `traceroute` makes happen, or some of its
/// fragments did not arrive.
pub const TIME_EXCEEDED: Event<Icmpv6> = Event::new(ICMPV6, "time_exceeded");
/// A packet was malformed: see [`POINTER`].
pub const PARAMETER_PROBLEM: Event<Icmpv6> = Event::new(ICMPV6, "parameter_problem");
/// Somebody asks whether a host is there.
pub const ECHO_REQUEST: Event<Icmpv6> = Event::new(ICMPV6, "echo_request");
/// The answer, with the same [`ID`] and [`SEQ`].
pub const ECHO_REPLY: Event<Icmpv6> = Event::new(ICMPV6, "echo_reply");
/// A router asks who listens to multicast groups.
pub const LISTENER_QUERY: Event<Icmpv6> = Event::new(ICMPV6, "listener_query");
/// A host says which groups it listens to, in each [`GROUP`].
pub const LISTENER_REPORT: Event<Icmpv6> = Event::new(ICMPV6, "listener_report");
/// A host stops listening to a group. Newer ones say so in a report.
pub const LISTENER_DONE: Event<Icmpv6> = Event::new(ICMPV6, "listener_done");
/// A host looks for routers.
pub const ROUTER_SOLICITATION: Event<Icmpv6> = Event::new(ICMPV6, "router_solicitation");
/// A router says that it is there, and how to use the network. Anyone can send these, so
/// an unknown sender can be an attack.
pub const ROUTER_ADVERTISEMENT: Event<Icmpv6> = Event::new(ICMPV6, "router_advertisement");
/// A host asks who has the address in [`TARGET`].
pub const NEIGHBOR_SOLICITATION: Event<Icmpv6> = Event::new(ICMPV6, "neighbor_solicitation");
/// A host says that it has the address in [`TARGET`].
pub const NEIGHBOR_ADVERTISEMENT: Event<Icmpv6> = Event::new(ICMPV6, "neighbor_advertisement");
/// A router knows a better way to [`DESTINATION`].
pub const REDIRECT: Event<Icmpv6> = Event::new(ICMPV6, "redirect");

/// The checksum is wrong, so the receiver ignores the message. Does not happen if bytes are
/// missing, as then nobody can tell. The event's bytes are the checksum.
pub const BAD_CHECKSUM: Event<Icmpv6> = Event::new(ICMPV6, "bad_checksum");

const EVENTS: &[EventId] = &[
    BAD_CHECKSUM.id(),
    UNREACHABLE.id(),
    PACKET_TOO_BIG.id(),
    TIME_EXCEEDED.id(),
    PARAMETER_PROBLEM.id(),
    ECHO_REQUEST.id(),
    ECHO_REPLY.id(),
    LISTENER_QUERY.id(),
    LISTENER_REPORT.id(),
    LISTENER_DONE.id(),
    ROUTER_SOLICITATION.id(),
    ROUTER_ADVERTISEMENT.id(),
    NEIGHBOR_SOLICITATION.id(),
    NEIGHBOR_ADVERTISEMENT.id(),
    REDIRECT.id(),
];

fields! {
    /// Every field of ICMPv6.
    pub const FIELDS;

    /// Kind of message, such as 128 for an echo request. Errors are below 128.
    pub const TYPE = FieldId::new(ICMPV6, "type", decode::unsigned).at(0..1).names(&names::ICMPV6_TYPES);
    /// Finer distinction within the type.
    pub const CODE = FieldId::new(ICMPV6, "code", decode::unsigned).at(1..2);
    /// Checksum. See [`BAD_CHECKSUM`].
    pub const CHECKSUM = FieldId::new(ICMPV6, "checksum", decode::unsigned).at(2..4).detail();
    /// What the code of an error means, such as `port unreachable`.
    pub const REASON = FieldId::new(ICMPV6, "reason", reason);
    /// Identifier that an echo reply, extended or not, shares with its request.
    pub const ID = FieldId::new(ICMPV6, "id", decode::unsigned);
    /// Sequence number that an echo reply, extended or not, shares with its
    /// request.
    pub const SEQ = FieldId::new(ICMPV6, "seq", decode::unsigned);
    /// Largest packet that would have fit, if one was too big. From a router, the largest
    /// that the network takes.
    pub const MTU = FieldId::new(ICMPV6, "mtu", decode::unsigned);
    /// Offset of the byte at fault, in a parameter problem.
    pub const POINTER = FieldId::new(ICMPV6, "pointer", decode::unsigned);
    /// The start of the packet that an error is about, as it was sent.
    pub const QUOTE = FieldId::new(ICMPV6, "quote", decode::bytes);
    /// The address that a neighbor message is about, or the better next hop in a
    /// redirect.
    pub const TARGET = FieldId::new(ICMPV6, "target", decode::ip);
    /// The address that a redirect is for.
    pub const DESTINATION = FieldId::new(ICMPV6, "destination", decode::ip);
    /// Whether a neighbor is a router.
    pub const IS_ROUTER = FieldId::new(ICMPV6, "is_router", decode::flag::<7>);
    /// Whether a neighbor was asked.
    pub const SOLICITED = FieldId::new(ICMPV6, "solicited", decode::flag::<6>);
    /// Whether what a neighbor says replaces what was known.
    pub const OVERRIDE = FieldId::new(ICMPV6, "override", decode::flag::<5>).detail();

    /// The hop limit that hosts should use. 0 leaves it to them.
    pub const HOP_LIMIT = FieldId::new(ICMPV6, "hop_limit", decode::unsigned).detail();
    /// Whether hosts get addresses by [DHCP](crate::dhcpv6).
    pub const MANAGED = FieldId::new(ICMPV6, "managed", decode::flag::<7>);
    /// Whether hosts get other settings by DHCP.
    pub const OTHER_CONFIG = FieldId::new(ICMPV6, "other_config", decode::flag::<6>);
    /// How much to prefer this router.
    pub const ROUTER_PREFERENCE = FieldId::new(ICMPV6, "router_preference", decode::bits::<3, 2>).detail().names(&names::ROUTER_PREFERENCES);
    /// For how many seconds the router can be used for other networks. 0 if not at all.
    pub const ROUTER_LIFETIME = FieldId::new(ICMPV6, "router_lifetime", decode::unsigned);
    /// For how many milliseconds a neighbor counts as there after it answered.
    pub const REACHABLE_TIME = FieldId::new(ICMPV6, "reachable_time", decode::unsigned).detail();
    /// How many milliseconds to wait before asking a neighbor again.
    pub const RETRANSMIT_TIME = FieldId::new(ICMPV6, "retransmit_time", decode::unsigned).detail();
    /// Each network that a router knows to be here, such as `2001:db8::/64`.
    pub const PREFIX = FieldId::new(ICMPV6, "prefix", prefix);
    /// Whether all its addresses can be reached directly.
    pub const ON_LINK = FieldId::new(ICMPV6, "on_link", decode::flag::<7>).detail();
    /// Whether hosts can choose their own address in it.
    pub const AUTONOMOUS = FieldId::new(ICMPV6, "autonomous", decode::flag::<6>);
    /// For how many seconds its addresses can be used. 4294967295 is forever.
    pub const VALID_LIFETIME = FieldId::new(ICMPV6, "valid_lifetime", decode::unsigned);
    /// For how many seconds new connections should use them.
    pub const PREFERRED_LIFETIME = FieldId::new(ICMPV6, "preferred_lifetime", decode::unsigned).detail();
    /// Each network that can be reached through this router, such as `2001:db8:1::/48`.
    pub const ROUTE = FieldId::new(ICMPV6, "route", route);
    /// For how many seconds.
    pub const ROUTE_LIFETIME = FieldId::new(ICMPV6, "route_lifetime", decode::unsigned).detail();
    /// Each DNS server.
    pub const DNS_SERVER = FieldId::new(ICMPV6, "dns_server", decode::ip);
    /// Each domain to look for short names in.
    pub const DOMAIN_SEARCH = FieldId::new(ICMPV6, "domain_search", dns::name);
    /// For how many seconds the servers or domains after it can be used.
    pub const DNS_LIFETIME = FieldId::new(ICMPV6, "dns_lifetime", decode::unsigned).detail();
    /// Where to sign in to use the network.
    pub const CAPTIVE_PORTAL = FieldId::new(ICMPV6, "captive_portal", uri);

    /// How long hosts can take to say what they listen to. In milliseconds, but longer ones
    /// are written in another way in newer queries.
    pub const MAX_RESPONSE = FieldId::new(ICMPV6, "max_response", decode::unsigned).detail();
    /// What changed about a group, or that nothing did.
    pub const RECORD_TYPE = FieldId::new(ICMPV6, "record_type", decode::unsigned).names(&names::MLD_RECORDS);
    /// Each multicast group. `::` asks about all.
    pub const GROUP = FieldId::new(ICMPV6, "group", decode::ip);
    /// Each sender that a group is to be heard from, or not to be, by its record.
    pub const GROUP_SOURCE = FieldId::new(ICMPV6, "group_source", decode::ip);

    /// Link-layer address of the sender, in neighbor discovery.
    pub const SOURCE_MAC = FieldId::new(ICMPV6, "source_mac", decode::mac);
    /// Link-layer address of the target, in neighbor discovery.
    pub const TARGET_MAC = FieldId::new(ICMPV6, "target_mac", decode::mac);
    /// What follows the 8-byte header, if it has no other fields. Not there in error
    /// messages.
    pub const DATA = FieldId::new(ICMPV6, "data", decode::bytes).detail();
}

const HEADER: usize = 8;

/// Kinds of messages.
mod kind {
    pub const UNREACHABLE: u8 = 1;
    pub const PACKET_TOO_BIG: u8 = 2;
    pub const TIME_EXCEEDED: u8 = 3;
    pub const PARAMETER_PROBLEM: u8 = 4;
    pub const LISTENER_QUERY: u8 = 130;
    pub const LISTENER_REPORT: u8 = 131;
    pub const LISTENER_DONE: u8 = 132;
    pub const ROUTER_SOLICITATION: u8 = 133;
    pub const ROUTER_ADVERTISEMENT: u8 = 134;
    pub const NEIGHBOR_SOLICITATION: u8 = 135;
    pub const NEIGHBOR_ADVERTISEMENT: u8 = 136;
    pub const REDIRECT: u8 = 137;
    pub const LISTENER_REPORT_V2: u8 = 143;
}

/// What a message's code means, by its type.
fn reason_of(kind: u8, code: u8) -> Option<&'static str> {
    let reasons: &[&str] = match kind {
        kind::UNREACHABLE => &[
            "no route",
            "prohibited",
            "beyond scope of source address",
            "address unreachable",
            "port unreachable",
            "source address refused",
            "route rejected",
            "error in source route",
            "headers too long",
        ],
        kind::TIME_EXCEEDED => &["hop limit exceeded", "fragments missing"],
        kind::PARAMETER_PROBLEM => &[
            "bad header field",
            "unknown next header",
            "unknown option",
            "first fragment without all headers",
        ],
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

/// A network by its length and the first bytes of its address.
fn network(len: u8, start: &[u8]) -> Option<Value<'static>> {
    let mut address = [0; 16];
    address.get_mut(..start.len())?.copy_from_slice(start);
    Some(Value::Text(
        format!("{}/{len}", Ipv6Addr::from(address)).into(),
    ))
}

/// Its length, 13 bytes of other things, and its address.
fn prefix(message: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &message[range.clone()];
    let value = bytes.get(14..).and_then(|start| network(bytes[0], start));
    value.unwrap_or_else(|| decode::bytes(message, range))
}

/// Its length, 5 bytes of other things, and as much of its address as needed.
fn route(message: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &message[range.clone()];
    let value = bytes.get(6..).and_then(|start| network(bytes[0], start));
    value.unwrap_or_else(|| decode::bytes(message, range))
}

/// Followed by zeros to fill the option.
fn uri(message: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &message[range.clone()];
    let zeros = bytes.iter().rev().take_while(|byte| **byte == 0).count();
    decode::text(message, range.start..range.end - zeros)
}

/// The ICMPv6 dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Icmpv6;

impl Icmpv6 {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Icmpv6 {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Icmpv6 {
    fn protocol(&self) -> ProtocolId {
        ICMPV6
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
        checksum::check_transport(BAD_CHECKSUM.id(), data, 2, 58, context)?;
        let event = match data[0] {
            kind::UNREACHABLE => Some(UNREACHABLE),
            kind::PACKET_TOO_BIG => Some(PACKET_TOO_BIG),
            kind::TIME_EXCEEDED => Some(TIME_EXCEEDED),
            kind::PARAMETER_PROBLEM => Some(PARAMETER_PROBLEM),
            128 => Some(ECHO_REQUEST),
            129 => Some(ECHO_REPLY),
            kind::LISTENER_QUERY => Some(LISTENER_QUERY),
            kind::LISTENER_REPORT | kind::LISTENER_REPORT_V2 => Some(LISTENER_REPORT),
            kind::LISTENER_DONE => Some(LISTENER_DONE),
            kind::ROUTER_SOLICITATION => Some(ROUTER_SOLICITATION),
            kind::ROUTER_ADVERTISEMENT => Some(ROUTER_ADVERTISEMENT),
            kind::NEIGHBOR_SOLICITATION => Some(NEIGHBOR_SOLICITATION),
            kind::NEIGHBOR_ADVERTISEMENT => Some(NEIGHBOR_ADVERTISEMENT),
            kind::REDIRECT => Some(REDIRECT),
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
            kind::UNREACHABLE | kind::TIME_EXCEEDED => {
                // How long the quote is, in units of eight bytes, if extensions follow it.
                let units = data.get(4).map_or(0, |units| usize::from(*units));
                if let Some(range) = icmp::quote(data, units * 8) {
                    list.add(QUOTE, range);
                }
                return;
            }
            kind::PACKET_TOO_BIG | kind::PARAMETER_PROBLEM => {
                let field = if kind == kind::PACKET_TOO_BIG {
                    MTU
                } else {
                    POINTER
                };
                list.add(field, 4..8);
                if let Some(range) = icmp::quote(data, 0) {
                    list.add(QUOTE, range);
                }
                return;
            }
            128 | 129 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..8);
            }
            // Extended echo has a shorter one.
            160 | 161 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..7);
            }
            kind::LISTENER_QUERY | kind::LISTENER_REPORT | kind::LISTENER_DONE => {
                if kind == kind::LISTENER_QUERY {
                    list.add(MAX_RESPONSE, 4..6);
                }
                list.add(GROUP, 8..24);
                // Newer queries can ask about certain senders.
                if kind == kind::LISTENER_QUERY && data.len() >= 28 {
                    add_addresses(GROUP_SOURCE, 28, be16(data, 26).into(), data.len(), list);
                }
                return;
            }
            kind::LISTENER_REPORT_V2 => return add_records(data, list),
            kind::ROUTER_SOLICITATION => return add_options(data, 8, list),
            kind::ROUTER_ADVERTISEMENT => {
                list.add(HOP_LIMIT, 4..5);
                for flag in [MANAGED, OTHER_CONFIG, ROUTER_PREFERENCE] {
                    list.add(flag, 5..6);
                }
                list.add(ROUTER_LIFETIME, 6..8);
                list.add(REACHABLE_TIME, 8..12);
                list.add(RETRANSMIT_TIME, 12..16);
                return add_options(data, 16, list);
            }
            kind::NEIGHBOR_SOLICITATION | kind::NEIGHBOR_ADVERTISEMENT => {
                if kind == kind::NEIGHBOR_ADVERTISEMENT {
                    for flag in [IS_ROUTER, SOLICITED, OVERRIDE] {
                        list.add(flag, 4..5);
                    }
                }
                list.add(TARGET, 8..24);
                return add_options(data, 24, list);
            }
            kind::REDIRECT => {
                list.add(TARGET, 8..24);
                list.add(DESTINATION, 24..40);
                return add_options(data, 40, list);
            }
            _ => {}
        }
        if data.len() > HEADER {
            list.add(DATA, HEADER..data.len());
        }
    }
}

/// Lists up to this many addresses from `at`, as far as they are there.
fn add_addresses(id: FieldId, at: usize, count: usize, end: usize, list: &mut FieldList<'_>) {
    for at in (at..end).step_by(16).take(count) {
        if list.is_done() || at + 16 > end {
            return;
        }
        list.add(id, at..at + 16);
    }
}

/// What a host listens to, by group.
fn add_records(data: &[u8], list: &mut FieldList<'_>) {
    const RECORD: usize = 20;
    if data.len() < HEADER {
        return;
    }
    let mut at = HEADER;
    for _ in 0..be16(data, 6) {
        if list.is_done() || at + RECORD > data.len() {
            return;
        }
        let sources = usize::from(be16(data, at + 2));
        list.add(RECORD_TYPE, at..at + 1);
        list.add(GROUP, at + 4..at + RECORD);
        add_addresses(GROUP_SOURCE, at + RECORD, sources, data.len(), list);
        // With something else at the end, in words.
        at += RECORD + sources * 16 + usize::from(data[at + 1]) * 4;
    }
}

/// Lists the options of neighbor discovery.
fn add_options(data: &[u8], mut at: usize, list: &mut FieldList<'_>) {
    while let Some(&[kind, units]) = data.get(at..at + 2) {
        // A length of zero is invalid, and would never end.
        if units == 0 || list.is_done() {
            return;
        }
        let end = at + usize::from(units) * 8;
        match (kind, units) {
            (1, 1) => list.add(SOURCE_MAC, at + 2..at + 8),
            (2, 1) => list.add(TARGET_MAC, at + 2..at + 8),
            (3, 4) => {
                list.add(PREFIX, at + 2..at + 32);
                list.add(ON_LINK, at + 3..at + 4);
                list.add(AUTONOMOUS, at + 3..at + 4);
                list.add(VALID_LIFETIME, at + 4..at + 8);
                list.add(PREFERRED_LIFETIME, at + 8..at + 12);
            }
            (5, 1) => list.add(MTU, at + 4..at + 8),
            (24, 1..=3) => {
                list.add(ROUTE, at + 2..end);
                list.add(ROUTE_LIFETIME, at + 4..at + 8);
            }
            (25, 3..) => {
                list.add(DNS_LIFETIME, at + 4..at + 8);
                add_addresses(DNS_SERVER, at + 8, usize::MAX, end.min(data.len()), list);
            }
            (31, 2..) if end <= data.len() => {
                list.add(DNS_LIFETIME, at + 4..at + 8);
                let mut name = at + 8;
                // Zeros fill the option.
                while name < end && data[name] != 0 {
                    let Some(next) = dns::name_end(data, name).filter(|next| *next <= end) else {
                        break;
                    };
                    list.add(DOMAIN_SEARCH, name..next);
                    name = next;
                }
            }
            (37, _) => list.add(CAPTIVE_PORTAL, at + 2..end),
            _ => {}
        }
        at = end;
    }
}
