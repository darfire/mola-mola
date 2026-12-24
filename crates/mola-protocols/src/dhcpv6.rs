//! The Dynamic Host Configuration Protocol for IPv6 (RFC 8415), by which machines get
//! addresses, and routers whole networks.
//!
//! Many networks with IPv6 do not use it, as machines can choose their address themselves.
//!
//! A relay puts a message into one of its own. That gives two [layers](LAYER) of this
//! protocol, the relay's first. Only the inner one has the other events:
//!
//! ```
//! use mola_core::Tap;
//! use mola_protocols::{dhcpv6, ethernet::Ethernet, ipv6::Ipv6, udp::Udp};
//!
//! Tap::new(Vec::new()).graph(|g| {
//!     g.start(Ethernet)
//!         .then(Ipv6)
//!         .then(Udp)
//!         .then(dhcpv6::Dhcpv6)
//!         .on(dhcpv6::REPLY, |given: &mut Vec<String>, reply| {
//!             reply.visit_fields(|field| {
//!                 if field.id() == dhcpv6::ADDRESS || field.id() == dhcpv6::PREFIX {
//!                     given.push(field.value().to_string());
//!                 }
//!             });
//!         });
//! });
//! ```

use std::net::Ipv6Addr;
use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Carries, DissectError, EventId, FieldId, FieldList, LayerContext, Next, OnLayer,
    PacketDissector, ProtocolId, Selector, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, dns, names};

/// DHCP for IPv6.
pub const DHCPV6: ProtocolId = ProtocolId::new("dhcpv6");

/// Happens for each layer of this protocol: each message, and each time that a relay
/// passed it on.
pub const LAYER: OnLayer<Dhcpv6> = OnLayer::of(DHCPV6);

/// A machine looks for servers. The event's bytes are the message, as for the others.
pub const SOLICIT: Event<Dhcpv6> = Event::new(DHCPV6, "solicit");
/// A server offers addresses.
pub const ADVERTISE: Event<Dhcpv6> = Event::new(DHCPV6, "advertise");
/// A machine asks for the addresses that it was offered.
pub const REQUEST: Event<Dhcpv6> = Event::new(DHCPV6, "request");
/// A machine asks whether its addresses still fit, after it was moved.
pub const CONFIRM: Event<Dhcpv6> = Event::new(DHCPV6, "confirm");
/// A machine asks its server for more time.
pub const RENEW: Event<Dhcpv6> = Event::new(DHCPV6, "renew");
/// A machine asks any server for more time.
pub const REBIND: Event<Dhcpv6> = Event::new(DHCPV6, "rebind");
/// A server answers: with addresses, settings, or only how it went.
pub const REPLY: Event<Dhcpv6> = Event::new(DHCPV6, "reply");
/// A machine gives its addresses back.
pub const RELEASE: Event<Dhcpv6> = Event::new(DHCPV6, "release");
/// A machine refuses addresses, since others use them.
pub const DECLINE: Event<Dhcpv6> = Event::new(DHCPV6, "decline");
/// A server tells a machine to ask again.
pub const RECONFIGURE: Event<Dhcpv6> = Event::new(DHCPV6, "reconfigure");
/// A machine asks for settings only.
pub const INFORMATION_REQUEST: Event<Dhcpv6> = Event::new(DHCPV6, "information_request");

/// In the order of their numbers, from 1.
const EVENTS: &[EventId] = &[
    SOLICIT.id(),
    ADVERTISE.id(),
    REQUEST.id(),
    CONFIRM.id(),
    RENEW.id(),
    REBIND.id(),
    REPLY.id(),
    RELEASE.id(),
    DECLINE.id(),
    RECONFIGURE.id(),
    INFORMATION_REQUEST.id(),
];

fields! {
    /// Every field of DHCP for IPv6.
    pub const FIELDS;

    /// What the message is for, such as 7 for [`REPLY`].
    pub const MESSAGE_TYPE = FieldId::new(DHCPV6, "message_type", decode::unsigned).at(0..1).names(&names::DHCPV6_MESSAGES);

    /// Ties an answer to its request. Not for relays.
    pub const ID = FieldId::new(DHCPV6, "id", decode::unsigned);
    /// How many relays passed it on before this one.
    pub const HOPS = FieldId::new(DHCPV6, "hops", decode::unsigned).detail();
    /// An address of the network that the client is in, from a relay.
    pub const LINK_IP = FieldId::new(DHCPV6, "link_ip", decode::ip);
    /// Whom a relay got the message from, or sends it to.
    pub const PEER_IP = FieldId::new(DHCPV6, "peer_ip", decode::ip);

    /// Identifies the client, whatever its addresses.
    pub const CLIENT_ID = FieldId::new(DHCPV6, "client_id", decode::bytes);
    /// The hardware address in [`CLIENT_ID`], if there is one. It can be from hardware that
    /// the client had before.
    pub const CLIENT_MAC = FieldId::new(DHCPV6, "client_mac", decode::mac);
    /// Identifies the server.
    pub const SERVER_ID = FieldId::new(DHCPV6, "server_id", decode::bytes);
    /// Which of the client's groups the addresses or networks that follow are for.
    pub const GROUP = FieldId::new(DHCPV6, "group", decode::unsigned).detail();
    /// When to ask the same server for more time, in seconds from now. 0 leaves it to the
    /// client.
    pub const RENEWAL_TIME = FieldId::new(DHCPV6, "renewal_time", decode::unsigned).detail();
    /// When to ask any server for more time, in seconds from now.
    pub const REBINDING_TIME = FieldId::new(DHCPV6, "rebinding_time", decode::unsigned).detail();
    /// Each address that is given, or asked for.
    pub const ADDRESS = FieldId::new(DHCPV6, "address", decode::ip);
    /// Each network that is given to a router, or asked for, such as `2001:db8:1::/48`.
    pub const PREFIX = FieldId::new(DHCPV6, "prefix", prefix);
    /// For how many seconds new connections should use an address or network.
    pub const PREFERRED_TIME = FieldId::new(DHCPV6, "preferred_time", decode::unsigned).detail();
    /// For how many seconds an address or network is given. 4294967295 is forever.
    pub const LEASE_TIME = FieldId::new(DHCPV6, "lease_time", decode::unsigned);
    /// How it went: 0 if well. For the whole message or for what is before it.
    pub const STATUS = FieldId::new(DHCPV6, "status", decode::unsigned).names(&names::DHCPV6_STATUS);
    /// The same in words, if the server has any.
    pub const STATUS_MESSAGE = FieldId::new(DHCPV6, "status_message", decode::text);

    /// Each option that the client asks for.
    pub const REQUESTED_OPTION = FieldId::new(DHCPV6, "requested_option", decode::unsigned).detail().names(&names::DHCPV6_OPTIONS);
    /// Which server to prefer: the highest.
    pub const PREFERENCE = FieldId::new(DHCPV6, "preference", decode::unsigned).detail();
    /// How long the client has been trying, in hundredths of a second.
    pub const ELAPSED = FieldId::new(DHCPV6, "elapsed", decode::unsigned).detail();
    /// The client's kind, such as `MSFT 5.0` for Windows.
    pub const VENDOR_CLASS = FieldId::new(DHCPV6, "vendor_class", decode::text);
    /// Where the relay got the message from, such as a port of a switch.
    pub const INTERFACE_ID = FieldId::new(DHCPV6, "interface_id", decode::bytes);
    /// Whom the relay got the message from. The first 4 bytes say which vendor defined it.
    pub const REMOTE_ID = FieldId::new(DHCPV6, "remote_id", decode::bytes);
    /// Each DNS server.
    pub const DNS_SERVER = FieldId::new(DHCPV6, "dns_server", decode::ip);
    /// Each domain to look for short names in.
    pub const DOMAIN_SEARCH = FieldId::new(DHCPV6, "domain_search", dns::name);
    /// Each time server.
    pub const NTP_SERVER = FieldId::new(DHCPV6, "ntp_server", decode::ip);
    /// The client's full name, or as much as it knows.
    pub const FULL_NAME = FieldId::new(DHCPV6, "full_name", full_name);
    /// The file to start from, as a URL.
    pub const BOOT_FILE = FieldId::new(DHCPV6, "boot_file", decode::text);
    /// Where to sign in to use the network.
    pub const CAPTIVE_PORTAL = FieldId::new(DHCPV6, "captive_portal", decode::text);

    /// The number of each option that has no field of its own, before its [`DATA`].
    pub const OPTION = FieldId::new(DHCPV6, "option", decode::unsigned).names(&names::DHCPV6_OPTIONS);
    /// What is in such an option.
    pub const DATA = FieldId::new(DHCPV6, "data", decode::bytes);
}

/// The header of a message, and that of a relay's.
const HEADER: usize = 4;
const RELAY_HEADER: usize = 34;

/// Options that can have others in them, or a message.
mod code {
    pub const ADDRESSES: u16 = 3;
    pub const TEMPORARY_ADDRESSES: u16 = 4;
    pub const ADDRESS: u16 = 5;
    pub const RELAYED: u16 = 9;
    pub const PREFIXES: u16 = 25;
    pub const PREFIX: u16 = 26;
}

/// Its length, then the address it starts at.
fn prefix(message: &[u8], range: Range<usize>) -> Value<'_> {
    match &message[range.clone()] {
        [len, start @ ..] => match <[u8; 16]>::try_from(start) {
            Ok(start) => Value::Text(format!("{}/{len}", Ipv6Addr::from(start)).into()),
            Err(_) => decode::bytes(message, range),
        },
        [] => decode::bytes(message, range),
    }
}

/// Flags come before the name, which has no end if it is not the full one.
fn full_name(message: &[u8], range: Range<usize>) -> Value<'_> {
    let Some((_, name)) = message[range.clone()].split_first() else {
        return decode::bytes(message, range);
    };
    match name.last() {
        None => Value::Text("".into()),
        Some(0) => dns::name(name, 0..name.len()),
        _ => match dns::name(&[name, &[0]].concat(), 0..name.len() + 1) {
            Value::Text(name) => Value::Text(name.into_owned().into()),
            _ => decode::bytes(message, range),
        },
    }
}

fn is_relayed(message: &[u8]) -> bool {
    matches!(message.first(), Some(12 | 13))
}

/// The options of a message, such as the bytes of a [`REPLY`]: their numbers, and what is in
/// them. Ends early if the message does. Some contain others: [`options_in`] reads those.
pub fn options(message: &[u8]) -> Options<'_> {
    let header = match is_relayed(message) {
        true => RELAY_HEADER,
        false => HEADER,
    };
    within(message, header..message.len())
}

/// The options within another one, after whatever it starts with.
pub fn options_in(data: &[u8]) -> Options<'_> {
    within(data, 0..data.len())
}

fn within(message: &[u8], rest: Range<usize>) -> Options<'_> {
    Options { message, rest }
}

/// The options of a message. Made by [`options`].
#[derive(Debug, Clone)]
pub struct Options<'a> {
    message: &'a [u8],
    rest: Range<usize>,
}

impl Options<'_> {
    fn next_range(&mut self) -> Option<(u16, Range<usize>)> {
        let start = self.rest.start + 4;
        if start > self.rest.end {
            return None;
        }
        let end = start + usize::from(be16(self.message, start - 2));
        if end > self.rest.end {
            self.rest = 0..0;
            return None;
        }
        self.rest.start = end;
        Some((be16(self.message, start - 4), start..end))
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<(u16, &'a [u8])> {
        let (code, range) = self.next_range()?;
        Some((code, &self.message[range]))
    }
}

/// Lists each part of this size.
fn each(list: &mut FieldList<'_>, id: FieldId, range: Range<usize>, size: usize) {
    for at in (0..range.len() / size).map(|i| range.start + i * size) {
        list.add(id, at..at + size);
    }
}

/// Lists what is in these options. Those in others are at most three deep.
fn list_options(message: &[u8], range: Range<usize>, depth: usize, list: &mut FieldList<'_>) {
    let mut options = within(message, range);
    while let Some((code, range)) = options.next_range() {
        if list.is_done() {
            return;
        }
        let at = range.start;
        // Those that start with numbers, and what comes after those.
        let numbers: (&[FieldId], usize) = match code {
            code::ADDRESSES | code::PREFIXES => (&[GROUP, RENEWAL_TIME, REBINDING_TIME], 12),
            code::TEMPORARY_ADDRESSES => (&[GROUP], 4),
            code::ADDRESS => (&[PREFERRED_TIME, LEASE_TIME], 24),
            code::PREFIX => (&[PREFERRED_TIME, LEASE_TIME], 25),
            _ => {
                list_option(message, code, range, list);
                continue;
            }
        };
        let (ids, len) = numbers;
        if range.len() < len || depth == 3 {
            list.add(OPTION, at - 4..at - 2);
            list.add(DATA, range);
            continue;
        }
        let mut first = at;
        match code {
            code::ADDRESS => {
                list.add(ADDRESS, at..at + 16);
                first += 16;
            }
            code::PREFIX => list.add(PREFIX, at + 8..at + 25),
            _ => {}
        }
        for (i, id) in ids.iter().enumerate() {
            list.add(*id, first + i * 4..first + i * 4 + 4);
        }
        list_options(message, at + len..range.end, depth + 1, list);
    }
}

fn list_option(message: &[u8], code: u16, range: Range<usize>, list: &mut FieldList<'_>) {
    let at = range.start;
    let id = match code {
        1 => {
            list.add(CLIENT_ID, range.clone());
            // With a time or without, then the type of hardware.
            let mac = match message[range.clone()] {
                [0, 1, 0, 1, ..] if range.len() == 14 => at + 8..range.end,
                [0, 3, 0, 1, ..] if range.len() == 10 => at + 4..range.end,
                _ => return,
            };
            return list.add(CLIENT_MAC, mac);
        }
        2 => SERVER_ID,
        6 => return each(list, REQUESTED_OPTION, range, 2),
        7 => PREFERENCE,
        8 => ELAPSED,
        // Another layer.
        code::RELAYED => return,
        13 if range.len() >= 2 => {
            list.add(STATUS, at..at + 2);
            if range.len() > 2 {
                list.add(STATUS_MESSAGE, at + 2..range.end);
            }
            return;
        }
        // Who defined it, then each with its length.
        16 if range.len() >= 4 => {
            let mut at = at + 4;
            while at + 2 <= range.end {
                let end = at + 2 + usize::from(be16(message, at));
                if end > range.end {
                    return;
                }
                list.add(VENDOR_CLASS, at + 2..end);
                at = end;
            }
            return;
        }
        18 => INTERFACE_ID,
        23 => return each(list, DNS_SERVER, range, 16),
        24 => {
            let mut at = at;
            while at < range.end {
                let end = dns::name_end(message, at).filter(|end| *end <= range.end);
                list.add(DOMAIN_SEARCH, at..end.unwrap_or(range.end));
                at = end.unwrap_or(range.end);
            }
            return;
        }
        31 => return each(list, NTP_SERVER, range, 16),
        37 => REMOTE_ID,
        39 => FULL_NAME,
        56 => {
            let mut servers = within(message, range);
            while let Some((kind, range)) = servers.next_range() {
                // By address. Others are by name, or for everyone to hear.
                if kind == 1 {
                    list.add(NTP_SERVER, range);
                }
            }
            return;
        }
        59 => BOOT_FILE,
        103 => CAPTIVE_PORTAL,
        _ => {
            list.add(OPTION, at - 4..at - 2);
            DATA
        }
    };
    list.add(id, range);
}

/// The DHCP dissector for IPv6. Bound to ports 546 and 547.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dhcpv6;

impl Dhcpv6 {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Dhcpv6 {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Dhcpv6 {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        const NEXT: &[(mola_core::Selector, ProtocolId)] = &[(relayed(), DHCPV6)];
        NEXT
    }

    fn protocol(&self) -> ProtocolId {
        DHCPV6
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(DHCPV6)])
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
        if !is_relayed(data) {
            if data.len() < HEADER {
                return Err(DissectError::Truncated);
            }
            let event = usize::from(data[0]).checked_sub(1);
            if let Some(event) = event.and_then(|i| EVENTS.get(i)) {
                context.event(*event, 0..data.len());
            }
            return Ok(Next::Done);
        }
        if data.len() < RELAY_HEADER {
            return Err(DissectError::Truncated);
        }
        let mut options = options(data);
        while let Some((code, range)) = options.next_range() {
            if code == code::RELAYED {
                context.select(relayed());
                return Ok(Next::Payload(range));
            }
        }
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        let header = match is_relayed(data) {
            true => {
                list.add(HOPS, 1..2);
                list.add(LINK_IP, 2..18);
                list.add(PEER_IP, 18..RELAY_HEADER);
                RELAY_HEADER
            }
            false => {
                list.add(ID, 1..HEADER);
                HEADER
            }
        };
        list_options(data, header..data.len(), 0, list);
    }
}

/// Selects DHCP for a message in a relay's.
pub const fn relayed() -> Selector {
    Selector::Protocol(DHCPV6, code::RELAYED as u64)
}
