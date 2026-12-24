//! The Dynamic Host Configuration Protocol for IPv4 (RFC 2131), by which machines get their
//! address. [`dhcpv6`](crate::dhcpv6) is the one for IPv6.
//!
//! Requests say who a machine is, often with its [name](HOST_NAME) and
//! [kind](VENDOR_CLASS). What it was given is in [`ACK`]:
//!
//! ```
//! use std::collections::HashMap;
//!
//! use mola_core::Tap;
//! use mola_protocols::{dhcp, ethernet::Ethernet, ipv4::Ipv4, udp::Udp};
//!
//! Tap::new(HashMap::new()).graph(|g| {
//!     g.start(Ethernet).then(Ipv4).then(Udp).then(dhcp::Dhcp).on(
//!         dhcp::ACK,
//!         |leases: &mut HashMap<String, String>, ack| {
//!             if let (Some(address), Some(machine)) =
//!                 (ack.value(dhcp::YOUR_IP), ack.value(dhcp::CLIENT_MAC))
//!             {
//!                 leases.insert(address.to_string(), machine.to_string());
//!             }
//!         },
//!     );
//! });
//! ```
//!
//! BOOTP, which it is based on, has the same form but no [`MESSAGE_TYPE`], and so only
//! [layers](LAYER).

use std::fmt::Write;
use std::net::Ipv4Addr;
use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Carries, DissectError, EventId, FieldId, FieldList, LayerContext, Next, OnLayer,
    PacketDissector, ProtocolId, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{dns, names};

/// DHCP for IPv4.
pub const DHCP: ProtocolId = ProtocolId::new("dhcp");

/// Happens for each layer of this protocol: each message.
pub const LAYER: OnLayer<Dhcp> = OnLayer::of(DHCP);

/// A machine looks for servers. The event's bytes are the message, as for the others.
pub const DISCOVER: Event<Dhcp> = Event::new(DHCP, "discover");
/// A server offers an address.
pub const OFFER: Event<Dhcp> = Event::new(DHCP, "offer");
/// A machine asks for an address that it was offered, or to keep the one it has.
pub const REQUEST: Event<Dhcp> = Event::new(DHCP, "request");
/// A machine refuses an address, since another one uses it.
pub const DECLINE: Event<Dhcp> = Event::new(DHCP, "decline");
/// A server gives an address, or only settings in answer to [`INFORM`]. Then
/// [`YOUR_IP`] is 0.0.0.0.
pub const ACK: Event<Dhcp> = Event::new(DHCP, "ack");
/// A server refuses what a machine asked for.
pub const NAK: Event<Dhcp> = Event::new(DHCP, "nak");
/// A machine gives its address back.
pub const RELEASE: Event<Dhcp> = Event::new(DHCP, "release");
/// A machine that has an address asks for other settings.
pub const INFORM: Event<Dhcp> = Event::new(DHCP, "inform");

/// In the order of their numbers, from 1.
const EVENTS: &[EventId] = &[
    DISCOVER.id(),
    OFFER.id(),
    REQUEST.id(),
    DECLINE.id(),
    ACK.id(),
    NAK.id(),
    RELEASE.id(),
    INFORM.id(),
];

fields! {
    /// Every field of DHCP.
    pub const FIELDS;

    /// Who sent it: 1 for a client, 2 for a server.
    pub const OPERATION = FieldId::new(DHCP, "operation", decode::unsigned).at(0..1).detail().names(&names::DHCP_OPERATIONS);
    /// The kind of the client's hardware: 1 for Ethernet.
    pub const HARDWARE_TYPE = FieldId::new(DHCP, "hardware_type", decode::unsigned).at(1..2).detail().names(&names::ARP_HARDWARE);
    /// How many relays passed it on.
    pub const HOPS = FieldId::new(DHCP, "hops", decode::unsigned).at(3..4).detail();
    /// Ties answers to a request.
    pub const ID = FieldId::new(DHCP, "id", decode::unsigned).at(4..8);
    /// How long the client has been trying, in seconds.
    pub const SECONDS = FieldId::new(DHCP, "seconds", decode::unsigned).at(8..10).detail();
    /// Whether answers have to be sent to everyone.
    pub const BROADCAST = FieldId::new(DHCP, "broadcast", decode::flag::<15>).at(10..12).detail();
    /// The address that the client already uses, or 0.0.0.0.
    pub const CLIENT_IP = FieldId::new(DHCP, "client_ip", decode::ip).at(12..16);
    /// The address that the client is given, or 0.0.0.0.
    pub const YOUR_IP = FieldId::new(DHCP, "your_ip", decode::ip).at(16..20);
    /// The server to start from next, or 0.0.0.0. The one that answers is in
    /// [`SERVER_ID`].
    pub const NEXT_SERVER_IP = FieldId::new(DHCP, "next_server_ip", decode::ip).at(20..24).detail();
    /// The relay that passed it on, or 0.0.0.0.
    pub const RELAY_IP = FieldId::new(DHCP, "relay_ip", decode::ip).at(24..28).detail();

    /// The client's hardware address. Raw bytes if it is not 6 long.
    pub const CLIENT_MAC = FieldId::new(DHCP, "client_mac", decode::mac);
    /// The name of the server to start from.
    pub const SERVER_NAME = FieldId::new(DHCP, "server_name", text);
    /// The file to start from, in the header or an option.
    pub const BOOT_FILE = FieldId::new(DHCP, "boot_file", text);

    /// What the message is for, such as 5 for [`ACK`].
    pub const MESSAGE_TYPE = FieldId::new(DHCP, "message_type", decode::unsigned).names(&names::DHCP_MESSAGES);
    /// Which addresses are in the same network.
    pub const SUBNET_MASK = FieldId::new(DHCP, "subnet_mask", decode::ip);
    /// Each router out of the network.
    pub const ROUTER = FieldId::new(DHCP, "router", decode::ip);
    /// Each DNS server.
    pub const DNS_SERVER = FieldId::new(DHCP, "dns_server", decode::ip);
    /// The client's name, without its domain.
    pub const HOST_NAME = FieldId::new(DHCP, "host_name", text);
    /// The domain that the client is in.
    pub const DOMAIN_NAME = FieldId::new(DHCP, "domain_name", text);
    /// The largest packet that fits through the network.
    pub const MTU = FieldId::new(DHCP, "mtu", decode::unsigned);
    /// The address that reaches everyone in the network.
    pub const BROADCAST_ADDRESS = FieldId::new(DHCP, "broadcast_address", decode::ip).detail();
    /// Each time server.
    pub const NTP_SERVER = FieldId::new(DHCP, "ntp_server", decode::ip);
    /// The address that the client would like.
    pub const REQUESTED_IP = FieldId::new(DHCP, "requested_ip", decode::ip);
    /// How long the address is given for, in seconds. 4294967295 is forever.
    pub const LEASE_TIME = FieldId::new(DHCP, "lease_time", decode::unsigned);
    /// The server that answers, or that the client chose.
    pub const SERVER_ID = FieldId::new(DHCP, "server_id", decode::ip);
    /// Each option that the client asks for. Their order can tell systems apart.
    pub const REQUESTED_OPTION = FieldId::new(DHCP, "requested_option", decode::unsigned).detail().names(&names::DHCP_OPTIONS);
    /// Why the server or client refused.
    pub const MESSAGE = FieldId::new(DHCP, "message", text);
    /// The longest message that the sender takes.
    pub const MAX_MESSAGE_SIZE = FieldId::new(DHCP, "max_message_size", decode::unsigned).detail();
    /// When to ask the same server for more time, in seconds from now.
    pub const RENEWAL_TIME = FieldId::new(DHCP, "renewal_time", decode::unsigned).detail();
    /// When to ask any server for more time, in seconds from now.
    pub const REBINDING_TIME = FieldId::new(DHCP, "rebinding_time", decode::unsigned).detail();
    /// The client's kind, such as `MSFT 5.0` for Windows or `android-dhcp-14`.
    pub const VENDOR_CLASS = FieldId::new(DHCP, "vendor_class", text);
    /// What the client wants to be known by, with its type in the first byte. Often 1
    /// and its hardware address.
    pub const CLIENT_ID = FieldId::new(DHCP, "client_id", decode::bytes);
    /// The server to load the boot file from.
    pub const BOOT_SERVER = FieldId::new(DHCP, "boot_server", text);
    /// The client's full name, or as much as it knows.
    pub const FULL_NAME = FieldId::new(DHCP, "full_name", full_name);
    /// Where the relay got the message from, such as a port of a switch.
    pub const CIRCUIT_ID = FieldId::new(DHCP, "circuit_id", decode::bytes);
    /// Whom the relay got the message from.
    pub const REMOTE_ID = FieldId::new(DHCP, "remote_id", decode::bytes);
    /// For how many seconds a client that can do with IPv6 alone should not ask again.
    pub const IPV6_ONLY_WAIT = FieldId::new(DHCP, "ipv6_only_wait", decode::unsigned);
    /// Where to sign in to use the network.
    pub const CAPTIVE_PORTAL = FieldId::new(DHCP, "captive_portal", text);
    /// The domains to look for short names in, separated by spaces.
    pub const DOMAIN_SEARCH = FieldId::new(DHCP, "domain_search", domain_search);
    /// Each route, such as `10.0.0.0/8 via 192.168.1.1`.
    pub const ROUTE = FieldId::new(DHCP, "route", route);

    /// The number of each option that has no field of its own, before its [`DATA`].
    pub const OPTION = FieldId::new(DHCP, "option", decode::unsigned).names(&names::DHCP_OPTIONS);
    /// What is in such an option.
    pub const DATA = FieldId::new(DHCP, "data", decode::bytes);
}

/// The header, before the options.
const HEADER: usize = 236;
const SERVER_NAMES: Range<usize> = 44..108;
const BOOT_FILES: Range<usize> = 108..HEADER;

/// What options start with. BOOTP can have something else there.
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Options that mean something here.
mod code {
    pub const PAD: u8 = 0;
    pub const OVERLOAD: u8 = 52;
    pub const MESSAGE_TYPE: u8 = 53;
    pub const FULL_NAME: u8 = 81;
    pub const END: u8 = 255;
}

/// Text that can be followed by zeros.
fn text(message: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &message[range.clone()];
    let len = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |i| i + 1);
    decode::text(message, range.start..range.start + len)
}

/// Flags and two unused bytes come before the name.
fn full_name(message: &[u8], range: Range<usize>) -> Value<'_> {
    const ENCODED: u8 = 4;
    if range.len() < 3 {
        return decode::bytes(message, range);
    }
    let name = range.start + 3..range.end;
    if message[range.start] & ENCODED == 0 {
        return text(message, name);
    }
    // Allowed to have no end if it is not the full name.
    let bytes = &message[name.clone()];
    let mut name = match bytes.last() {
        Some(0) => dns::name(bytes, 0..bytes.len()),
        _ => match dns::name(&[bytes, &[0]].concat(), 0..bytes.len() + 1) {
            Value::Text(name) => Value::Text(name.into_owned().into()),
            _ => decode::bytes(message, name),
        },
    };
    if let Value::Text(name) = &mut name {
        if name == "." {
            *name = "".into();
        }
    }
    name
}

/// Names as in DNS, compressed within the option.
fn domain_search(message: &[u8], range: Range<usize>) -> Value<'_> {
    let names = &message[range.clone()];
    let mut text = String::new();
    let mut at = 0;
    while at < names.len() {
        let (Value::Text(name), Some(end)) =
            (dns::name(names, at..names.len()), dns::name_end(names, at))
        else {
            return decode::bytes(message, range);
        };
        if at > 0 {
            text.push(' ');
        }
        text.push_str(&name);
        at = end;
    }
    Value::Text(text.into())
}

/// How many bytes a route with this prefix takes.
fn route_len(prefix: u8) -> Option<usize> {
    (prefix <= 32).then(|| 1 + usize::from(prefix.div_ceil(8)) + 4)
}

fn route(message: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &message[range.clone()];
    let len = bytes.first().and_then(|prefix| route_len(*prefix));
    if len != Some(bytes.len()) {
        return decode::bytes(message, range);
    }
    let (network, router) = bytes[1..].split_at(bytes.len() - 5);
    let mut start = [0; 4];
    start[..network.len()].copy_from_slice(network);
    let router: [u8; 4] = router.try_into().unwrap_or_default();
    let mut text = String::new();
    let (start, router) = (Ipv4Addr::from(start), Ipv4Addr::from(router));
    match write!(text, "{start}/{} via {router}", bytes[0]) {
        Ok(()) => Value::Text(text.into()),
        Err(_) => decode::bytes(message, range),
    }
}

/// The options of a message, such as the bytes of an [`ACK`]: their numbers, and what is in
/// them. Ends early if the message does.
///
/// One that is too long for its length comes in several parts, each with the same number.
pub fn options(message: &[u8]) -> Options<'_> {
    let has = message.get(HEADER..HEADER + COOKIE.len()) == Some(&COOKIE);
    Options {
        message,
        rest: match has {
            true => HEADER + COOKIE.len()..message.len(),
            false => 0..0,
        },
        more: [None, None],
    }
}

/// The options of a message. Made by [`options`].
#[derive(Debug, Clone)]
pub struct Options<'a> {
    message: &'a [u8],
    rest: Range<usize>,
    /// Parts of the header that have options too, as there was too little space.
    more: [Option<Range<usize>>; 2],
}

impl Options<'_> {
    fn next_range(&mut self) -> Option<(u8, Range<usize>)> {
        loop {
            let code = match self.rest.next() {
                Some(at) => self.message[at],
                None => code::END,
            };
            match code {
                code::PAD => continue,
                code::END => {
                    self.rest = self.more.iter_mut().find_map(Option::take)?;
                    continue;
                }
                _ => {}
            }
            let start = self.rest.start + 1;
            let len = self.message[..self.rest.end].get(self.rest.start);
            let end = len.map(|len| start + usize::from(*len));
            let Some(end) = end.filter(|end| *end <= self.rest.end) else {
                self.rest = 0..0;
                continue;
            };
            self.rest.start = end;
            if code == code::OVERLOAD {
                let parts = self.message[start..end].first().copied().unwrap_or(0);
                // Only once, or it would not end.
                if start > HEADER {
                    self.more = [
                        (parts & 1 != 0).then_some(BOOT_FILES),
                        (parts & 2 != 0).then_some(SERVER_NAMES),
                    ];
                }
            }
            return Some((code, start..end));
        }
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<(u8, &'a [u8])> {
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

fn list_option(message: &[u8], code: u8, range: Range<usize>, list: &mut FieldList<'_>) {
    let id = match code {
        1 => SUBNET_MASK,
        3 => return each(list, ROUTER, range, 4),
        6 => return each(list, DNS_SERVER, range, 4),
        12 => HOST_NAME,
        15 => DOMAIN_NAME,
        26 => MTU,
        28 => BROADCAST_ADDRESS,
        42 => return each(list, NTP_SERVER, range, 4),
        50 => REQUESTED_IP,
        51 => LEASE_TIME,
        code::MESSAGE_TYPE => MESSAGE_TYPE,
        54 => SERVER_ID,
        55 => return each(list, REQUESTED_OPTION, range, 1),
        56 => MESSAGE,
        57 => MAX_MESSAGE_SIZE,
        58 => RENEWAL_TIME,
        59 => REBINDING_TIME,
        60 => VENDOR_CLASS,
        61 => CLIENT_ID,
        66 => BOOT_SERVER,
        67 => BOOT_FILE,
        code::FULL_NAME => FULL_NAME,
        82 => {
            let mut at = range.start;
            while at + 2 <= range.end {
                let part = at + 2..at + 2 + usize::from(message[at + 1]);
                if part.end > range.end {
                    return;
                }
                match message[at] {
                    1 => list.add(CIRCUIT_ID, part.clone()),
                    2 => list.add(REMOTE_ID, part.clone()),
                    _ => {}
                }
                at = part.end;
            }
            return;
        }
        108 => IPV6_ONLY_WAIT,
        114 => CAPTIVE_PORTAL,
        119 => DOMAIN_SEARCH,
        121 => {
            let mut at = range.start;
            while at < range.end {
                // What does not fit is shown as it is.
                let end = route_len(message[at]).map_or(range.end, |len| at + len);
                list.add(ROUTE, at..end.min(range.end));
                at = end;
            }
            return;
        }
        _ => {
            list.add(OPTION, range.start - 2..range.start - 1);
            DATA
        }
    };
    list.add(id, range);
}

/// The DHCP dissector for IPv4. Bound to ports 67 and 68.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dhcp;

impl Dhcp {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Dhcp {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Dhcp {
    fn protocol(&self) -> ProtocolId {
        DHCP
    }

    fn carries(&self) -> Option<&'static [Carries]> {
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
        if !matches!(data[0], 1 | 2) {
            return Err(DissectError::Invalid("neither a request nor a reply"));
        }
        let kind = options(data).find(|(code, _)| *code == code::MESSAGE_TYPE);
        let number = kind.and_then(|(_, data)| data.first().copied());
        let event = number.and_then(|number| EVENTS.get(usize::from(number).checked_sub(1)?));
        if let Some(event) = event {
            context.event(*event, 0..data.len());
        }
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if data.len() < HEADER {
            return;
        }
        let hardware = usize::from(data[2]).min(16);
        if hardware > 0 {
            list.add(CLIENT_MAC, 28..28 + hardware);
        }
        let overload = options(data).find(|(code, _)| *code == code::OVERLOAD);
        let used = overload.and_then(|(_, data)| data.first().copied());
        for (id, part, bit) in [(SERVER_NAME, SERVER_NAMES, 2), (BOOT_FILE, BOOT_FILES, 1)] {
            let len = data[part.clone()].iter().position(|byte| *byte == 0);
            let len = len.unwrap_or(part.len());
            if len > 0 && used.unwrap_or(0) & bit == 0 {
                list.add(id, part.start..part.start + len);
            }
        }
        let mut options = options(data);
        while let Some((code, range)) = options.next_range() {
            if list.is_done() {
                return;
            }
            if code != code::OVERLOAD {
                list_option(data, code, range, list);
            }
        }
    }
}
