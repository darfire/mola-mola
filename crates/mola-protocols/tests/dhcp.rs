//! DHCP for IPv4 and IPv6, in handmade messages.

mod common;
use common::one;

use common::*;
use mola_core::*;
use mola_protocols::{dhcp, dhcpv6, dns, ipv4::Ipv4, registry, udp::Udp};

const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 7];

/// In an IPv4 packet, between these ports.
fn packet(from: u16, to: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((28 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    for number in [from, to, 8 + data.len() as u16, 0] {
        packet.extend(number.to_be_bytes());
    }
    packet.extend(data);
    packet
}

fn option(code: u8, data: &[u8]) -> Vec<u8> {
    [&[code, data.len() as u8][..], data].concat()
}

fn v4(operation: u8, options: &[Vec<u8>]) -> Vec<u8> {
    let mut message = vec![operation, 1, 6, 0, 0, 0, 0x12, 0x34, 0, 3, 0x80, 0];
    message.extend([0; 4]);
    message.extend([192, 168, 1, 20]);
    message.extend([0; 8]);
    message.extend(CLIENT);
    message.resize(236, 0);
    message.extend([99, 130, 83, 99]);
    message.extend(options.concat());
    message.push(255);
    message
}

fn v6(kind: u8, options: &[Vec<u8>]) -> Vec<u8> {
    [&[kind, 0, 0x12, 0x34][..], &options.concat()].concat()
}

fn option6(code: u16, data: &[u8]) -> Vec<u8> {
    let len = data.len() as u16;
    [&code.to_be_bytes()[..], &len.to_be_bytes(), data].concat()
}

/// The fields from the first that is named.
fn shown(packet: &[u8], from: &str) -> Vec<String> {
    let events = run_on(LinkType::IPV4, packet);
    let layers = layers(&events);
    let fields = fields(layers.last().unwrap()).into_iter();
    let shown = fields.map(|(name, value)| (name, format!("{name}={value}")));
    let after = shown.skip_while(|(name, _)| *name != from);
    after.map(|(_, text)| text).collect()
}

fn kinds(data: &[u8]) -> Vec<&'static str> {
    let tap = Tap::new(Vec::new()).graph(|g| {
        let udp = g.start(Ipv4).then(Udp);
        let v4 = udp.branch().then(dhcp::Dhcp);
        // A message, maybe in up to two relays.
        let v6 = udp.branch().then(dhcpv6::Dhcpv6);
        let relayed = v6.maybe(dhcpv6::Dhcpv6);
        let twice = relayed.maybe(dhcpv6::Dhcpv6);
        for id in [dhcp::DISCOVER, dhcp::ACK, dhcp::INFORM] {
            v4.on(id, move |seen: &mut Vec<_>, e| {
                assert_eq!(e.value(dhcp::ID), Some(0x1234u32.into()));
                seen.push(id.name());
            });
        }
        for node in [v6, relayed, twice] {
            for id in [dhcpv6::SOLICIT, dhcpv6::REPLY, dhcpv6::INFORMATION_REQUEST] {
                node.on(id, move |seen: &mut Vec<_>, e| {
                    assert_eq!(e.value(dhcpv6::ID), Some(0x1234u32.into()));
                    seen.push(id.name());
                });
            }
        }
    });
    let mut mola = one(Mola::new(registry()), tap).unwrap();
    mola.process(&Packet {
        number: 0,
        timestamp: None,
        link_type: LinkType::IPV4,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
    mola.finish()
}

#[test]
fn an_address_is_given() {
    let ack = v4(
        2,
        &[
            option(53, &[5]),
            option(1, &[255, 255, 255, 0]),
            option(3, &[192, 168, 1, 1, 192, 168, 1, 2]),
            vec![0, 0],
            option(51, &3600u32.to_be_bytes()),
            option(15, b"example.org\0"),
            option(224, b"\x01\x02"),
        ],
    );
    let packet = packet(67, 68, &ack);
    let expected = [
        "operation=2",
        "hardware_type=1",
        "hops=0",
        "id=4660",
        "seconds=3",
        "broadcast=true",
        "client_ip=0.0.0.0",
        "your_ip=192.168.1.20",
        "next_server_ip=0.0.0.0",
        "relay_ip=0.0.0.0",
        "client_mac=02:00:00:00:00:07",
        "message_type=5",
        "subnet_mask=255.255.255.0",
        "router=192.168.1.1",
        "router=192.168.1.2",
        "lease_time=3600",
        "domain_name=example.org",
        "option=224",
        "data=0102",
    ];
    assert_eq!(shown(&packet, "operation"), expected);
    assert_eq!(kinds(&packet), ["ack"]);
    let found: Vec<_> = dhcp::options(&ack).map(|(code, _)| code).collect();
    assert_eq!(found, [53, 1, 3, 51, 15, 224]);
    torture(LinkType::IPV4, &packet);
}

#[test]
fn who_asks() {
    let full = [&[4, 0, 0][..], b"\x03nb1\x07example\x03org\0"].concat();
    let partial = [&[4, 0, 0][..], b"\x03nb1"].concat();
    let request = v4(
        1,
        &[
            option(53, &[1]),
            option(12, b"nb1"),
            option(60, b"MSFT 5.0"),
            option(61, &[&[1][..], &CLIENT].concat()),
            option(50, &[192, 168, 1, 9]),
            option(55, &[1, 121]),
            option(81, &full),
            option(81, &partial),
            option(81, b"\0\0\0nb1.example"),
            option(82, b"\x01\x02\xab\xcd\x02\x01\xef"),
        ],
    );
    let packet = packet(68, 67, &request);
    let expected = [
        "message_type=1",
        "host_name=nb1",
        "vendor_class=MSFT 5.0",
        "client_id=01020000000007",
        "requested_ip=192.168.1.9",
        "requested_option=1",
        "requested_option=121",
        "full_name=nb1.example.org",
        "full_name=nb1",
        "full_name=nb1.example",
        "circuit_id=abcd",
        "remote_id=ef",
    ];
    assert_eq!(shown(&packet, "message_type"), expected);
    assert_eq!(kinds(&packet), ["discover"]);
    torture(LinkType::IPV4, &packet);
}

#[test]
fn routes_and_domains() {
    let routes =
        b"\x08\x0a\xc0\xa8\x01\x01\x00\xc0\xa8\x01\x02\x19\x0a\x01\x02\x80\xc0\xa8\x01\x03";
    // The second name ends like the first.
    let domains = b"\x03eng\x07example\x03org\0\x02hr\xc0\x04";
    let ack = v4(2, &[option(121, routes), option(119, domains)]);
    let expected = [
        "route=10.0.0.0/8 via 192.168.1.1",
        "route=0.0.0.0/0 via 192.168.1.2",
        "route=10.1.2.128/25 via 192.168.1.3",
        "domain_search=eng.example.org hr.example.org",
    ];
    assert_eq!(shown(&packet(67, 68, &ack), "route"), expected);
    // Neither fits.
    let ack = v4(2, &[option(121, b"\x21\x01"), option(119, b"\x05a")]);
    let expected = ["route=2101", "domain_search=0561"];
    assert_eq!(shown(&packet(67, 68, &ack), "route"), expected);
}

#[test]
fn options_in_the_header() {
    let mut ack = v4(2, &[option(52, &[3]), option(53, &[5])]);
    ack[44..52].copy_from_slice(b"\x0c\x05named\xff");
    ack[108..115].copy_from_slice(b"\x34\x01\x03\x1a\x02\x05\xdc");
    let packet = packet(67, 68, &ack);
    let expected = ["message_type=5", "mtu=1500", "host_name=named"];
    assert_eq!(shown(&packet, "message_type"), expected);
    torture(LinkType::IPV4, &packet);
    // Otherwise they are names.
    let mut ack = v4(2, &[]);
    ack[44..47].copy_from_slice(b"pxe");
    ack[108..236].fill(b'f');
    let file = format!("boot_file={}", "f".repeat(128));
    assert_eq!(
        shown(&self::packet(67, 68, &ack), "server_name"),
        ["server_name=pxe", &file]
    );
}

#[test]
fn without_options() {
    let mut old = v4(1, &[]);
    old.truncate(236);
    assert_eq!(dhcp::options(&old).count(), 0);
    assert_eq!(kinds(&packet(68, 67, &old)), [""; 0]);
    old.pop();
    let events = run_on(LinkType::IPV4, &packet(68, 67, &old));
    let error = layers(&events).last().unwrap().error;
    assert_eq!(error, Some(DissectError::Truncated));
    let neither = v4(3, &[option(53, &[5])]);
    assert_eq!(kinds(&packet(68, 67, &neither)), [""; 0]);
    // Kinds that have no event.
    for kind in [0, 9, 255] {
        let message = v4(1, &[option(53, &[kind])]);
        assert_eq!(kinds(&packet(68, 67, &message)), [""; 0]);
    }
}

fn reply() -> Vec<u8> {
    let address = [
        &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5][..],
        &[0, 0, 0, 60, 0, 0, 0, 90],
        &option6(13, b"\0\0fine"),
    ];
    let group = [0, 0, 0, 1, 0, 0, 0, 30, 0, 0, 0, 48];
    let network = [
        &[0, 0, 0, 60, 0, 0, 0, 90, 48][..],
        &[0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    let client = [&[0, 1, 0, 1, 9, 9, 9, 9][..], &CLIENT].concat();
    v6(
        7,
        &[
            option6(1, &client),
            option6(3, &[&group[..], &option6(5, &address.concat())].concat()),
            option6(25, &[&group[..], &option6(26, &network.concat())].concat()),
            option6(24, b"\x03eng\x03org\0\x02hr\0"),
            option6(39, b"\x01\x03nb1"),
            option6(16, b"\0\0\x01\x37\0\x08MSFT 5.0"),
            option6(6, &[0, 23, 0, 24]),
            option6(99, &[7]),
        ],
    )
}

const REPLY: [&str; 25] = [
    "message_type=7",
    "id=4660",
    "client_id=0001000109090909020000000007",
    "client_mac=02:00:00:00:00:07",
    "group=1",
    "renewal_time=30",
    "rebinding_time=48",
    "address=2001:db8::5",
    "preferred_time=60",
    "lease_time=90",
    "status=0",
    "status_message=fine",
    "group=1",
    "renewal_time=30",
    "rebinding_time=48",
    "prefix=2001:db8:1::/48",
    "preferred_time=60",
    "lease_time=90",
    "domain_search=eng.org",
    "domain_search=hr",
    "full_name=nb1",
    "vendor_class=MSFT 5.0",
    "requested_option=23",
    "requested_option=24",
    "option=99",
];

#[test]
fn for_ipv6() {
    let packet = packet(547, 546, &reply());
    let found = shown(&packet, "message_type");
    assert_eq!(
        (&found[..25], &*found[25]),
        (&REPLY.map(String::from)[..], "data=07")
    );
    assert_eq!(kinds(&packet), ["reply"]);
    torture(LinkType::IPV4, &packet);
}

#[test]
fn relays_are_layers() {
    let relay = |hops, message: &[u8]| {
        let header = [&[13, hops][..], &[1; 16], &[2; 16]].concat();
        let options = [option6(18, b"eth0"), option6(9, message), option6(18, b"x")];
        [header, options.concat()].concat()
    };
    let packet = packet(547, 547, &relay(1, &relay(0, &reply())));
    let events = run_on(LinkType::IPV4, &packet);
    assert_eq!(
        names(&events),
        ["ipv4", "udp", "dhcpv6", "dhcpv6", "dhcpv6"]
    );
    let outer = fields(layers(&events)[2]);
    assert_eq!(outer[1], ("hops", 1u8.into()));
    assert_eq!(outer.len(), 6);
    assert_eq!(shown(&packet, "message_type")[..25], REPLY);
    assert_eq!(kinds(&packet), ["reply"]);
    torture(LinkType::IPV4, &packet);
}

#[test]
fn options_in_options_have_an_end() {
    let mut data = vec![];
    for _ in 0..1000 {
        data = option6(4, &[&[0; 4][..], &data].concat());
    }
    let message = v6(1, &[data]);
    assert!(shown(&packet(546, 547, &message), "id").len() < 10);
}

#[test]
fn numbers_have_names() {
    let name = |field, number: u16| Field::new(field, number).value_name();
    assert_eq!(name(dhcp::MESSAGE_TYPE, 5), Some("ack"));
    assert_eq!(name(dhcp::REQUESTED_OPTION, 121), Some("classless route"));
    assert_eq!(name(dhcpv6::MESSAGE_TYPE, 12), Some("relay forward"));
    assert_eq!(name(dhcpv6::STATUS, 2), Some("no addresses available"));
    assert_eq!(name(dns::QUESTION_TYPE, 1), Some("A"));
}
