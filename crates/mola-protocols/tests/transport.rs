//! UDP, TCP and ICMP, through `Mola`.

mod common;
use common::one;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use common::*;
use mola_core::*;
use mola_protocols::{icmp, icmpv6, ipv4, tcp, udp};

const V4: LinkType = LinkType::IPV4;
const V6: LinkType = LinkType::IPV6;
const LAST: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

fn v4(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 0, 0, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    packet.extend(payload);
    packet
}

fn v6(next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend([next_header, 255]);
    packet.extend(LAST.octets());
    packet.extend(LAST.octets());
    packet.extend(payload);
    packet
}

fn datagram(src: u16, dst: u16, length: u16, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    for number in [src, dst, length, 0xabcd] {
        data.extend(number.to_be_bytes());
    }
    data.extend(payload);
    data
}

fn segment(flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0xc0, 0, 0, 80, 1, 2, 3, 4, 5, 6, 7, 8];
    data.extend([((20 + options.len()) as u8 / 4) << 4, flags]);
    data.extend([0x20, 0, 0xab, 0xcd, 0, 9]);
    data.extend(options);
    data.extend(payload);
    data
}

fn no_dissector(offset: usize, len: usize) -> EventKind {
    EventKind::Undissected {
        reason: UndissectedReason::NoDissector,
        offset,
        len,
    }
}

#[test]
fn udp_fields_and_payload() {
    // The last byte is outside the datagram.
    let data = v4(17, &datagram(50000, 55, 11, b"abc!"));
    let events = run_on(V4, &data);
    assert_eq!(names(&events), ["ipv4", "udp"]);
    assert_eq!(
        fields(layers(&events)[1]),
        [
            ("src_port", 50000u16.into()),
            ("dst_port", 55u16.into()),
            ("length", 11u8.into()),
            ("checksum", 0xabcdu16.into()),
        ]
    );
    assert_eq!(events[2], no_dissector(28, 3));
}

#[test]
fn udp_lengths() {
    let run = |length| run_on(V4, &v4(17, &datagram(1, 2, length, b"abc")));
    let error = layers(&run(7))[1].error;
    assert!(matches!(error, Some(DissectError::Invalid(_))));
    assert_eq!(run(8).len(), 2, "an empty datagram carries nothing");
    assert_eq!(run(0)[2], no_dissector(28, 3));
    assert_eq!(run(1000)[2], no_dissector(28, 3), "cut short");
}

#[test]
fn port_filters_match_either_side() {
    let passes = |graph, protocol, payload: &[u8]| passes(graph, V4, &v4(protocol, payload));
    let udp = |port| {
        Graph::build(|g| {
            g.start(ipv4::IPV4).then(udp::UDP).test(udp::port(port));
        })
    };
    let tcp = |port| {
        Graph::build(|g| {
            g.start(ipv4::IPV4).then(tcp::TCP).test(tcp::port(port));
        })
    };
    let datagram = datagram(50000, 55, 11, b"abc");
    assert!(passes(udp(55), 17, &datagram));
    assert!(passes(udp(50000), 17, &datagram));
    assert!(!passes(udp(54), 17, &datagram));
    assert!(!passes(tcp(55), 17, &datagram));
    let segment = segment(0x10, &[], b"abc");
    assert!(passes(tcp(80), 6, &segment));
    assert!(passes(tcp(0xc000), 6, &segment));
    assert!(!passes(udp(80), 6, &segment));
}

#[test]
fn services_are_found_by_port() {
    struct Service(ProtocolId);
    impl PacketDissector for Service {
        fn protocol(&self) -> ProtocolId {
            self.0
        }
        fn fields(&self) -> &'static [FieldId] {
            &[]
        }
        fn parse_frame(
            &self,
            _data: &[u8],
            _context: &mut LayerContext<'_, '_>,
        ) -> Result<Next, DissectError> {
            Ok(Next::Done)
        }
    }
    const LOW: ProtocolId = ProtocolId::new("low");
    const HIGH: ProtocolId = ProtocolId::new("high");

    let last = |protocol, payload: &[u8]| {
        let mut registry = mola_protocols::registry();
        registry
            .register(Service(LOW))
            .bind(udp::service(55), LOW)
            .register(Service(HIGH))
            .bind(udp::service(5000), HIGH);
        let data = v4(protocol, payload);
        let packet = Packet {
            number: 1,
            timestamp: None,
            link_type: V4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data: &data,
        };
        let mut mola = one(
            Mola::new(registry),
            Tap::new(None).inspect(|i| {
                i.packets(|last, packet| {
                    *last = packet.packet_layers().last().map(|layer| layer.protocol);
                })
            }),
        )
        .unwrap();
        mola.process(&packet);
        mola.finish().unwrap()
    };
    assert_eq!(last(17, &datagram(9, 55, 9, b"a")), LOW);
    assert_eq!(last(17, &datagram(5000, 9, 9, b"a")), HIGH);
    assert_eq!(last(17, &datagram(5000, 55, 9, b"a")), LOW);
    assert_eq!(last(17, &datagram(55, 5000, 9, b"a")), LOW);
    assert_eq!(last(17, &datagram(9, 80, 9, b"a")), udp::UDP);
    // What TCP carries is its stream's, whatever the port.
    assert_eq!(last(6, &segment(0x10, &[], b"a")), tcp::TCP);
}

#[test]
fn packet_protocols_cannot_read_streams() {
    struct Low;
    impl PacketDissector for Low {
        fn protocol(&self) -> ProtocolId {
            ProtocolId::new("low")
        }
        fn fields(&self) -> &'static [FieldId] {
            &[]
        }
        fn parse_frame(
            &self,
            _data: &[u8],
            _context: &mut LayerContext<'_, '_>,
        ) -> Result<Next, DissectError> {
            Ok(Next::Done)
        }
    }
    let low = ProtocolId::new("low");
    let mut registry = mola_protocols::registry();
    registry.register(Low).bind(tcp::service(80), low);
    let error = one(Mola::new(registry), Tap::new(())).err();
    assert_eq!(error, Some(BuildError::PacketInStream(low)));
    assert_eq!(
        error.unwrap().to_string(),
        "`low` is bound to what a stream carries, but it has no stream protocol"
    );
}

/// The usual options of a SYN, then selective acknowledgment of two blocks.
const OPTIONS: &[u8] = &[
    2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7, // SYN
    5, 18, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0,
];

#[test]
fn tcp_fields_and_payload() {
    let events = run_on(V4, &v4(6, &segment(0x52, OPTIONS, b"abc")));
    assert_eq!(names(&events), ["ipv4", "tcp"]);
    assert_eq!(
        fields(layers(&events)[1]),
        [
            ("src_port", 0xc000u16.into()),
            ("dst_port", 80u8.into()),
            ("seq", 0x0102_0304u32.into()),
            ("ack_number", 0x0506_0708u32.into()),
            ("header_length", 60u8.into()),
            ("ae", false.into()),
            ("cwr", false.into()),
            ("ece", true.into()),
            ("urg", false.into()),
            ("ack", true.into()),
            ("psh", false.into()),
            ("rst", false.into()),
            ("syn", true.into()),
            ("fin", false.into()),
            ("window", 0x2000u16.into()),
            ("checksum", 0xabcdu16.into()),
            ("urgent_pointer", 9u8.into()),
            ("options", OPTIONS.into()),
            ("mss", 1460u16.into()),
            ("sack_permitted", true.into()),
            ("timestamp", 1u8.into()),
            ("timestamp_echo", 2u8.into()),
            ("window_scale", 7u8.into()),
            ("sack_start", 3u8.into()),
            ("sack_end", 4u8.into()),
            ("sack_start", 5u8.into()),
            ("sack_end", 6u8.into()),
        ]
    );
    // The payload is the stream's, not left over.
    assert_eq!(events.len(), 2);
    assert_eq!(layers(&events)[1].payload, Some(80..83));
}

#[test]
fn tcp_options_that_cannot_be_right_hide_the_rest() {
    let mss = |options: &[u8]| {
        let events = run_on(V4, &v4(6, &segment(2, options, b"")));
        layers(&events)[1].value(tcp::MSS).map(Value::into_owned)
    };
    assert_eq!(mss(&[1, 1, 1, 1, 2, 4, 0, 9]), Some(9u8.into()));
    assert_eq!(mss(&[0, 1, 1, 1, 2, 4, 0, 9]), None, "after the end");
    assert_eq!(mss(&[99, 0, 1, 1, 2, 4, 0, 9]), None, "no length");
    assert_eq!(mss(&[99, 9, 1, 1, 2, 4, 0, 9]), None, "too long");
    assert_eq!(mss(&[2, 3, 1, 1]), None, "wrong size");
    assert_eq!(mss(&[1, 1, 1, 2]), None, "no room for a length");
}

#[test]
fn tcp_header_lengths() {
    let error = |offset| {
        let mut data = segment(2, &[], b"abc");
        data[12] = offset;
        layers(&run_on(V4, &v4(6, &data)))[1].error
    };
    assert!(matches!(error(0x40), Some(DissectError::Invalid(_))));
    assert_eq!(error(0x60), Some(DissectError::Truncated));
    assert_eq!(error(0x50), None);
}

#[test]
fn icmp_echo() {
    let data = v4(1, &[8, 0, 0xab, 0xcd, 0, 7, 0, 9, b'h', b'i']);
    let events = run_on(V4, &data);
    assert_eq!(events.len(), 2);
    assert_eq!(
        fields(layers(&events)[1]),
        [
            ("type", 8u8.into()),
            ("code", 0u8.into()),
            ("checksum", 0xabcdu16.into()),
            ("id", 7u8.into()),
            ("seq", 9u8.into()),
            ("data", b"hi"[..].into()),
        ]
    );
}

#[test]
fn icmp_errors_quote_the_packet_at_fault() {
    // Only the ports and length of the datagram made it into the quote.
    let mut quote = v4(17, &datagram(50000, 55, 11, b"abc"));
    quote.truncate(28);
    let error = |kind, code| {
        let mut message = vec![kind, code, 0, 0, 10, 0, 5, 0xdc];
        message.extend(&quote);
        v4(1, &message)
    };
    let run = |kind, code| run_on(V4, &error(kind, code));
    let detail = |kind, code, id| layers(&run(kind, code))[1].value(id).map(Value::into_owned);

    assert_eq!(names(&run(11, 0)), ["ipv4", "icmp"]);
    assert_eq!(detail(11, 0, icmp::QUOTE), Some(quote[..].into()));
    assert_eq!(detail(3, 4, icmp::MTU), Some(1500u16.into()));
    assert_eq!(detail(3, 3, icmp::MTU), None);
    assert_eq!(detail(12, 0, icmp::POINTER), Some(10u8.into()));
    let gateway = IpAddr::from(Ipv4Addr::new(10, 0, 5, 0xdc));
    assert_eq!(detail(5, 1, icmp::GATEWAY), Some(gateway.into()));

    // A filter does not look inside the quote.
    let icmp = Graph::build(|g| {
        g.start(ipv4::IPV4).then(icmp::ICMP);
    });
    assert!(passes(icmp, V4, &error(3, 3)));
    let inside = Graph::build(|g| {
        g.start(ipv4::IPV4).then(icmp::ICMP).then(ipv4::IPV4);
    });
    assert!(!passes(inside, V4, &error(3, 3)));
}

#[test]
fn extensions_after_a_quote_are_not_part_of_it() {
    let quote = v4(17, &datagram(1, 2, 1000, b"abcd"));
    let mut message = vec![11, 0, 0, 0, 0, quote.len() as u8 / 4, 0, 0];
    message.extend(&quote);
    message.extend([0x20, 0, 0, 0]);
    let events = run_on(V4, &v4(1, &message));
    assert_eq!(
        layers(&events)[1].value(icmp::QUOTE),
        Some(quote[..].into())
    );
}

#[test]
fn icmpv6_messages() {
    let run = |message: &[u8]| run_on(V6, &v6(58, message));
    let echo = run(&[128, 0, 0, 0, 0, 7, 0, 9]);
    assert_eq!(names(&echo), ["ipv6", "icmpv6"]);
    assert_eq!(layers(&echo)[1].value(icmpv6::ID), Some(7u8.into()));
    assert_eq!(layers(&echo)[1].value(icmpv6::SEQ), Some(9u8.into()));
    let extended = run(&[160, 0, 0, 0, 0, 7, 9, 1]);
    assert_eq!(layers(&extended)[1].value(icmpv6::SEQ), Some(9u8.into()));

    let mut too_big = vec![2, 0, 0, 0, 0, 0, 5, 0];
    let quote = v6(6, &segment(0x10, &[], b""));
    too_big.extend(&quote);
    let too_big = run(&too_big);
    assert_eq!(names(&too_big), ["ipv6", "icmpv6"]);
    assert_eq!(layers(&too_big)[1].value(icmpv6::MTU), Some(1280u16.into()));
    assert_eq!(
        layers(&too_big)[1].value(icmpv6::QUOTE),
        Some(quote[..].into())
    );

    // An unknown option, then the link-layer address of the sender.
    let mut solicitation = vec![135, 0, 0, 0, 0, 0, 0, 0];
    solicitation.extend(LAST.octets());
    solicitation.extend([99, 1, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 9]);
    let events = run(&solicitation);
    let layer = layers(&events)[1];
    assert_eq!(layer.value(icmpv6::TARGET), Some(IpAddr::from(LAST).into()));
    let mac = [2, 0, 0, 0, 0, 9];
    assert_eq!(layer.value(icmpv6::SOURCE_MAC), Some(mac.into()));
    assert_eq!(layer.value(icmpv6::TARGET_MAC), None);
}

#[test]
fn damaged_packets_do_not_panic() {
    torture(V4, &v4(17, &datagram(1, 2, 11, b"abc")));
    torture(V4, &v4(6, &segment(0x12, OPTIONS, b"abc")));
    let mut unreachable = vec![3, 4, 0, 0, 0, 0, 5, 0];
    unreachable.extend(v4(6, &segment(0x12, OPTIONS, b"")));
    torture(V4, &v4(1, &unreachable));
    let mut redirect = vec![137, 0, 0, 0, 0, 0, 0, 0];
    redirect.extend(LAST.octets());
    redirect.extend(LAST.octets());
    redirect.extend([1, 1, 2, 0, 0, 0, 0, 9, 2, 1, 2, 0, 0, 0, 0, 8]);
    torture(V6, &v6(58, &redirect));
}
