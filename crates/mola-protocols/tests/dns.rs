//! DNS, in handmade messages over UDP and TCP.

mod common;
use common::one;

use std::net::IpAddr;

use common::*;
use mola_core::*;
use mola_protocols::dns::Dns;
use mola_protocols::dns::{self, Section};
use mola_protocols::{ipv4, registry, tcp::Tcp, udp, udp::Udp};

fn name(text: &str) -> Vec<u8> {
    let mut data = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        data.push(label.len() as u8);
        data.extend(label.as_bytes());
    }
    data.push(0);
    data
}

fn header(flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut data = vec![0xab, 0xcd];
    data.extend(flags.to_be_bytes());
    data.extend(counts.iter().flat_map(|count| count.to_be_bytes()));
    data
}

fn record(name: &[u8], kind: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut record = name.to_vec();
    record.extend(kind.to_be_bytes());
    record.extend(class.to_be_bytes());
    record.extend(ttl.to_be_bytes());
    record.extend((data.len() as u16).to_be_bytes());
    record.extend(data);
    record
}

fn query(text: &str) -> Vec<u8> {
    [
        &header(0x0100, [1, 0, 0, 0])[..],
        &name(text),
        &[0, 1, 0, 1],
    ]
    .concat()
}

/// Refers to the name at the start of the question.
const ASKED: &[u8] = &[0xc0, 12];

fn response() -> Vec<u8> {
    [
        header(0x8180, [1, 3, 1, 1]),
        name("www.example.org"),
        vec![0, 1, 0, 1],
        // `web` and the question's name after its first label.
        record(ASKED, 5, 1, 60, &[3, b'w', b'e', b'b', 0xc0, 16]),
        record(&[0xc0, 45], 1, 1, 300, &[192, 0, 2, 1]),
        record(&[0xc0, 45], 28, 1, 300, &[0x20; 16]),
        record(&[0xc0, 16], 2, 1, 900, &[2, b'n', b's', 0xc0, 16]),
        record(&[0], 41, 1232, 0x0100_8000, &[0, 10, 0, 1, 7]),
    ]
    .concat()
}

fn ipv4(protocol: u8, reply: bool, payload: &[u8]) -> Vec<u8> {
    let (from, to) = if reply { (2, 1) } else { (1, 2) };
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend([10, 0, 0, from, 10, 0, 0, to]);
    packet.extend(payload);
    packet
}

fn ports(port: u16, reply: bool) -> Vec<u8> {
    let (src, dst) = if reply { (port, 40000) } else { (40000, port) };
    [src.to_be_bytes(), dst.to_be_bytes()].concat()
}

fn datagram(reply: bool, message: &[u8]) -> Vec<u8> {
    let mut data = ports(53, reply);
    data.extend((8 + message.len() as u16).to_be_bytes());
    data.extend([0, 0]);
    data.extend(message);
    ipv4(17, reply, &data)
}

fn segment(reply: bool, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = ports(53, reply);
    data.extend(seq.to_be_bytes());
    data.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    data.extend(payload);
    ipv4(6, reply, &data)
}

/// A message as TCP carries it.
fn prefixed(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_be_bytes()[..], message].concat()
}

/// Which event, the first name asked for, and whether there was a layer.
type Seen = Vec<(&'static str, String)>;

/// Keeps the event and the first name asked for.
fn keep(seen: &mut Seen, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let mut asked = String::new();
    event.visit_fields(|field| {
        if field.id() == dns::QUESTION_NAME && asked.is_empty() {
            asked = field.value().to_string();
        }
    });
    assert!(event.connection().is_some());
    seen.push((event.id.name(), asked));
}

fn analyze(events: &[mola_core::Event<Dns>], packets: &[Vec<u8>]) -> Seen {
    // DNS over UDP, and over TCP.
    let tap = Tap::<Seen>::new(Vec::new()).graph(|g| {
        let ip = g.start(ipv4::Ipv4);
        let over_udp = ip.branch().then(Udp).then(Dns);
        let over_tcp = ip.branch().then(Tcp).then(Dns::over_stream());
        for event in events {
            over_udp.on(*event, keep);
            over_tcp.on(*event, keep);
        }
    });
    let mut mola = one(Mola::new(registry()), tap).unwrap();
    for (number, data) in (1..).zip(packets) {
        mola.process(&Packet {
            number,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        });
    }
    mola.finish()
}

const BOTH: &[mola_core::Event<Dns>] = &[dns::QUERY, dns::RESPONSE];

#[test]
fn fields_of_a_response() {
    let events = run_on(LinkType::IPV4, &datagram(true, &response()));
    assert_eq!(names(&events), ["ipv4", "udp", "dns"]);
    let all = fields(layers(&events)[2]);
    let address: IpAddr = [192, 0, 2, 1].into();
    let expected: Vec<(&str, Value<'_>)> = vec![
        ("id", 0xabcdu16.into()),
        ("is_response", true.into()),
        ("opcode", 0u8.into()),
        ("authoritative", false.into()),
        ("truncated", false.into()),
        ("recursion_desired", true.into()),
        ("recursion_available", true.into()),
        ("authentic_data", false.into()),
        ("checking_disabled", false.into()),
        ("response_code", 0u8.into()),
        ("question_count", 1u8.into()),
        ("answer_count", 3u8.into()),
        ("authority_count", 1u8.into()),
        ("additional_count", 1u8.into()),
        ("question_name", "www.example.org".into()),
        ("question_type", 1u8.into()),
        ("question_class", 1u8.into()),
        ("record_name", "www.example.org".into()),
        ("record_type", 5u8.into()),
        ("record_class", 1u8.into()),
        ("record_ttl", 60u8.into()),
        ("target", "web.example.org".into()),
        ("record_name", "web.example.org".into()),
        ("record_type", 1u8.into()),
        ("record_class", 1u8.into()),
        ("record_ttl", 300u16.into()),
        ("address", address.into()),
        ("record_name", "web.example.org".into()),
        ("record_type", 28u8.into()),
        ("record_class", 1u8.into()),
        ("record_ttl", 300u16.into()),
        ("address", IpAddr::from([0x20u8; 16]).into()),
        ("record_name", "example.org".into()),
        ("record_type", 2u8.into()),
        ("record_class", 1u8.into()),
        ("record_ttl", 900u16.into()),
        ("target", "ns.example.org".into()),
        ("record_name", ".".into()),
        ("record_type", 41u8.into()),
        ("edns_udp_size", 1232u16.into()),
        ("extended_response_code", 16u8.into()),
        ("edns_version", 0u8.into()),
        ("dnssec_ok", true.into()),
        ("data", [0u8, 10, 0, 1, 7][..].into()),
    ];
    assert_eq!(all, expected);
}

#[test]
fn contents_by_record_type() {
    let data = |kind: u16, data: &[u8]| {
        let message = [
            &header(0x8000, [0, 1, 0, 0])[..],
            &record(&[0], kind, 1, 0, data),
        ];
        let events = run_on(LinkType::IPV4, &datagram(true, &message.concat()));
        let all = fields(layers(&events)[2]);
        let at = all.iter().position(|(name, _)| *name == "record_ttl");
        all[at.unwrap() + 1..].to_vec()
    };
    let host = name("a.b");
    let after = |start: &[u8]| [start, &host].concat();
    assert_eq!(
        data(15, &after(&[0, 10])),
        [("priority", 10u8.into()), ("target", "a.b".into())]
    );
    assert_eq!(
        data(33, &after(&[0, 1, 0, 2, 0x13, 0xc4])),
        [
            ("priority", 1u8.into()),
            ("weight", 2u8.into()),
            ("port", 5060u16.into()),
            ("target", "a.b".into()),
        ]
    );
    assert_eq!(
        data(65, &[&after(&[0, 1])[..], &[0, 1, 0, 0]].concat()),
        [
            ("priority", 1u8.into()),
            ("target", "a.b".into()),
            ("data", [0u8, 1, 0, 0][..].into()),
        ]
    );
    assert_eq!(
        data(16, b"\x02hi\x00\x09short"),
        [
            ("text", "hi".into()),
            ("text", "".into()),
            ("text", "short".into()),
        ]
    );
    // Whatever does not fit its type is left as it is.
    assert_eq!(data(1, &[1, 2]), [("data", [1u8, 2][..].into())]);
    assert_eq!(data(5, &[9, 1]), [("data", [9u8, 1][..].into())]);
    assert_eq!(data(1000, &[]), []);
}

#[test]
fn records_by_section() {
    let message = response();
    let records: Vec<_> = dns::records(&message).collect();
    let sections: Vec<_> = records.iter().map(|r| r.section()).collect();
    assert_eq!(
        sections,
        [
            Section::Answer,
            Section::Answer,
            Section::Answer,
            Section::Authority,
            Section::Additional,
        ]
    );
    assert_eq!(records[0].target().unwrap(), "web.example.org");
    assert_eq!(records[0].address(), None);
    assert_eq!(records[1].name().unwrap(), "web.example.org");
    assert_eq!(records[1].address(), Some([192, 0, 2, 1].into()));
    assert_eq!(records[2].address(), Some([0x20; 16].into()));
    assert_eq!(
        (records[3].kind(), records[3].class(), records[3].ttl()),
        (2, 1, 900)
    );
    assert_eq!(records[4].data(), [0, 10, 0, 1, 7]);
    for cut in 0..message.len() {
        assert!(dns::records(&message[..cut]).count() < 5);
    }
}

#[test]
fn names_that_mislead() {
    let decode = |data: &[u8], at: usize| dns::name(data, at..data.len()).into_owned();
    let raw = |data: &[u8], at: usize| assert_eq!(decode(data, at), data[at..].into());
    // Refers to itself, to another that refers back, ahead, and past the end.
    raw(&[0xc0, 0], 0);
    raw(&[0xc0, 2, 0xc0, 0], 2);
    raw(&[0xc0, 2, 0], 0);
    raw(&[0xc0, 99], 0);
    // A label and then itself, which would never end.
    raw(&[1, b'a', 0xc0, 0], 0);
    // Cut short, and a kind of label that does not exist.
    raw(&[3, b'a'], 0);
    raw(&[0xc0], 0);
    raw(&[0x41, 0], 0);
    // At most 255 bytes, the end included.
    let labels = |last: usize| {
        let mut data = [&[63u8][..], &[b'x'; 63]].concat().repeat(3);
        data.push(last as u8);
        data.extend(vec![b'y'; last]);
        data.push(0);
        data
    };
    assert_eq!(decode(&labels(61), 0).to_string().len(), 253);
    raw(&labels(62), 0);
    // Characters that could be mistaken for something else.
    assert_eq!(
        decode(b"\x03a.b\x04c\\ \xff\x00", 0),
        r"a\.b.c\\\032\255".into()
    );
}

#[test]
fn events_over_udp() {
    let packets = [
        datagram(false, &query("example.org")),
        datagram(true, &response()),
    ];
    let expected = [
        ("query", "example.org".to_owned()),
        ("response", "www.example.org".to_owned()),
    ];
    assert_eq!(analyze(BOTH, &packets), expected);
    assert_eq!(analyze(&[dns::RESPONSE], &packets), expected[1..]);
}

#[test]
fn an_icmp_error_does_not_ask_again() {
    let quoted = datagram(false, &query("example.org"));
    let error = [&[3, 3, 0, 0, 0, 0, 0, 0][..], &quoted].concat();
    let error = ipv4(1, true, &error);
    assert_eq!(analyze(BOTH, std::slice::from_ref(&error)), []);
    // The query is only a field of the error.
    let events = run_on(LinkType::IPV4, &error);
    assert_eq!(names(&events), ["ipv4", "icmp"]);
}

#[test]
fn events_over_tcp() {
    let asked = [prefixed(&query("one.example")), prefixed(&query("two"))].concat();
    let answered = prefixed(&response());
    let expected = [
        ("query", "one.example".to_owned()),
        ("query", "two".to_owned()),
        ("response", "www.example.org".to_owned()),
    ];
    // In pieces of any size.
    for size in 1..=asked.len() {
        let mut packets = vec![segment(false, 99, 2, &[]), segment(true, 499, 0x12, &[])];
        for (reply, start, data) in [(false, 100, &asked), (true, 500, &answered)] {
            for (i, piece) in data.chunks(size).enumerate() {
                let seq = start + (i * size) as u32;
                packets.push(segment(reply, seq, 0x10, piece));
            }
        }
        assert_eq!(analyze(BOTH, &packets), expected, "{size}");
        assert_eq!(analyze(&[dns::QUERY], &packets), expected[..2]);
        assert_eq!(analyze(&[dns::RESPONSE], &packets), expected[2..]);
    }
}

#[test]
fn a_tcp_segment_is_no_message() {
    let data = segment(false, 100, 0x10, &prefixed(&query("example.org")));
    let events = run_on(LinkType::IPV4, &data);
    assert_eq!(names(&events), ["ipv4", "tcp"]);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, EventKind::Undissected { .. }))
    );
}

#[test]
fn streams_picked_up_in_the_middle() {
    let message = prefixed(&response());
    let (_, rest) = message.split_at(30);
    let next = prefixed(&query("next"));
    // The first packet seen has the end of a message. Then one goes missing.
    let packets = [
        segment(true, 1000, 0x10, rest),
        segment(true, 1000 + rest.len() as u32, 0x10, &message),
        segment(true, 5000, 0x10, &next),
        segment(true, 5000 + next.len() as u32, 0x11, &[]),
    ];
    let seen = analyze(BOTH, &packets);
    assert_eq!(
        seen,
        [
            ("response", "www.example.org".to_owned()),
            ("query", "next".to_owned()),
        ]
    );
}

#[test]
fn only_dns_connections_are_followed() {
    // Not DNS, on its port.
    let mut packets = vec![segment(false, 99, 2, &[])];
    packets.push(segment(false, 100, 0x10, &[b'x'; 100]));
    assert_eq!(analyze(BOTH, &packets), []);
}

#[test]
fn broken_messages() {
    let full = datagram(true, &response());
    torture(LinkType::IPV4, &full);
    let events = run_on(LinkType::IPV4, &datagram(false, &query("a")[..11]));
    assert_eq!(layers(&events)[2].error, Some(DissectError::Truncated));
    let dns = Graph::build(|g| {
        g.start(ipv4::IPV4).then(udp::UDP).test(udp::port(53));
    });
    let passed = passes(dns, LinkType::IPV4, &full);
    assert!(passed);
}
