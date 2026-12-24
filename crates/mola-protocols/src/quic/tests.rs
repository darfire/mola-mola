//! Handmade connections.

use std::sync::atomic::{AtomicUsize, Ordering};

use mola_core::{
    Builder, Checksums, ConnectionLimits, LinkType, Mola, Notice, Packet, Raw, Stats, Tap,
};

use super::keys::PacketKeys;
use super::*;
use crate::keys::{Secret, SecretKind};
use crate::tls::cipher::Suite;

/// A client's first packet, with these frames.
fn packet(version: u32, number: u8, frames: &[u8]) -> Vec<u8> {
    let id = [1, 2, 3, 4, 5, 6, 7, 8];
    let first = if version == V2 { 0xd0 } else { 0xc0 };
    let mut header = vec![first];
    header.extend(version.to_be_bytes());
    header.push(8);
    header.extend(id);
    // No identifier of its own, and no token.
    header.extend([0, 0]);
    header.extend((0x4000 | (1 + frames.len() + 16) as u16).to_be_bytes());
    header.push(number);
    keys::PacketKeys::initial(version, &id).unwrap()[0].seal(&header, frames)
}

fn crypto(offset: u16, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![6];
    frame.extend((0x4000 | offset).to_be_bytes());
    frame.extend((0x4000 | data.len() as u16).to_be_bytes());
    frame.extend(data);
    frame
}

fn hello(name: &str) -> Vec<u8> {
    let len = name.len() as u8;
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    body.extend([0, len + 9, 0, 0, 0, len + 5, 0, len + 3, 0, 0, len]);
    body.extend(name.as_bytes());
    [&[1, 0, 0, body.len() as u8], &body[..]].concat()
}

/// The names that these datagrams ask for, each with the packet's type.
fn names(datagrams: &[Vec<u8>]) -> Vec<String> {
    let tap = Tap::new(Vec::new()).graph(|g| {
        let udp = g.start(crate::ipv4::Ipv4).then(crate::udp::Udp);
        udp.then(Quic::new())
            .on(PACKET, |log: &mut Vec<String>, packet| {
                log.extend(packet.value(PACKET_TYPE).map(|kind| kind.to_string()));
            })
            .on(super::CLIENT_HELLO, |log, hello| {
                assert!(hello.stack().from_connection().contains(QUIC));
                log.extend(hello.value(super::SERVER_NAME).map(|name| name.to_string()));
            });
    });
    let (builder, log) = Mola::new(crate::registry()).tap(tap);
    let mut mola = builder.build().unwrap();
    for datagram in datagrams {
        send(&mut mola, 40000, false, datagram);
    }
    mola.finish().take(log)
}

#[test]
fn both_versions() {
    for version in [V1, V2] {
        let first = packet(version, 0, &crypto(0, &hello("a.example")));
        assert_eq!(names(&[first]), ["initial", "a.example"]);
    }
}

#[test]
fn pieces() {
    let hello = hello("b.example");
    let (start, end) = hello.split_at(50);
    // An acknowledgment, the end, a ping, and some padding.
    let mut frames = vec![2, 5, 0, 1, 1, 0, 0];
    frames.extend(crypto(50, end));
    frames.extend([1, 0, 0, 0]);
    let end = packet(V1, 1, &frames);
    let start = packet(V1, 0, &crypto(0, start));
    for order in [[&start, &end], [&end, &start]] {
        let separate = order.map(Clone::clone);
        assert_eq!(names(&separate), ["initial", "initial", "b.example"]);
        // Both in one datagram, which zeros fill.
        let together = [&order.map(Clone::clone).concat()[..], &[0; 30]].concat();
        assert_eq!(names(&[together]), ["initial", "initial", "b.example"]);
    }
}

#[test]
fn nonsense() {
    // Frames that are cut short, or claim more than there is.
    let huge = [0xff; 8];
    for frames in [
        [&[6], &huge[..], &huge[..]].concat(),
        [&[2, 0, 0], &huge[..], &[0; 40]].concat(),
        [&[6, 0], &huge[..], &[0; 40]].concat(),
        [&[6], &huge[..], &[4, 1, 0, 0, 0], &[0; 40]].concat(),
        vec![0x1c; 40],
        crypto(0, &[0xff; 40]),
    ] {
        let after = packet(V1, 1, &crypto(0, &hello("c.example")));
        let found = names(&[packet(V1, 0, &frames), after]);
        assert_eq!(found[..2], ["initial", "initial"]);
    }
    // More than any hello takes.
    let mut far = packet(V1, 0, &crypto(16000, &[0; 900]));
    assert_eq!(names(&[far.clone()]), ["initial"]);
    // Damaged.
    *far.last_mut().unwrap() ^= 1;
    assert_eq!(names(&[far]), ["initial"]);
}

fn send(mola: &mut Mola, client: u16, reply: bool, datagram: &[u8]) {
    let len = datagram.len() as u16;
    let mut data = vec![0x45, 0];
    data.extend((28 + len).to_be_bytes());
    data.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
    let (hosts, ports) = match reply {
        true => ([10, 0, 0, 2, 10, 0, 0, 1], [443, client]),
        false => ([10, 0, 0, 1, 10, 0, 0, 2], [client, 443]),
    };
    data.extend(hosts);
    data.extend(ports.map(u16::to_be_bytes).concat());
    data.extend((8 + len).to_be_bytes());
    data.extend([0, 0]);
    data.extend(datagram);
    mola.process(&Packet {
        number: 0,
        timestamp: None,
        link_type: LinkType::IPV4,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data: &data,
    });
}

const ID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn secret(suite: Suite, kind: SecretKind) -> Secret {
    Secret::new(&vec![kind as u8 + 1; suite.secret_len()]).unwrap()
}

/// Knows the secrets, but not the first times that it is asked.
struct Known {
    suite: Suite,
    late: AtomicUsize,
}

impl KeySource for Known {
    fn secret(&self, client_random: &[u8; 32], kind: SecretKind) -> Option<Secret> {
        assert_eq!(client_random, &[7; 32]);
        // Only one worker asks.
        let late = self.late.load(Ordering::Relaxed);
        self.late.store(late.saturating_sub(1), Ordering::Relaxed);
        (late == 0).then(|| secret(self.suite, kind))
    }
}

/// Makes the packets of both sides.
#[derive(Clone, Copy)]
struct Fake {
    version: u32,
    suite: Suite,
}

const FAKE: Fake = Fake {
    version: V1,
    suite: Suite::Aes128,
};

/// Whether the server sent it, and what.
type Part = (bool, Vec<u8>);

impl Fake {
    fn long(self, reply: bool, handshake: bool, number: u8, frames: &[u8]) -> Part {
        let kind = u8::from(handshake) * 2 + u8::from(self.version == V2);
        let mut header = vec![0xc0 | kind << 4];
        header.extend(self.version.to_be_bytes());
        match reply || handshake {
            true => header.push(0),
            false => header.extend([&[8], &ID[..]].concat()),
        }
        header.push(0);
        if !handshake {
            header.push(0);
        }
        let frames = [frames, &[0; 4]].concat();
        header.extend((0x4000 | (1 + frames.len() + 16) as u16).to_be_bytes());
        header.push(number);
        let packet = if handshake {
            let kind = match reply {
                true => SecretKind::ServerHandshake,
                false => SecretKind::ClientHandshake,
            };
            let keys = PacketKeys::new(self.version, self.suite, &secret(self.suite, kind));
            keys.unwrap().seal(&header, &frames)
        } else {
            let keys = PacketKeys::initial(self.version, &ID).unwrap();
            keys[usize::from(reply)].seal(&header, &frames)
        };
        (reply, packet)
    }

    fn data(self, reply: bool, number: u8, frames: &[u8]) -> Part {
        let kind = match reply {
            true => SecretKind::ServerTraffic,
            false => SecretKind::ClientTraffic,
        };
        let keys = PacketKeys::new(self.version, self.suite, &secret(self.suite, kind)).unwrap();
        // Some frames have no end of their own.
        let frames = [&[0; 4], frames].concat();
        (reply, keys.seal(&[0x40, number], &frames))
    }

    fn client_hello(self) -> Part {
        self.long(false, false, 0, &crypto(0, &hello("a.example")))
    }

    fn server_hello(self) -> Part {
        let suite = match self.suite {
            Suite::Aes128 => 1,
            Suite::Aes256 => 2,
            Suite::ChaCha20 => 3,
        };
        let mut message = vec![2, 0, 0, 46, 3, 3];
        message.extend([9; 32]);
        message.extend([0, 0x13, suite, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        message[3] = (message.len() - 4) as u8;
        self.long(true, false, 0, &crypto(0, &message))
    }

    /// The protocol that the server chose, a certificate that says nothing, and its end.
    fn server_handshake(self) -> Part {
        let messages = [
            &[8, 0, 0, 11, 0, 9, 0, 16, 0, 5, 0, 3, 2, b'h', b'3'][..],
            &[11, 0, 0, 10, 0, 0, 0, 6, 0, 0, 1, 5, 0, 0],
            &[20, 0, 0, 2, 1, 1],
        ];
        self.long(true, true, 0, &crypto(0, &messages.concat()))
    }

    fn client_handshake(self) -> Part {
        self.long(false, true, 0, &crypto(0, &[20, 0, 0, 2, 1, 1]))
    }

    fn handshake(self) -> Vec<Part> {
        vec![
            self.client_hello(),
            self.server_hello(),
            self.server_handshake(),
            self.client_handshake(),
        ]
    }

    fn known(self, late: usize) -> Known {
        Known {
            suite: self.suite,
            late: late.into(),
        }
    }
}

fn stream(id: u8, offset: u16, data: &[u8], end: bool) -> Vec<u8> {
    let mut frame = vec![0x0e | u8::from(end), id];
    frame.extend((0x4000 | offset).to_be_bytes());
    frame.extend((0x4000 | data.len() as u16).to_be_bytes());
    frame.extend(data);
    frame
}

type Log = Vec<String>;

/// Notes, at this node, everything that takes secrets.
fn noting(n: mola_core::Node<'_, Log, Quic>) -> mola_core::Node<'_, Log, Quic> {
    let side = |direction| match direction {
        Direction::FromInitiator => '>',
        Direction::FromResponder => '<',
    };
    fn stream<T>(notice: &Notice<'_, T>) -> String {
        let stream = notice.stream_id().map(|id| format!(" {id}"));
        stream.unwrap_or_default()
    }
    n.on(STREAM_DATA, move |log: &mut Log, data| {
        let text = match data.bytes.len() {
            ..20 => String::from_utf8_lossy(&data.bytes).into_owned(),
            len => format!("{len} bytes"),
        };
        log.push(format!("{}{} {text}", side(data.direction), stream(data)));
    });
    for event in [
        super::ENCRYPTED_EXTENSIONS,
        super::CERTIFICATE,
        super::KEYS_MISSING,
        STREAM_START,
        STREAM_END,
        STREAM_LOST,
        RESET,
        STOP_SENDING,
        CLOSE,
    ] {
        n.on(event, move |log: &mut Log, notice| {
            let mola_core::Origin::Stream { direction, .. } = notice.origin else {
                panic!("not in a connection");
            };
            let mut line = format!("{}{} {}", side(direction), stream(notice), event.name());
            for id in [
                super::ALPN,
                super::CERTIFICATE_DER,
                super::SERVER_NAME,
                STREAM_TYPE,
                ERROR_CODE,
                APPLICATION_ERROR,
                FINAL_SIZE,
                REASON,
            ] {
                if let Some(value) = notice.value(id) {
                    line += &format!(", {} {value}", id.name());
                }
            }
            log.push(line);
        });
    }
    n
}

/// Notes everything that takes secrets.
fn events(keys: Known) -> (Builder, Tap<Log>) {
    let tap = Tap::new(Log::new()).graph(|g| {
        let udp = g.start(crate::ipv4::Ipv4).then(crate::udp::Udp);
        udp.then_with(Quic::with_keys(keys), noting);
    });
    (Mola::new(crate::registry()), tap)
}

fn run((builder, tap): (Builder, Tap<Log>), parts: &[Part]) -> (Log, Stats) {
    let (builder, log) = builder.tap(tap);
    let mut mola = builder.build().unwrap();
    for (reply, datagram) in parts {
        send(&mut mola, 40000, *reply, datagram);
    }
    let stats = mola.stats();
    (mola.finish().take(log), stats)
}

/// Only what happens after the handshake.
fn after_handshake(parts: &[Part]) -> Log {
    let (mut log, stats) = run(events(FAKE.known(0)), &[&FAKE.handshake(), parts].concat());
    assert!(stats.errors.is_empty(), "{stats:?}");
    log.drain(..2);
    log
}

const HANDSHAKE: [&str; 2] = [
    "< encrypted_extensions, alpn h3",
    "< certificate, certificate_der 05",
];

fn exchange(fake: Fake) -> Vec<Part> {
    vec![
        fake.data(false, 1, &stream(0, 0, b"question", true)),
        fake.data(true, 1, &stream(0, 0, b"answer", true)),
    ]
}

const EXCHANGE: [&str; 4] = [
    "> 0 stream_start, stream_type client, both ways",
    "> 0 question",
    "< 0 answer",
    "< 0 stream_end, stream_type client, both ways",
];

#[test]
fn every_cipher() {
    for suite in [Suite::Aes128, Suite::Aes256, Suite::ChaCha20] {
        for version in [V1, V2] {
            let fake = Fake { version, suite };
            let parts = [fake.handshake(), exchange(fake)].concat();
            let (log, stats) = run(events(fake.known(0)), &parts);
            assert_eq!(log, [&HANDSHAKE[..], &EXCHANGE].concat());
            assert!(stats.errors.is_empty());
        }
    }
}

/// The server answers with another version, which the client goes on with.
#[test]
fn change_of_version() {
    let other = Fake {
        version: V2,
        ..FAKE
    };
    let mut parts = vec![FAKE.client_hello()];
    parts.extend(other.handshake().split_off(1));
    parts.extend(exchange(other));
    let (log, _) = run(events(FAKE.known(0)), &parts);
    assert_eq!(log, [&HANDSHAKE[..], &EXCHANGE].concat());
}

/// Packets that come before their keys wait for them.
#[test]
fn waiting_for_keys() {
    // The server's hello is late.
    let mut parts = [FAKE.handshake(), exchange(FAKE)].concat();
    let hello = parts.remove(1);
    parts.insert(2, hello);
    let (log, _) = run(events(FAKE.known(0)), &parts);
    assert_eq!(log, [&HANDSHAKE[..], &EXCHANGE].concat());

    // So are the secrets.
    let ping = [FAKE.data(false, 9, &[1]), FAKE.data(true, 9, &[1])];
    let parts = [&FAKE.handshake(), &exchange(FAKE)[..], &ping].concat();
    for late in 1..5 {
        let (mut log, _) = run(events(FAKE.known(late)), &parts);
        assert!(log[0].ends_with("keys_missing, server_name a.example"));
        log.remove(0);
        for line in EXCHANGE {
            assert!(log.iter().any(|l| l == line), "{late}: {log:?}");
        }
        assert_eq!(log.len(), 6);
    }

    // Or they never come. Then what waits is dropped at some point.
    let (builder, tap) = events(FAKE.known(usize::MAX));
    let (builder, log) = builder.tap(tap);
    let mut mola = builder.build().unwrap();
    for (reply, datagram) in &parts {
        send(&mut mola, 40000, *reply, datagram);
    }
    for number in 0..200 {
        let (reply, datagram) = FAKE.data(number % 2 == 0, number, &[0; 1000]);
        send(&mut mola, 40000, reply, &datagram);
    }
    assert_eq!(mola.finish().take(log).len(), 1);
}

#[test]
fn order_within_streams() {
    let pieces = [(0, &b"ab"[..]), (2, b"cd"), (4, b"ef")];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let parts = order.map(|i| {
            let (offset, text) = pieces[i];
            FAKE.data(false, i as u8, &stream(2, offset, text, i == 2))
        });
        // Each comes twice, and all of them again once the stream is over.
        let twice: Vec<_> = parts.iter().flat_map(|p| [p.clone(), p.clone()]).collect();
        let log = after_handshake(&[&twice[..], &parts].concat());
        let text: String = log[1..log.len() - 1].concat().replace("> 2 ", "");
        assert_eq!(text, "abcdef");
        assert_eq!(log[0], "> 2 stream_start, stream_type client, one way");
        assert_eq!(
            log.last().unwrap(),
            "> 2 stream_end, stream_type client, one way"
        );
    }
    // The end can come without any bytes, and a stream without any.
    let parts = [
        FAKE.data(true, 1, &stream(3, 0, b"x", false)),
        FAKE.data(true, 2, &stream(3, 1, b"", true)),
        FAKE.data(false, 1, &stream(6, 0, b"", true)),
    ];
    assert_eq!(after_handshake(&parts).len(), 3 + 2);
}

/// A later stream can come first. One that is over does not start again.
#[test]
fn order_of_streams() {
    let one = |id| FAKE.data(false, id, &stream(id, 0, b"x", true));
    let starts = |ids: &[u8]| {
        let parts: Vec<_> = ids.iter().map(|id| one(*id)).collect();
        let log = after_handshake(&parts);
        let starts = log.iter().filter(|line| line.contains("stream_start"));
        starts
            .map(|line| line.split(' ').nth(1).unwrap().parse().unwrap())
            .collect::<Vec<u8>>()
    };
    assert_eq!(starts(&[10, 2, 6, 2, 10, 6, 14]), [10, 2, 6, 14]);
    // Only who opened a stream that goes one way sends in it.
    assert!(starts(&[3, 7]).is_empty());
}

#[test]
fn ends() {
    let log = after_handshake(&[
        FAKE.data(false, 1, &stream(0, 0, b"a", false)),
        // Asked to stop, twice, and cut off.
        FAKE.data(true, 1, &[5, 0, 7]),
        FAKE.data(true, 2, &[5, 0, 7]),
        FAKE.data(false, 2, &[4, 0, 8, 1]),
        FAKE.data(false, 3, &[4, 0, 8, 1]),
        FAKE.data(true, 3, &stream(0, 0, b"b", true)),
        FAKE.data(false, 4, &stream(4, 0, b"c", false)),
        FAKE.data(false, 5, &[0x1d, 9, 3, b'b', b'y', b'e']),
        FAKE.data(true, 4, &stream(4, 0, b"d", true)),
    ]);
    let expected = [
        "> 0 stream_start, stream_type client, both ways",
        "> 0 a",
        "< 0 stop_sending, stream_type client, both ways, application_error 7",
        "> 0 reset, stream_type client, both ways, application_error 8, final_size 1",
        "< 0 b",
        "< 0 stream_end, stream_type client, both ways, application_error 8",
        "> 4 stream_start, stream_type client, both ways",
        "> 4 c",
        "> close, application_error 9, reason bye",
    ];
    assert_eq!(log, expected);
    // QUIC itself can give up during the handshake. That takes no secrets.
    let close = FAKE.long(true, false, 0, &[0x1c, 0x41, 0x28, 6, 0]);
    let (log, _) = run(
        events(FAKE.known(usize::MAX)),
        &[FAKE.client_hello(), close],
    );
    assert_eq!(log, ["< close, error_code 296"]);
}

#[test]
fn too_much_missing() {
    let limits = ConnectionLimits {
        stream_buffer: 2000,
        ..ConnectionLimits::default()
    };
    let mut parts = FAKE.handshake();
    // Within the limit, what is missing can still come.
    parts.push(FAKE.data(false, 1, &stream(0, 900, &[b'x'; 900], false)));
    parts.push(FAKE.data(false, 2, &stream(0, 0, &[b'x'; 900], false)));
    parts.push(FAKE.data(false, 3, &stream(0, 2700, &[b'x'; 900], false)));
    parts.push(FAKE.data(false, 4, &stream(0, 3600, &[b'x'; 900], false)));
    parts.push(FAKE.data(false, 5, &stream(0, 1800, &[b'x'; 900], true)));
    parts.push(FAKE.data(true, 1, &stream(0, 0, b"fine", true)));
    let (builder, tap) = events(FAKE.known(0));
    let (log, _) = run((builder.connection_limits(limits), tap), &parts);
    let expected = [
        "> 0 stream_start, stream_type client, both ways",
        "> 0 1800 bytes",
        "> 0 stream_lost, stream_type client, both ways",
        "< 0 fine",
        "< 0 stream_end, stream_type client, both ways",
    ];
    assert_eq!(log[2..], expected);
}

/// What connections hold is given back, whatever they end with.
#[test]
fn memory() {
    let limits = ConnectionLimits {
        connections: 1,
        stream_memory: 40 << 10,
        ..ConnectionLimits::default()
    };
    let builder = Mola::new(crate::registry());
    // What each stream carries is read as whichever it looks like.
    let tap = Tap::new(Log::new()).graph(|g| {
        let quic = g.start(crate::ipv4::IPV4).then(crate::udp::UDP);
        let raw = quic
            .then_with(Quic::with_keys(FAKE.known(0)).open_streams(), noting)
            .then(Raw::new());
        raw.branch().then(crate::http::HTTP);
        raw.branch().then(crate::ssh::SSH);
    });
    let (builder, log) = builder.connection_limits(limits).tap(tap);
    let mut mola = builder.build().unwrap();
    let big = [7; 800];
    let ends = [
        vec![],
        vec![FAKE.data(false, 9, &[0x1d, 9, 0])],
        vec![FAKE.data(false, 9, &[4, 0, 8, 1])],
        vec![FAKE.data(false, 9, &stream(0, 0, &big, true))],
        vec![FAKE.data(true, 9, &stream(0, 0, b"HTTP/1.1 200 OK\r\n\r\n", true))],
    ];
    for round in 0..400 {
        let mut parts = FAKE.handshake();
        for id in 0..4 {
            parts.push(FAKE.data(false, id, &stream(id * 4, 800, &big, false)));
        }
        parts.extend(ends[round % ends.len()].iter().cloned());
        // Some wait for a server's hello that does not come.
        if round % 7 == 0 {
            parts.remove(1);
        }
        for (reply, datagram) in &parts {
            send(&mut mola, 1000 + round as u16, *reply, datagram);
        }
    }
    let before = mola.state_of(log).len();
    for (reply, datagram) in &[FAKE.handshake(), exchange(FAKE)].concat() {
        send(&mut mola, 999, *reply, datagram);
    }
    let log = &mola.finish().take(log)[before..];
    for line in HANDSHAKE.iter().chain(&EXCHANGE) {
        assert!(log.iter().any(|l| l == line), "{log:?}");
    }
}

/// Another connection between the same ports.
#[test]
fn one_after_another() {
    let first = [FAKE.handshake(), exchange(FAKE)].concat();
    // Its identifier is another, so that the first one's keys do not fit.
    let id = [8; 8];
    let mut header = vec![0xc0, 0, 0, 0, 1, 8];
    header.extend(id);
    header.extend([0, 0]);
    let frames = crypto(0, &hello("b.example"));
    header.extend((0x4000 | (1 + frames.len() + 16) as u16).to_be_bytes());
    header.push(0);
    let keys = PacketKeys::initial(V1, &id).unwrap();
    let second = (false, keys[0].seal(&header, &frames));
    let tap = Tap::new(Log::new()).graph(|g| {
        let udp = g.start(crate::ipv4::Ipv4).then(crate::udp::Udp);
        udp.then_with(Quic::with_keys(FAKE.known(0)), |n| {
            noting(n).on(super::CLIENT_HELLO, |log, hello| {
                log.extend(hello.value(super::SERVER_NAME).map(|name| name.to_string()));
            })
        });
    });
    let (log, _) = run(
        (Mola::new(crate::registry()), tap),
        &[&first[..], &[second]].concat(),
    );
    assert_eq!(
        (&log[0][..], &log[log.len() - 1][..]),
        ("a.example", "b.example")
    );
}
