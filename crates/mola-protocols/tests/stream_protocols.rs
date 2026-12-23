//! Protocols in streams, with a made-up one.

use mola_core::*;
use mola_protocols::{registry, tcp, udp};

mod common;

/// Each message is the length of its text, a letter that says what to do with it,
/// and the text.
const NOTES: ProtocolId = ProtocolId::new("notes");

fields! {
    const FIELDS;
    const LENGTH = FieldId::new(NOTES, "length", decode::unsigned);
    const TEXT = FieldId::new(NOTES, "text", decode::text);
}

/// A whole message.
const NOTE: EventId = EventId::new(NOTES, "note");
/// The first two bytes of a message whose text nobody reads.
const LARGE: EventId = EventId::new(NOTES, "large");
/// The text of several messages put together.
const JOINED: EventId = EventId::new(NOTES, "joined");

struct Notes;

struct Reader;

impl StreamProtocol for Notes {
    fn protocol(&self) -> ProtocolId {
        NOTES
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        &[NOTE, LARGE, JOINED]
    }

    fn probe(&self, data: &[u8]) -> Probe {
        match data {
            [_, b'n', ..] => Probe::Likely,
            _ => Probe::No,
        }
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Reader)
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        if event != JOINED {
            list.add(LENGTH, 0..1);
        }
        if event == NOTE {
            list.add(TEXT, 2..data.len());
        }
    }
}

impl StreamDissector for Reader {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let &[len, kind, ref rest @ ..] = data else {
            return Ok(0);
        };
        let len = usize::from(len);
        if kind == b'L' {
            context.event(LARGE, 0..2);
            return Ok(2 + len);
        }
        if rest.len() < len {
            return Ok(0);
        }
        match kind {
            b'n' => context.event(NOTE, 0..2 + len),
            b'p' | b'j' if !context.keep(2..2 + len) => context.clear_kept(),
            b'p' => {}
            b'j' => {
                context.event_kept(JOINED);
                context.clear_kept();
            }
            b'q' => context.stop(),
            _ => return Err(DissectError::Invalid("no such message")),
        }
        Ok(2 + len)
    }

    fn gap(&mut self, direction: Direction, len: u64) -> Resync {
        match direction {
            // Everything after the first message, the lost bytes included.
            Direction::FromInitiator if len >= 14 => Resync::Continue,
            Direction::FromInitiator => panic!("{len} bytes"),
            Direction::FromResponder => Resync::GiveUp,
        }
    }
}

const PORT: u16 = 7001;
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

/// A TCP segment between `client` and `port`, in IPv4.
fn segment(client: u16, port: u16, reply: bool, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((40 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0]);
    packet.extend(if reply {
        [2, 10, 0, 0, 1]
    } else {
        [1, 10, 0, 0, 2]
    });
    let (src, dst) = if reply {
        (port, client)
    } else {
        (client, port)
    };
    packet.extend(src.to_be_bytes());
    packet.extend(dst.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    packet.extend(data);
    packet
}

/// The client's data, at this place in its stream.
fn ask(at: u32, data: &[u8]) -> Vec<u8> {
    segment(40000, PORT, false, at, ACK, data)
}

fn reply(at: u32, data: &[u8]) -> Vec<u8> {
    segment(40000, PORT, true, at, ACK, data)
}

fn packets(datas: &[Vec<u8>]) -> Vec<Packet<'_>> {
    let packet =
        |(i, data): (usize, &'_ Vec<u8>)| -> (u64, u32) { (i as u64 + 1, data.len() as u32) };
    datas
        .iter()
        .enumerate()
        .map(|(i, data)| {
            let (number, original_len) = packet((i, data));
            Packet {
                number,
                timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
                link_type: LinkType::IPV4,
                interface: 0,
                original_len,
                checksums: Checksums::Unknown,
                data,
            }
        })
        .collect()
}

type Log = Vec<String>;

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let Origin::Stream { direction, place } = &event.origin else {
        panic!("not from a stream: {:?}", event.origin);
    };
    let side = match direction {
        Direction::FromInitiator => "client",
        Direction::FromResponder => "server",
    };
    log.push(format!(
        "{} {side} {} {}..{} {}",
        event.packet,
        event.id.name(),
        place.start,
        place.end,
        match event.id == JOINED {
            true => String::from_utf8_lossy(event.bytes),
            false => String::from_utf8_lossy(&event.bytes[2..]),
        },
    ));
}

fn notes() -> Builder<Log> {
    let mut registry = registry();
    registry
        .register_stream(Notes)
        .bind(tcp::service(PORT), NOTES);
    Mola::new(registry)
        .on(NOTE, log)
        .on(LARGE, log)
        .on(JOINED, log)
}

fn run(datas: &[Vec<u8>]) -> Log {
    let mut mola = notes().build(Log::new()).unwrap();
    packets(datas)
        .iter()
        .for_each(|packet| mola.process(packet));
    assert_eq!(mola.connection_stats().buffered_bytes, 0);
    mola.finish()
}

#[test]
fn messages_are_found_however_they_are_split() {
    let stream = b"\x05nfirst\x00n\x06nsecond";
    let expected = ["note 0..7 first", "note 7..9 ", "note 9..17 second"];
    for size in 1..=stream.len() {
        let pieces = stream.chunks(size).enumerate();
        let datas: Vec<_> = pieces
            .map(|(i, piece)| ask((i * size) as u32, piece))
            .collect();
        let found = run(&datas);
        assert_eq!(found.len(), 3, "in pieces of {size}");
        for (found, expected) in found.iter().zip(expected) {
            assert!(found.ends_with(expected), "{found}");
        }
        // The packet that completes the first message.
        let packet = 6 / size + 1;
        assert_eq!(found[0], format!("{packet} client note 0..7 first"));
    }
}

#[test]
fn both_sides_and_early_segments() {
    let datas = [
        ask(0, b"\x02nhi"),
        // Says where its stream starts.
        segment(40000, PORT, true, u32::MAX, SYN | ACK, b""),
        reply(4, b"lo"),
        ask(4, b"\x03n"),
        reply(0, b"\x04nhe"),
        ask(6, b"bye"),
    ];
    assert_eq!(
        run(&datas),
        [
            "1 client note 0..4 hi",
            "5 server note 0..6 helo",
            "6 client note 4..9 bye"
        ]
    );
}

#[test]
fn fields_are_found_when_asked_for() {
    let mut registry = registry();
    registry.register_stream(Notes);
    let mut mola = Mola::new(registry)
        .on(NOTE, |log: &mut Log, note| {
            assert_eq!(note.value(LENGTH), Some(2u8.into()));
            assert_eq!(note.value(tcp::SRC_PORT), None);
            let text = note.field(TEXT).unwrap();
            assert_eq!(text.range(), 2..4, "within the event's bytes");
            log.push(format!("{} {}", note.protocol, text.value()));
            let owned = note.layer.clone().into_owned();
            assert_eq!(owned.fields().len(), 2);
            assert_eq!(owned, note.layer);
        })
        .build(Log::new())
        .unwrap();
    // Nothing is bound to the port: the bytes tell.
    let datas = [ask(0, b"\x02nhi")];
    packets(&datas).iter().for_each(|p| mola.process(p));
    assert_eq!(mola.finish(), ["notes hi"]);
}

#[test]
fn skipped_bytes_are_neither_kept_nor_missed() {
    let mut mola = notes().build(Log::new()).unwrap();
    let datas = [
        ask(0, b"\xc8Lsome"),
        ask(6, &[b'x'; 96]),
        // The next 60 bytes are lost, then come 40 more and a message.
        ask(162, &[[b'x'; 40].as_slice(), b"\x02nhi"].concat()),
    ];
    for packet in &packets(&datas)[..2] {
        mola.process(packet);
        assert_eq!(mola.connection_stats().buffered_bytes, 0);
    }
    mola.process(&packets(&datas)[2]);
    assert_eq!(
        mola.finish(),
        ["1 client large 0..2 ", "3 client note 202..206 hi"]
    );
}

#[test]
fn a_gap_can_be_survived_by_one_side() {
    let lost = |piece: fn(u32, &[u8]) -> Vec<u8>| {
        // Ten bytes are lost in the middle of a message.
        run(&[
            piece(0, b"\x02nhi\x09nst"),
            piece(18, b"\x03nbye"),
            segment(40000, PORT, false, 0, 0x04, b""),
        ])
    };
    let first = |side| format!("1 {side} note 0..4 hi");
    assert_eq!(
        lost(ask),
        [first("client"), "3 client note 18..23 bye".into()]
    );
    // Whoever is seen first counts as the client, so let it speak first.
    let found = run(&[
        ask(0, b"\x01na"),
        reply(0, b"\x02nhi\x09nst"),
        reply(18, b"\x03nbye"),
        ask(3, b"\x01nb"),
        segment(40000, PORT, false, 6, 0x04, b""),
        ask(6, b"\x01nc"),
    ]);
    assert_eq!(
        found,
        [
            "1 client note 0..3 a",
            "2 server note 0..4 hi",
            "4 client note 3..6 b"
        ]
    );
}

#[test]
fn messages_can_be_put_together() {
    let found = run(&[
        ask(0, b"\x01nx\x03p..a"),
        ask(8, b"\x02pbc"),
        ask(12, b"\x01jd"),
    ]);
    assert_eq!(
        found,
        ["1 client note 0..3 x", "3 client joined 5..15 ..abcd"]
    );
}

#[test]
fn a_connection_is_left_alone_once_nothing_more_comes() {
    for (last, why) in [(b"\x00q", "stopped"), (b"\x00?", "not this protocol")] {
        let datas = [
            ask(0, b"\x01na"),
            ask(3, last),
            ask(5, b"\x01nb"),
            // Early, so it would have to wait.
            reply(0, b"\x01nc"),
            reply(9, b"\x01nd"),
        ];
        let mut mola = notes().build(Log::new()).unwrap();
        packets(&datas).iter().for_each(|p| mola.process(p));
        let stats = mola.connection_stats();
        assert_eq!((stats.out_of_order, stats.buffered_bytes), (0, 0), "{why}");
        assert_eq!(mola.finish(), ["1 client note 0..3 a"], "{why}");

        // Unless the application wants the streams too.
        let bytes = |log: &mut Log, data: &mut Notice<'_, StreamData<'_>>| {
            log.push(format!("{} bytes", data.bytes.len()));
        };
        let mut mola = notes()
            .on(tcp::STREAM_DATA, bytes)
            .build(Log::new())
            .unwrap();
        packets(&datas).iter().for_each(|p| mola.process(p));
        assert_eq!(
            mola.state()[..],
            [
                "3 bytes",
                "1 client note 0..3 a",
                "2 bytes",
                "3 bytes",
                "3 bytes"
            ],
            "{why}"
        );
    }
}

#[test]
fn only_wanted_protocols_are_followed() {
    // Other ports and other contents.
    let datas = [
        segment(40000, 80, false, 0, SYN, b""),
        segment(40000, 80, false, 1, ACK, b"GET / HTTP/1.1"),
        segment(40000, 80, true, 9, ACK, b"HTTP/1.1 200 OK"),
        segment(40000, 80, true, 90, ACK, b"early"),
    ];
    let mut mola = notes().build(Log::new()).unwrap();
    packets(&datas).iter().for_each(|p| mola.process(p));
    let stats = mola.connection_stats();
    assert_eq!((stats.open, stats.out_of_order), (1, 0));
    assert!(mola.finish().is_empty());

    // Nothing is tracked if no event needs it.
    let mut registry = registry();
    registry
        .register_stream(Notes)
        .bind(tcp::service(PORT), NOTES);
    let mut mola = Mola::new(registry)
        .on(udp::LAYER, |(), _| {})
        .build(())
        .unwrap();
    let datas = [ask(0, b"\x02nhi")];
    packets(&datas).iter().for_each(|p| mola.process(p));
    assert_eq!(mola.connection_stats(), ConnectionStats::default());
}

#[test]
fn unfinished_messages_are_limited() {
    let limits = ConnectionLimits {
        stream_buffer: 16,
        ..ConnectionLimits::default()
    };
    let mut mola = notes().connection_limits(limits).build(Log::new()).unwrap();
    let datas = [
        ask(0, b"\x01na\x64n12345"),
        ask(10, b"67890"),
        ask(15, b"12345"),
        ask(20, b"67890"),
    ];
    let packets = packets(&datas);
    let held: Vec<usize> = packets
        .iter()
        .map(|packet| {
            mola.process(packet);
            mola.connection_stats().buffered_bytes
        })
        .collect();
    assert_eq!(held, [7, 12, 0, 0], "given up on");
    assert_eq!(mola.finish(), ["1 client note 0..3 a"]);
}

#[test]
fn a_callback_can_skip_the_connection() {
    let mut registry = registry();
    registry
        .register_stream(Notes)
        .bind(tcp::service(PORT), NOTES);
    let mut mola = Mola::new(registry)
        .on(NOTE, |log: &mut Log, note| {
            log.push(format!("{}", note.value(TEXT).unwrap()));
            if let Some(connection) = note.connection() {
                connection.skip();
            }
        })
        .on(CONNECTION_END, |log, _| log.push("end".into()))
        .build(Log::new())
        .unwrap();
    let datas = [ask(0, b"\x01na\x01nb\x09n"), ask(8, b"\x01nc")];
    packets(&datas).iter().for_each(|p| mola.process(p));
    let stats = mola.connection_stats();
    assert_eq!((stats.skipped, stats.buffered_bytes), (1, 0));
    assert_eq!(mola.finish(), ["a", "end"]);
}

#[test]
fn several_workers_find_the_same() {
    let mut datas = Vec::new();
    for client in 1000..1100u16 {
        let text = client.to_string();
        let message = [&[4, b'n'], text.as_bytes()].concat();
        datas.push(segment(client, PORT, false, 3, ACK, &message[3..]));
        datas.push(segment(client, PORT, true, 0, ACK, &message));
        datas.push(segment(client, PORT, false, 6, ACK, &message[..1]));
        datas.push(segment(client, PORT, false, 7, ACK, &message[1..]));
    }
    let gather = |workers| {
        let keys = common::distribution_keys();
        let logs = notes().parallel(workers, keys).unwrap();
        let logs = logs
            .run(&mut MemoryCapture::new(packets(&datas)), |_| Log::new())
            .unwrap()
            .states;
        let mut all: Log = logs.into_iter().flatten().collect();
        all.sort();
        all
    };
    let one = gather(1);
    assert!(one.len() >= 100);
    assert_eq!(gather(4), one);
}

#[test]
#[should_panic(expected = "has a fixed position")]
fn stream_fields_cannot_have_a_fixed_position() {
    struct Fixed;
    impl StreamProtocol for Fixed {
        fn protocol(&self) -> ProtocolId {
            NOTES
        }
        fn fields(&self) -> &'static [FieldId] {
            const FIRST: FieldId = field!(FieldId::new(NOTES, "first", decode::unsigned).at(0..1));
            &[FIRST]
        }
        fn events(&self) -> &'static [EventId] {
            &[]
        }
        fn open(&self) -> Box<dyn StreamDissector> {
            Box::new(Reader)
        }
    }
    Registry::new().register_stream(Fixed);
}
