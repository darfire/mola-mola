//! Panics in callbacks and dissectors do not end a run that asks to be told.

use std::panic::{AssertUnwindSafe, catch_unwind};

use mola_core::*;
use mola_protocols::{flow_keys, registry, tcp, udp};

/// Panics at whatever its data says, in datagrams and in streams.
const BAD: ProtocolId = ProtocolId::new("bad");
const PORT: u16 = 7002;

fields! {
    const FIELDS;
    const TEXT = FieldId::new(BAD, "text", decode::text);
}

const MESSAGE: EventId = EventId::new(BAD, "message");

struct Bad;

fn look(data: &[u8], word: &str) {
    assert!(!data.starts_with(word.as_bytes()), "bad {word}");
}

impl PacketDissector for Bad {
    fn protocol(&self) -> ProtocolId {
        BAD
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        &[MESSAGE]
    }

    fn probes(&self) -> Probes {
        Probes::Anywhere
    }

    fn probe(&self, data: &[u8], _context: ProbeContext<'_>) -> Probe {
        look(data, "probe");
        Probe::No
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        look(data, "frame");
        context.event(MESSAGE, 0..data.len());
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        look(data, "fields");
        list.add(TEXT, 0..data.len());
    }
}

struct Reader;

impl StreamProtocol for Bad {
    fn protocol(&self) -> ProtocolId {
        BAD
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        &[MESSAGE]
    }

    fn probe(&self, data: &[u8]) -> Probe {
        look(data, "probe");
        Probe::No
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Reader)
    }

    fn parse_fields(&self, _event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        list.add(TEXT, 0..data.len());
    }
}

impl StreamDissector for Reader {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        // A line is a message.
        let Some(end) = data.iter().position(|b| *b == b'\n') else {
            return Ok(0);
        };
        assert!(context.keep(0..end), "no room");
        look(data, "data");
        context.event(MESSAGE, 0..end);
        context.clear_kept();
        Ok(end + 1)
    }

    fn gap(&mut self, _direction: Direction, len: u64) -> Resync {
        panic!("bad gap of {len}");
    }

    fn end(&mut self, _context: &mut StreamContext<'_>) {
        panic!("bad end");
    }
}

fn packet(protocol: u8, client: u16, rest: &[u8], data: &[u8]) -> Vec<u8> {
    let len = (24 + rest.len() + data.len()) as u16;
    let mut packet = vec![0x45, 0];
    packet.extend(len.to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    packet.extend(client.to_be_bytes());
    packet.extend(PORT.to_be_bytes());
    packet.extend(rest);
    packet.extend(data);
    packet
}

fn datagram(client: u16, data: &[u8]) -> Vec<u8> {
    let [a, b] = (8 + data.len() as u16).to_be_bytes();
    packet(17, client, &[a, b, 0, 0], data)
}

const ACK: u8 = 0x10;
const FIN: u8 = 0x01;
const RST: u8 = 0x04;

fn segment(client: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut rest = seq.to_be_bytes().to_vec();
    rest.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    packet(6, client, &rest, data)
}

fn packets(datas: &[Vec<u8>]) -> Vec<Packet<'_>> {
    let numbered = (1..).zip(datas);
    numbered
        .map(|(number, data)| Packet {
            number,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

fn with_bad() -> Registry {
    let mut registry = registry();
    registry.register(Bad);
    registry.register_stream(Bad);
    registry.bind(Selector::Protocol(udp::UDP, PORT.into()), BAD);
    registry.bind(Selector::Protocol(tcp::TCP, PORT.into()), BAD);
    registry
}

type Log = Vec<String>;

/// Logs panics.
fn told(registry: Registry) -> Builder<Log> {
    Mola::new(registry).on(PANICKED, |log: &mut Ctx<Log>, panic| {
        let by = panic.protocol.map_or("callback", |p| p.name());
        log.push(format!("{} {by}: {}", panic.packet, panic.message));
    })
}

fn logged(builder: Builder<Log>, datas: &[Vec<u8>]) -> Log {
    let mut mola = builder.build(Log::new()).unwrap();
    for packet in packets(datas) {
        mola.process(&packet);
    }
    assert_eq!(mola.connection_stats().buffered_bytes, 0);
    mola.finish()
}

#[test]
fn panics_go_on_unless_wanted() {
    let mut mola = Mola::new(with_bad())
        .on(PACKET, |_, _| panic!("on purpose"))
        .build(())
        .unwrap();
    let datas = [datagram(1, b"x")];
    let run = AssertUnwindSafe(|| mola.process(&packets(&datas)[0]));
    assert!(catch_unwind(run).is_err());
}

#[test]
fn other_callbacks_still_run() {
    let builder = told(registry())
        .on(udp::LAYER, |log: &mut Ctx<Log>, layer| {
            log.push(format!("{} before", layer.packet));
            assert!(layer.packet != 2, "no {}", layer.packet);
            log.push(format!("{} after", layer.packet));
        })
        .on(udp::LAYER, |log, layer| {
            log.push(format!("{} other", layer.packet));
        });
    let datas = [datagram(1, b"x"), datagram(1, b"x"), datagram(1, b"x")];
    let expected = [
        "1 before",
        "1 after",
        "1 other",
        "2 before",
        "2 other",
        "2 callback: no 2",
        "3 before",
        "3 after",
        "3 other",
    ];
    assert_eq!(logged(builder, &datas), expected);
}

#[test]
fn a_panic_when_told_of_one_is_left_alone() {
    let builder = told(registry())
        .on(PACKET, |_, _| std::panic::panic_any(5))
        .on(PANICKED, |_, _| panic!("again"))
        .on(PANICKED, |log: &mut Ctx<Log>, _| {
            log.push("last".to_owned())
        });
    let datas = [datagram(1, b"x"), datagram(1, b"x")];
    let expected = ["1 callback: ", "last", "2 callback: ", "last"];
    assert_eq!(logged(builder, &datas), expected);
}

#[test]
fn one_packet_reports_so_many() {
    let mut builder = told(registry());
    for _ in 0..40 {
        builder = builder.on(PACKET, |_, _| panic!("on purpose"));
    }
    let datas = [datagram(1, b"x"), datagram(1, b"x")];
    assert_eq!(logged(builder, &datas).len(), 2 * 16);
}

#[test]
fn a_dissector_that_panics_loses_one_packet() {
    let datas = [
        datagram(1, b"fine"),
        datagram(1, b"frame"),
        datagram(1, b"fields"),
        datagram(1, b"fine"),
    ];
    let builder = told(with_bad())
        .on(OnLayer::new(BAD), |log: &mut Ctx<Log>, layer| {
            log.push(format!("{} {:?}", layer.packet, layer.error));
        })
        .on(MESSAGE, |log, message| {
            let text = message.value(TEXT).unwrap();
            log.push(format!("{} {text}", message.packet));
        });
    let expected = [
        "1 None",
        "1 fine",
        "2 Some(Panicked)",
        "2 bad: bad frame",
        "3 None",
        // Reading the fields was up to the callback.
        "3 callback: bad fields",
        "4 None",
        "4 fine",
    ];
    assert_eq!(logged(builder, &datas), expected);
}

#[test]
fn a_probe_that_panics_means_no() {
    // To a port that says nothing.
    let mut data = datagram(1, b"probe");
    data[22..24].copy_from_slice(&[0x1b, 0x5b]);
    let builder = told(with_bad()).on(UNDISSECTED, |log: &mut Ctx<Log>, rest| {
        log.push(format!("{:?}", rest.reason));
    });
    assert_eq!(
        logged(builder, &[data]),
        ["NoDissector", "1 bad: bad probe"]
    );
}

#[test]
fn a_stream_dissector_that_panics_is_left_out_of_that_connection() {
    let datas = [
        // Part of a message is held, and then panics.
        segment(1, 10, ACK, b"da"),
        segment(2, 10, ACK, b"one\ntw"),
        segment(1, 12, ACK, b"ta\nmore\n"),
        segment(1, 20, ACK, b"more\n"),
        segment(2, 16, ACK, b"o\n"),
        // A hole that does not fill before the connection ends.
        segment(2, 28, ACK, b"late"),
        segment(2, 32, RST, b""),
        segment(3, 10, ACK | FIN, b"three\n"),
    ];
    let builder = told(with_bad())
        .on(MESSAGE, |log: &mut Ctx<Log>, message| {
            let text = message.value(TEXT).unwrap();
            let client = message.connection().unwrap().initiator();
            log.push(format!("{} {client} {text}", message.packet));
        })
        .on(CONNECTION_END, |log, end| {
            log.push(format!("{} {:?}", end.packet, end.reason));
        });
    let expected = [
        "2 10.0.0.1:2 one",
        "3 bad: bad data",
        "5 10.0.0.1:2 two",
        "7 Reset",
        "7 bad: bad gap of 10",
        "8 10.0.0.1:3 three",
        "8 bad: bad end",
        "8 Unfinished",
        "8 Unfinished",
    ];
    assert_eq!(logged(builder, &datas), expected);
}

#[test]
fn nothing_is_held_for_ever() {
    // Every callback about streams panics, with early data, flushed at the end of
    // its connection, or given up for lack of room.
    let mut mola = Mola::new(with_bad())
        .connection_limits(ConnectionLimits {
            connections: 5,
            stream_memory: 4000,
            ..ConnectionLimits::default()
        })
        .on(PANICKED, |panics: &mut Ctx<[u64; 2]>, _| panics[0] += 1)
        .on(tcp::STREAM_DATA, |_, _| panic!("data"))
        .on(tcp::STREAM_GAP, |_, _| panic!("gap"))
        .on(tcp::STREAM_OUT_OF_ORDER, |_, _| panic!("early"))
        .on(CONNECTION_END, |panics, _| {
            panics[1] += 1;
            panic!("end");
        })
        .on(MESSAGE, |_, _| panic!("message"))
        .build([0; 2])
        .unwrap();
    let mut datas = Vec::new();
    for client in 1..=50 {
        datas.push(segment(client, 10, ACK, b"one\n"));
        for n in (1..10).rev() {
            datas.push(segment(client, 10 + n * 200, ACK, &[b'x'; 150]));
        }
        if client % 2 == 0 {
            datas.push(segment(client, 5000, RST, b""));
        }
    }
    for packet in packets(&datas) {
        mola.process(&packet);
        assert!(mola.connection_stats().buffered_bytes <= 8000);
    }
    let stats = mola.connection_stats();
    assert_eq!((stats.started, stats.reset), (50, 25));
    // The last was reset; some others are open.
    let left = stats.open as u64;
    let [panics, ends] = *mola.state();
    assert!(panics > 500, "{panics}");
    assert_eq!(ends, 50 - left);
    // Once no connection is left, neither is anything else.
    for client in 1..=50 {
        mola.process(&packets(&[segment(client, 5000, RST, b"")])[0]);
    }
    let stats = mola.connection_stats();
    assert_eq!((stats.open, stats.buffered_bytes), (0, 0));
}

#[test]
fn workers_and_the_distributor_go_on() {
    let mut datas = Vec::new();
    for client in 1001..1200 {
        datas.push(datagram(client, b"frame"));
        datas.push(datagram(client, b"fine"));
    }
    let builder = || {
        told(with_bad()).on(MESSAGE, |log: &mut Ctx<Log>, message| {
            assert!(message.packet % 10 != 0, "tenth");
            log.push(format!("{} fine", message.packet));
        })
    };
    let one = {
        let mut log = logged(builder(), &datas);
        log.sort();
        log
    };
    assert_eq!(one.len(), 199 * 2);
    // Walks every packet, since a custom key may want any layer.
    let custom = FlowKey::custom(|layer, key| {
        key.add(layer.value(udp::SRC_PORT));
        assert!(layer.protocol != udp::UDP, "no more");
        Walk::Continue
    });
    for keys in [flow_keys().into_iter().collect(), vec![custom]] {
        for workers in [1, 3] {
            let parallel = builder().parallel(workers, keys.clone()).unwrap();
            let run = parallel.run(packets(&datas), |_| Log::new());
            let mut all = run.unwrap().concat();
            all.sort();
            assert_eq!(all, one, "{workers} workers");
        }
    }
    // What the distributor caught was not left for others on this thread.
    let quiet = told(registry()).on(PACKET, |_, _| {});
    assert_eq!(logged(quiet, &datas[..1]), Log::new());
}

#[test]
fn state_can_be_borrowed() {
    let name = String::from("borrowed");
    let mut mola = Mola::new(registry())
        .on(PACKET, |names: &mut Ctx<Vec<&str>>, _| {
            let first = names.first().copied();
            names.extend(first);
        })
        .on(PANICKED, |_, _| {})
        .build(vec![name.as_str()])
        .unwrap();
    mola.process(&packets(&[datagram(1, b"x")])[0]);
    assert_eq!(mola.finish(), ["borrowed"; 2]);
}
