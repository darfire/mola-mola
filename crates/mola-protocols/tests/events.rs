//! Events that protocols declare, and being done with a connection.

use std::cell::Cell;

use mola_core::*;

mod common;
use common::{Pair, one, pair};
use mola_protocols::{ethernet, ipv4, registry, tcp, udp};

/// A made-up protocol: each byte is a message, `H` for hello or `B` for bye,
/// after one byte that says who is talking. In a datagram, or at the start of each side
/// of a TCP stream.
const CHAT: ProtocolId = ProtocolId::new("chat");
const NAME: FieldId = field!(FieldId::new(CHAT, "name", decode::unsigned).at(0..1));
const HELLO: EventId = EventId::new(CHAT, "hello");
const BYE: EventId = EventId::new(CHAT, "bye");

thread_local! {
    /// How often the dissector did work that only serves `BYE`. Other tests run at the
    /// same time, in threads of their own.
    static BYE_WORK: Cell<usize> = const { Cell::new(0) };
}

struct Chat;

impl PacketDissector for Chat {
    fn protocol(&self) -> ProtocolId {
        CHAT
    }

    fn fields(&self) -> &'static [FieldId] {
        &[NAME]
    }

    fn events(&self) -> &'static [EventId] {
        &[HELLO, BYE]
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[])
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        for (at, byte) in data.iter().enumerate().skip(1) {
            match byte {
                b'H' => context.event(HELLO, at..at + 1),
                b'B' if context.wants(BYE) => {
                    BYE_WORK.set(BYE_WORK.get() + 1);
                    context.event(BYE, at..at + 1);
                }
                _ => {}
            }
        }
        // Does not fit, so it is ignored.
        context.event(HELLO, 0..data.len() + 1);
        Ok(Next::Done)
    }
}

/// The same over a TCP stream.
struct ChatStream;

impl StreamProtocol for ChatStream {
    fn protocol(&self) -> ProtocolId {
        CHAT
    }

    fn fields(&self) -> &'static [FieldId] {
        &[]
    }

    fn events(&self) -> &'static [EventId] {
        &[HELLO, BYE]
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(ChatSides::default())
    }
}

/// Whether each side said who it is.
#[derive(Default)]
struct ChatSides([bool; 2]);

impl StreamDissector for ChatSides {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let named = &mut self.0[context.direction() as usize];
        for (at, byte) in data.iter().enumerate() {
            match byte {
                _ if !*named => *named = true,
                b'H' => context.event(HELLO, at..at + 1),
                b'B' if context.wants(BYE) => context.event(BYE, at..at + 1),
                _ => {}
            }
        }
        Ok(data.len())
    }

    fn gap(&mut self, _direction: Direction, _len: u64) -> Resync {
        Resync::Continue
    }
}

const PORT: u16 = 7000;

fn chat<S: Clone + Send + Sync + Default + 'static>() -> Pair<S> {
    let mut registry = registry();
    registry
        .register(Chat)
        .register_stream(ChatStream)
        .bind(tcp::service(PORT), CHAT)
        .bind(udp::service(PORT), CHAT);
    pair(registry, Default::default())
}

/// An Ethernet frame with `payload` in IPv4, to port 7000.
fn frame(protocol: u8, client: u16, transport: &[u8], payload: &[u8]) -> Vec<u8> {
    let len = 20 + 4 + transport.len() + payload.len();
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
    frame.extend((len as u16).to_be_bytes());
    frame.extend([0, 1, 0, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend(client.to_be_bytes());
    frame.extend(PORT.to_be_bytes());
    frame.extend(transport);
    frame.extend(payload);
    frame
}

fn tcp(client: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut rest = seq.to_be_bytes().to_vec();
    rest.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    frame(6, client, &rest, payload)
}

fn udp(client: u16, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len() as u16).to_be_bytes();
    frame(17, client, &[len[0], len[1], 0, 0], payload)
}

fn run(mola: &mut Mola, datas: &[Vec<u8>]) {
    for (i, data) in datas.iter().enumerate() {
        mola.process(&Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        });
    }
}

type Log = Vec<String>;

#[test]
fn protocols_report_their_own_events() {
    let mut mola = chat()
        .on(HELLO, |log: &mut Log, event| {
            let name = event.value(NAME).unwrap();
            let bytes = std::str::from_utf8(event.bytes).unwrap();
            log.push(format!(
                "{} {} {name} {bytes} {:?}",
                event.packet, event.id, event.range
            ));
        })
        .build()
        .unwrap();
    let before = BYE_WORK.get();
    run(&mut mola, &[udp(1, &[9, b'H', b'B', b'H']), udp(1, &[8])]);
    assert_eq!(BYE_WORK.get(), before, "nobody wants it");
    // 14 bytes of Ethernet, 20 of IPv4 and 8 of UDP come first.
    assert_eq!(
        mola.finish(),
        ["1 chat.hello 9 H 43..44", "1 chat.hello 9 H 45..46"]
    );
}

#[test]
fn protocol_events_respect_the_filter() {
    let datas = [udp(1, &[1, b'H']), tcp(1, 0, 0x10, &[2, b'H', b'B'])];
    let mut mola = chat()
        .graph(|g| {
            g.include(Graph::build(|g| {
                g.start(ethernet::ETHERNET)
                    .then(ipv4::IPV4)
                    .then(tcp::TCP)
                    .test(tcp::port(PORT));
            }))
        })
        .on(BYE, |log: &mut Log, event| {
            log.push(format!("bye {}", event.packet));
        })
        .on(ethernet::LAYER, |log, layer| {
            log.push(format!("ethernet {}", layer.packet));
        })
        .on(HELLO, |log, event| {
            log.push(format!("hello {}", event.packet));
        })
        .build()
        .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.finish(), ["ethernet 2", "hello 2", "bye 2"]);
}

#[test]
fn unknown_events_are_refused() {
    let error = one(
        Mola::new(registry()),
        Tap::new(()).on(HELLO, |_: &mut (), _| {}),
    )
    .err();
    assert_eq!(error, Some(BuildError::UnknownEvent(HELLO)));
    assert_eq!(
        error.unwrap().to_string(),
        "no registered protocol has event `chat.hello`"
    );
}

/// Two TCP conversations, each with data in order, then early data, then the
/// closing of both sides.
fn conversations() -> Vec<Vec<u8>> {
    let mut datas = Vec::new();
    for (seq, flags, payload) in [
        (0, 0x02, &b""[..]),
        (1, 0x10, &[1, b'H']),
        (3, 0x10, &[1, b'H']),
        (9, 0x10, &[1, b'B']),
        (5, 0x04, &[]),
    ] {
        for client in [1, 2] {
            datas.push(tcp(client, seq, flags, payload));
        }
    }
    datas
}

#[test]
fn a_skipped_connection_only_ends() {
    let mut mola = chat()
        .on(CONNECTION_START, |log: &mut Log, start| {
            log.push(format!("start {}", start.connection_id().unwrap().0));
        })
        .on(tcp::STREAM_DATA, |log, data| {
            let id = data.connection_id().unwrap();
            assert_eq!(id, data.connection);
            log.push(format!("data {} at {}", id.0, data.offset));
            if id.0 == 0 {
                if let Some(connection) = data.connection() {
                    connection.skip();
                }
            }
        })
        .on(tcp::STREAM_DATA, |log, _| log.push("same event".into()))
        .on(tcp::STREAM_GAP, |log, gap| {
            log.push(format!("gap {}", gap.connection.0));
        })
        .on(HELLO, |log, event| {
            log.push(format!("hello {}", event.connection_id().unwrap().0));
        })
        .on(CONNECTION_END, |log, end| {
            log.push(format!("end {} {:?}", end.id.0, end.packets));
        })
        .build()
        .unwrap();
    let datas = conversations();
    run(&mut mola, &datas[..8]);
    let stats = mola.connection_stats();
    assert_eq!((stats.started, stats.skipped), (2, 1));
    assert_eq!(stats.buffered_bytes, 2, "only the second holds early data");
    mola.state_mut().push("--".into());
    run(&mut mola, &datas[8..]);
    assert_eq!(
        mola.finish(),
        [
            "start 0",
            "start 1",
            "data 0 at 0",
            "same event",
            "data 1 at 0",
            "same event",
            "hello 1",
            "data 1 at 2",
            "same event",
            "hello 1",
            "--",
            "end 0 [5, 0]",
            "gap 1",
            "data 1 at 8",
            "same event",
            "end 1 [5, 0]",
        ]
    );
}

#[test]
fn any_event_can_skip_its_connection() {
    // Each skips the first connection, at its second packet.
    let second = |id: u64| id == 3;
    let base = || chat().on(CONNECTION_END, |_: &mut Log, _| {});
    let hello = |log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>| {
        log.push(format!("hello {}", event.packet));
    };
    let check = |builder: Pair<Log>, want: &[&str]| {
        let mut mola = builder.build().unwrap();
        run(&mut mola, &conversations()[..6]);
        assert_eq!(mola.connection_stats().skipped, 1);
        assert_eq!(mola.finish(), want);
    };
    // From the protocol inside: the packet's other events stop too.
    let inside = base().on(HELLO, hello).on(HELLO, move |_, event| {
        if second(event.packet) {
            if let Some(connection) = event.connection() {
                connection.skip();
            }
        }
    });
    check(inside, &["hello 3", "hello 4", "hello 6"]);
    // From the packet, once everything else was reported.
    let packet = base().on(HELLO, hello).on(PACKET, move |log, event| {
        let number = event.packet.number;
        if second(number) {
            assert_eq!(event.connection_id(), Some(ConnectionId(0)));
            if let Some(connection) = event.connection() {
                connection.skip();
            }
        }
        log.push(format!("packet {number} {}", event.packet_layers().count()));
    });
    check(
        packet,
        &[
            "packet 1 3",
            "packet 2 3",
            "hello 3",
            "packet 3 3",
            "hello 4",
            "packet 4 3",
            "packet 5 3",
            "hello 6",
            "packet 6 3",
        ],
    );
}

#[test]
fn skipping_does_nothing_without_tracking() {
    // Chat in UDP alone needs no connections, unlike chat in TCP's streams.
    let datagrams: Vec<_> = (0..2)
        .flat_map(|_| [1, 2].map(|client| udp(client, &[1, b'H'])))
        .collect();
    let mut registry = registry();
    registry.register(Chat).bind(udp::service(PORT), CHAT);
    let mut mola = one(
        Mola::new(registry),
        Tap::new(0).on(HELLO, |count: &mut usize, event| {
            assert_eq!(event.connection_id(), None);
            if let Some(connection) = event.connection() {
                connection.skip();
            }
            *count += 1;
        }),
    )
    .unwrap();
    run(&mut mola, &datagrams);
    assert_eq!(mola.connection_stats(), ConnectionStats::default());
    assert_eq!(mola.finish(), 4);
}

#[test]
fn a_skip_waits_for_the_other_callbacks_of_the_event() {
    let mut mola = chat()
        .on(tcp::STREAM_DATA, |log: &mut Log, data| {
            log.push(format!("skip at {}", data.offset));
            if let Some(connection) = data.connection() {
                connection.skip();
            }
        })
        .on(tcp::STREAM_DATA, |log, data| {
            log.push(format!("then at {}", data.offset));
        })
        .on(HELLO, |log, _| log.push("hello".to_owned()))
        .build()
        .unwrap();
    let one: Vec<_> = conversations().into_iter().step_by(2).collect();
    run(&mut mola, &one);
    assert_eq!(mola.connection_stats().skipped, 1);
    // Nor does what the data carries reach anyone.
    assert_eq!(mola.finish(), ["skip at 0", "then at 0"]);
}

#[test]
fn a_new_connection_on_the_same_ports_is_not_skipped() {
    let mut mola = chat()
        .on(tcp::STREAM_DATA, |log: &mut Log, data| {
            log.push(format!("data {}", data.connection.0));
            if let Some(connection) = data.connection() {
                connection.skip();
            }
        })
        .build()
        .unwrap();
    let one: Vec<_> = conversations().into_iter().step_by(2).collect();
    run(&mut mola, &one);
    run(&mut mola, &one);
    assert_eq!(mola.finish(), ["data 0", "data 1"]);
}
