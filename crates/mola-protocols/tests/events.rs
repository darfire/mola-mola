//! Events that protocols declare, and being done with a connection.

use std::cell::Cell;

use mola_core::*;
use mola_protocols::{ethernet, ipv4, registry, tcp, udp};

/// A made-up protocol: each byte is a message, `H` for hello or `B` for bye,
/// after one byte that says who is talking.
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

const PORT: u16 = 7000;

fn chat<S>() -> Builder<S> {
    let mut registry = registry();
    registry
        .register(Chat)
        .bind(tcp::service(PORT), CHAT)
        .bind(udp::service(PORT), CHAT);
    Mola::new(registry)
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

fn run<S>(mola: &mut Mola<S>, datas: &[Vec<u8>]) {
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
        .on(HELLO, |log: &mut Ctx<Log>, event| {
            let name = event.value(NAME).unwrap();
            let bytes = std::str::from_utf8(event.bytes).unwrap();
            log.push(format!(
                "{} {} {name} {bytes} {:?}",
                event.packet, event.id, event.range
            ));
        })
        .build(Log::new())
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
        .filter([Stack::new()
            .layer(ethernet::ETHERNET)
            .layer(ipv4::IPV4)
            .layer(tcp::TCP)
            .test(tcp::port(PORT))])
        .on(BYE, |log: &mut Ctx<Log>, event| {
            log.push(format!("bye {}", event.packet));
        })
        .on(ethernet::LAYER, |log, layer| {
            log.push(format!("ethernet {}", layer.packet));
        })
        .on(HELLO, |log, event| {
            log.push(format!("hello {}", event.packet));
        })
        .build(Log::new())
        .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.finish(), ["ethernet 2", "hello 2", "bye 2"]);
}

#[test]
fn unknown_events_are_refused() {
    let error = Mola::new(registry())
        .on(HELLO, |_: &mut Ctx<()>, _| {})
        .build(())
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
        .on(CONNECTION_START, |log: &mut Ctx<Log>, start| {
            log.push(format!("start {}", start.connection_id().unwrap().0));
        })
        .on(tcp::STREAM_DATA, |log: &mut Ctx<Log>, data| {
            let id = data.connection_id().unwrap();
            assert_eq!(id, data.connection);
            log.push(format!("data {} at {}", id.0, data.offset));
            if id.0 == 0 {
                if let Some(connection) = data.connection() {
                    log.skip_connection(connection);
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
        .build(Log::new())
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
    let base = || chat().on(CONNECTION_END, |_: &mut Ctx<Log>, _| {});
    let hello = |log: &mut Ctx<Log>, event: &mut Notice<'_, ProtocolEvent<'_>>| {
        log.push(format!("hello {}", event.packet));
    };
    let check = |builder: Builder<Log>, want: &[&str]| {
        let mut mola = builder.build(Log::new()).unwrap();
        run(&mut mola, &conversations()[..6]);
        assert_eq!(mola.connection_stats().skipped, 1);
        assert_eq!(mola.finish(), want);
    };
    // From the protocol inside: the packet's other events stop too.
    let inside = base().on(HELLO, hello).on(HELLO, move |ctx, event| {
        if second(event.packet) {
            if let Some(connection) = event.connection() {
                ctx.skip_connection(connection);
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
                log.skip_connection(connection);
            }
        }
        log.push(format!("packet {number} {}", event.layers().count()));
    });
    check(
        packet,
        &[
            "packet 1 3",
            "packet 2 3",
            "hello 3",
            "packet 3 4",
            "hello 4",
            "packet 4 4",
            "packet 5 4",
            "hello 6",
            "packet 6 4",
        ],
    );
}

#[test]
fn events_without_tracking_have_no_connection() {
    let mut mola = chat()
        .on(HELLO, |count: &mut Ctx<usize>, event| {
            assert!(event.connection().is_none());
            **count += 1;
        })
        .build(0)
        .unwrap();
    run(&mut mola, &conversations());
    assert_eq!(mola.connection_stats(), ConnectionStats::default());
    assert_eq!(mola.finish(), 4);
}

#[test]
fn a_skip_waits_for_the_other_callbacks_of_the_event() {
    let mut mola = chat()
        .on(tcp::STREAM_DATA, |log: &mut Ctx<Log>, data| {
            log.push(format!("skip at {}", data.offset));
            if let Some(connection) = data.connection() {
                log.skip_connection(connection);
            }
        })
        .on(tcp::STREAM_DATA, |log, data| {
            log.push(format!("then at {}", data.offset));
        })
        .on(HELLO, |log, _| log.push("hello".to_owned()))
        .build(Log::new())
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
        .on(tcp::STREAM_DATA, |log: &mut Ctx<Log>, data| {
            log.push(format!("data {}", data.connection.0));
            if let Some(connection) = data.connection() {
                log.skip_connection(connection);
            }
        })
        .build(Log::new())
        .unwrap();
    let one: Vec<_> = conversations().into_iter().step_by(2).collect();
    run(&mut mola, &one);
    run(&mut mola, &one);
    assert_eq!(mola.finish(), ["data 0", "data 1"]);
}

#[test]
fn connection_data_is_kept_per_context_and_type() {
    // Counts stream data per connection, in two ways and in two contexts.
    let report = |ctx: &mut Ctx<Log>, end: &mut Notice<'_, ConnectionEnd>| {
        let connection = end.connection().unwrap();
        let count = *ctx.connection_data::<usize>(connection);
        let marks = ctx.connection_data::<String>(connection).clone();
        ctx.push(format!("{} {count} {marks}", end.id.0));
    };
    let context = Context::new(Log::new())
        .on(tcp::STREAM_DATA, |ctx, data| {
            *ctx.connection_data::<usize>(data.connection().unwrap()) += 10;
        })
        .on(CONNECTION_END, report);
    let (builder, handle) = chat()
        .on(tcp::STREAM_DATA, |ctx: &mut Ctx<Log>, data| {
            let connection = data.connection().unwrap();
            *ctx.connection_data::<usize>(connection) += 1;
            ctx.connection_data::<String>(connection).push('x');
        })
        .on(CONNECTION_END, report)
        .context(context);
    let mut mola = builder.build(Log::new()).unwrap();
    run(&mut mola, &conversations());
    let own = mola.take(handle);
    assert_eq!(mola.finish(), ["0 3 xxx", "1 3 xxx"]);
    assert_eq!(own, ["0 30 ", "1 30 "]);
}

thread_local! {
    static DROPPED: Cell<usize> = const { Cell::new(0) };
}

/// Counts its drops, on this thread.
#[derive(Default)]
struct Counted;

impl Drop for Counted {
    fn drop(&mut self) {
        DROPPED.set(DROPPED.get() + 1);
    }
}

#[test]
fn connection_data_is_dropped_after_the_end() {
    let keep = || {
        chat()
            .on(tcp::STREAM_DATA, |ctx: &mut Ctx<()>, data| {
                ctx.connection_data::<Counted>(data.connection().unwrap());
            })
            .on(CONNECTION_END, |ctx, end| {
                // Still there for the end.
                let before = DROPPED.get();
                ctx.connection_data::<Counted>(end.connection().unwrap());
                assert_eq!(DROPPED.get(), before);
            })
            .build(())
            .unwrap()
    };
    // Both are reset, and linger a little.
    let mut mola = keep();
    run(&mut mola, &conversations());
    assert_eq!(DROPPED.get(), 2);
    mola.finish();
    assert_eq!(DROPPED.get(), 2);
    // Or the run ends first.
    let mut mola = keep();
    run(&mut mola, &conversations()[..8]);
    assert_eq!(DROPPED.get(), 2);
    mola.finish();
    assert_eq!(DROPPED.get(), 4);
}

#[test]
fn a_connection_can_be_skipped_by_its_number() {
    // Once the second starts, the first is not wanted.
    let (builder, handle) = chat().context(
        Context::new((None, Log::new()))
            .on(CONNECTION_START, |ctx, start| {
                let (first, _) = ctx.state_mut();
                match *first {
                    None => *first = start.connection_id(),
                    Some(first) => ctx.skip_connection(first),
                }
            })
            .on(tcp::STREAM_DATA, |ctx, data| {
                ctx.1.push(format!("data {}", data.connection.0));
            }),
    );
    let mut mola = builder.build(()).unwrap();
    run(&mut mola, &conversations());
    assert_eq!(mola.connection_stats().skipped, 1);
    let (_, log) = mola.take(handle);
    assert!(!log.is_empty());
    assert!(log.iter().all(|line| line == "data 1"), "{log:?}");
}
