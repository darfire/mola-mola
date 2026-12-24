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
const HELLO: mola_core::Event<Chat> = mola_core::Event::new(CHAT, "hello");
const BYE: mola_core::Event<Chat> = mola_core::Event::new(CHAT, "bye");

thread_local! {
    /// How often the dissector did work that only serves `BYE`. Other tests run at the
    /// same time, in threads of their own.
    static BYE_WORK: Cell<usize> = const { Cell::new(0) };
}

struct Chat;

impl Protocol for Chat {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Chat {
    fn protocol(&self) -> ProtocolId {
        CHAT
    }

    fn fields(&self) -> &'static [FieldId] {
        &[NAME]
    }

    fn events(&self) -> &'static [EventId] {
        mola_core::events![HELLO, BYE]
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

impl Protocol for ChatStream {
    type Kind = Chat;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for ChatStream {
    fn protocol(&self) -> ProtocolId {
        CHAT
    }

    fn fields(&self) -> &'static [FieldId] {
        &[]
    }

    fn events(&self) -> &'static [EventId] {
        mola_core::events![HELLO, BYE]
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
        .graph(|g| {
            fn hello(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
                let name = event.value(NAME).unwrap();
                let bytes = std::str::from_utf8(event.bytes).unwrap();
                log.push(format!(
                    "{} {} {name} {bytes} {:?}",
                    event.packet, event.id, event.range
                ));
            }
            let ip = g.start(ethernet::Ethernet).then(ipv4::Ipv4);
            ip.branch().then(udp::Udp).then(Chat).on(HELLO, hello);
            ip.branch().then(tcp::Tcp).then(ChatStream).on(HELLO, hello);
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
            g.start(ethernet::Ethernet)
                .on(ethernet::LAYER, |log: &mut Log, layer| {
                    log.push(format!("ethernet {}", layer.packet));
                })
                .then(ipv4::Ipv4)
                .then(tcp::Tcp)
                .test(tcp::port(PORT))
                .then(ChatStream)
                .on(BYE, |log, event| log.push(format!("bye {}", event.packet)))
                .on(HELLO, |log, event| {
                    log.push(format!("hello {}", event.packet))
                });
        })
        .build()
        .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.finish(), ["ethernet 2", "hello 2", "bye 2"]);
}

#[test]
fn unknown_events_are_refused() {
    // Only a node of a bare protocol id takes an event of another protocol.
    let error = one(
        Mola::new(registry()),
        Tap::new(()).graph(|g| {
            g.start(ipv4::IPV4)
                .then(tcp::TCP)
                .on(HELLO, |_: &mut (), _| {});
        }),
    )
    .err();
    assert_eq!(error, Some(BuildError::UnknownEvent(HELLO.id())));
    assert_eq!(
        error.unwrap().to_string(),
        "no registered protocol has event `chat.hello`"
    );
}
