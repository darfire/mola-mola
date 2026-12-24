//! Finds layers with toy protocols, through the public API only.

use mola_core::*;

const OUTER: ProtocolId = ProtocolId::new("outer");

fields! {
    const OUTER_FIELDS;
    const SOURCE = FieldId::new(OUTER, "source", decode::unsigned).at(0..1);
    const DESTINATION = FieldId::new(OUTER, "destination", decode::unsigned).at(1..2);
    const SELECTOR = FieldId::new(OUTER, "selector", decode::unsigned).at(2..3).detail();
}

const INNER: ProtocolId = ProtocolId::new("inner");

fields! {
    const INNER_FIELDS;
    const TEXT = FieldId::new(INNER, "text", decode::text);
    const OVERRUN = FieldId::new(INNER, "overrun", decode::text);
    const LAST = FieldId::new(INNER, "last", decode::unsigned);
}

/// Layout: source port, destination port, selector, payload.
struct Outer;

impl PacketDissector for Outer {
    fn protocol(&self) -> ProtocolId {
        OUTER
    }

    fn fields(&self) -> &'static [FieldId] {
        OUTER_FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[SOURCE, DESTINATION]
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 2 {
            return Err(DissectError::Truncated);
        }
        let &selector = data.get(2).ok_or(DissectError::Truncated)?;
        context.select(Selector::Protocol(OUTER, 99));
        context.select(Selector::Protocol(OUTER, selector.into()));
        Ok(Next::Payload(3..data.len()))
    }
}

/// Recognized by a leading `i`. Claims one more byte than it has after `!`, and
/// carries something after `>`.
struct Inner;

impl PacketDissector for Inner {
    fn protocol(&self) -> ProtocolId {
        INNER
    }

    fn fields(&self) -> &'static [FieldId] {
        INNER_FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[LAST]
    }

    fn probes(&self) -> Probes {
        Probes::Anywhere
    }

    fn probe(&self, data: &[u8], context: ProbeContext<'_>) -> Probe {
        if context.parent == Some(OUTER) && data[0] == b'i' {
            Probe::Likely
        } else {
            Probe::No
        }
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        context.key(LAST, data.len() - 1..data.len());
        if data[0] == b'>' {
            return Ok(Next::Payload(1..data.len()));
        }
        if data[0] == b'!' {
            return Ok(Next::Payload(0..data.len() + 1));
        }
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list.add(TEXT, 0..data.len());
        list.add(OVERRUN, 1..usize::MAX);
        list.add(LAST, data.len() - 1..data.len());
    }
}

/// What was found in a packet.
#[derive(Debug, Clone, PartialEq)]
enum Found {
    Layer(Layer<'static>),
    Rest(Undissected),
}

fn registry() -> Registry {
    let mut registry = Registry::new();
    registry
        .register(Outer)
        .register(Inner)
        .bind(Selector::LinkType(LinkType::ETHERNET), OUTER)
        .bind(Selector::Protocol(OUTER, 1), INNER)
        .bind(Selector::Protocol(OUTER, 2), OUTER);
    registry
}

fn mola() -> Tap<Vec<Found>> {
    let keep = |found: &mut Vec<Found>, layer: &mut Notice<'_, Layer<'_>>| {
        assert_eq!(layer.packet, 7);
        found.push(Found::Layer(layer.what.clone().into_owned()));
    };
    Tap::new(Vec::new()).inspect(|i| {
        i.layers(keep)
            .leftovers(|found, rest| found.push(Found::Rest(rest.what)))
    })
}

fn run_with<C: Clone + Send + 'static>(builder: Builder, tap: Tap<C>, data: &[u8]) -> C {
    let (builder, tap) = builder.tap(tap);
    let mut mola = builder.build().unwrap();
    mola.process(&Packet {
        number: 7,
        timestamp: None,
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
    mola.finish().take(tap)
}

fn run(data: &[u8]) -> Vec<Found> {
    run_with(Mola::new(registry()), mola(), data)
}

fn layer(found: &Found) -> &Layer<'static> {
    match found {
        Found::Layer(layer) => layer,
        other => panic!("expected a layer, got {other:?}"),
    }
}

fn protocols(found: &[Found]) -> Vec<ProtocolId> {
    found.iter().map(|f| layer(f).protocol).collect()
}

#[test]
fn follows_selectors_and_reports_positions() {
    let events = run(b"\x05\x06\x01hello");
    assert_eq!(protocols(&events), [OUTER, INNER]);
    let (outer, inner) = (layer(&events[0]), layer(&events[1]));
    assert_eq!((outer.offset, outer.len), (0, 8));
    assert_eq!((inner.offset, inner.len), (3, 5));
    let port = outer.field(SOURCE).unwrap();
    assert_eq!((port.value(), port.range()), (5u8.into(), 0..1));
    assert_eq!(outer.value(SELECTOR), Some(1u8.into()));
    let text = inner.field(TEXT).unwrap();
    assert_eq!((text.value(), text.range()), ("hello".into(), 3..8));
}

#[test]
fn probes_when_no_selector_is_bound() {
    let events = run(b"\x05\x06\x07ink");
    assert_eq!(protocols(&events), [OUTER, INNER]);
}

#[test]
fn reports_bytes_nobody_claims() {
    let events = run(b"\x05\x06\x07xyz");
    assert_eq!(
        events[1],
        Found::Rest(Undissected {
            reason: UndissectedReason::NoDissector,
            offset: 3,
            len: 3
        })
    );
}

#[test]
fn payloads_can_be_left_alone() {
    let data = b"\x05\x06\x01hello";
    let found = run_with(Mola::new(registry()).stop_after([OUTER]), mola(), data);
    assert_eq!(protocols(&found), [OUTER], "and nothing left over");

    fn layers(count: &mut usize, packet: &mut PacketEvent<'_>) {
        *count += packet.packet_layers().count();
    }
    let count = |builder: Builder, tap: Tap<usize>| run_with(builder, tap, data);
    let all = || Tap::new(0).inspect(|i| i.packets(layers));
    assert_eq!(count(Mola::new(registry()), all()), 2);
    assert_eq!(count(Mola::new(registry()).stop_after([OUTER]), all()), 1);
    // A filter sees no further either.
    let graph = Graph::build(|g| {
        g.start(OUTER).then(INNER).with(LAST, b'o');
    });
    let inside = || {
        Tap::new(0).graph(|g| {
            g.include(graph.clone());
            g.on(PACKET, layers);
        })
    };
    assert_eq!(count(Mola::new(registry()), inside()), 2);
    let stopped = Mola::new(registry()).stop_after([OUTER]);
    assert_eq!(count(stopped, inside()), 0);

    let elsewhere = ProtocolId::new("elsewhere");
    let (builder, _) = Mola::new(registry()).stop_after([elsewhere]).tap(mola());
    let refused = builder.build().err();
    assert_eq!(refused, Some(BuildError::UnknownProtocol(elsewhere)));
}

#[test]
fn fields_that_fit_survive_an_error() {
    let events = run(b"\x05\x06");
    let outer = layer(&events[0]);
    assert_eq!(outer.error, Some(DissectError::Truncated));
    let ids: Vec<_> = outer.fields().iter().map(Field::id).collect();
    assert_eq!(ids, [SOURCE, DESTINATION]);
}

#[test]
fn ranges_out_of_bounds_do_not_panic() {
    let events = run(b"\x05\x06\x01!");
    let inner = layer(&events[1]);
    assert_eq!(inner.error, Some(DissectError::Truncated));
    assert_eq!(inner.field(OVERRUN), None);
    assert_eq!(inner.value(TEXT), Some("!".into()));
}

#[test]
fn nesting_is_bounded() {
    let events = run(&[2; 3 * (MAX_LAYERS + 5)]);
    assert_eq!(events.len(), MAX_LAYERS + 1);
    assert!(matches!(
        events[MAX_LAYERS],
        Found::Rest(Undissected {
            reason: UndissectedReason::LayerLimit,
            ..
        })
    ));
}

#[test]
fn filters_can_use_keys_without_a_fixed_position() {
    let count = |data: &[u8]| {
        let graph = Graph::build(|g| {
            g.start(OUTER).then(INNER).with(LAST, b'x');
        });
        run_with(
            Mola::new(registry()),
            mola().graph(|g| g.include(graph)),
            data,
        )
        .len()
    };
    assert_eq!(count(b"\x05\x06\x01>abx"), 3);
    assert_eq!(count(b"\x05\x06\x01>aby"), 0);
}

#[test]
fn fields_of_another_protocol_are_not_read() {
    let mut registry = Registry::new();
    registry
        .register(Outer)
        .bind(Selector::LinkType(LinkType::ETHERNET), OUTER);
    assert_eq!(registry.fields(OUTER), Some(OUTER_FIELDS));
    assert_eq!(registry.fields(INNER), None);

    let elsewhere = field!(FieldId::new(INNER, "first", decode::unsigned).at(0..1));
    let found = run(b"\x05\x06\x07");
    assert_eq!(layer(&found[0]).value(SOURCE), Some(5u8.into()));
    assert_eq!(layer(&found[0]).value(elsewhere), None);
}

#[test]
fn filters_test_only_what_is_known_while_walking() {
    let refused = |build: &dyn Fn(NodeMut<'_>)| {
        let graph = Graph::build(|g| build(g.start(OUTER)));
        let (builder, _) = Mola::new(registry()).tap(mola().graph(|g| g.include(graph)));
        builder.build().err()
    };
    // Fixed fields can be tested, keys or not.
    assert_eq!(
        refused(&|outer| {
            outer.with(SELECTOR, 1u8);
        }),
        None
    );
    assert_eq!(
        refused(&|outer| {
            outer.then(INNER).with(LAST, 1u8);
        }),
        None
    );
    // Others are only found when a callback asks.
    let text = refused(&|outer| {
        outer.then(INNER).with(TEXT, "a");
    });
    assert_eq!(text, Some(BuildError::Untestable(TEXT)));
    let wrong = refused(&|outer| {
        outer.with(LAST, 1u8);
    });
    assert_eq!(wrong, Some(BuildError::NotOfNode(LAST)));
    let again = refused(&|outer| {
        let id = outer.id();
        outer.then(INNER).link(id);
    });
    assert_eq!(again, Some(BuildError::Cycle(OUTER)));
    let elsewhere = ProtocolId::new("elsewhere");
    let unknown = refused(&|outer| {
        outer.then(elsewhere);
    });
    assert_eq!(unknown, Some(BuildError::UnknownProtocol(elsewhere)));
}

/// Registers a protocol that has nothing but these tables.
fn register(fields: &'static [FieldId], keys: &'static [FieldId]) {
    struct Tables(&'static [FieldId], &'static [FieldId]);
    impl PacketDissector for Tables {
        fn protocol(&self) -> ProtocolId {
            OUTER
        }
        fn fields(&self) -> &'static [FieldId] {
            self.0
        }
        fn keys(&self) -> &'static [FieldId] {
            self.1
        }
        fn parse_frame(
            &self,
            _data: &[u8],
            _context: &mut LayerContext<'_, '_>,
        ) -> Result<Next, DissectError> {
            Ok(Next::Done)
        }
    }
    Registry::new().register(Tables(fields, keys));
}

#[test]
#[should_panic(expected = "is a key but not a field")]
fn keys_must_be_fields() {
    register(&[SOURCE], &[DESTINATION]);
}

#[test]
#[should_panic(expected = "fixed position first")]
fn fixed_fields_must_come_first() {
    const DYNAMIC: FieldId = field!(FieldId::new(OUTER, "dynamic", decode::unsigned));
    register(&[DYNAMIC, SOURCE], &[]);
}
