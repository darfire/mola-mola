//! Drives the engine with toy protocols, through the public API only.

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

fn run(depth: Depth, data: &[u8]) -> Vec<EventKind<'static>> {
    let mut registry = Registry::new();
    registry
        .register(Outer)
        .register(Inner)
        .bind(Selector::LinkType(LinkType::ETHERNET), OUTER)
        .bind(Selector::Protocol(OUTER, 1), INNER)
        .bind(Selector::Protocol(OUTER, 2), OUTER);
    let packet = Packet {
        number: 7,
        timestamp: None,
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        data,
    };
    let mut events = Vec::new();
    Engine::new(registry, depth).process(&packet, |e| {
        assert_eq!(e.packet, 7);
        events.push(e.into_owned().kind);
    });
    events
}

fn layer<'a>(event: &'a EventKind<'a>) -> &'a Layer<'a> {
    match event {
        EventKind::Layer(layer) => layer,
        other => panic!("expected a layer, got {other:?}"),
    }
}

fn protocols(events: &[EventKind<'_>]) -> Vec<ProtocolId> {
    events.iter().map(|e| layer(e).protocol).collect()
}

#[test]
fn follows_selectors_and_reports_positions() {
    let events = run(Depth::default(), b"\x05\x06\x01hello");
    assert_eq!(protocols(&events), [OUTER, INNER]);
    let (outer, inner) = (layer(&events[0]), layer(&events[1]));
    assert_eq!((outer.offset, outer.len), (0, 8));
    assert_eq!((inner.offset, inner.len), (3, 5));
    let port = outer.field(SOURCE).unwrap();
    assert_eq!((port.value(), port.range()), (5u8.into(), 0..1));
    assert_eq!(outer.field(SELECTOR), None, "a detail needs Level::Full");
    let text = inner.field(TEXT).unwrap();
    assert_eq!((text.value(), text.range()), ("hello".into(), 3..8));
}

#[test]
fn probes_when_no_selector_is_bound() {
    let events = run(Depth::default(), b"\x05\x06\x07ink");
    assert_eq!(protocols(&events), [OUTER, INNER]);
}

#[test]
fn reports_bytes_nobody_claims() {
    let events = run(Depth::default(), b"\x05\x06\x07xyz");
    assert_eq!(
        events[1],
        EventKind::Undissected {
            reason: UndissectedReason::NoDissector,
            offset: 3,
            len: 3
        }
    );
}

#[test]
fn levels_control_fields_and_traversal() {
    let at = |outer| {
        let settings = Settings::new().level(OUTER, outer);
        run(Depth::new(settings), b"\x05\x06\x01hello")
    };
    assert!(at(Level::Skip).is_empty());
    let identify = at(Level::Identify);
    assert_eq!(protocols(&identify), [OUTER, INNER]);
    assert!(layer(&identify[0]).fields().is_empty());
    assert_eq!(layer(&at(Level::Full)[0]).fields().len(), 3);
}

#[test]
fn a_key_rule_can_lift_a_stop_even_when_fields_are_not_reported() {
    let settings = Settings::new().default_level(Level::Identify);
    let depth = Depth::new(settings.stop_after([OUTER])).rule(
        Filter::Field(DESTINATION, 6u16.into()),
        Settings::new().stop_after([]),
    );
    let other = run(depth.clone(), b"\x05\x07\x01hello");
    assert_eq!(protocols(&other), [OUTER]);
    let matching = run(depth, b"\x05\x06\x01hello");
    assert_eq!(protocols(&matching), [OUTER, INNER]);
}

#[test]
fn fields_that_fit_survive_an_error() {
    let depth = Depth::new(Settings::new().default_level(Level::Full));
    let events = run(depth, b"\x05\x06");
    let outer = layer(&events[0]);
    assert_eq!(outer.error, Some(DissectError::Truncated));
    let ids: Vec<_> = outer.fields().iter().map(Field::id).collect();
    assert_eq!(ids, [SOURCE, DESTINATION]);
}

#[test]
fn ranges_out_of_bounds_do_not_panic() {
    let events = run(Depth::default(), b"\x05\x06\x01!");
    let inner = layer(&events[1]);
    assert_eq!(inner.error, Some(DissectError::Truncated));
    assert_eq!(inner.field(OVERRUN), None);
    assert_eq!(inner.value(TEXT), Some("!".into()));
}

#[test]
fn nesting_is_bounded() {
    let events = run(Depth::default(), &[2; 3 * (MAX_LAYERS + 5)]);
    assert_eq!(events.len(), MAX_LAYERS + 1);
    assert!(matches!(
        events[MAX_LAYERS],
        EventKind::Undissected {
            reason: UndissectedReason::LayerLimit,
            ..
        }
    ));
}

#[test]
fn rules_on_an_outer_layer_hold_inside_a_tunnel() {
    let depth = Depth::default().rule(
        Filter::Field(DESTINATION, 6u16.into()),
        Settings::new().level(INNER, Level::Full),
    );
    let events = run(depth.clone(), b"\x05\x06\x02\x07\x08\x01hello");
    assert_eq!(protocols(&events), [OUTER, OUTER, INNER]);
    assert_eq!(layer(&events[2]).level, Level::Full);
    // Without the outer match, the rule does not apply.
    let events = run(depth, b"\x05\x09\x02\x07\x08\x01hello");
    assert_eq!(layer(&events[2]).level, Level::Headers);
}

#[test]
fn keys_without_a_fixed_position_work_in_rules() {
    let depth = Depth::default().rule(
        Filter::Field(LAST, b'x'.into()),
        Settings::new().stop_after([INNER]),
    );
    assert_eq!(run(depth.clone(), b"\x05\x06\x01>abx").len(), 2);
    let events = run(depth, b"\x05\x06\x01>aby");
    assert_eq!(events.len(), 3, "the rest is reported as undissected");
    assert_eq!(layer(&events[1]).value(LAST), Some(b'y'.into()));
}

#[test]
fn fields_of_another_protocol_are_not_read() {
    let mut registry = Registry::new();
    registry
        .register(Outer)
        .bind(Selector::LinkType(LinkType::ETHERNET), OUTER);
    assert_eq!(registry.fields(OUTER), Some(OUTER_FIELDS));
    assert_eq!(registry.fields(INNER), None);

    let elsewhere = FieldId::new(INNER, "first", decode::unsigned).at(0..1);
    let packet = Packet {
        number: 1,
        timestamp: None,
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: 3,
        data: &[5, 6, 7],
    };
    Engine::new(registry, Depth::default()).process(&packet, |event| {
        assert_eq!(layer(&event.kind).value(SOURCE), Some(5u8.into()));
        assert_eq!(layer(&event.kind).value(elsewhere), None);
    });
}

#[test]
#[should_panic(expected = "`selector`, which is not a key")]
fn a_rule_that_could_never_match_is_refused() {
    let selector = Filter::Field(SELECTOR, 1u8.into());
    let filter = Filter::Any(vec![
        Filter::Field(SOURCE, 5u8.into()),
        Filter::Not(Box::new(selector)),
    ]);
    run(Depth::default().rule(filter, Settings::new()), b"\x05");
}

#[test]
fn rules_on_unregistered_protocols_are_accepted() {
    let elsewhere = FieldId::new(ProtocolId::new("elsewhere"), "port", decode::unsigned);
    let filter = Filter::Field(elsewhere, 1u8.into());
    let depth = Depth::default().rule(filter, Settings::new().stop_after([OUTER]));
    assert_eq!(run(depth, b"\x05\x06\x01ab").len(), 2);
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
    const DYNAMIC: FieldId = FieldId::new(OUTER, "dynamic", decode::unsigned);
    register(&[DYNAMIC, SOURCE], &[]);
}
