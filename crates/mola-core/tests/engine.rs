//! Drives the engine with toy protocols, through the public API only.

use mola_core::*;

const OUTER: ProtocolId = ProtocolId::new("outer");
const SOURCE: FieldId = FieldId::key(OUTER, "source", decode::unsigned);
const DESTINATION: FieldId = FieldId::key(OUTER, "destination", decode::unsigned);
const SELECTOR: FieldId = FieldId::new(OUTER, "selector", decode::unsigned);

const INNER: ProtocolId = ProtocolId::new("inner");
const TEXT: FieldId = FieldId::new(INNER, "text", decode::text);
const OVERRUN: FieldId = FieldId::new(INNER, "overrun", decode::text);

/// Layout: source port, destination port, selector, payload.
struct Outer;

impl PacketDissector for Outer {
    fn protocol(&self) -> ProtocolId {
        OUTER
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 2 {
            return Err(DissectError::Truncated);
        }
        context.key(SOURCE, 0..1);
        context.key(DESTINATION, 1..2);
        let &selector = data.get(2).ok_or(DissectError::Truncated)?;
        context.select(Selector::Protocol(OUTER, 99));
        context.select(Selector::Protocol(OUTER, selector.into()));
        Ok(Next::Payload(3..data.len()))
    }

    fn parse_fields(&self, _data: &[u8], list: &mut FieldList<'_>) {
        list.header(SOURCE, 0..1);
        list.header(DESTINATION, 1..2);
        list.detail(SELECTOR, 2..3);
    }
}

/// Recognized by a leading `i`. Claims one more byte than it has after `!`.
struct Inner;

impl PacketDissector for Inner {
    fn protocol(&self) -> ProtocolId {
        INNER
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
        _context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data[0] == b'!' {
            return Ok(Next::Payload(0..data.len() + 1));
        }
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list.header(TEXT, 0..data.len());
        list.header(OVERRUN, 1..usize::MAX);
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
