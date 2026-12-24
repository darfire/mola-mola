//! A made-up protocol that carries another one in a form of its own.

use mola_core::*;
use mola_protocols::tcp;

/// Each message is the length of its contents, a letter that says what to do with
/// them, and the contents, every bit of them flipped.
///
/// With a capital letter, it is about one of many streams: the contents start with its
/// number, in two bytes that are not flipped.
pub const VEIL: ProtocolId = ProtocolId::new("veil");

/// What follows is hidden. Has the name that one side sent.
#[allow(dead_code)]
pub const OPENED: Event<Veil> = Event::new(VEIL, "opened");

/// What is hidden.
#[allow(dead_code)]
pub const STREAM_DATA: OnStreamData<Veil> = OnStreamData::of(VEIL);

pub const PORT: u16 = 7002;

pub struct Veil;

struct Reader;

impl Protocol for Veil {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Veil {
    fn protocol(&self) -> ProtocolId {
        VEIL
    }

    fn fields(&self) -> &'static [FieldId] {
        &[]
    }

    fn events(&self) -> &'static [EventId] {
        events![OPENED]
    }

    fn has_inner(&self) -> bool {
        true
    }

    fn opening_events(&self) -> &'static [EventId] {
        events![OPENED]
    }

    fn probe(&self, data: &[u8]) -> Probe {
        match data {
            [_, b'o' | b'O', ..] => Probe::Likely,
            _ => Probe::No,
        }
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Reader)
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
        let Some(contents) = rest.get(..usize::from(len)) else {
            return Ok(0);
        };
        if kind.is_ascii_uppercase() {
            let Some((number, contents)) = contents.split_first_chunk() else {
                return Err(DissectError::Invalid("no number"));
            };
            numbered(kind, u16::from_be_bytes(*number), contents, context);
            return Ok(2 + usize::from(len));
        }
        match kind {
            b'o' => {
                assert!(context.remember(contents, 2..2 + contents.len()));
                context.open_inner(OPENED.id());
                context.forget();
            }
            b'd' | b'x' if context.wants_inner() => {
                let inner = context.inner();
                inner.extend_from_slice(contents);
                inner.iter_mut().for_each(|byte| *byte = !*byte);
                if kind == b'x' {
                    return Err(DissectError::Invalid("not what it says"));
                }
            }
            b'e' => context.end_inner(),
            _ => {}
        }
        Ok(2 + contents.len())
    }

    /// Messages that are lost are lost whole here.
    fn gap(&mut self, _direction: Direction, _len: u64) -> Resync {
        Resync::Continue
    }
}

fn numbered(kind: u8, number: u16, contents: &[u8], context: &mut StreamContext<'_>) {
    context.select(number.into());
    let add = |context: &mut StreamContext<'_>, contents: &[u8]| {
        if context.wants_inner() {
            context.inner().extend(contents.iter().map(|byte| !byte));
        }
    };
    match kind {
        b'O' => {
            assert!(context.remember(contents, 4..4 + contents.len()));
            context.open_inner(OPENED.id());
            context.forget();
        }
        b'D' => add(context, contents),
        // The second half is for the stream after it.
        b'B' => {
            let (first, second) = contents.split_at(contents.len() / 2);
            add(context, first);
            context.select(u64::from(number) + 1);
            add(context, second);
        }
        b'E' => context.end_inner(),
        // Says something, and is cut off.
        b'R' => {
            add(context, contents);
            context.reset_inner();
        }
        _ => {}
    }
}

/// A message about one of many streams.
#[allow(dead_code)]
pub fn numbered_message(kind: u8, number: u16, data: &[u8]) -> Vec<u8> {
    let mut message = vec![data.len() as u8 + 2, kind];
    message.extend(number.to_be_bytes());
    match kind {
        b'O' => message.extend(data),
        _ => message.extend(data.iter().map(|byte| !byte)),
    }
    message
}

/// Messages that hide `data`, in pieces of at most 200 bytes.
pub fn hide(data: &[u8]) -> Vec<u8> {
    let piece = |piece: &[u8]| {
        let start = [piece.len() as u8, b'd'];
        [
            &start[..],
            &piece.iter().map(|byte| !byte).collect::<Vec<_>>(),
        ]
        .concat()
    };
    data.chunks(200).flat_map(piece).collect()
}

pub fn register(registry: &mut Registry) {
    registry
        .register_stream(Veil)
        .bind(tcp::service(PORT), VEIL);
}
