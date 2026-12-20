//! A made-up protocol that carries another one in a form of its own.

use mola_core::*;
use mola_protocols::tcp;

/// Each message is the length of its contents, a letter that says what to do with
/// them, and the contents, every bit of them flipped.
pub const VEIL: ProtocolId = ProtocolId::new("veil");

/// What follows is hidden. Has the name that one side sent.
pub const OPENED: EventId = EventId::new(VEIL, "opened");

pub const PORT: u16 = 7002;

pub struct Veil;

struct Reader;

impl StreamProtocol for Veil {
    fn protocol(&self) -> ProtocolId {
        VEIL
    }

    fn fields(&self) -> &'static [FieldId] {
        &[]
    }

    fn events(&self) -> &'static [EventId] {
        &[OPENED]
    }

    fn has_inner(&self) -> bool {
        true
    }

    fn probe(&self, data: &[u8]) -> Probe {
        match data {
            [_, b'o', ..] => Probe::Likely,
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
        match kind {
            b'o' => {
                assert!(context.keep(2..2 + contents.len()));
                context.open_inner(OPENED, context.direction());
                context.clear_kept();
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
