//! The frames in QUIC's packets.

use super::varint;

/// A frame, as far as it matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Frame<'a> {
    /// A piece of the handshake.
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    /// A piece of a stream, perhaps the last.
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        end: bool,
    },
    /// The sender cuts off what it sends in a stream.
    Reset {
        id: u64,
        error: u64,
    },
    /// The sender wants no more of what it gets in a stream.
    Stop {
        id: u64,
    },
    /// The sender closes the connection.
    Close,
    Other,
}

// Types of frames.
const PADDING: u64 = 0;
const PING: u64 = 1;
const ACK: u64 = 2;
const ACK_WITH_MARKS: u64 = 3;
const RESET_STREAM: u64 = 4;
const STOP_SENDING: u64 = 5;
const CRYPTO: u64 = 6;
const NEW_TOKEN: u64 = 7;
const STREAM: u64 = 8;
const STREAM_LAST: u64 = 0x0f;
const MAX_DATA: u64 = 0x10;
const MAX_STREAM_DATA: u64 = 0x11;
const MAX_STREAMS: u64 = 0x12;
const MAX_STREAMS_ONE_WAY: u64 = 0x13;
const DATA_BLOCKED: u64 = 0x14;
const STREAM_DATA_BLOCKED: u64 = 0x15;
const STREAMS_BLOCKED: u64 = 0x16;
const STREAMS_BLOCKED_ONE_WAY: u64 = 0x17;
const NEW_CONNECTION_ID: u64 = 0x18;
const RETIRE_CONNECTION_ID: u64 = 0x19;
const PATH_CHALLENGE: u64 = 0x1a;
const PATH_RESPONSE: u64 = 0x1b;
pub(super) const CLOSE: u64 = 0x1c;
const APPLICATION_CLOSE: u64 = 0x1d;
const HANDSHAKE_DONE: u64 = 0x1e;
const IMMEDIATE_ACK: u64 = 0x1f;
const DATAGRAM: u64 = 0x30;
const DATAGRAM_WITH_LENGTH: u64 = 0x31;
const ACK_FREQUENCY: u64 = 0xaf;

// What the type of a stream's frame says.
const HAS_OFFSET: u64 = 4;
const HAS_LENGTH: u64 = 2;
const ENDS: u64 = 1;

impl<'a> Frame<'a> {
    /// Reads the next frame, and goes to the one after it. `None` if it is malformed or not
    /// known, so that nobody knows where it ends.
    pub fn read(data: &'a [u8], at: &mut usize) -> Option<Self> {
        let kind = varint(data, at)?;
        let mut skip = |count: u64| -> Option<()> {
            // There cannot be more numbers than there are bytes.
            for _ in 0..count {
                varint(data, at)?;
            }
            Some(())
        };
        match kind {
            PADDING => {
                let more = data[*at..].iter().take_while(|byte| **byte == 0).count();
                *at += more;
            }
            PING | HANDSHAKE_DONE | IMMEDIATE_ACK => {}
            ACK | ACK_WITH_MARKS => {
                skip(2)?;
                let ranges = varint(data, at)?;
                let marks = if kind == ACK_WITH_MARKS { 3 } else { 0 };
                let mut skip = |count: u64| (0..count).try_for_each(|_| varint(data, at).map(drop));
                skip(ranges.checked_mul(2)?.checked_add(1 + marks)?)?;
            }
            MAX_DATA
            | MAX_STREAMS
            | MAX_STREAMS_ONE_WAY
            | DATA_BLOCKED
            | STREAMS_BLOCKED
            | STREAMS_BLOCKED_ONE_WAY
            | RETIRE_CONNECTION_ID => skip(1)?,
            MAX_STREAM_DATA | STREAM_DATA_BLOCKED => skip(2)?,
            ACK_FREQUENCY => skip(4)?,
            RESET_STREAM => {
                let (id, error) = (varint(data, at)?, varint(data, at)?);
                varint(data, at)?;
                return Some(Self::Reset { id, error });
            }
            STOP_SENDING => {
                let id = varint(data, at)?;
                varint(data, at)?;
                return Some(Self::Stop { id });
            }
            CRYPTO => {
                let offset = varint(data, at)?;
                let data = part(data, at)?;
                return Some(Self::Crypto { offset, data });
            }
            NEW_TOKEN | DATAGRAM_WITH_LENGTH => {
                part(data, at)?;
            }
            STREAM..=STREAM_LAST => {
                let id = varint(data, at)?;
                let offset = match kind & HAS_OFFSET {
                    0 => 0,
                    _ => varint(data, at)?,
                };
                let data = match kind & HAS_LENGTH {
                    0 => rest(data, at),
                    _ => part(data, at)?,
                };
                return Some(Self::Stream {
                    id,
                    offset,
                    data,
                    end: kind & ENDS != 0,
                });
            }
            NEW_CONNECTION_ID => {
                skip(2)?;
                let len = usize::from(*data.get(*at)?);
                // The identifier, and a token.
                take(data, at, 1 + len + 16)?;
            }
            PATH_CHALLENGE | PATH_RESPONSE => {
                take(data, at, 8)?;
            }
            CLOSE | APPLICATION_CLOSE => {
                skip(if kind == CLOSE { 2 } else { 1 })?;
                part(data, at)?;
                return Some(Self::Close);
            }
            DATAGRAM => {
                rest(data, at);
            }
            _ => return None,
        }
        Some(Self::Other)
    }
}

fn take<'a>(data: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let part = data.get(*at..at.checked_add(len)?)?;
    *at += len;
    Some(part)
}

/// Something that starts with its length.
fn part<'a>(data: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let len = usize::try_from(varint(data, at)?).ok()?;
    take(data, at, len)
}

fn rest<'a>(data: &'a [u8], at: &mut usize) -> &'a [u8] {
    let part = &data[*at..];
    *at = data.len();
    part
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(data: &[u8]) -> Option<Vec<Frame<'_>>> {
        let (mut at, mut list) = (0, Vec::new());
        while at < data.len() {
            list.push(Frame::read(data, &mut at)?);
        }
        Some(list)
    }

    #[test]
    fn every_kind() {
        use Frame::*;
        let plain: [&[u8]; 18] = [
            &[0, 0, 0],
            &[1],
            &[2, 9, 0, 1, 2, 3, 4],
            &[3, 9, 0, 0, 2, 1, 2, 3],
            &[7, 2, 1, 1],
            &[0x10, 0x40, 1],
            &[0x11, 1, 2],
            &[0x12, 1],
            &[0x15, 1, 2],
            &[0x17, 1],
            &[
                0x18, 1, 0, 2, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            &[0x19, 1],
            &[0x1a, 1, 2, 3, 4, 5, 6, 7, 8],
            &[0x1e],
            &[0x1f],
            &[0x31, 1, 7],
            &[0x40, 0xaf, 1, 2, 3, 4],
            &[0x30, 1, 2, 3],
        ];
        for frame in plain {
            assert_eq!(all(frame), Some(vec![Other]), "{frame:?}");
            // Nothing is taken for a whole one that is not.
            for len in 1..frame.len() {
                let found = all(&frame[..len]);
                let open_end = matches!(frame[0], 0 | 0x30);
                assert!(found.is_none() || open_end, "{frame:?} {len}");
            }
        }
        let stream = |id, offset, data, end| Stream {
            id,
            offset,
            data,
            end,
        };
        assert_eq!(
            all(&[0x0f, 4, 5, 1, 9, 0x0a, 8, 2, 1, 2, 0x09, 3, 7, 7]),
            Some(vec![
                stream(4, 5, &[9], true),
                stream(8, 0, &[1, 2], false),
                stream(3, 0, &[7, 7], true),
            ])
        );
        assert_eq!(
            all(&[
                4, 1, 2, 3, 5, 1, 2, 6, 1, 1, 9, 0x1c, 1, 2, 1, 65, 0x1d, 1, 0
            ]),
            Some(vec![
                Reset { id: 1, error: 2 },
                Stop { id: 1 },
                Crypto {
                    offset: 1,
                    data: &[9]
                },
                Close,
                Close,
            ])
        );
        assert_eq!(all(&[0x20]), None);
    }
}
