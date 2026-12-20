//! The headers of HTTP/2 and HTTP/3, which have the same ones, and how events have them.

use std::ops::Range;

use mola_core::{EventId, FieldList};

use crate::http;

/// How much the headers of one message can count for, with 32 bytes more for each. Others
/// are left out.
pub(crate) const MAX_HEADERS: usize = 60_000;

/// The headers of one message, as lines.
#[derive(Debug, Default)]
pub(crate) struct Headers {
    /// Each as a name, a colon, a space, a value, and the end of the line.
    pub lines: Vec<u8>,
    /// Where the values are that say what the message is.
    pub method: Option<Range<usize>>,
    path: Option<Range<usize>>,
    authority: Option<Range<usize>>,
    pub status: Option<Range<usize>>,
    /// Whether some were not allowed.
    pub malformed: bool,
}

impl Headers {
    /// Adds a header. They can have anything in them, but must not look like several.
    pub fn add(&mut self, name: &[u8], value: &[u8]) {
        let plain = name.strip_prefix(b":").unwrap_or(name);
        if plain.is_empty() || !plain.iter().all(|byte| http::is_token(*byte)) {
            self.malformed = true;
            return;
        }
        self.lines.extend_from_slice(name);
        self.lines.extend_from_slice(b": ");
        let start = self.lines.len();
        self.lines.extend_from_slice(value);
        for byte in &mut self.lines[start..] {
            if matches!(byte, b'\r' | b'\n' | 0) {
                *byte = b' ';
                self.malformed = true;
            }
        }
        let place = start..self.lines.len();
        self.lines.extend_from_slice(b"\r\n");
        match name {
            b":method" => self.method = Some(place),
            b":path" => self.path = Some(place),
            b":authority" => self.authority = Some(place),
            b":status" => self.status = Some(place),
            _ => {}
        }
    }

    pub fn get(&self, place: &Option<Range<usize>>) -> &[u8] {
        place.clone().map_or(&[], |place| &self.lines[place])
    }

    /// The message as HTTP/1.1 would have it, but for the version, without its first line if it
    /// has none.
    pub fn message(&self, version: &[u8; 6]) -> Vec<u8> {
        let mut message = Vec::with_capacity(self.lines.len() + 32);
        let authority = self.get(&self.authority);
        if self.method.is_some() {
            // Without a path, it asks for a tunnel.
            let target = match &self.path {
                Some(_) => self.get(&self.path),
                None => authority,
            };
            for part in [self.get(&self.method), b" ", target, b" ", version, b"\r\n"] {
                message.extend_from_slice(part);
            }
            if !authority.is_empty() {
                message.extend_from_slice(b"host: ");
                message.extend_from_slice(authority);
                message.extend_from_slice(b"\r\n");
            }
        } else if self.status.is_some() {
            message.extend_from_slice(version);
            message.push(b' ');
            message.extend_from_slice(self.get(&self.status));
            message.extend_from_slice(b"\r\n");
        }
        for line in self.lines.split_inclusive(|byte| *byte == b'\n') {
            let repeated = line.strip_prefix(b"host: ").map(<[u8]>::trim_ascii_end);
            let repeated = repeated.is_some_and(|host| host == authority);
            if line[0] != b':' && !repeated {
                message.extend_from_slice(line);
            }
        }
        message.extend_from_slice(b"\r\n");
        message
    }
}

/// The fields of all headers, written by [`Headers::add`]. Names can start with a colon there.
pub(crate) fn header_fields(data: &[u8], list: &mut FieldList<'_>) {
    let mut at = 0;
    while let Some((name, value, next)) = header_line(data, at) {
        if list.is_done() {
            break;
        }
        list.add(http::HEADER_NAME, name);
        list.add(http::HEADER_VALUE, value);
        at = next;
    }
}

/// The header in the line that starts at `at`, as [`Headers`] writes them, and where the
/// next one starts.
fn header_line(data: &[u8], at: usize) -> Option<(Range<usize>, Range<usize>, usize)> {
    let len = data.get(at..)?.iter().position(|byte| *byte == b'\r')?;
    let end = at + len;
    let colon = data.get(at + 1..end)?.iter().position(|b| *b == b':')? + at + 1;
    Some((at..colon, colon + 2..end, end + 2))
}

/// The fields of a message, written by [`Headers::message`].
pub(crate) fn message_fields(event: EventId, data: &[u8], list: &mut FieldList<'_>) {
    let mut from = 0;
    if event != http::END {
        let Some(end) = data.iter().position(|byte| *byte == b'\r') else {
            return;
        };
        let line = &data[..end];
        let first = line.iter().position(|byte| *byte == b' ').unwrap_or(end);
        if event == http::REQUEST {
            let last = line.iter().rposition(|byte| *byte == b' ');
            let last = last.unwrap_or(end).max(first);
            list.add(http::METHOD, 0..first);
            list.add(http::TARGET, (first + 1).min(last)..last);
            list.add(http::VERSION, last + 1 + VERSION_AT..end);
        } else {
            list.add(http::VERSION, VERSION_AT..first);
            list.add(http::STATUS, first + 1..end);
        }
        from = end + 2;
    }
    for (name, value) in (http::Headers { data, at: from }) {
        if list.is_done() {
            break;
        }
        list.add(http::HEADER_NAME, name);
        list.add(http::HEADER_VALUE, value);
    }
}

/// Where the number is in `HTTP/2`.
const VERSION_AT: usize = 5;
