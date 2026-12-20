//! QPACK, the header compression of HTTP/3 (RFC 9204).
//!
//! It is HPACK for streams that can overtake each other. What a side adds to its table comes
//! in a stream of its own, and headers say how much of that they need.

use std::collections::VecDeque;

use mola_core::DissectError;

use crate::hpack::{Entry, Header, MAX_SPARE, MAX_TABLE, OVERHEAD, integer, string};

const MISSING: DissectError = DissectError::Invalid("no such header in the table");

/// What one side adds to its table, to refer to it in its headers.
#[derive(Debug, Default)]
pub(crate) struct Table {
    /// The latest one first.
    entries: VecDeque<Entry>,
    /// What they count for.
    size: usize,
    /// How much the sender lets them count for.
    limit: usize,
    /// How many there ever were.
    inserted: u64,
    /// For strings that were compressed.
    name: Vec<u8>,
    value: Vec<u8>,
}

/// How reading headers went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    All,
    /// They are too large, so some were left out.
    Some,
    /// What they refer to did not come yet.
    Blocked,
}

impl Table {
    /// Takes in the next bytes of the stream with its changes. Returns how many were used.
    /// The rest is incomplete, and has to come again.
    pub fn update(&mut self, data: &[u8]) -> Result<usize, DissectError> {
        let mut rest = data;
        while !rest.is_empty() {
            let before = rest.len();
            match self.change(&mut rest) {
                Ok(()) => {}
                Err(DissectError::Truncated) => return Ok(data.len() - before),
                Err(error) => return Err(error),
            }
        }
        self.name.shrink_to(MAX_SPARE);
        self.value.shrink_to(MAX_SPARE);
        Ok(data.len())
    }

    fn change(&mut self, rest: &mut &[u8]) -> Result<(), DissectError> {
        let first = rest[0];
        let (name, value) = match first {
            0x80.. => {
                let index = integer(rest, 6)?;
                let value = string(rest, 7, &mut self.value)?;
                let name = match first & 0x40 != 0 {
                    true => fixed(index)?.name,
                    false => self.entries.get(index).ok_or(MISSING)?.header().name,
                };
                (name, value)
            }
            0x40.. => (
                string(rest, 5, &mut self.name)?,
                string(rest, 7, &mut self.value)?,
            ),
            0x20.. => {
                self.limit = integer(rest, 5)?;
                self.evict(0);
                return Ok(());
            }
            // One that is there already, to keep it for longer.
            _ => {
                let index = integer(rest, 5)?;
                let header = self.entries.get(index).ok_or(MISSING)?.header();
                (header.name, header.value)
            }
        };
        let size = name.len() + value.len() + OVERHEAD;
        // Copied first, as it can be from an entry that has to go.
        let entry = (size <= self.limit.min(MAX_TABLE)).then(|| Entry::new(name, value));
        self.evict(size);
        self.inserted += 1;
        if let Some(entry) = entry {
            self.size += size;
            self.entries.push_front(entry);
        }
        Ok(())
    }

    /// Makes room for this much, or as much as there can be.
    fn evict(&mut self, more: usize) {
        let limit = self.limit.min(MAX_TABLE);
        while self.size + more > limit {
            let Some(entry) = self.entries.pop_back() else {
                break;
            };
            self.size -= entry.size();
        }
    }

    /// Passes the headers in a complete section to `out`, as long as they count for at most
    /// `limit` bytes, with 32 more for each. `capacity` is how large the receiver lets the
    /// table be, if it said so yet.
    pub fn decode(
        &mut self,
        section: &[u8],
        capacity: Option<usize>,
        limit: usize,
        mut out: impl FnMut(Header<'_>),
    ) -> Result<Read, DissectError> {
        let mut rest = section;
        let needed = match (integer(&mut rest, 8)? as u64, capacity) {
            (0, _) => 0,
            (_, None) => return Ok(Read::Blocked),
            (needed, Some(capacity)) => self.needed(needed, capacity)?,
        };
        if needed > self.inserted {
            return Ok(Read::Blocked);
        }
        let before = rest.first().is_some_and(|first| first & 0x80 != 0);
        let delta = integer(&mut rest, 7)? as u64;
        let base = match before {
            false => needed + delta,
            true => needed.checked_sub(delta + 1).ok_or(MISSING)?,
        };
        let mut left = Some(limit);
        while let Some(&first) = rest.first() {
            let mut lookup = |bits, is_fixed, after| {
                let index = integer(&mut rest, bits)?;
                match is_fixed {
                    true => fixed(index),
                    false => find(&self.entries, self.inserted, base, index as u64, after),
                }
            };
            let header = match first {
                0x80.. => lookup(6, first & 0x40 != 0, false)?,
                0x10..0x20 => lookup(4, false, true)?,
                _ => {
                    let name = match first {
                        0x40.. => lookup(4, first & 0x10 != 0, false)?.name,
                        0x20.. => string(&mut rest, 3, &mut self.name)?,
                        _ => lookup(3, false, true)?.name,
                    };
                    let value = string(&mut rest, 7, &mut self.value)?;
                    Header { name, value }
                }
            };
            let size = header.name.len() + header.value.len() + OVERHEAD;
            left = left.and_then(|left| left.checked_sub(size));
            match left {
                Some(_) => out(header),
                // Unlike with HPACK, nothing depends on the rest.
                None => break,
            }
        }
        self.name.shrink_to(MAX_SPARE);
        self.value.shrink_to(MAX_SPARE);
        Ok(match left {
            Some(_) => Read::All,
            None => Read::Some,
        })
    }

    /// How many entries there have to be, from a number that wraps around.
    fn needed(&self, encoded: u64, capacity: usize) -> Result<u64, DissectError> {
        let most = (capacity / OVERHEAD) as u64;
        let range = 2 * most;
        let wrong = DissectError::Invalid("more headers than fit in the table");
        if encoded > range {
            return Err(wrong);
        }
        let last = self.inserted + most;
        let needed = last / range * range + encoded - 1;
        let needed = match needed > last {
            true => needed.checked_sub(range).ok_or(wrong)?,
            false => needed,
        };
        if needed == 0 { Err(wrong) } else { Ok(needed) }
    }

    /// About how much memory it takes.
    pub fn memory(&self) -> usize {
        self.size + self.name.capacity() + self.value.capacity()
    }
}

/// An entry that is `index` before the one with the number `base`, or after that.
fn find(
    entries: &VecDeque<Entry>,
    inserted: u64,
    base: u64,
    index: u64,
    after: bool,
) -> Result<Header<'_>, DissectError> {
    let number = match after {
        true => Some(base + index),
        false => base.checked_sub(index + 1),
    };
    let at = number.and_then(|number| inserted.checked_sub(number + 1));
    let entry = at.and_then(|at| entries.get(usize::try_from(at).ok()?));
    entry.map(Entry::header).ok_or(MISSING)
}

fn fixed(index: usize) -> Result<Header<'static>, DissectError> {
    let (name, value) = STATIC.get(index).ok_or(MISSING)?;
    let (name, value) = (name.as_bytes(), value.as_bytes());
    Ok(Header { name, value })
}

/// The headers that everyone knows.
const STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn read(
        table: &mut Table,
        section: &[u8],
        capacity: usize,
    ) -> (Result<Read, DissectError>, String) {
        let mut text = String::new();
        let read = table.decode(section, Some(capacity), 1000, |header| {
            let [name, value] = [header.name, header.value].map(String::from_utf8_lossy);
            text += &format!("{name}={value};");
        });
        (read, text)
    }

    /// The examples in appendix B of the RFC, one after the other.
    #[test]
    fn examples() {
        let mut table = Table::default();
        let check = |table: &mut Table, section: &[u8], expected: &str| {
            assert_eq!(read(table, section, 220), (Ok(Read::All), expected.into()));
        };
        check(&mut table, b"\0\0\x51\x0b/index.html", ":path=/index.html;");

        let first = b"\x3f\xbd\x01\xc0\x0fwww.example.com\xc1\x0c/sample/path";
        let section = b"\x03\x81\x10\x11";
        assert_eq!(read(&mut table, section, 220).0, Ok(Read::Blocked));
        assert_eq!(table.update(first), Ok(first.len()));
        assert_eq!((table.size, table.inserted, table.limit), (106, 2, 220));
        check(
            &mut table,
            section,
            ":authority=www.example.com;:path=/sample/path;",
        );

        let custom = b"\x4acustom-key\x0ccustom-value";
        assert_eq!(table.update(custom), Ok(custom.len()));
        assert_eq!(table.size, 160);

        assert_eq!(table.update(b"\x02"), Ok(1));
        assert_eq!((table.size, table.inserted), (217, 4));
        check(
            &mut table,
            b"\x05\0\x80\xc1\x81",
            ":authority=www.example.com;:path=/;custom-key=custom-value;",
        );

        let last = b"\x81\x0dcustom-value2";
        assert_eq!(table.update(last), Ok(last.len()));
        assert_eq!((table.size, table.entries.len()), (215, 4));
        // The first is gone.
        assert_eq!(read(&mut table, b"\x06\0\x84", 220).0, Err(MISSING));
        check(&mut table, b"\x06\0\x80", "custom-key=custom-value2;");
    }

    /// Changes can be cut anywhere.
    #[test]
    fn in_pieces() {
        let all = b"\x3f\xbd\x01\xc0\x0fwww.example.com\x4acustom-key\x0ccustom-value\x01";
        let mut whole = Table::default();
        assert_eq!(whole.update(all), Ok(all.len()));
        for size in 1..all.len() {
            let (mut table, mut left) = (Table::default(), Vec::new());
            for piece in all.chunks(size) {
                left.extend(piece);
                let used = table.update(&left).unwrap();
                left.drain(..used);
            }
            assert!(left.is_empty());
            assert_eq!(table.inserted, 3);
            assert_eq!(
                format!("{:?}", table.entries),
                format!("{:?}", whole.entries)
            );
        }
    }

    /// The count of entries wraps around.
    #[test]
    fn many_entries() {
        // Room for 3 or 4 of them, so that the count wraps at 6 or 8.
        for capacity in [102, 150] {
            let mut table = Table::default();
            table.update(&[0x3f, capacity - 31]).unwrap();
            let capacity = usize::from(capacity);
            let range = 2 * (capacity as u64 / 32);
            for i in 1..100 {
                table.update(&[0x41, b'a', 1, i]).unwrap();
                let wrapped = (u64::from(i) % range) as u8 + 1;
                let last = read(&mut table, &[wrapped, 0, 0x80], capacity);
                assert_eq!(last, (Ok(Read::All), format!("a={};", i as char)), "{i}");
                // The same, counted from before it.
                let last = read(&mut table, &[wrapped, 0x80, 0x10], capacity);
                assert_eq!(last, (Ok(Read::All), format!("a={};", i as char)), "{i}");
                let next = (u64::from(i + 1) % range) as u8 + 1;
                let next = read(&mut table, &[next, 0, 0x80], capacity);
                assert_eq!(next.0, Ok(Read::Blocked), "{i}");
            }
        }
    }

    #[test]
    fn limits_and_nonsense() {
        let mut table = Table::default();
        let size = table.decode(&[0, 0, 0xd1, 0xd1, 0xd1], None, 90, |_| {});
        assert_eq!(size, Ok(Read::Some));
        // Without a table, nothing can be needed.
        assert!(read(&mut table, &[1, 0, 0x80], 0).0.is_err());
        // It is not known yet how large it can be.
        let early = table.decode(&[2, 0, 0x80], None, 90, |_| {});
        assert_eq!(early, Ok(Read::Blocked));
        for bad in [
            &[][..],
            &[0],
            &[0, 0x80],
            &[0, 0, 0xff],
            &[0, 0, 0x51, 9, 1],
        ] {
            assert!(read(&mut table, bad, 4096).0.is_err(), "{bad:?}");
        }
        assert!(table.update(&[0]).is_err() && table.update(&[0x80, 0]).is_err());
        // However large it may be, only so much is kept.
        table.update(&[0x3f, 0xff, 0xff, 0xff, 0x7f]).unwrap();
        for _ in 0..1000 {
            let entry = [&[0x41, b'a', 0x7f, 0x81, 0x01][..], &[0; 256]].concat();
            assert_eq!(table.update(&entry), Ok(entry.len()));
            assert!(table.memory() <= MAX_TABLE + 2 * MAX_SPARE);
        }
        assert_eq!(table.inserted, 1000);
    }
}
