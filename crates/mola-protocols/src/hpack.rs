//! HPACK, the header compression of HTTP/2 (RFC 7541).

use std::collections::VecDeque;

use mola_core::DissectError;

/// The size of the table until a sender says otherwise.
const DEFAULT_TABLE: usize = 4096;

/// How much of a table is kept, whatever its sender says. Browsers use this much.
pub(crate) const MAX_TABLE: usize = 64 << 10;

/// The largest buffers to keep for the next block.
pub(crate) const MAX_SPARE: usize = 4096;

/// What each entry counts for besides its name and value.
pub(crate) const OVERHEAD: usize = 32;

/// A header, as it was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// Reads the header blocks that one side sends. Each builds on all those before it, so
/// after an error, or if one was missed, the next ones make no sense.
#[derive(Debug)]
pub(crate) struct Decoder {
    /// The latest entry first.
    entries: VecDeque<Entry>,
    /// What the entries count for.
    size: usize,
    /// How much the sender lets them count for.
    limit: usize,
    /// For strings that were compressed.
    name: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct Entry {
    /// The name, then the value.
    bytes: Box<[u8]>,
    name: usize,
}

impl Entry {
    pub fn new(name: &[u8], value: &[u8]) -> Self {
        Self {
            bytes: [name, value].concat().into(),
            name: name.len(),
        }
    }

    pub fn header(&self) -> Header<'_> {
        let (name, value) = self.bytes.split_at(self.name);
        Header { name, value }
    }

    pub fn size(&self) -> usize {
        self.bytes.len() + OVERHEAD
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            limit: DEFAULT_TABLE,
            name: Vec::new(),
            value: Vec::new(),
        }
    }
}

impl Decoder {
    /// Passes the headers in a complete block to `out`, as long as they count for at
    /// most `limit` bytes, with 32 more for each. The rest of the block is then still
    /// read, for the sake of the next one. Returns whether `out` got them all.
    ///
    /// A few bytes can refer to a large header many times, so a limit is needed.
    pub fn decode(
        &mut self,
        block: &[u8],
        limit: usize,
        mut out: impl FnMut(Header<'_>),
    ) -> Result<bool, DissectError> {
        let mut rest = block;
        let mut left = Some(limit);
        let mut pass_on = |header: Header<'_>| {
            let size = header.name.len() + header.value.len() + OVERHEAD;
            left = left.and_then(|left| left.checked_sub(size));
            if left.is_some() {
                out(header);
            }
        };
        let mut started = false;
        while let Some(&first) = rest.first() {
            if first & 0xe0 == 0x20 {
                // A new size, which can only come before the headers.
                if started {
                    return Err(DissectError::Invalid("table size among headers"));
                }
                // Not compared with what was agreed on, since it is not always clear
                // from when on that applies.
                self.limit = integer(&mut rest, 5)?;
                self.evict(0);
                continue;
            }
            started = true;
            if first & 0x80 != 0 {
                let index = integer(&mut rest, 7)?;
                pass_on(lookup(&self.entries, index)?);
                continue;
            }
            // The others say not to keep it, or that nobody on the way may.
            let keep = first & 0x40 != 0;
            let index = integer(&mut rest, if keep { 6 } else { 4 })?;
            let name = match index {
                0 => string(&mut rest, 7, &mut self.name)?,
                _ => lookup(&self.entries, index)?.name,
            };
            let value = string(&mut rest, 7, &mut self.value)?;
            pass_on(Header { name, value });
            if keep {
                let size = name.len() + value.len() + OVERHEAD;
                // Copied first, as the name can be from an entry that has to go.
                let entry = (size <= self.limit.min(MAX_TABLE)).then(|| Entry::new(name, value));
                self.evict(size);
                if let Some(entry) = entry {
                    self.size += size;
                    self.entries.push_front(entry);
                }
            }
        }
        self.name.shrink_to(MAX_SPARE);
        self.value.shrink_to(MAX_SPARE);
        Ok(left.is_some())
    }

    /// About how much memory it takes.
    pub fn memory(&self) -> usize {
        self.size + self.name.capacity() + self.value.capacity()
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
}

fn lookup(entries: &VecDeque<Entry>, index: usize) -> Result<Header<'_>, DissectError> {
    let missing = DissectError::Invalid("no such header in the table");
    let Some(at) = index.checked_sub(1) else {
        return Err(missing);
    };
    if let Some((name, value)) = STATIC.get(at) {
        let (name, value) = (name.as_bytes(), value.as_bytes());
        return Ok(Header { name, value });
    }
    let entry = entries.get(at - STATIC.len());
    entry.map(Entry::header).ok_or(missing)
}

/// Reads a number that starts in the last `bits` of a byte.
pub(crate) fn integer(rest: &mut &[u8], bits: u32) -> Result<usize, DissectError> {
    let mut next = || {
        let (first, after) = rest.split_first().ok_or(DissectError::Truncated)?;
        *rest = after;
        Ok(u64::from(*first))
    };
    let most = (1 << bits) - 1;
    let mut value = next()? & most;
    if value < most {
        return Ok(value as usize);
    }
    for shift in (0..=28).step_by(7) {
        let byte = next()?;
        value += (byte & 0x7f) << shift;
        if byte & 0x80 == 0 && value <= u64::from(u32::MAX) {
            return Ok(value as usize);
        }
    }
    Err(DissectError::Invalid("number too large"))
}

/// Reads a string, whose length is in the last `bits` of a byte, after a bit that says
/// whether it was compressed. If so, it is put into `buffer`.
pub(crate) fn string<'a, 'b: 'a>(
    rest: &mut &'b [u8],
    bits: u32,
    buffer: &'a mut Vec<u8>,
) -> Result<&'a [u8], DissectError> {
    let compressed = rest.first().is_some_and(|first| first & (1 << bits) != 0);
    let len = integer(rest, bits)?;
    let (bytes, after) = rest.split_at_checked(len).ok_or(DissectError::Truncated)?;
    *rest = after;
    if !compressed {
        return Ok(bytes);
    }
    buffer.clear();
    expand(bytes, buffer)?;
    Ok(buffer)
}

/// Undoes the Huffman code.
fn expand(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), DissectError> {
    // The shortest code has 5 bits.
    out.reserve(bytes.len() * 8 / 5);
    let mut bytes = bytes.iter();
    // The last `len` bits of `bits` are yet to be read.
    let (mut bits, mut len) = (0u64, 0u32);
    loop {
        while len <= 56 {
            let Some(byte) = bytes.next() else {
                break;
            };
            bits = bits << 8 | u64::from(*byte);
            len += 8;
        }
        // The next 32, with ones after the end.
        let next = match len {
            32.. => (bits >> (len - 32)) as u32,
            _ => ((bits << (32 - len)) | (u64::from(u32::MAX) >> len)) as u32,
        };
        let (symbol, used) = CODE.read(next);
        if used > len || symbol == END {
            // Only ones can be left, and less than a byte of them.
            return match len < 8 && next == u32::MAX {
                true => Ok(()),
                false => Err(DissectError::Invalid("bad Huffman code")),
            };
        }
        out.push(symbol as u8);
        len -= used;
    }
}

/// Not a byte, but the end of the string. It is not sent, only its first bits, to fill
/// up the last byte.
const END: u16 = 256;

/// The length of the longest codes, in bits.
const LONGEST: usize = 30;

/// Codes of up to this many bits take one step.
const SHORT: usize = 9;

/// The Huffman code. Codes of the same length follow each other, in the order of what
/// they stand for, and come after all shorter ones. So their lengths say it all.
struct Code {
    /// For the next bits, what they stand for and how many it takes, if it is short.
    short: [(u16, u8); 1 << SHORT],
    /// For each length, where longer codes start, if every code is filled up with
    /// zeros to 32 bits.
    end: [u64; LONGEST + 1],
    /// For each length, how far its codes are from their place in `symbols`.
    place: [i64; LONGEST + 1],
    /// What codes stand for, in their order.
    symbols: [u16; 257],
}

static CODE: Code = Code::new();

impl Code {
    const fn new() -> Self {
        let mut code = Self {
            short: [(0, 0); 1 << SHORT],
            end: [0; LONGEST + 1],
            place: [0; LONGEST + 1],
            symbols: [0; 257],
        };
        let (mut next, mut count, mut len) = (0, 0, 1);
        while len <= LONGEST {
            next <<= 1;
            code.place[len] = count as i64 - next as i64;
            let mut symbol = 0;
            while symbol <= END as usize {
                let its_len = match symbol < LENGTHS.len() {
                    true => LENGTHS[symbol] as usize,
                    false => LONGEST,
                };
                if its_len == len {
                    code.symbols[count] = symbol as u16;
                    count += 1;
                    if len <= SHORT {
                        let mut i = next << (SHORT - len);
                        while i < (next + 1) << (SHORT - len) {
                            code.short[i] = (symbol as u16, len as u8);
                            i += 1;
                        }
                    }
                    next += 1;
                }
                symbol += 1;
            }
            code.end[len] = (next as u64) << (32 - len);
            len += 1;
        }
        // Every pattern of bits means something.
        assert!(next == 1 << LONGEST && count == 257);
        code
    }

    /// What the first of these bits stand for, and how many it takes.
    fn read(&self, bits: u32) -> (u16, u32) {
        let (symbol, len) = self.short[(bits >> (32 - SHORT)) as usize];
        if len > 0 {
            return (symbol, len.into());
        }
        let mut len = SHORT + 1;
        while u64::from(bits) >= self.end[len] {
            len += 1;
        }
        let code = i64::from(bits >> (32 - len));
        (self.symbols[(code + self.place[len]) as usize], len as u32)
    }
}

/// How many bits the code of each byte has.
#[rustfmt::skip]
const LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// The headers that come before the table, the first of which has index 1.
const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
        digits.chunks(2).map(|pair| byte(pair).unwrap()).collect()
    }

    fn read(decoder: &mut Decoder, block: &[u8]) -> Result<Vec<String>, DissectError> {
        let mut found = Vec::new();
        let all = decoder.decode(block, usize::MAX, |header| {
            let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
            found.push(format!("{}: {}", text(header.name), text(header.value)));
        })?;
        assert!(all);
        Ok(found)
    }

    /// Reads a block, and checks its headers and the size of the table after it.
    fn check(decoder: &mut Decoder, hex: &str, expected: &[&str], size: usize) {
        assert_eq!(read(decoder, &bytes(hex)).unwrap(), expected, "{hex}");
        assert_eq!(decoder.size, size, "{hex}");
    }

    // The examples of RFC 7541, appendix C.

    #[test]
    fn numbers() {
        for (hex, bits, value) in [("0a", 5, 10), ("1f9a0a", 5, 1337), ("2a", 8, 42)] {
            assert_eq!(integer(&mut &bytes(hex)[..], bits), Ok(value));
        }
        // The largest, then more than that, and zeros without end.
        let most = integer(&mut &bytes("7f80ffffff0f")[..], 7);
        assert_eq!(most, Ok(u32::MAX as usize));
        for hex in ["7f81ffffff0f", "7fffffffff1f", "7f808080808000"] {
            assert!(integer(&mut &bytes(hex)[..], 7).is_err(), "{hex}");
        }
        let cut = integer(&mut &bytes("1f80")[..], 5);
        assert_eq!(cut, Err(DissectError::Truncated));
    }

    #[test]
    fn each_kind_of_header() {
        for (hex, header, size) in [
            (
                "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572",
                "custom-key: custom-header",
                55,
            ),
            (
                "040c 2f73 616d 706c 652f 7061 7468",
                ":path: /sample/path",
                0,
            ),
            (
                "1008 7061 7373 776f 7264 0673 6563 7265 74",
                "password: secret",
                0,
            ),
            ("82", ":method: GET", 0),
        ] {
            check(&mut Decoder::default(), hex, &[header], size);
        }
    }

    #[test]
    fn requests() {
        let expected: [(&[&str], usize); 3] = [
            (
                &[
                    ":method: GET",
                    ":scheme: http",
                    ":path: /",
                    ":authority: www.example.com",
                ],
                57,
            ),
            (
                &[
                    ":method: GET",
                    ":scheme: http",
                    ":path: /",
                    ":authority: www.example.com",
                    "cache-control: no-cache",
                ],
                110,
            ),
            (
                &[
                    ":method: GET",
                    ":scheme: https",
                    ":path: /index.html",
                    ":authority: www.example.com",
                    "custom-key: custom-value",
                ],
                164,
            ),
        ];
        let plain = [
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ];
        let compressed = [
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ];
        for blocks in [plain, compressed] {
            let mut decoder = Decoder::default();
            for (hex, (headers, size)) in blocks.iter().zip(expected) {
                check(&mut decoder, hex, headers, size);
            }
        }
    }

    /// In a table that is too small for all.
    #[test]
    fn responses() {
        let expected: [(&[&str], usize); 3] = [
            (
                &[
                    ":status: 302",
                    "cache-control: private",
                    "date: Mon, 21 Oct 2013 20:13:21 GMT",
                    "location: https://www.example.com",
                ],
                222,
            ),
            (
                &[
                    ":status: 307",
                    "cache-control: private",
                    "date: Mon, 21 Oct 2013 20:13:21 GMT",
                    "location: https://www.example.com",
                ],
                222,
            ),
            (
                &[
                    ":status: 200",
                    "cache-control: private",
                    "date: Mon, 21 Oct 2013 20:13:22 GMT",
                    "location: https://www.example.com",
                    "content-encoding: gzip",
                    "set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                ],
                215,
            ),
        ];
        let plain = [
            "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133
             2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70
             6c65 2e63 6f6d",
            "4803 3330 37c1 c0bf",
            "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d
             54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049
             5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e
             3d31",
        ];
        let compressed = [
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6
             2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
            "4883 640e ffc1 c0bf",
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab
             77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f
             9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        ];
        for blocks in [plain, compressed] {
            let mut decoder = Decoder {
                limit: 256,
                ..Decoder::default()
            };
            for (hex, (headers, size)) in blocks.iter().zip(expected) {
                check(&mut decoder, hex, headers, size);
            }
        }
    }

    // Beyond the examples.

    /// A block that adds this header to the table.
    const ADD: &str = "4001 6101 62";

    #[test]
    fn the_table_can_shrink_and_grow() {
        let mut decoder = Decoder::default();
        check(&mut decoder, ADD, &["a: b"], 34);
        check(&mut decoder, ADD, &["a: b"], 68);
        // To 34, which leaves one, then to 33, which leaves none.
        check(&mut decoder, "3f03 be", &["a: b"], 34);
        check(&mut decoder, "3f02", &[], 0);
        // Too large to keep, which is no mistake.
        check(&mut decoder, ADD, &["a: b"], 0);
        assert!(read(&mut decoder, &bytes("be")).is_err());
        // To nothing, then back to 4096.
        check(&mut decoder, "203f e11f 4001 6101 62", &["a: b"], 34);
    }

    #[test]
    fn a_name_can_come_from_an_entry_that_goes() {
        let mut decoder = Decoder {
            limit: 40,
            ..Decoder::default()
        };
        check(&mut decoder, ADD, &["a: b"], 34);
        check(&mut decoder, "7e02 6364", &["a: cd"], 35);
        check(&mut decoder, "be", &["a: cd"], 35);
    }

    #[test]
    fn mistakes_are_found() {
        for hex in [
            "80",                 // there is no index 0
            "be",                 // nothing is in the table
            "8220",               // a size after a header
            "40",                 // nothing after the kind
            "4001 61",            // no value
            "4005 61",            // a string that is cut short
            "0001 6181 ff",       // nothing but filling
            "0001 6181 18",       // filled up with something else than ones
            "0001 6184 ffffffff", // the end, which is not sent
        ] {
            assert!(read(&mut Decoder::default(), &bytes(hex)).is_err(), "{hex}");
        }
    }

    /// A block that adds a header named `a` with this many bytes.
    fn large(len: usize) -> Vec<u8> {
        let mut block = bytes("4001 617f");
        let mut left = len - 127;
        while left > 127 {
            block.push(left as u8 | 0x80);
            left >>= 7;
        }
        block.push(left as u8);
        block.extend(vec![b'x'; len]);
        block
    }

    #[test]
    fn what_is_passed_on_is_limited() {
        let mut decoder = Decoder::default();
        assert_eq!(decoder.decode(&large(1000), 5000, |_| {}), Ok(true));
        // The same again, 2000 times.
        let mut block = vec![0xbe; 2000];
        block.extend(bytes(ADD));
        let mut count = 0;
        let all = decoder.decode(&block, 5000, |_| count += 1);
        assert_eq!((all, count), (Ok(false), 4));
        // The rest was read, though.
        assert_eq!(read(&mut decoder, &[0xbe]).unwrap(), ["a: b"]);
    }

    #[test]
    fn huge_tables_are_not_kept() {
        let mut decoder = Decoder::default();
        read(&mut decoder, &bytes("3fff ffff ff07")).unwrap();
        for _ in 0..200 {
            decoder.decode(&large(1000), 0, |_| {}).unwrap();
            assert!(decoder.size <= MAX_TABLE);
        }
        decoder.decode(&large(MAX_TABLE), 0, |_| {}).unwrap();
        assert_eq!(decoder.size, 0);
    }
}
