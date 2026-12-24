//! One limit for everything holds, whatever the traffic.

#![allow(unsafe_code)] // To count what is allocated.

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use common::{Pair, distribution_keys, pair};
use mola_core::{
    CONNECTION_PACKET, Capture, CaptureStats, Captured, Checksums, LinkType, Packet, PacketBlock,
    Raw, Stats, Timestamp,
};
use mola_protocols::{http, http2, ipv4, registry, tcp, tls, udp};

mod common;

#[path = "common/veil.rs"]
mod veil;

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: passes everything on to the system's allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(now, Ordering::Relaxed);
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

fn ip(source: u32, protocol: u8, fragment: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + data.len() as u16).to_be_bytes());
    packet.extend([0, 7]);
    packet.extend(fragment.to_be_bytes());
    packet.extend([64, protocol, 0, 0]);
    packet.extend((0x0b00_0000 + source).to_be_bytes());
    packet.extend([10, 0, 0, 2]);
    packet.extend(data);
    packet
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

fn segment(connection: u64, seq: u64, flags: u8, data: &[u8]) -> Vec<u8> {
    let port = (connection % 60_000) as u16 + 1024;
    let mut segment = port.to_be_bytes().to_vec();
    segment.extend([0, 80]);
    segment.extend((seq as u32).to_be_bytes());
    segment.extend([0, 0, 0, 0, 0x50, flags, 32, 0, 0, 0, 0, 0]);
    segment.extend(data);
    ip((connection / 60_000) as u32, 6, 0x4000, &segment)
}

fn datagram(flow: u64) -> Vec<u8> {
    let port = (flow % 60_000) as u16 + 1024;
    let mut data = port.to_be_bytes().to_vec();
    data.extend([0, 9, 0, 8, 0, 0]);
    ip((flow / 60_000) as u32, 17, 0x4000, &data)
}

const MORE: u16 = 0x2000;

/// Some hostile traffic, packet by packet.
type Flood = fn(u64) -> Vec<u8>;

/// The same as a segment to another port.
fn veiled(connection: u64, data: &[u8]) -> Vec<u8> {
    let mut packet = segment(connection, 1, ACK, data);
    packet[22..24].copy_from_slice(&veil::PORT.to_be_bytes());
    packet
}

/// What OpenSSL's client and server said, up to where they say goodbye, as segments of
/// one connection.
#[cfg(feature = "decrypt")]
fn recorded() -> &'static [Vec<u8>] {
    static SEGMENTS: std::sync::OnceLock<Vec<Vec<u8>>> = std::sync::OnceLock::new();
    SEGMENTS.get_or_init(|| {
        let mut segments = Vec::new();
        let mut next = [1u64; 2];
        let parts: Vec<_> = RECORDING
            .lines()
            .filter(|l| l.starts_with(['<', '>']))
            .collect();
        for part in &parts[..parts.len() - 1] {
            let reply = part.starts_with('>');
            let byte = |i: usize| u8::from_str_radix(&part[2 * i + 2..2 * i + 4], 16).unwrap();
            let data: Vec<u8> = (0..part.len() / 2 - 1).map(byte).collect();
            for piece in data.chunks(1400) {
                let next = &mut next[usize::from(reply)];
                let mut packet = segment(0, *next, ACK, piece);
                *next += piece.len() as u64;
                if reply {
                    packet[12..20].rotate_left(4);
                }
                segments.push(packet);
            }
        }
        segments
    })
}

#[cfg(feature = "decrypt")]
const RECORDING: &str = include_str!("data/tls13_aes256.txt");

/// Fewer than there is room for.
#[cfg(feature = "decrypt")]
const AT_ONCE: u64 = 100;

/// The same session over and over, so that its secrets are known. None of them ends.
#[cfg(feature = "decrypt")]
fn decrypted(i: u64) -> Vec<u8> {
    let recorded = recorded();
    let len = recorded.len() as u64;
    // Many at once, with their packets mixed.
    let (round, i) = (i / (len * AT_ONCE), i % (len * AT_ONCE));
    let connection = round * AT_ONCE + i % AT_ONCE;
    let mut packet = recorded[(i / AT_ONCE) as usize].clone();
    let reply = packet[12] == 10;
    let client = (
        ((connection % 60_000) as u16 + 1024).to_be_bytes(),
        (connection / 60_000) as u8,
    );
    let (address, ports) = match reply {
        true => (19, [443u16.to_be_bytes(), client.0]),
        false => (15, [client.0, 443u16.to_be_bytes()]),
    };
    packet[address] = client.1;
    packet[20..24].copy_from_slice(&ports.concat());
    packet
}

const FLOODS: &[(&str, Flood)] = &[
    #[cfg(feature = "decrypt")]
    ("decrypted", decrypted),
    ("connections", |i| segment(i, 1, SYN, b"")),
    ("of two kinds", |i| match i / 5000 % 2 {
        0 => segment(i, 1, SYN, b""),
        _ => datagram(i),
    }),
    ("early bytes", |i| {
        let (connection, n) = (i / 200, i % 200);
        segment(connection, if n == 0 { 1 } else { 500 - 2 * n }, ACK, b"x")
    }),
    ("large early segments", |i| {
        segment(i / 20, 1 + i % 20 * 1401, ACK, &[b'x'; 1400])
    }),
    // Early bytes, then what was missing, in connections that stay.
    ("holes that fill", |i| {
        let (connection, n) = (i / 100, i % 100);
        match n {
            0 => segment(connection, 1, ACK, b"x"),
            99 => segment(connection, 2, ACK, &[b'x'; 200]),
            _ => segment(connection, 200 - 2 * n + 3, ACK, b"x"),
        }
    }),
    ("half heads", |i| {
        segment(i, 1, ACK, b"GET /a-rather-long-path-that-does-not-end")
    }),
    ("half heads inside", |i| {
        let head = veil::hide(b"GET /a-rather-long-path-that-does-not-end");
        veiled(i, &[b"\x00o", &head[..]].concat())
    }),
    ("many streams inside", |i| {
        // Each packet opens 20 streams, whose heads do not end.
        let (connection, n) = (i / 40, i % 40);
        let data: Vec<u8> = (n * 20..(n + 1) * 20)
            .flat_map(|number| {
                let head = b"GET /a-rather-long-path-that-does-not-end";
                let message = |kind, data| veil::numbered_message(kind, number as u16, data);
                [message(b'O', b""), message(b'D', head)].concat()
            })
            .collect();
        let mut packet = segment(connection, 1 + n * data.len() as u64, ACK, &data);
        packet[22..24].copy_from_slice(&veil::PORT.to_be_bytes());
        packet
    }),
    ("guesses that wait", |i| {
        // This could become a request.
        let mut packet = segment(i, 1, ACK, b"P");
        packet[22..24].copy_from_slice(&9000u16.to_be_bytes());
        packet
    }),
    ("http2 streams", |i| {
        // Each packet opens as many as fit, with headers that all go into the table.
        let (connection, n) = (i / 40, i % 40);
        let mut data = Vec::new();
        for stream in n * 20..(n + 1) * 20 {
            let path = format!("{stream:040}");
            let block = [b"\x82\x44\x28", path.as_bytes()].concat();
            data.extend([0, 0, block.len() as u8, 1, 4]);
            data.extend((2 * stream as u32 + 1).to_be_bytes());
            data.extend(block);
        }
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let seq = match n {
            0 => 1,
            _ => 1 + preface.len() as u64 + n * data.len() as u64,
        };
        if n == 0 {
            data.splice(0..0, *preface);
        }
        let mut packet = segment(connection, seq, ACK, &data);
        packet[22..24].copy_from_slice(&9000u16.to_be_bytes());
        packet
    }),
    ("heads that grow", |i| {
        let (connection, n) = (i / 40, i % 40);
        match n {
            0 => segment(connection, 1, ACK, b"GET / HTTP/1.1\r\n"),
            _ => segment(connection, 17 + (n - 1) * 1000, ACK, &[b'x'; 1000]),
        }
    }),
    ("tiny fragments", |i| {
        ip(
            (i / 500) as u32,
            17,
            MORE | (2 * (i % 500) as u16 + 1),
            &[0; 8],
        )
    }),
    ("first fragments", |i| ip(i as u32, 17, MORE, &[0; 24])),
    ("later fragments", |i| {
        ip(i as u32, 17, MORE | (i % 8000) as u16 | 1, &[0; 1200])
    }),
];

struct Block(Vec<(u64, Vec<u8>)>);

impl PacketBlock for Block {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn packet(&self, index: usize) -> Packet<'_> {
        let (number, data) = &self.0[index];
        packet(*number, data)
    }
}

fn packet(number: u64, data: &[u8]) -> Packet<'_> {
    Packet {
        number,
        timestamp: Some(Timestamp::from_nanos(number as i64 * 10_000)),
        link_type: LinkType::IPV4,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    }
}

struct Source {
    flood: Flood,
    sent: u64,
    count: u64,
}

impl Capture for Source {
    type Block = Block;
    type Error = Infallible;

    fn next(&mut self, _deadline: Instant) -> Result<Captured<Block>, Infallible> {
        if self.sent == self.count {
            return Ok(Captured::End);
        }
        let numbers = self.sent..self.sent + 100;
        self.sent = numbers.end;
        let packets = numbers.map(|i| (i, (self.flood)(i)));
        Ok(Captured::Block(Block(packets.collect())))
    }

    fn stats(&mut self) -> CaptureStats {
        CaptureStats::default()
    }
}

#[cfg(not(feature = "decrypt"))]
fn with_secrets(registry: mola_core::Registry) -> Pair<()> {
    pair(registry, ())
}

#[cfg(feature = "decrypt")]
fn with_secrets(mut registry: mola_core::Registry) -> Pair<()> {
    use mola_protocols::keys::KeyLog;
    let keys = KeyLog::new();
    for line in RECORDING.lines().filter(|l| !l.starts_with(['<', '>'])) {
        keys.add(line);
    }
    registry.register_stream(tls::Tls::with_keys(keys));
    pair(registry, ())
}

/// How many connections were.
static DECRYPTED: AtomicUsize = AtomicUsize::new(0);

/// How many requests were in HTTP/2.
static HTTP2: AtomicUsize = AtomicUsize::new(0);

fn builder(limit: usize) -> Pair<()> {
    let mut registry = registry();
    veil::register(&mut registry);
    with_secrets(registry)
        // HTTP wherever it can be.
        .graph(|g| {
            let ip = g.start(ipv4::IPV4);
            ip.branch().then(udp::UDP);
            g.on(CONNECTION_PACKET, |(), _| {});
            let tcp = ip.branch().then(tcp::TCP).on(tcp::STREAM_DATA, |_, _| {});
            tcp.branch().then(http::HTTP);
            tcp.branch().then(veil::VEIL).then(http::HTTP);
            let tls = tcp.branch().then(tls::TLS);
            #[cfg(feature = "decrypt")]
            tls.on(tls::DECRYPTED, |(), _| {
                DECRYPTED.fetch_add(1, Ordering::Relaxed);
            });
            tls.then(http::HTTP);
            tcp.branch()
                .then(http2::Http2::new().open_streams())
                .on(http2::REQUEST, |_, _| {
                    HTTP2.fetch_add(1, Ordering::Relaxed);
                })
                .then(Raw::new())
                .then(http::HTTP);
        })
        .defragment()
        .memory(limit)
}

/// What was allocated at most while `run` ran, besides what was there before.
fn peak(run: impl FnOnce()) -> usize {
    let before = NOW.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    run();
    PEAK.load(Ordering::Relaxed) - before
}

/// All in one test, since others would be counted too.
#[test]
fn the_limit_holds() {
    const MB: usize = 1 << 20;
    let (count, limit) = (30_000, 2 * MB);
    for &(name, flood) in FLOODS {
        let mut most = Stats::default();
        let one = peak(|| {
            let mut mola = builder(limit).build().unwrap();
            for i in 0..count {
                mola.process(&packet(i, &flood(i)));
                if i == count / 2 {
                    most = mola.stats();
                }
            }
        });
        assert!(one <= limit, "{name}: {one} bytes with a limit of {limit}");
        // Not because nothing was kept.
        let kept = most.connections.open + most.fragments.open;
        assert!(kept > 5, "{name}: {most:?}");
        let parallel = builder(limit).parallel(2, distribution_keys()).unwrap();
        let several = peak(|| {
            let mut source = Source {
                flood,
                sent: 0,
                count,
            };
            parallel.run(&mut source).unwrap();
        });
        // Threads, and packets on their way.
        let rest = 3 * MB;
        assert!(several <= limit + rest, "{name}: {several} of {limit}");
    }
    assert!(HTTP2.load(Ordering::Relaxed) > 1000);
    let decrypted = DECRYPTED.load(Ordering::Relaxed);
    assert_eq!(decrypted > 1000, cfg!(feature = "decrypt"), "{decrypted}");
}
