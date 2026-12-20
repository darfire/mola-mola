//! One limit for everything holds, whatever the traffic.

#![allow(unsafe_code)] // To count what is allocated.

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use mola_core::{
    Builder, CONNECTION_PACKET, Capture, CaptureStats, Captured, LinkType, Mola, Packet,
    PacketBlock, STREAM_DATA, Stats, Timestamp,
};
use mola_protocols::{flow_keys, http, registry};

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

const FLOODS: [(&str, Flood); 11] = [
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

fn builder(limit: usize) -> Builder<()> {
    let mut registry = registry();
    veil::register(&mut registry);
    Mola::new(registry)
        .on(veil::OPENED, |_, opened| opened.read_as(http::HTTP))
        .on(CONNECTION_PACKET, |(), _| {})
        .on(STREAM_DATA, |_, _| {})
        .on(http::REQUEST, |_, _| {})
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
    for (name, flood) in FLOODS {
        let mut most = Stats::default();
        let one = peak(|| {
            let mut mola = builder(limit).build(()).unwrap();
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
        let parallel = builder(limit).parallel(2, flow_keys()).unwrap();
        let several = peak(|| {
            let mut source = Source {
                flood,
                sent: 0,
                count,
            };
            parallel.run_capture(&mut source, |_| ()).unwrap();
        });
        // Threads, and packets on their way.
        let rest = 3 * MB;
        assert!(several <= limit + rest, "{name}: {several} of {limit}");
    }
}
