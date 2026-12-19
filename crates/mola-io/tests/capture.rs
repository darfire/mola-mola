//! Reads captures assembled byte by byte, in both byte orders.

use std::io::{self, Read};

use mola_core::{LinkType, Packet, Timestamp};
use mola_io::{CHUNK_SIZE, CaptureReader, CaptureSlice, ChunkReader, ReadError};

/// Builds captures in one byte order.
struct Writer {
    big: bool,
    out: Vec<u8>,
}

impl Writer {
    fn new(big: bool) -> Self {
        let out = Vec::new();
        Self { big, out }
    }

    fn u16(&mut self, v: u16) -> &mut Self {
        let bytes = if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.raw(&bytes)
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        let bytes = if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.raw(&bytes)
    }

    fn i64(&mut self, v: i64) -> &mut Self {
        let bytes = if self.big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.raw(&bytes)
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.out.extend_from_slice(bytes);
        self
    }

    fn pcap_header(&mut self, magic: u32, link_type: u32) -> &mut Self {
        self.u32(magic).u16(2).u16(4).u32(0).u32(0).u32(65535);
        self.u32(link_type)
    }

    fn pcap_packet(&mut self, seconds: u32, ticks: u32, original: u32, data: &[u8]) -> &mut Self {
        self.u32(seconds).u32(ticks).u32(data.len() as u32);
        self.u32(original).raw(data)
    }

    fn block(&mut self, kind: u32, body: impl Fn(&mut Writer)) -> &mut Self {
        let mut w = Writer::new(self.big);
        body(&mut w);
        w.out.resize(w.out.len().next_multiple_of(4), 0);
        let len = w.out.len() as u32 + 12;
        self.u32(kind).u32(len).raw(&w.out).u32(len)
    }

    fn section(&mut self) -> &mut Self {
        self.block(0x0a0d_0d0a, |w| {
            w.u32(0x1a2b_3c4d).u16(1).u16(0).i64(-1);
        })
    }

    fn interface(&mut self, link_type: u16, snap_len: u32) -> &mut Self {
        self.block(1, |w| {
            w.u16(link_type).u16(0).u32(snap_len);
        })
    }

    fn enhanced(&mut self, interface: u32, ticks: u64, original: u32, data: &[u8]) -> &mut Self {
        self.block(6, |w| {
            w.u32(interface).u32((ticks >> 32) as u32).u32(ticks as u32);
            w.u32(data.len() as u32).u32(original).raw(data);
        })
    }
}

type Row = (Option<i64>, u16, u32, u32, Vec<u8>);

fn row(p: Packet<'_>) -> Row {
    (
        p.timestamp.map(Timestamp::as_nanos),
        p.link_type.0,
        p.interface,
        p.original_len,
        p.data.to_vec(),
    )
}

/// Every packet up to the end or the first error. Checks that both readers
/// agree.
fn read(bytes: &[u8]) -> (Vec<Row>, Result<(), ReadError>) {
    let streamed = read_stream(bytes);
    let sliced = read_slice(bytes);
    assert_eq!(format!("{streamed:?}"), format!("{sliced:?}"));
    for size in [1, 7, 64, CHUNK_SIZE] {
        let chunked = read_chunks(bytes, size);
        assert_eq!(
            format!("{chunked:?}"),
            format!("{sliced:?}"),
            "chunks of {size}"
        );
    }
    streamed
}

/// Reads every chunk first and keeps them, so that later reads cannot have
/// spoiled earlier packets.
fn read_chunks(bytes: &[u8], size: usize) -> (Vec<Row>, Result<(), ReadError>) {
    let mut reader = match ChunkReader::with_chunk_size(bytes, size) {
        Ok(reader) => reader,
        Err(error) => return (Vec::new(), Err(error)),
    };
    let mut chunks = Vec::new();
    let result = loop {
        match reader.next_chunk() {
            Ok(Some(chunk)) => chunks.push(chunk),
            Ok(None) => break Ok(()),
            Err(error) => {
                assert!(matches!(reader.next_chunk(), Ok(None)), "errors are final");
                break Err(error);
            }
        }
    };
    let rows: Vec<Row> = chunks.iter().flat_map(|c| c.packets()).map(row).collect();
    let numbers: Vec<u64> = chunks
        .iter()
        .flat_map(|c| c.packets())
        .map(|p| p.number)
        .collect();
    assert_eq!(numbers, (1..=rows.len() as u64).collect::<Vec<_>>());
    (rows, result)
}

fn read_slice(bytes: &[u8]) -> (Vec<Row>, Result<(), ReadError>) {
    let mut rows = Vec::new();
    let mut packets = match CaptureSlice::new(bytes) {
        Ok(packets) => packets,
        Err(error) => return (rows, Err(error)),
    };
    while let Some(packet) = packets.next() {
        match packet {
            Ok(packet) => {
                assert_eq!(packet.number, rows.len() as u64 + 1);
                rows.push(row(packet));
            }
            Err(error) => {
                assert!(packets.next().is_none(), "errors are final");
                return (rows, Err(error));
            }
        }
    }
    (rows, Ok(()))
}

fn read_stream(source: impl Read) -> (Vec<Row>, Result<(), ReadError>) {
    let mut rows = Vec::new();
    let mut reader = match CaptureReader::new(source) {
        Ok(reader) => reader,
        Err(error) => return (rows, Err(error)),
    };
    loop {
        match reader.next_packet() {
            Ok(Some(packet)) => {
                assert_eq!(packet.number, rows.len() as u64 + 1);
                rows.push(row(packet));
            }
            Ok(None) => return (rows, Ok(())),
            Err(error) => {
                assert!(matches!(reader.next_packet(), Ok(None)), "errors are final");
                return (rows, Err(error));
            }
        }
    }
}

fn read_all(bytes: &[u8]) -> Vec<Row> {
    let (rows, result) = read(bytes);
    result.expect("capture is valid");
    rows
}

#[test]
fn pcap_in_either_byte_order_and_resolution() {
    for big in [false, true] {
        for (magic, nanos) in [(0xa1b2_c3d4, 7_000), (0xa1b2_3c4d, 7)] {
            let mut w = Writer::new(big);
            // The upper bits say that frames end in a 4-byte checksum.
            w.pcap_header(magic, 0x4400_0001)
                .pcap_packet(3, 7, 100, b"abc")
                .pcap_packet(4, 0, 0, b"");
            let expected = [
                (Some(3_000_000_000 + nanos), 1, 0, 100, b"abc".to_vec()),
                (Some(4_000_000_000), 1, 0, 0, vec![]),
            ];
            assert_eq!(read_all(&w.out), expected);
        }
    }
}

#[test]
fn pcapng_packet_blocks_in_either_byte_order() {
    for big in [false, true] {
        let mut w = Writer::new(big);
        w.section()
            .interface(LinkType::ETHERNET.0, 4)
            .interface(LinkType::RAW_IP.0, 0)
            .block(0x0bad, |w| {
                w.raw(b"a block to ignore");
            })
            .enhanced(1, 5_000_000_001, 9, b"hello")
            .block(3, |w| {
                w.u32(6).raw(b"snap");
            })
            .block(2, |w| {
                w.u16(1).u16(0).u32(0).u32(2).u32(1).u32(1).raw(b"z");
            });
        let expected = [
            (Some(5_000_000_001_000), 101, 1, 9, b"hello".to_vec()),
            (None, 1, 0, 6, b"snap".to_vec()),
            (Some(2_000), 101, 1, 1, b"z".to_vec()),
        ];
        assert_eq!(read_all(&w.out), expected);
    }
}

#[test]
fn pcapng_sections_can_change_byte_order_and_restart_interfaces() {
    let mut w = Writer::new(false);
    w.section()
        .interface(1, 0)
        .interface(1, 0)
        .enhanced(1, 0, 1, b"a");
    w.big = true;
    w.section().interface(101, 0).enhanced(0, 0, 1, b"b");
    let seen: Vec<_> = read_all(&w.out).into_iter().map(|r| (r.1, r.2)).collect();
    assert_eq!(seen, [(1, 1), (101, 2)]);
}

#[test]
fn pcapng_timestamp_options() {
    let timestamp = |resolution: u8, offset: i64, ticks: u64| {
        let mut w = Writer::new(false);
        w.section()
            .block(1, |w| {
                w.u16(1).u16(0).u32(0);
                w.u16(9).u16(1).raw(&[resolution, 0, 0, 0]);
                w.u16(14).u16(8).i64(offset);
                w.u16(0).u16(0);
            })
            .enhanced(0, ticks, 0, b"");
        read_all(&w.out)[0].0.unwrap()
    };
    assert_eq!(timestamp(9, 0, 42), 42);
    assert_eq!(timestamp(0, 0, 2), 2_000_000_000);
    assert_eq!(timestamp(12, 0, 42_999), 42);
    assert_eq!(timestamp(0x81, 0, 3), 1_500_000_000);
    assert_eq!(timestamp(9, -1, 1), -999_999_999);
    // Absurd values saturate instead of overflowing.
    assert_eq!(timestamp(127, 0, u64::MAX), 0);
    assert_eq!(timestamp(0xff, 0, u64::MAX), 0);
    assert_eq!(timestamp(0, i64::MAX, u64::MAX), i64::MAX);
    assert_eq!(timestamp(0, i64::MIN, 0), i64::MIN);
}

#[test]
fn every_cut_point_keeps_whole_packets_and_never_panics() {
    let mut pcap = Writer::new(false);
    pcap.pcap_header(0xa1b2_c3d4, 1)
        .pcap_packet(0, 0, 3, b"abc")
        .pcap_packet(0, 0, 3, b"def");
    let mut pcapng = Writer::new(true);
    pcapng
        .section()
        .interface(1, 0)
        .enhanced(0, 0, 3, b"abc")
        .enhanced(0, 0, 3, b"def");
    for capture in [pcap.out, pcapng.out] {
        let whole = read_all(&capture);
        for cut in 0..capture.len() {
            let (rows, result) = read(&capture[..cut]);
            assert!(whole.starts_with(&rows));
            assert!(rows.len() < whole.len());
            if let Err(error) = result {
                assert!(matches!(error, ReadError::Truncated), "{cut}: {error}");
            }
        }
    }
}

#[test]
fn every_corrupt_byte_is_survived() {
    let mut w = Writer::new(false);
    w.section().interface(1, 0).enhanced(0, 0, 3, b"abc");
    for at in 0..w.out.len() {
        for value in [0, 1, 0x7f, 0xff] {
            let mut corrupt = w.out.clone();
            corrupt[at] = value;
            let _ = read(&corrupt);
        }
    }
}

#[test]
fn bad_captures_are_explained() {
    let error = |w: &Writer| read(&w.out).1.unwrap_err();
    let mut w = Writer::new(false);
    w.raw(b"GIF89a, not a capture");
    assert!(matches!(error(&w), ReadError::UnknownFormat));

    let mut w = Writer::new(false);
    w.section().enhanced(0, 0, 1, b"a");
    assert!(matches!(error(&w), ReadError::Invalid(_)));

    let mut w = Writer::new(false);
    w.pcap_header(0xa1b2_c3d4, 1)
        .u32(0)
        .u32(0)
        .u32(u32::MAX)
        .u32(0);
    assert!(matches!(error(&w), ReadError::Invalid(_)));
}

#[test]
fn slices_point_into_the_capture() {
    let mut w = Writer::new(false);
    w.section().interface(1, 0).enhanced(0, 0, 3, b"abc");
    let packets: Vec<_> = CaptureSlice::new(&w.out).unwrap().collect();
    let data = packets[0].as_ref().unwrap().data;
    assert!(w.out.as_ptr_range().contains(&data.as_ptr()));
}

/// Returns a few bytes at a time, with interruptions, like a slow pipe.
struct Trickle<'a>(&'a [u8], usize);

impl Read for Trickle<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.1 += 1;
        if self.1 % 3 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let len = out.len().min(self.1 % 1000 + 1);
        self.0.read(&mut out[..len])
    }
}

#[test]
fn packets_survive_any_split_between_reads() {
    let mut w = Writer::new(false);
    w.pcap_header(0xa1b2_c3d4, 1);
    // Small packets, and some larger than the initial buffer.
    for i in 0..300u32 {
        let len = if i % 100 == 99 { 200_000 } else { i * 7 };
        w.pcap_packet(i, 0, len, &vec![i as u8; len as usize]);
    }
    let (rows, result) = read_stream(Trickle(&w.out, 0));
    result.unwrap();
    assert!(rows == read_all(&w.out), "packets differ");
    assert_eq!(rows.len(), 300);
}
