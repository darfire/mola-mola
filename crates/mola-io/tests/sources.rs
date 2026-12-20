//! Captures that arrive bit by bit, as from another program.

use std::io::Read;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use mola_core::{Capture, Captured, PacketBlock};
use mola_io::{Background, CaptureSlice, ChunkReader, ReadError};

/// A pcap capture of one-byte packets: its header, then each packet.
fn pcap(packets: u8) -> Vec<Vec<u8>> {
    let words = |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
    let mut parts = vec![words(&[0xa1b2_c3d4, 0x0004_0002, 0, 0, 65535, 1])];
    for n in 0..packets {
        let mut record = words(&[n.into(), 0, 1, 1]);
        record.push(n);
        parts.push(record);
    }
    parts
}

/// The same, in pcapng, with a block of no interest after each packet.
fn pcapng(packets: u8) -> Vec<Vec<u8>> {
    let block = |kind: u32, words: &[u32]| {
        let len = 12 + 4 * words.len() as u32;
        let all = [&[kind, len], words, &[len]].concat();
        all.iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let start = block(0x0a0d_0d0a, &[0x1a2b_3c4d, 1, u32::MAX, u32::MAX]);
    let mut parts = vec![[start, block(1, &[1, 0])].concat()];
    for n in 0..packets {
        let packet = block(6, &[0, 0, n.into(), 1, 1, n.into()]);
        parts.push([packet, block(5, &[7])].concat());
    }
    parts
}

/// Each read gets what was sent at once, and waits if there is nothing.
struct Pipe {
    receive: Receiver<Vec<u8>>,
    rest: Vec<u8>,
}

impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.rest.is_empty() {
            self.rest = self.receive.recv().unwrap_or_default();
        }
        let len = self.rest.len().min(buffer.len());
        buffer[..len].copy_from_slice(&self.rest[..len]);
        self.rest.drain(..len);
        Ok(len)
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn bytes(block: &impl PacketBlock) -> Vec<u8> {
    (0..block.len()).map(|i| block.packet(i).data[0]).collect()
}

#[test]
fn packets_do_not_wait_for_more() {
    for parts in [pcap(4), pcapng(4)] {
        let (send, receive) = channel();
        let pipe = Pipe {
            receive,
            rest: Vec::new(),
        };
        let mut capture = Background::new(|| ChunkReader::new(pipe));
        send.send(parts[0].clone()).unwrap();
        let mut take = || match capture.next(soon()) {
            Ok(Captured::Block(block)) => bytes(&block),
            other => panic!("{other:?}"),
        };
        // Each is sent only once the one before was taken.
        send.send(parts[1].clone()).unwrap();
        assert_eq!(take(), [0]);
        // The second comes with half of the third.
        let (half, other) = parts[3].split_at(9);
        send.send([&parts[2], half].concat()).unwrap();
        assert_eq!(take(), [1]);
        send.send([other, &parts[4]].concat()).unwrap();
        assert_eq!(take(), [2, 3]);
        // Nothing comes, and the deadline is kept.
        let start = Instant::now();
        let quiet = capture.next(start + Duration::from_millis(30));
        assert!(matches!(quiet, Ok(Captured::Idle)), "{quiet:?}");
        assert!(start.elapsed() >= Duration::from_millis(30));
        drop(send);
        for _ in 0..2 {
            assert!(matches!(capture.next(soon()), Ok(Captured::End)));
        }
        assert_eq!(capture.stats().received, 4);
    }
}

#[test]
fn errors_come_after_the_packets_before_them() {
    let mut cut = pcap(3).concat();
    cut.pop();
    let check = |mut next: Box<dyn FnMut() -> Result<Option<Vec<u8>>, ReadError> + '_>| {
        assert_eq!(next().unwrap(), Some(vec![0, 1]));
        assert!(matches!(next(), Err(ReadError::Truncated)));
        assert_eq!(next().unwrap(), None);
    };
    fn one<C: Capture<Error = ReadError>>(capture: &mut C) -> Result<Option<Vec<u8>>, ReadError> {
        Ok(match capture.next(soon())? {
            Captured::Block(block) => Some(bytes(&block)),
            Captured::End => None,
            Captured::Idle => panic!("not quiet"),
        })
    }
    let mut slice = CaptureSlice::new(&cut).unwrap();
    check(Box::new(|| one(&mut slice)));
    let mut chunks = ChunkReader::new(&cut[..]).unwrap();
    check(Box::new(|| one(&mut chunks)));
    let owned = std::io::Cursor::new(cut.clone());
    let mut background = Background::new(|| ChunkReader::new(owned));
    check(Box::new(|| one(&mut background)));
}

#[test]
fn failing_to_open_is_an_error_too() {
    let mut capture = Background::new(|| ChunkReader::new(&b"not a capture"[..]));
    let first = capture.next(soon());
    assert!(matches!(first, Err(ReadError::UnknownFormat)), "{first:?}");
    assert!(matches!(capture.next(soon()), Ok(Captured::End)));
}
