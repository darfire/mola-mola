//! Where packets come from, whatever that is.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{Packet, PacketBlock, Timestamp};

/// A source of packets, such as a capture file or a network interface. Implement it
/// to add one, and pass it to [`Mola::run`](crate::Mola::run) or
/// [`Parallel::run`](crate::Parallel::run).
///
/// Packets come in blocks, which workers read in place: nothing is copied. A block
/// is dropped once every worker is done with it, on any thread, and that is when its
/// memory can be used again. Nothing keeps a block for longer, so a source with few
/// of them, such as a ring shared with the kernel, gets them back as fast as
/// workers work.
pub trait Capture {
    /// Packets that share memory.
    type Block: PacketBlock;
    /// Why the source may fail.
    type Error: std::error::Error;

    /// Waits for the next packets, until `deadline` at most.
    ///
    /// Live sources should return what they have rather than wait for a block to
    /// fill up. Sources that never wait for long, such as files, can ignore the
    /// deadline. After an error or the end, there is nothing more.
    fn next(&mut self, deadline: Instant) -> Result<Captured<Self::Block>, Self::Error>;

    /// What came in so far.
    fn stats(&mut self) -> CaptureStats;
}

/// What a [`Capture`] has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Captured<B> {
    /// Some packets.
    Block(B),
    /// Nothing new by the deadline.
    Idle,
    /// Nothing more, ever.
    End,
}

/// How many packets a [`Capture`] saw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureStats {
    /// Packets handed over.
    pub received: u64,
    /// Packets lost because they were not taken in time, as far as the source
    /// knows. Always 0 for files.
    pub dropped: u64,
}

/// What came of [`Parallel::run`](crate::Parallel::run).
#[derive(Debug)]
pub struct CaptureRun<S, E> {
    /// Each worker's state, in worker order.
    pub states: Vec<S>,
    /// Why the capture stopped, unless it came to its end. The states have
    /// everything up to there.
    pub error: Option<E>,
}

/// Packets already in memory, as a [`Capture`]. Made from anything that iterates over
/// them.
///
/// They are lent, not copied.
///
/// ```
/// # use mola_core::*;
/// # fn example(parallel: Parallel<u64>, packets: Vec<Packet<'_>>) -> Result<(), WorkerPanicked> {
/// let run = parallel.run(&mut MemoryCapture::new(packets), |_worker| 0)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct MemoryCapture<I> {
    packets: I,
    block_size: usize,
    received: u64,
}

/// Packets per block of [`MemoryCapture`], unless it is told otherwise. Workers
/// get their share of each block at once, so blocks much smaller make for more
/// messages between threads, and much larger for workers waiting longer.
const BLOCK_SIZE: usize = 4096;

impl<I> MemoryCapture<I> {
    /// Hands out these packets, 4096 at a time.
    pub fn new(packets: impl IntoIterator<IntoIter = I>) -> Self {
        Self {
            packets: packets.into_iter(),
            block_size: BLOCK_SIZE,
            received: 0,
        }
    }

    /// Hands them out this many at a time instead, at least one. Each worker of a
    /// [`Parallel`](crate::Parallel) run gets its share of a block at once.
    pub fn block_size(mut self, packets: usize) -> Self {
        self.block_size = packets.max(1);
        self
    }
}

impl<'p, I: Iterator<Item = Packet<'p>>> Capture for MemoryCapture<I> {
    type Block = Vec<Packet<'p>>;
    type Error = Infallible;

    fn next(&mut self, _deadline: Instant) -> Result<Captured<Self::Block>, Infallible> {
        let block: Vec<_> = self.packets.by_ref().take(self.block_size).collect();
        self.received += block.len() as u64;
        Ok(match block.is_empty() {
            true => Captured::End,
            false => Captured::Block(block),
        })
    }

    fn stats(&mut self) -> CaptureStats {
        CaptureStats {
            received: self.received,
            dropped: 0,
        }
    }
}

/// Another [`Capture`], until a flag is set. The way to end a live one, such as from
/// another thread or on a signal.
///
/// ```
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicBool, Ordering};
/// use std::time::Instant;
///
/// use mola_core::{Capture, Captured, MemoryCapture, Until};
///
/// let stop = Arc::new(AtomicBool::new(false));
/// let mut capture = Until::new(MemoryCapture::new([]), Arc::clone(&stop));
/// stop.store(true, Ordering::Relaxed);
/// assert_eq!(capture.next(Instant::now()).unwrap(), Captured::End);
/// ```
#[derive(Debug, Clone)]
pub struct Until<C> {
    capture: C,
    stop: Arc<AtomicBool>,
}

/// How long a quiet capture may keep [`Until`] from noticing its flag.
const LOOK: Duration = Duration::from_millis(100);

impl<C> Until<C> {
    /// Ends `capture` soon after `stop` is set.
    pub fn new(capture: C, stop: Arc<AtomicBool>) -> Self {
        Self { capture, stop }
    }
}

impl<C: Capture> Capture for Until<C> {
    type Block = C::Block;
    type Error = C::Error;

    fn next(&mut self, deadline: Instant) -> Result<Captured<C::Block>, C::Error> {
        while !self.stop.load(Ordering::Relaxed) {
            let look = Instant::now() + LOOK;
            match self.capture.next(deadline.min(look))? {
                Captured::Idle if look < deadline => {}
                found => return Ok(found),
            }
        }
        Ok(Captured::End)
    }

    fn stats(&mut self) -> CaptureStats {
        self.capture.stats()
    }
}

/// What to do next in a run.
pub(crate) enum Pulled<B> {
    Block(B),
    /// Nothing came for a while, and this is the time.
    Time(Timestamp),
}

/// How long a quiet capture may keep workers from noticing timeouts.
const IDLE: Duration = Duration::from_secs(1);

/// Takes in a capture, until it ends or `step` returns false. Returns the error that
/// ended it, if any. `count` gets the capture's numbers along the way.
pub(crate) fn pull<C: Capture>(
    capture: &mut C,
    count: impl Fn(CaptureStats),
    mut step: impl FnMut(Pulled<C::Block>) -> bool,
) -> Option<C::Error> {
    // The last capture time, and when it was handed over. In between, time goes on
    // as it does here. The time of day would not do: a program may be passing on an
    // old capture.
    let mut last: Option<(Timestamp, Instant)> = None;
    loop {
        let next = capture.next(Instant::now() + IDLE);
        count(capture.stats());
        let next = match next {
            Ok(Captured::Block(block)) => {
                let end = block.len().checked_sub(1).map(|i| block.packet(i));
                if let Some(time) = end.and_then(|packet| packet.timestamp) {
                    last = Some((time, Instant::now()));
                }
                Pulled::Block(block)
            }
            Ok(Captured::Idle) => {
                let Some((time, at)) = last else {
                    continue;
                };
                let waited = i64::try_from(at.elapsed().as_nanos()).unwrap_or(i64::MAX);
                let now = time.as_nanos().saturating_add(waited);
                Pulled::Time(Timestamp::from_nanos(now))
            }
            Ok(Captured::End) => return None,
            Err(error) => return Some(error),
        };
        if !step(next) {
            return None;
        }
    }
}
