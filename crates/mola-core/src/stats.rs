//! What a run has done so far, readable from any thread while it goes on.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{CaptureStats, ConnectionStats, ProtocolId, ReassemblyStats};

/// What one [`Mola`](crate::Mola), or one worker, has done so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    /// Packets analyzed, whether the filter let them through or not.
    pub packets: u64,
    /// Their bytes, as they were on the wire.
    pub bytes: u64,
    /// How many layers and streams each protocol's dissector gave up on, for those
    /// that did. Only as far as anybody needed them looked at.
    pub errors: Vec<(ProtocolId, u64)>,
    /// Layers left out since their checksum is wrong, which are among the errors too. Zero
    /// without [`Builder::verify_checksums`](crate::Builder::verify_checksums).
    pub bad_checksums: u64,
    /// Panics caught, if [`PANICKED`](crate::PANICKED) is registered; at most 16 for
    /// each packet.
    pub panics: u64,
    /// Connections and their streams. All zero if no event needs them.
    pub connections: ConnectionStats,
    /// Fragmented payloads. All zero if neither the filter nor an event needs them.
    pub fragments: ReassemblyStats,
}

impl Stats {
    /// Adds what another worker did.
    pub fn add(&mut self, other: &Stats) {
        self.packets += other.packets;
        self.bytes += other.bytes;
        for &(protocol, count) in &other.errors {
            self.add_errors(protocol, count);
        }
        self.bad_checksums += other.bad_checksums;
        self.panics += other.panics;
        self.connections.add(&other.connections);
        self.fragments.add(&other.fragments);
    }

    pub(crate) fn add_errors(&mut self, protocol: ProtocolId, count: u64) {
        match self.errors.iter_mut().find(|(p, _)| *p == protocol) {
            Some((_, sum)) => *sum += count,
            None if count > 0 => self.errors.push((protocol, count)),
            None => {}
        }
    }
}

/// What a run on several workers has done so far. See [`Metrics`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunStats {
    /// Packets taken from the source, and those that it lost.
    pub capture: CaptureStats,
    /// Packets that [`distribute_only`](crate::Parallel::distribute_only) kept from
    /// the workers.
    pub filtered_out: u64,
    /// Fragments held back now, until the first of their payload tells where they
    /// go.
    pub fragments_waiting: usize,
    /// Panics caught in [custom distribution keys](crate::DistributionKey::custom), which no event
    /// reports.
    pub key_panics: u64,
    /// Each worker, in order. One with much more than the others has a connection
    /// that cannot be split, or a distribution key that spreads badly.
    pub workers: Vec<Stats>,
}

impl RunStats {
    /// All workers together.
    pub fn total(&self) -> Stats {
        let mut total = Stats::default();
        self.workers.iter().for_each(|stats| total.add(stats));
        total
    }
}

/// Shows what a run is doing, from any thread. Made by
/// [`Parallel::metrics`](crate::Parallel::metrics).
///
/// ```
/// # use mola_core::*;
/// # fn example(parallel: Parallel<()>, capture: &mut impl Capture) {
/// let metrics = parallel.metrics();
/// std::thread::spawn(move || {
///     loop {
///         std::thread::sleep(std::time::Duration::from_secs(10));
///         let now = metrics.read();
///         let total = now.total();
///         println!("{} packets, {} lost", total.packets, now.capture.dropped);
///         println!("{} connections", total.connections.open);
///     }
/// });
/// let run = parallel.run_capture(capture, |_| ());
/// # }
/// ```
///
/// Reading never holds up a worker for longer than a copy takes. Workers tell what
/// they did after each batch of up to 256 packets, or each block, and when
/// time passes on a quiet link: packets still on their way are not counted yet.
#[derive(Debug, Clone)]
pub struct Metrics {
    pub(crate) board: Arc<Board>,
}

impl Metrics {
    /// The current run, or else the last one. If several runs of one
    /// [`Parallel`](crate::Parallel) go on at once, they overwrite each other.
    pub fn read(&self) -> RunStats {
        let mut stats = lock(&self.board.source).clone();
        let workers = self.board.workers.iter();
        stats.workers = workers.map(|stats| lock(stats).clone()).collect();
        stats
    }
}

/// Where the threads of a run write what they did.
#[derive(Debug)]
pub(crate) struct Board {
    /// What the capture and the distributor did. Its `workers` stay empty.
    source: Mutex<RunStats>,
    workers: Box<[Mutex<Stats>]>,
}

impl Board {
    pub fn new(workers: usize) -> Arc<Self> {
        Arc::new(Self {
            source: Mutex::default(),
            workers: (0..workers).map(|_| Mutex::default()).collect(),
        })
    }

    /// Starts over, for a new run.
    pub fn clear(&self) {
        *self.source() = RunStats::default();
        for worker in 0..self.workers.len() {
            *self.worker(worker) = Stats::default();
        }
    }

    pub fn source(&self) -> MutexGuard<'_, RunStats> {
        lock(&self.source)
    }

    pub fn worker(&self, worker: usize) -> MutexGuard<'_, Stats> {
        lock(&self.workers[worker])
    }
}

/// Numbers stay readable whatever happened to whoever wrote them.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
