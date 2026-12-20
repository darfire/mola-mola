//! Counts what is held for later, with the space that keeping it takes, so that
//! limits mean what they say whatever the traffic.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// What an allocation takes besides its contents, roughly.
pub(crate) const ALLOCATION: usize = 32;

/// A limit in bytes. Clones share it: whatever one uses, the others cannot.
#[derive(Debug, Clone)]
pub(crate) struct Memory {
    /// Only ever used by one thread at a time, which costs no more than a plain
    /// number would.
    used: Arc<AtomicUsize>,
    limit: usize,
}

impl Memory {
    pub fn new(limit: usize) -> Self {
        Self {
            used: Arc::default(),
            limit,
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn fits(&self, more: usize) -> bool {
        self.used.load(Ordering::Relaxed).saturating_add(more) <= self.limit
    }

    pub fn add(&self, bytes: usize) {
        let used = self.used.load(Ordering::Relaxed);
        self.used.store(used + bytes, Ordering::Relaxed);
    }

    pub fn remove(&self, bytes: usize) {
        let used = self.used.load(Ordering::Relaxed);
        debug_assert!(used >= bytes, "gave back more than it took");
        self.used
            .store(used.saturating_sub(bytes), Ordering::Relaxed);
    }
}

/// Buffers, some of them emptied ones that are kept to avoid allocating.
#[derive(Debug)]
pub(crate) struct Pool {
    memory: Memory,
    spare: Vec<Vec<u8>>,
    spare_bytes: usize,
}

/// Most emptied buffers kept for reuse.
const MAX_SPARE: usize = 256;

impl Pool {
    pub fn new(memory: Memory) -> Self {
        Self {
            memory,
            spare: Vec::new(),
            spare_bytes: 0,
        }
    }

    /// Whether there is room for so much more. Gives up spare buffers for it.
    pub fn fits(&mut self, more: usize) -> bool {
        if self.memory.fits(more) {
            return true;
        }
        self.memory.remove(self.spare_bytes);
        self.spare_bytes = 0;
        self.spare.clear();
        self.memory.fits(more)
    }

    /// Adds to a buffer, whether it fits or not. An empty one is replaced by a spare
    /// one.
    pub fn extend(&mut self, buffer: &mut Vec<u8>, bytes: &[u8]) {
        if buffer.capacity() == 0 {
            if let Some(spare) = self.spare.pop() {
                self.spare_bytes -= size(&spare);
                *buffer = spare;
            }
        }
        let before = size(buffer);
        buffer.extend_from_slice(bytes);
        self.memory.add(size(buffer) - before);
    }

    /// Takes back a buffer.
    pub fn give_back(&mut self, mut buffer: Vec<u8>) {
        let size = size(&buffer);
        if size == 0 {
            return;
        }
        let room = self.spare_bytes + size <= self.memory.limit() / 8;
        if room && self.spare.len() < MAX_SPARE {
            buffer.clear();
            self.spare.push(buffer);
            self.spare_bytes += size;
        } else {
            self.memory.remove(size);
        }
    }

    /// Counts something besides the buffers.
    pub fn add(&self, bytes: usize) {
        self.memory.add(bytes);
    }

    pub fn remove(&self, bytes: usize) {
        self.memory.remove(bytes);
    }
}

/// What a buffer takes.
fn size(buffer: &Vec<u8>) -> usize {
    match buffer.capacity() {
        0 => 0,
        capacity => capacity + ALLOCATION,
    }
}

/// How one limit for everything is shared out. See
/// [`Builder::memory`](crate::Builder::memory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shares {
    /// For the distributor.
    pub distributor: usize,
    /// Most connections of each worker.
    pub connections: usize,
    /// For whatever else each worker holds.
    pub held: usize,
}

/// What a worker takes whatever the traffic.
const SCRATCH: usize = 64 << 10;

impl Shares {
    /// `cost` says how much so many connections take. Connections get at most half
    /// of it.
    pub fn new(total: usize, workers: usize, cost: Option<fn(usize) -> usize>) -> Self {
        let distributor = total / 16;
        let each = ((total - distributor) / workers).saturating_sub(SCRATCH);
        let (mut connections, mut taken) = (0, 0);
        if let Some(cost) = cost {
            // The most that a table of some size can have without ever growing: its
            // sizes are powers of two, 7/8 of which can be used, and it needs twice
            // the space of what is in it to reuse what was deleted.
            let mut more = 7;
            while connections == 0 || cost(more) <= each / 2 {
                connections = more;
                more *= 2;
            }
            taken = cost(connections);
        }
        Self {
            distributor,
            connections,
            held: each.saturating_sub(taken),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spare_buffers_make_way() {
        let mut pool = Pool::new(Memory::new(1000));
        let mut buffer = Vec::new();
        pool.extend(&mut buffer, &[1; 50]);
        assert!(!pool.fits(1000 - 50 - ALLOCATION + 1));
        pool.give_back(std::mem::take(&mut buffer));
        assert_eq!(pool.spare.len(), 1);
        assert!(pool.fits(1000));
        assert_eq!(pool.spare.len(), 0);
        // Others that share the limit count.
        let shared = pool.memory.clone();
        shared.add(400);
        assert!(!pool.fits(601));
        shared.remove(400);
        // Too large to keep.
        pool.extend(&mut buffer, &[1; 500]);
        pool.give_back(buffer);
        assert_eq!((pool.spare.len(), pool.fits(1000)), (0, true));
    }

    #[test]
    fn shares_never_add_up_to_more() {
        for total in [0, 1 << 20, 100 << 20, 5 << 30] {
            for workers in [1, 7] {
                let shares = Shares::new(total, workers, Some(|n| n * 1000));
                assert!(shares.connections >= 7);
                if total >= 10 << 20 {
                    let each = shares.connections * 1000 + shares.held;
                    assert!(each * workers + shares.distributor <= total);
                    assert!(shares.connections * 1000 * 4 * workers > total * 9 / 10 - (4 << 20));
                }
            }
        }
    }
}
