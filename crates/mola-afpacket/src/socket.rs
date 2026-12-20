//! The capture itself.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mola_core::{Capture, CaptureStats, Captured, PacketBlock};

use crate::ring::{Block, RESERVE, Ring};
use crate::sys;

/// How to capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Whether to see packets for other machines too, as far as the network brings
    /// them here. On by default. Does not apply to a capture on every interface.
    pub promiscuous: bool,
    /// Memory to share with the kernel: how much traffic can wait while workers are
    /// busy. 64 MiB by default.
    pub memory: usize,
    /// How much of it to hand over at a time. Rounded up to a power of two, and at
    /// least 64 KiB. Longer packets are cut. 1 MiB by default.
    pub block_size: usize,
    /// How long a packet may wait for others to fill up its block. 20 ms by
    /// default.
    pub latency: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            promiscuous: true,
            memory: 64 << 20,
            block_size: 1 << 20,
            latency: Duration::from_millis(20),
        }
    }
}

/// Captures packets from a network interface, with
/// [`Parallel::run_capture`](mola_core::Parallel::run_capture).
///
/// ```no_run
/// use mola_afpacket::AfPacket;
///
/// let mut capture = AfPacket::open("eth0")?;
/// # let _ = &mut capture;
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// Sees what this machine sends as well as what it receives, each packet once. VLAN
/// tags that the network card took out are put back. The network card, or the kernel,
/// may have joined TCP segments, or not have split them yet: packets can then be
/// larger than any on the wire. [`Packet::checksums`](mola_core::Packet::checksums) says
/// if theirs are not filled in.
///
/// If workers cannot keep up, the ring fills up and the kernel drops packets, which
/// [`stats`](Capture::stats) tells. If the interface goes down, the capture ends with
/// an error.
#[derive(Debug)]
pub struct AfPacket {
    ring: Arc<Ring>,
    /// The block that the kernel fills next.
    next: usize,
    received: u64,
    dropped: u64,
    finished: bool,
}

/// How long to wait when only workers can change something.
const PAUSE: Duration = Duration::from_micros(100);

/// Enough for any packet's headers, which is all that the kernel checks.
const FRAME_SIZE: usize = 2048;

impl AfPacket {
    /// Captures on one interface, such as `eth0`.
    pub fn open(interface: &str) -> io::Result<Self> {
        Self::with_settings(Some(interface), Settings::default())
    }

    /// Captures on every interface. [`Packet::interface`](mola_core::Packet::interface)
    /// then says which, by the system's number for it.
    pub fn open_all() -> io::Result<Self> {
        Self::with_settings(None, Settings::default())
    }

    /// Captures on one interface, or on all of them.
    pub fn with_settings(interface: Option<&str>, settings: Settings) -> io::Result<Self> {
        let number = match interface {
            Some(name) => {
                sys::interface_number(name).map_err(|e| explain(e, &format!("interface {name}")))?
            }
            None => 0,
        };
        let socket = sys::packet_socket().map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => {
                explain(error, "capturing takes root or CAP_NET_RAW")
            }
            _ => error,
        })?;
        sys::set(&socket, sys::PACKET_VERSION, &sys::TPACKET_V3)?;
        sys::set(&socket, sys::PACKET_RESERVE, &(RESERVE as u32))?;

        let block_size = settings
            .block_size
            .clamp(64 << 10, 1 << 30)
            .next_power_of_two();
        let blocks = (settings.memory / block_size).max(2);
        let latency = settings.latency.as_millis().clamp(1, 60_000) as u32;
        let too_large = |_| io::Error::new(io::ErrorKind::InvalidInput, "too much memory");
        let request = sys::RingRequest {
            block_size: block_size as u32,
            blocks: blocks.try_into().map_err(too_large)?,
            frame_size: FRAME_SIZE as u32,
            frames: (blocks * (block_size / FRAME_SIZE))
                .try_into()
                .map_err(too_large)?,
            retire_after: latency,
            ..sys::RingRequest::default()
        };
        sys::set(&socket, sys::PACKET_RX_RING, &request)
            .map_err(|e| explain(e, "memory for packets"))?;
        let ring = Ring::map(socket, block_size, blocks)?;

        if settings.promiscuous && number != 0 {
            let membership = sys::Membership {
                interface: number,
                kind: sys::PACKET_MR_PROMISC,
                ..sys::Membership::default()
            };
            sys::set(&ring.socket, sys::PACKET_ADD_MEMBERSHIP, &membership)?;
        }
        // Packets come from here on.
        let address = sys::LinkAddress {
            family: sys::AF_PACKET as u16,
            protocol: sys::ETH_P_ALL.to_be(),
            interface: number,
            ..sys::LinkAddress::default()
        };
        sys::bind(&ring.socket, &address)?;
        Ok(Self {
            ring: Arc::new(ring),
            next: 0,
            received: 0,
            dropped: 0,
            finished: false,
        })
    }

    fn wait(&mut self, deadline: Instant) -> io::Result<()> {
        let left = deadline.saturating_duration_since(Instant::now());
        if self.ring.is_taken(self.next) {
            // Every block is in use. The kernel has nowhere to put packets.
            std::thread::sleep(left.min(PAUSE));
            return Ok(());
        }
        // Rounded up, so as not to wait for nothing at the end.
        let milliseconds = left.as_micros().div_ceil(1000);
        let found = sys::poll(
            &self.ring.socket,
            milliseconds.try_into().unwrap_or(i32::MAX),
        )?;
        if found & sys::POLLERR != 0 {
            if let Some(error) = sys::pending_error(&self.ring.socket) {
                return Err(error);
            }
        }
        let last = self.next.checked_sub(1).unwrap_or(self.ring.blocks() - 1);
        if found != 0 && self.ring.is_taken(last) {
            // Says there are packets for as long as the last block is in use, even if
            // there is no other. Do not ask all the time.
            std::thread::sleep(left.min(PAUSE));
        }
        Ok(())
    }
}

fn explain(error: io::Error, what: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

impl Capture for AfPacket {
    type Block = Block;
    type Error = io::Error;

    fn next(&mut self, deadline: Instant) -> io::Result<Captured<Block>> {
        while !self.finished {
            if let Some(block) = self.ring.take(self.next, &mut self.received) {
                self.next = (self.next + 1) % self.ring.blocks();
                if !block.is_empty() {
                    return Ok(Captured::Block(block));
                }
                continue;
            }
            if Instant::now() >= deadline {
                return Ok(Captured::Idle);
            }
            if let Err(error) = self.wait(deadline) {
                self.finished = true;
                return Err(error);
            }
        }
        Ok(Captured::End)
    }

    fn stats(&mut self) -> CaptureStats {
        // Asking starts the kernel's counters over.
        if let Ok(new) = sys::statistics(&self.ring.socket) {
            self.dropped += u64::from(new.drops);
        }
        CaptureStats {
            received: self.received,
            dropped: self.dropped,
        }
    }
}
