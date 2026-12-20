//! Memory shared with the kernel: a ring of blocks, which it fills with packets one
//! after the other, and which are then ours until we give them back.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use mola_core::{Checksums, LinkType, Packet, PacketBlock, Timestamp};

use crate::sys::{self, LinkAddress};

/// Where things are in a block's header, `struct tpacket_block_desc`.
const STATUS: usize = 8;
const PACKETS: usize = 12;
const FIRST: usize = 16;
const BLOCK_HEADER: usize = 48;

/// `struct tpacket3_hdr`, which precedes each packet. The packet's
/// [`LinkAddress`] comes right after it.
#[repr(C)]
#[derive(Clone, Copy)]
struct FrameHeader {
    next: u32,
    seconds: u32,
    nanoseconds: u32,
    captured: u32,
    original: u32,
    status: u32,
    start: u16,
    network: u16,
    hash: u32,
    vlan: u32,
    vlan_type: u16,
    padding: [u8; 10],
}

const _: () = assert!(size_of::<FrameHeader>() == 48);
const _: () = assert!(size_of::<LinkAddress>() == 20);

/// Set in a block's status while it is ours.
const OURS: u32 = 1;
/// Set in a packet's status if the kernel took out a VLAN tag.
const HAS_VLAN: u32 = 1 << 4;
const HAS_VLAN_TYPE: u32 = 1 << 6;
/// Set in a packet's status if the network card is to fill in a checksum.
const UNFINISHED: u32 = 1 << 3;
/// Set in a packet's status if the network card or the kernel checked it.
const VERIFIED: u32 = 1 << 7;
const VLAN_LEN: usize = 4;

/// Space that the kernel leaves before each packet, to put a VLAN tag back.
pub const RESERVE: usize = VLAN_LEN;

/// Hardware types, from `if_arp.h`.
const HW_ETHERNET: u16 = 1;
const HW_LOOPBACK: u16 = 772;

/// Sent by this machine.
const OUTGOING: u8 = 4;

/// The shared memory. Unmapped once nobody has any of its blocks.
#[derive(Debug)]
pub struct Ring {
    memory: NonNull<u8>,
    len: usize,
    block_size: usize,
    /// Which blocks are in use. The kernel's status alone cannot tell a block that
    /// is still in use from one filled again.
    taken: Box<[AtomicBool]>,
    /// Open for as long as the ring is.
    pub socket: OwnedFd,
}

// SAFETY: the memory is not tied to a thread. Whoever has a block only reads it, and
// the capture hands out each one once at a time.
unsafe impl Send for Ring {}
// SAFETY: as above. What changes meanwhile is atomic.
unsafe impl Sync for Ring {}

impl Ring {
    /// Maps the ring that was set up for this socket.
    pub fn map(socket: OwnedFd, block_size: usize, blocks: usize) -> io::Result<Self> {
        let len = block_size * blocks;
        // SAFETY: asks for a new mapping, at an address of the kernel's choice.
        let memory = unsafe {
            sys::mmap(
                std::ptr::null_mut(),
                len,
                sys::PROT_READ | sys::PROT_WRITE,
                sys::MAP_SHARED,
                socket.as_raw_fd(),
                0,
            )
        };
        if memory.addr() == usize::MAX {
            return Err(io::Error::last_os_error());
        }
        let memory = NonNull::new(memory.cast()).ok_or(io::ErrorKind::OutOfMemory)?;
        Ok(Self {
            memory,
            len,
            block_size,
            taken: (0..blocks).map(|_| AtomicBool::new(false)).collect(),
            socket,
        })
    }

    pub fn blocks(&self) -> usize {
        self.taken.len()
    }

    /// Whether a block is still in use.
    pub fn is_taken(&self, index: usize) -> bool {
        self.taken[index].load(Ordering::Acquire)
    }

    fn start(&self, index: usize) -> NonNull<u8> {
        assert!(index < self.blocks());
        // SAFETY: within the mapping, which has this many blocks.
        unsafe { self.memory.add(index * self.block_size) }
    }

    fn status(&self, index: usize) -> &AtomicU32 {
        // SAFETY: in the block's header, aligned as blocks start on a page. The
        // kernel and this program only access it as a whole, while it is mapped.
        unsafe { AtomicU32::from_ptr(self.start(index).add(STATUS).cast().as_ptr()) }
    }

    /// Takes a block, if the kernel has filled it and nobody has it. Packets are
    /// numbered after `number`, which moves on.
    pub fn take(self: &Arc<Self>, index: usize, number: &mut u64) -> Option<Block> {
        if self.is_taken(index) || self.status(index).load(Ordering::Acquire) & OURS == 0 {
            return None;
        }
        self.taken[index].store(true, Ordering::Relaxed);
        // From here on, dropping the block gives it back.
        let mut block = Block {
            ring: Arc::clone(self),
            index,
            packets: Vec::new(),
        };
        block.find_packets(number);
        Some(block)
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: mapped in `map` with this length, and every block is gone, as each
        // has a reference to the ring.
        unsafe { sys::munmap(self.memory.as_ptr().cast(), self.len) };
    }
}

/// Packets that arrived in a row, in memory shared with the kernel. It gets the
/// memory back when this is dropped.
#[derive(Debug)]
pub struct Block {
    ring: Arc<Ring>,
    index: usize,
    packets: Vec<Info>,
}

/// A packet's place in its block, and what the kernel says about it.
#[derive(Debug, Clone, Copy)]
struct Info {
    number: u64,
    timestamp: Timestamp,
    link_type: LinkType,
    interface: u32,
    original_len: u32,
    checksums: Checksums,
    start: usize,
    len: usize,
}

impl Block {
    /// Reads a `T` at some place in the block, if it fits. `T` must be made of
    /// integers only, so that any bytes are valid.
    fn read<T: Copy>(&self, at: usize) -> Option<T> {
        let end = at.checked_add(size_of::<T>())?;
        // SAFETY: the bytes are in this block, which the kernel leaves alone until it
        // gets it back.
        (end <= self.ring.block_size)
            .then(|| unsafe { self.ring.start(self.index).add(at).cast().read_unaligned() })
    }

    /// Goes through the block's packets once, so that each can be found directly.
    fn find_packets(&mut self, number: &mut u64) {
        let count = self.read::<u32>(PACKETS).unwrap_or(0) as usize;
        let mut at = self.read::<u32>(FIRST).unwrap_or(0) as usize;
        // The claimed number is not to be trusted with memory.
        let most = self.ring.block_size / size_of::<FrameHeader>();
        self.packets.reserve_exact(count.min(most));
        for _ in 0..count.min(most) {
            if at < BLOCK_HEADER {
                break;
            }
            let (Some(header), Some(address)) = (
                self.read::<FrameHeader>(at),
                self.read::<LinkAddress>(at + size_of::<FrameHeader>()),
            ) else {
                break;
            };
            // Loopback shows each packet as it leaves, and again as it arrives.
            let again = address.hardware == HW_LOOPBACK && address.direction == OUTGOING;
            if !again {
                if let Some(info) = self.packet_at(at, &header, &address, *number + 1) {
                    *number += 1;
                    self.packets.push(info);
                }
            }
            at += header.next as usize;
            if header.next == 0 {
                break;
            }
        }
    }

    fn packet_at(
        &mut self,
        frame: usize,
        header: &FrameHeader,
        address: &LinkAddress,
        number: u64,
    ) -> Option<Info> {
        let mut start = frame + usize::from(header.start);
        let mut len = header.captured as usize;
        if start.checked_add(len)? > self.ring.block_size {
            return None;
        }
        let mut original_len = header.original;
        let link_type = link_type(address);
        let room = frame + size_of::<FrameHeader>() + size_of::<LinkAddress>() + VLAN_LEN;
        let tagged = header.status & HAS_VLAN != 0 && link_type == LinkType::ETHERNET;
        if tagged && len >= 12 && start >= room {
            let kind = match header.status & HAS_VLAN_TYPE {
                0 => 0x8100,
                _ => header.vlan_type,
            };
            let mut tag = [0; VLAN_LEN];
            tag[..2].copy_from_slice(&kind.to_be_bytes());
            tag[2..].copy_from_slice(&(header.vlan as u16).to_be_bytes());
            // SAFETY: all of it lies within this block, between this packet's
            // headers and its end. Nobody else has the block yet, and the addresses
            // move within it as `copy` allows.
            unsafe {
                let packet = self.ring.start(self.index).add(start).as_ptr();
                std::ptr::copy(packet, packet.sub(VLAN_LEN), 12);
                std::ptr::copy_nonoverlapping(tag.as_ptr(), packet.add(12 - VLAN_LEN), VLAN_LEN);
            }
            start -= VLAN_LEN;
            len += VLAN_LEN;
            original_len += VLAN_LEN as u32;
        }
        let nanos = i64::from(header.seconds) * 1_000_000_000 + i64::from(header.nanoseconds);
        Some(Info {
            number,
            timestamp: Timestamp::from_nanos(nanos),
            link_type,
            interface: address.interface as u32,
            original_len,
            checksums: match header.status {
                status if status & UNFINISHED != 0 => Checksums::Unfinished,
                status if status & VERIFIED != 0 => Checksums::Verified,
                _ => Checksums::Final,
            },
            start,
            len,
        })
    }
}

impl PacketBlock for Block {
    fn len(&self) -> usize {
        self.packets.len()
    }

    fn packet(&self, index: usize) -> Packet<'_> {
        let info = &self.packets[index];
        let start = self.ring.start(self.index);
        Packet {
            number: info.number,
            timestamp: Some(info.timestamp),
            link_type: info.link_type,
            interface: info.interface,
            original_len: info.original_len,
            checksums: info.checksums,
            // SAFETY: checked to be in the block. Neither the kernel nor anybody
            // else writes to it until the block is dropped, which this borrows.
            data: unsafe { std::slice::from_raw_parts(start.add(info.start).as_ptr(), info.len) },
        }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        // In this order, so that a block that is not taken has an up to date status.
        self.ring.status(self.index).store(0, Ordering::Release);
        self.ring.taken[self.index].store(false, Ordering::Release);
    }
}

/// What a packet starts with, by the kind of interface it was seen on.
fn link_type(address: &LinkAddress) -> LinkType {
    match address.hardware {
        HW_ETHERNET | HW_LOOPBACK => LinkType::ETHERNET,
        // Wi-Fi in monitor mode, without and with radio information.
        801 => LinkType(105),
        803 => LinkType(127),
        // Tunnels and others without a header of their own: the packet's type tells.
        _ => match u16::from_be(address.protocol) {
            0x0800 => LinkType::IPV4,
            0x86dd => LinkType::IPV6,
            _ => LinkType(u16::MAX),
        },
    }
}
