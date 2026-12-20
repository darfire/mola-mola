//! What the kernel and the C library, which the standard library links anyway,
//! declare for packet sockets.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub const AF_PACKET: c_int = 17;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_CLOEXEC: c_int = 0o2_000_000;
pub const ETH_P_ALL: u16 = 3;

pub const SOL_PACKET: c_int = 263;
pub const PACKET_ADD_MEMBERSHIP: c_int = 1;
pub const PACKET_RX_RING: c_int = 5;
pub const PACKET_STATISTICS: c_int = 6;
pub const PACKET_VERSION: c_int = 10;
pub const PACKET_RESERVE: c_int = 12;
pub const PACKET_MR_PROMISC: u16 = 1;
pub const TPACKET_V3: c_int = 2;

const SOL_SOCKET: c_int = 1;
const SO_ERROR: c_int = 4;

pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 1;

pub const POLLIN: i16 = 1;
pub const POLLERR: i16 = 8;

/// The type of file offsets, for `mmap`.
#[cfg(target_env = "musl")]
pub type Offset = i64;
#[cfg(not(target_env = "musl"))]
pub type Offset = std::ffi::c_long;

/// `struct sockaddr_ll`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LinkAddress {
    pub family: u16,
    /// Big-endian.
    pub protocol: u16,
    pub interface: i32,
    pub hardware: u16,
    pub direction: u8,
    pub address_len: u8,
    pub address: [u8; 8],
}

/// `struct packet_mreq`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Membership {
    pub interface: i32,
    pub kind: u16,
    pub address_len: u16,
    pub address: [u8; 8],
}

/// `struct tpacket_req3`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RingRequest {
    pub block_size: c_uint,
    pub blocks: c_uint,
    pub frame_size: c_uint,
    pub frames: c_uint,
    /// In milliseconds.
    pub retire_after: c_uint,
    pub private: c_uint,
    pub features: c_uint,
}

/// `struct tpacket_stats_v3`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Statistics {
    pub packets: c_uint,
    pub drops: c_uint,
    pub freezes: c_uint,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    #[link_name = "bind"]
    fn c_bind(fd: c_int, address: *const c_void, len: c_uint) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: c_uint)
    -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        len: *mut c_uint,
    ) -> c_int;
    #[link_name = "poll"]
    fn c_poll(fds: *mut PollFd, count: c_ulong, timeout: c_int) -> c_int;
    fn if_nametoindex(name: *const c_char) -> c_uint;
    pub fn mmap(
        address: *mut c_void,
        len: usize,
        protection: c_int,
        flags: c_int,
        fd: c_int,
        offset: Offset,
    ) -> *mut c_void;
    pub fn munmap(address: *mut c_void, len: usize) -> c_int;
}

fn check(result: c_int) -> io::Result<c_int> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        result => Ok(result),
    }
}

/// A packet socket that receives nothing until it is bound.
pub fn packet_socket() -> io::Result<OwnedFd> {
    // SAFETY: takes no pointers.
    let fd = check(unsafe { socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0) })?;
    // SAFETY: it was just opened, and nobody else has it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn bind(fd: &OwnedFd, address: &LinkAddress) -> io::Result<()> {
    let len = size_of::<LinkAddress>() as c_uint;
    // SAFETY: the address is valid for reads of this length.
    check(unsafe { c_bind(fd.as_raw_fd(), (&raw const *address).cast(), len) })?;
    Ok(())
}

/// Sets an option of packet sockets. `T` must be what the kernel expects for it.
pub fn set<T: Copy>(fd: &OwnedFd, name: c_int, value: &T) -> io::Result<()> {
    let value_at = (&raw const *value).cast();
    let len = size_of::<T>() as c_uint;
    // SAFETY: the value is valid for reads of this length.
    check(unsafe { setsockopt(fd.as_raw_fd(), SOL_PACKET, name, value_at, len) })?;
    Ok(())
}

/// Packets and drops since the last call.
pub fn statistics(fd: &OwnedFd) -> io::Result<Statistics> {
    let mut value = Statistics::default();
    get(fd, SOL_PACKET, PACKET_STATISTICS, &mut value)?;
    Ok(value)
}

/// What went wrong with the socket, if anything. Clears it.
pub fn pending_error(fd: &OwnedFd) -> Option<io::Error> {
    let mut code: c_int = 0;
    match get(fd, SOL_SOCKET, SO_ERROR, &mut code) {
        Ok(()) if code == 0 => None,
        Ok(()) => Some(io::Error::from_raw_os_error(code)),
        Err(error) => Some(error),
    }
}

/// `T` must be made of integers only, so that any bytes are valid.
fn get<T: Copy>(fd: &OwnedFd, level: c_int, name: c_int, value: &mut T) -> io::Result<()> {
    let mut len = size_of::<T>() as c_uint;
    let value_at = (&raw mut *value).cast();
    // SAFETY: the kernel writes at most `len` bytes, which the value has.
    check(unsafe { getsockopt(fd.as_raw_fd(), level, name, value_at, &raw mut len) })?;
    Ok(())
}

/// Waits for packets or an error, and returns which there were.
pub fn poll(fd: &OwnedFd, milliseconds: c_int) -> io::Result<i16> {
    let mut entry = PollFd {
        fd: fd.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: points to one entry, as it says.
    match check(unsafe { c_poll(&raw mut entry, 1, milliseconds) }) {
        Ok(_) => Ok(entry.revents),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(0),
        Err(error) => Err(error),
    }
}

/// The number of a network interface.
pub fn interface_number(name: &str) -> io::Result<i32> {
    let name = std::ffi::CString::new(name)?;
    // SAFETY: the name ends in a zero.
    match unsafe { if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        number => i32::try_from(number).map_err(io::Error::other),
    }
}
