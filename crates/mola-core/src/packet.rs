use std::fmt;

/// Nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    /// Creates a timestamp from nanoseconds since the Unix epoch.
    pub const fn from_nanos(nanos: i64) -> Self {
        Self(nanos)
    }

    /// Nanoseconds since the Unix epoch.
    pub const fn as_nanos(self) -> i64 {
        self.0
    }
}

/// Formats as seconds with nine decimals.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let nanos = self.0.unsigned_abs();
        write!(
            f,
            "{sign}{}.{:09}",
            nanos / 1_000_000_000,
            nanos % 1_000_000_000
        )
    }
}

/// A link-layer type, numbered as in the tcpdump.org `LINKTYPE_` registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkType(pub u16);

impl LinkType {
    /// The loopback interface of macOS and the BSDs, with the address family in the byte
    /// order of the machine.
    pub const BSD_NULL: Self = Self(0);
    /// Ethernet.
    pub const ETHERNET: Self = Self(1);
    /// Raw IPv4 or IPv6, with no link-layer header.
    pub const RAW_IP: Self = Self(101);
    /// The loopback interface of OpenBSD, with the address family in network byte order.
    pub const BSD_LOOP: Self = Self(108);
    /// Linux cooked capture, from every interface at once.
    pub const LINUX_SLL: Self = Self(113);
    /// Raw IPv4, with no link-layer header.
    pub const IPV4: Self = Self(228);
    /// Raw IPv6, with no link-layer header.
    pub const IPV6: Self = Self(229);
    /// Linux cooked capture, version 2.
    pub const LINUX_SLL2: Self = Self(276);
}

/// What is known about the TCP and UDP checksums in a packet, before looking at them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Checksums {
    /// Nothing, as in files. Some can be unfinished, if the capturing machine sent the
    /// packet. Dissectors have to tell by what is in their place.
    #[default]
    Unknown,
    /// They were as they are when the packet was on the wire.
    Final,
    /// The sender left them to its network card, which fills them in after the capture.
    /// They mean nothing.
    Unfinished,
    /// The network card, or the kernel, has found the outermost one to be right. It may
    /// have changed the packet since, such as by joining several.
    Verified,
}

/// One captured packet, borrowing its bytes from the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Position within the source, counted from one. Events refer to it.
    pub number: u64,
    /// Capture time, if the source recorded one.
    pub timestamp: Option<Timestamp>,
    /// How to interpret the first byte of `data`.
    pub link_type: LinkType,
    /// Capture interface, numbered from zero within the source.
    pub interface: u32,
    /// Length on the wire, as recorded. More than `data.len()` if the capture
    /// cut the packet short.
    pub original_len: u32,
    /// What the source knows about checksums.
    pub checksums: Checksums,
    /// The captured bytes.
    pub data: &'a [u8],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_format_on_both_sides_of_the_epoch() {
        let show = |n| Timestamp::from_nanos(n).to_string();
        assert_eq!(show(1_500_000_000), "1.500000000");
        assert_eq!(show(-500_000_000), "-0.500000000");
    }
}
