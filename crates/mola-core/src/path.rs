//! Which protocols an event in a stream sits on.

use std::fmt;

use crate::ProtocolId;

/// The protocols that an event in a stream sits on, from the one that carries the
/// connection to the one that reports the event. Shown as `tcp > tls > http2[5] > http`,
/// with the [number](PathEntry::stream) of a stream if it has one.
///
/// Starts at the connection, such as TCP: the packets of one stream can come by
/// different ways below that. A protocol that made way for another one is included, as
/// in `tcp > http > tls` for TLS through a web proxy.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, tls: ProtocolId, request: EventId) -> Builder<usize> {
/// // Those that were encrypted.
/// Mola::new(registry).on(request, move |count: &mut usize, event| {
///     *count += usize::from(event.path().contains(tls));
/// })
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct Path<'a>(At<'a>);

/// One protocol in a [`Path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathEntry {
    /// The protocol.
    pub protocol: ProtocolId,
    /// Which of its streams it is, if it numbers them. See
    /// [`Notice::stream_id`](crate::Notice::stream_id).
    pub stream: Option<u64>,
}

/// Every one knows what it is in, so that nothing needs to be copied.
#[derive(Clone, Copy)]
enum At<'a> {
    Nowhere,
    Connection(ProtocolId),
    Node(&'a Node<'a>),
    /// What made way for another protocol, within the rest.
    Before(&'a Before, &'a Path<'a>),
}

/// A protocol in a stream.
pub(crate) struct Node<'a> {
    pub protocol: ProtocolId,
    pub stream: Option<u64>,
    pub within: Path<'a>,
}

/// The protocols that a stream had before the current one, the last one first.
#[derive(Debug)]
pub(crate) struct Before {
    pub protocol: ProtocolId,
    pub before: Option<Box<Before>>,
}

impl<'a> Path<'a> {
    pub(crate) const NOWHERE: Self = Self(At::Nowhere);

    pub(crate) fn connection(protocol: ProtocolId) -> Self {
        Self(At::Connection(protocol))
    }

    pub(crate) fn node(node: &'a Node<'a>) -> Self {
        Self(At::Node(node))
    }

    /// Where the current protocol of a stream is.
    pub(crate) fn after(before: Option<&'a Before>, within: &'a Path<'a>) -> Self {
        match before {
            Some(before) => Self(At::Before(before, within)),
            None => *within,
        }
    }

    /// Whether this is in a stream that a protocol made, not the connection's own.
    pub(crate) fn is_inner(&self) -> bool {
        match self.0 {
            At::Nowhere | At::Connection(_) => false,
            At::Node(_) => true,
            At::Before(_, within) => within.is_inner(),
        }
    }

    /// The innermost protocol, and what that is in.
    fn split_last(self) -> Option<(PathEntry, Self)> {
        let entry = |protocol, stream| PathEntry { protocol, stream };
        match self.0 {
            At::Nowhere => None,
            At::Connection(protocol) => Some((entry(protocol, None), Self::NOWHERE)),
            At::Node(node) => Some((entry(node.protocol, node.stream), node.within)),
            At::Before(before, within) => {
                let rest = Self::after(before.before.as_deref(), within);
                Some((entry(before.protocol, None), rest))
            }
        }
    }

    fn backwards(self) -> impl Iterator<Item = PathEntry> + use<'a> {
        let mut rest = self;
        std::iter::from_fn(move || {
            let (last, before) = rest.split_last()?;
            rest = before;
            Some(last)
        })
    }

    /// How many protocols there are.
    pub fn len(&self) -> usize {
        self.backwards().count()
    }

    /// Whether there are none, as for events that are not about a connection.
    pub fn is_empty(&self) -> bool {
        matches!(self.0, At::Nowhere)
    }

    /// The protocol that is the event's own, or that provides the stream that the event
    /// is about.
    pub fn last(&self) -> Option<PathEntry> {
        self.backwards().next()
    }

    /// Whether this protocol is among them.
    pub fn contains(&self, protocol: ProtocolId) -> bool {
        self.backwards().any(|entry| entry.protocol == protocol)
    }

    /// Each protocol, the one that carries the connection first.
    pub fn iter(&self) -> impl Iterator<Item = PathEntry> + use<'a> {
        let path = *self;
        // There are few.
        (0..self.len())
            .rev()
            .filter_map(move |after| path.backwards().nth(after))
    }

    /// The innermost number of a stream.
    pub(crate) fn stream(&self) -> Option<u64> {
        self.backwards().find_map(|entry| entry.stream)
    }

    /// What names the innermost numbered stream within the connection: the entries
    /// after the connection's own, up to that stream's.
    pub(crate) fn stream_entries(&self) -> Option<Box<[PathEntry]>> {
        let mut entries: Vec<_> = self.iter().skip(1).collect();
        let last = entries.iter().rposition(|entry| entry.stream.is_some())?;
        entries.truncate(last + 1);
        Some(entries.into())
    }

    /// Whether this is within the stream that these [entries](Self::stream_entries)
    /// name, or is that stream.
    pub(crate) fn is_within(&self, entries: &[PathEntry]) -> bool {
        let mut own = self.iter().skip(1);
        entries.iter().all(|entry| own.next() == Some(*entry))
    }
}

impl fmt::Display for PathEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.stream {
            Some(stream) => write!(f, "{}[{stream}]", self.protocol),
            None => write!(f, "{}", self.protocol),
        }
    }
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, entry) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(" > ")?;
            }
            write!(f, "{entry}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Path({self})")
    }
}
