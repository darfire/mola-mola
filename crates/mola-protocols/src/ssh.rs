//! SSH (RFC 4253), as far as it is in the clear: what each side runs, which algorithms it
//! offers, and the server's key.
//!
//! After that comes [`ENCRYPTED`], and nothing else can be read. The connection is not
//! followed any further then, so a long session takes no memory.
//!
//! ```
//! use mola_core::Tap;
//! use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, ssh, tcp::Tcp};
//!
//! Tap::new(Vec::new()).graph(|g| {
//!     g.start(Ethernet)
//!         .then(Ipv4)
//!         .then(Tcp)
//!         .then(ssh::Ssh::new())
//!         .on(ssh::VERSION, |log: &mut Vec<String>, side| {
//!             // Such as OpenSSH_9.2p1
//!             log.extend(side.value(ssh::SOFTWARE).map(|software| software.to_string()));
//!         })
//!         .on(ssh::HOST_KEY, |log, key| {
//!             // As ssh-keygen shows it: SHA256:...
//!             log.extend(key.value(ssh::FINGERPRINT).map(|print| print.to_string()));
//!         });
//! });
//! ```

use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, Probe, ProtocolId, StreamContext,
    StreamDissector, StreamProtocol, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::names;
use crate::sha256::sha256;

/// SSH.
pub const SSH: ProtocolId = ProtocolId::new("ssh");

/// One side says what it runs. The event's bytes are that line, without its end.
pub const VERSION: Event<Ssh> = Event::new(SSH, "version");
/// One side says which algorithms it can use, the ones it prefers first. The event's bytes
/// are that message. [`agreed`] tells which of them both sides use.
pub const ALGORITHMS: Event<Ssh> = Event::new(SSH, "algorithms");
/// The server shows its key. The event's bytes are the key, in the form that
/// `known_hosts` has in Base64. Does not happen for old ways to exchange keys through RSA,
/// or through Kerberos.
pub const HOST_KEY: Event<Ssh> = Event::new(SSH, "host_key");
/// One side encrypts whatever it sends from here on. The event's bytes are the message
/// that says so.
pub const ENCRYPTED: Event<Ssh> = Event::new(SSH, "encrypted");
/// One side gives up before anything is encrypted, for example as no algorithm suits both.
/// The event's bytes are that message.
pub const DISCONNECT: Event<Ssh> = Event::new(SSH, "disconnect");

const EVENTS: &[EventId] = &[
    VERSION.id(),
    ALGORITHMS.id(),
    HOST_KEY.id(),
    ENCRYPTED.id(),
    DISCONNECT.id(),
];

fields! {
    /// Every field of SSH. Those with algorithms have all their names, separated by commas.
    pub const FIELDS;

    /// The version of the protocol. `1.99` is a server that also takes older ones.
    pub const PROTOCOL_VERSION = FieldId::new(SSH, "protocol_version", decode::text);
    /// The program and its version, such as `OpenSSH_9.2p1`.
    pub const SOFTWARE = FieldId::new(SSH, "software", decode::text);
    /// What else it says, often the system's package, such as `Debian-2+deb12u3`.
    pub const COMMENTS = FieldId::new(SSH, "comments", decode::text);

    /// How to agree on a secret. Can have other names too, for extensions.
    pub const KEY_EXCHANGES = FieldId::new(SSH, "key_exchanges", decode::text);
    /// How the server can prove who it is.
    pub const HOST_KEY_ALGORITHMS = FieldId::new(SSH, "host_key_algorithms", decode::text);
    /// How to encrypt what the client sends.
    pub const CIPHERS_TO_SERVER = FieldId::new(SSH, "ciphers_to_server", decode::text);
    /// How to encrypt what the server sends.
    pub const CIPHERS_TO_CLIENT = FieldId::new(SSH, "ciphers_to_client", decode::text);
    /// How to protect what the client sends from changes, for ciphers that do not.
    pub const MACS_TO_SERVER = FieldId::new(SSH, "macs_to_server", decode::text);
    /// How to protect what the server sends from changes, for ciphers that do not.
    pub const MACS_TO_CLIENT = FieldId::new(SSH, "macs_to_client", decode::text);
    /// How to compress what the client sends.
    pub const COMPRESSION_TO_SERVER = FieldId::new(SSH, "compression_to_server", decode::text);
    /// How to compress what the server sends.
    pub const COMPRESSION_TO_CLIENT = FieldId::new(SSH, "compression_to_client", decode::text);

    /// The type of the server's key, such as `ssh-ed25519`.
    pub const KEY_TYPE = FieldId::new(SSH, "key_type", decode::text);
    /// The hash of the server's key, such as `SHA256:` and 43 letters. For a certificate it
    /// is that of all of it, and not of the key in it.
    pub const FINGERPRINT = FieldId::new(SSH, "fingerprint", fingerprint);

    /// Why a side gives up.
    pub const REASON = FieldId::new(SSH, "reason", decode::unsigned).names(&names::SSH_DISCONNECT_REASONS);
    /// The same in words.
    pub const DESCRIPTION = FieldId::new(SSH, "description", decode::text);
}

/// The lists of a message with algorithms, in its order.
const LISTS: [FieldId; 8] = [
    KEY_EXCHANGES,
    HOST_KEY_ALGORITHMS,
    CIPHERS_TO_SERVER,
    CIPHERS_TO_CLIENT,
    MACS_TO_SERVER,
    MACS_TO_CLIENT,
    COMPRESSION_TO_SERVER,
    COMPRESSION_TO_CLIENT,
];

fn fingerprint(key: &[u8], range: Range<usize>) -> Value<'_> {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("SHA256:");
    for part in sha256(&key[range]).chunks(3) {
        let bits = (0..3).fold(0, |bits, i| {
            bits << 8 | usize::from(part.get(i).copied().unwrap_or(0))
        });
        for i in 0..=part.len() {
            text.push(LETTERS[bits >> (18 - 6 * i) & 63].into());
        }
    }
    Value::Text(text.into())
}

/// Which algorithm both sides use, from the same field of their [`ALGORITHMS`]: the first
/// of the client's that the server has too.
///
/// ```
/// use mola_protocols::ssh::agreed;
///
/// assert_eq!(agreed("aes256-ctr,aes128-ctr", "aes128-ctr,aes256-ctr"), Some("aes256-ctr"));
/// assert_eq!(agreed("aes256-ctr", "3des-cbc"), None);
/// ```
pub fn agreed<'a>(client: &'a str, server: &str) -> Option<&'a str> {
    client
        .split(',')
        .find(|name| !name.is_empty() && server.split(',').any(|other| other == *name))
}

/// Messages that are read.
mod code {
    pub const DISCONNECT: u8 = 1;
    pub const ALGORITHMS: u8 = 20;
    pub const NEW_KEYS: u8 = 21;
    /// With the server's key first. Also used for something else.
    pub const KEY_REPLY: u8 = 31;
    pub const GROUP_KEY_REPLY: u8 = 33;
}

/// What a version line starts with.
const START: &[u8] = b"SSH-";

/// The longest line before encryption, and how many others a server can send before that
/// with its version.
const MAX_LINE: usize = 1024;
const MAX_LINES: u8 = 64;

/// The longest packet that everyone has to accept.
const MAX_PACKET: usize = 35_000;

/// Dissects SSH. Bound to port 22, and found by its first bytes on others.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ssh;

impl Ssh {
    /// A node of a graph for it.
    pub const fn new() -> Self {
        Self
    }
}

/// Where the bytes are that follow their length.
fn string(data: &[u8], at: usize) -> Option<Range<usize>> {
    let len = data.get(at..)?.first_chunk()?;
    let start = at + 4;
    let end = start.checked_add(u32::from_be_bytes(*len) as usize)?;
    (end <= data.len()).then_some(start..end)
}

/// Where the type in a key is, if this is one.
fn key_type(key: &[u8]) -> Option<Range<usize>> {
    let range = string(key, 0)?;
    let name = &key[range.clone()];
    (name.len() >= 4 && name.iter().all(u8::is_ascii_graphic)).then_some(range)
}

impl Protocol for Ssh {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Ssh {
    fn protocol(&self) -> ProtocolId {
        SSH
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn probe(&self, data: &[u8]) -> Probe {
        if data.starts_with(START) {
            Probe::Likely
        } else if START.starts_with(data) {
            Probe::TooShort
        } else {
            Probe::No
        }
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        if event == VERSION {
            let start = START.len();
            let Some(dash) = data.iter().skip(start).position(|byte| *byte == b'-') else {
                return;
            };
            let dash = start + dash;
            list.add(PROTOCOL_VERSION, start..dash);
            let space = data.iter().skip(dash).position(|byte| *byte == b' ');
            let end = space.map_or(data.len(), |space| dash + space);
            list.add(SOFTWARE, dash + 1..end);
            if end + 1 < data.len() {
                list.add(COMMENTS, end + 1..data.len());
            }
        } else if event == ALGORITHMS {
            // After its number and 16 random bytes.
            let mut at = 17;
            for id in LISTS {
                let Some(range) = string(data, at) else {
                    return;
                };
                at = range.end;
                list.add(id, range);
            }
        } else if event == HOST_KEY {
            if let Some(range) = key_type(data) {
                list.add(KEY_TYPE, range);
            }
            list.add(FINGERPRINT, 0..data.len());
        } else if event == DISCONNECT {
            list.add(REASON, 1..5);
            if let Some(range) = string(data, 5) {
                list.add(DESCRIPTION, range);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Side {
    /// Its version is still to come, after this many other lines.
    Starting(u8),
    Packets,
    /// Encrypted, or of no interest.
    Done,
}

#[derive(Debug)]
struct Conversation {
    sides: [Side; 2],
}

impl Default for Conversation {
    fn default() -> Self {
        Self {
            sides: [Side::Starting(0); 2],
        }
    }
}

impl Conversation {
    /// Reads no more of this side, nor of the connection if the other is done too.
    fn finish(&mut self, side: usize, context: &mut StreamContext<'_>) -> usize {
        self.sides[side] = Side::Done;
        if matches!(self.sides, [Side::Done, Side::Done]) {
            context.stop();
        }
        usize::MAX
    }

    fn line(
        &mut self,
        side: usize,
        before: u8,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let searched = &data[..data.len().min(MAX_LINE)];
        let begun = data.len().min(START.len());
        let is_version = data[..begun] == START[..begun];
        // Somewhere in a connection whose start was not seen.
        let odd = |byte: &u8| byte.is_ascii_control() && !b"\r\n\t".contains(byte);
        if !is_version && before == 0 && searched.iter().any(odd) {
            context.stop();
            return Ok(data.len());
        }
        let Some(end) = searched.iter().position(|byte| *byte == b'\n') else {
            return match data.len() < MAX_LINE {
                true => Ok(0),
                false => Err(DissectError::Invalid("no version")),
            };
        };
        if !is_version {
            // A server can greet first.
            if before == MAX_LINES {
                return Err(DissectError::Invalid("no version"));
            }
            self.sides[side] = Side::Starting(before + 1);
            return Ok(end + 1);
        }
        let line = &data[..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        context.event(VERSION, 0..line.len());
        self.sides[side] = Side::Packets;
        // Older ones have another form.
        let known = line.starts_with(b"SSH-2.") || line.starts_with(b"SSH-1.99-");
        let others = [ALGORITHMS, HOST_KEY, ENCRYPTED, DISCONNECT];
        if !known || !others.iter().any(|event| context.wants(*event)) {
            return Ok(self.finish(side, context));
        }
        Ok(end + 1)
    }

    fn packet(
        &mut self,
        side: usize,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let Some(&[a, b, c, d, padding, code]) = data.first_chunk() else {
            return Ok(0);
        };
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        let padding = usize::from(padding);
        if len > MAX_PACKET || len < padding + 2 {
            return Err(DissectError::Invalid("not a packet"));
        }
        let end = 4 + len;
        let event = match code {
            code::DISCONNECT => DISCONNECT,
            code::ALGORITHMS => ALGORITHMS,
            code::NEW_KEYS => ENCRYPTED,
            code::KEY_REPLY | code::GROUP_KEY_REPLY => HOST_KEY,
            _ => return Ok(end),
        };
        if !context.wants(event) && event != ENCRYPTED {
            return Ok(end);
        }
        if data.len() < end {
            return Ok(0);
        }
        let message = 5..end - padding;
        if event == HOST_KEY {
            // Otherwise it is an answer of another kind.
            if let Some(key) = string(&data[..message.end], message.start + 1) {
                if key_type(&data[key.clone()]).is_some() {
                    context.event(event, key);
                }
            }
            return Ok(end);
        }
        context.event(event, message);
        match event == ENCRYPTED {
            true => Ok(self.finish(side, context)),
            false => Ok(end),
        }
    }
}

impl StreamDissector for Conversation {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let side = match context.direction() {
            Direction::FromInitiator => 0,
            Direction::FromResponder => 1,
        };
        match self.sides[side] {
            Side::Starting(before) => self.line(side, before, data, context),
            Side::Packets => self.packet(side, data, context),
            Side::Done => Ok(usize::MAX),
        }
    }
}
