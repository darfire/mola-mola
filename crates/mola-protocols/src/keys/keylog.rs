use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{KeySource, Secret, SecretKind};

/// Secrets from a key log, the format that `SSLKEYLOGFILE` makes browsers, curl and
/// others write, and that `openssl s_client -keylogfile` does.
///
/// ```no_run
/// use mola_core::Tap;
/// use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, keys::KeyLog, tcp::Tcp, tls::Tls};
///
/// let keys = KeyLog::open("/tmp/keys.log")?;
/// let tap = Tap::new(()).graph(|g| {
///     g.start(Ethernet).then(Ipv4).then(Tcp).then(Tls::with_keys(keys));
/// });
/// # std::io::Result::Ok(())
/// ```
///
/// The file can grow while it is used: whenever a secret is not known, whatever was
/// added since is read. If the file gets shorter, it is read from the start again. A
/// new file in its place is not noticed.
#[derive(Debug)]
pub struct KeyLog {
    state: Mutex<State>,
}

/// What a [`KeyLog`] has read so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyLogStats {
    /// Connections that it has secrets for.
    pub connections: usize,
    /// Connections that it forgot, since there were too many.
    pub forgotten: u64,
    /// Lines that make no sense. Those with secrets of a kind that is not needed do
    /// not count.
    pub malformed: u64,
    /// Why the file could not be read the last time, if so.
    pub error: Option<io::ErrorKind>,
}

type Secrets = [Option<Secret>; SecretKind::COUNT];

#[derive(Debug)]
struct State {
    /// By the client's random bytes.
    connections: HashMap<[u8; 32], Secrets>,
    /// The same connections, oldest first.
    order: VecDeque<[u8; 32]>,
    max: usize,
    stats: KeyLogStats,
    file: Option<Growing>,
}

/// A file that is read on as it grows.
#[derive(Debug)]
struct Growing {
    file: File,
    /// How much was read.
    at: u64,
    /// The start of a line whose end is not there yet.
    line: Vec<u8>,
    /// Whether that line is too long to have a secret, so the rest is not kept.
    too_long: bool,
}

/// The longest line with a secret takes less than 200 bytes.
const MAX_LINE: usize = 1024;

/// Up to about 800 bytes each, with the spare room that tables have.
const MAX_CONNECTIONS: usize = 100_000;

impl Default for KeyLog {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyLog {
    /// Without a file, for secrets that come from elsewhere. See [`add`](Self::add).
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                connections: HashMap::new(),
                order: VecDeque::new(),
                max: MAX_CONNECTIONS,
                stats: KeyLogStats::default(),
                file: None,
            }),
        }
    }

    /// Reads a file, which must exist, but can still be empty.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with(path, MAX_CONNECTIONS)
    }

    /// The same, but remembers the secrets of this many connections, instead of
    /// 100,000. With more, it forgets the oldest. Each takes up to about 800 bytes, which
    /// the limit for everything else does not include.
    pub fn open_with(path: impl AsRef<Path>, max_connections: usize) -> io::Result<Self> {
        let log = Self::new();
        let mut state = log.lock();
        state.max = max_connections.max(1);
        let mut file = Growing {
            file: File::open(path)?,
            at: 0,
            line: Vec::new(),
            too_long: false,
        };
        file.read_on(&mut state)?;
        // The last line may never get an end. If it does, it counts again.
        if !file.too_long && read_line(&file.line).is_ok() {
            state.line(&file.line);
        }
        state.file = Some(file);
        drop(state);
        Ok(log)
    }

    /// Adds lines in the same format.
    pub fn add(&self, lines: &str) {
        let mut state = self.lock();
        for line in lines.lines() {
            state.line(line.as_bytes());
        }
    }

    /// What was read so far.
    pub fn stats(&self) -> KeyLogStats {
        let state = self.lock();
        KeyLogStats {
            connections: state.connections.len(),
            ..state.stats
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl KeySource for KeyLog {
    fn secret(&self, client_random: &[u8; 32], kind: SecretKind) -> Option<Secret> {
        let mut state = self.lock();
        let known = state.get(client_random, kind);
        if known.is_some() {
            return known;
        }
        let mut file = state.file.take()?;
        state.stats.error = file.read_on(&mut state).err().map(|error| error.kind());
        state.file = Some(file);
        state.get(client_random, kind)
    }
}

impl State {
    fn get(&self, client_random: &[u8; 32], kind: SecretKind) -> Option<Secret> {
        self.connections.get(client_random)?[kind as usize]
    }

    fn line(&mut self, line: &[u8]) {
        let (client_random, kind, secret) = match read_line(line) {
            Ok(Some(found)) => found,
            Ok(None) => return,
            Err(Malformed) => {
                self.stats.malformed += 1;
                return;
            }
        };
        if !self.connections.contains_key(&client_random) {
            if self.connections.len() >= self.max {
                if let Some(oldest) = self.order.pop_front() {
                    self.connections.remove(&oldest);
                    self.stats.forgotten += 1;
                }
            }
            self.order.push_back(client_random);
        }
        let secrets = self.connections.entry(client_random).or_default();
        secrets[kind as usize] = Some(secret);
    }
}

impl Growing {
    /// Reads whatever is new.
    fn read_on(&mut self, state: &mut State) -> io::Result<()> {
        if self.file.metadata()?.len() < self.at {
            self.file.seek(SeekFrom::Start(0))?;
            self.at = 0;
            self.line.clear();
            self.too_long = false;
        }
        let mut buffer = [0; 8192];
        loop {
            let len = match self.file.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(len) => len,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            self.at += len as u64;
            for piece in buffer[..len].split_inclusive(|byte| *byte == b'\n') {
                if self.line.len() + piece.len() > MAX_LINE {
                    self.too_long = true;
                    self.line.clear();
                }
                if !self.too_long {
                    self.line.extend_from_slice(piece);
                }
                if piece.ends_with(b"\n") {
                    match std::mem::take(&mut self.too_long) {
                        true => state.stats.malformed += 1,
                        false => state.line(&self.line),
                    }
                    self.line.clear();
                }
            }
        }
    }
}

struct Malformed;

/// Reads a line: a label, the client's random bytes, and a secret. `None` if it has
/// nothing of use.
fn read_line(line: &[u8]) -> Result<Option<([u8; 32], SecretKind, Secret)>, Malformed> {
    let line = line.trim_ascii();
    if line.is_empty() || line.starts_with(b"#") {
        return Ok(None);
    }
    let line = std::str::from_utf8(line).map_err(|_| Malformed)?;
    let mut words = line.split_ascii_whitespace();
    let (Some(label), Some(random), Some(secret), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(Malformed);
    };
    let Some(kind) = SecretKind::from_label(label) else {
        return Ok(None);
    };
    let (mut client_random, mut bytes) = ([0; 32], [0; 48]);
    if unhex(random, &mut client_random) != Some(32) {
        return Err(Malformed);
    }
    let len = unhex(secret, &mut bytes).ok_or(Malformed)?;
    let secret = Secret::new(&bytes[..len]).ok_or(Malformed)?;
    Ok(Some((client_random, kind, secret)))
}

/// Writes hexadecimal digits as bytes. Returns how many, or `None` if they do not fit
/// or are something else.
fn unhex(digits: &str, to: &mut [u8]) -> Option<usize> {
    let digits = digits.as_bytes();
    let len = digits.len() / 2;
    if digits.len() % 2 != 0 || len > to.len() {
        return None;
    }
    let value = |digit: u8| char::from(digit).to_digit(16);
    for (pair, byte) in digits.chunks_exact(2).zip(to) {
        *byte = (value(pair[0])? << 4 | value(pair[1])?) as u8;
    }
    Some(len)
}
