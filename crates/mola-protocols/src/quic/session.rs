//! Follows the encryption of a connection: its handshake, and what comes after.

use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use mola_core::{EventId, StreamContext};

use super::assembly::Assembly;
use super::frame::Frame;
use super::keys::{DataKeys, Opened, PacketKeys};
use super::streams::Streams;
use super::{
    CERTIFICATE, CLIENT_HELLO, DECRYPTED, ENCRYPTED_EXTENSIONS, KEYS_MISSING, SERVER_HELLO,
};
use super::{CLOSE, Header, Kind, RESET, STOP_SENDING, STREAM_END, STREAM_LOST, STREAM_START};
use crate::keys::{KeySource, SecretKind};
use crate::tls::cipher::Suite;
use crate::tls::{
    self, CERTIFICATES, CLIENT, ENCRYPTED_EXTENSIONS_MESSAGE, MESSAGE_HEADER, RETRY_RANDOM, SERVER,
};

/// Another handshake message type.
const FINISHED: u8 = 20;

/// How many packets of one side in a row may fail to decrypt. Some can be damaged, or of
/// something else.
const MAX_FAILURES: u8 = 100;

/// How many packets of one side to keep until there are keys for them.
const MAX_WAITING: usize = 64;

/// Memory that was reserved and not given back.
#[derive(Debug, Default)]
pub(super) struct Held(usize);

impl Held {
    /// Returns whether there was room.
    #[must_use]
    pub fn take(&mut self, bytes: usize, context: &mut StreamContext<'_>) -> bool {
        let fits = bytes == 0 || context.reserve(bytes);
        self.0 += if fits { bytes } else { 0 };
        fits
    }

    pub fn give_back(&mut self, bytes: usize, context: &mut StreamContext<'_>) {
        let bytes = bytes.min(self.0);
        self.0 -= bytes;
        context.release(bytes);
    }
}

/// How far a connection was when a packet was made, which says what keys it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Initial,
    Handshake,
    Data,
}

/// What has to be read for the events that are wanted.
#[derive(Debug, Clone, Copy)]
struct Needs {
    /// The first packets, which take no secrets.
    hellos: bool,
    /// The rest of the handshake.
    handshake: bool,
    /// What comes after that.
    data: bool,
    /// Whether that is only for who reads all streams together.
    together: bool,
}

impl Needs {
    fn new(has_keys: bool, context: &StreamContext<'_>) -> Self {
        let any = |events: &[EventId]| events.iter().any(|event| context.wants(*event));
        let streams = context.wants_opened(STREAM_START)
            || any(&[
                STREAM_END.id(),
                STREAM_LOST.id(),
                RESET.id(),
                STOP_SENDING.id(),
                CLOSE.id(),
            ]);
        let inside = context.wants(DECRYPTED);
        // What is inside is known from the handshake.
        let handshake = any(&[
            CERTIFICATE.id(),
            ENCRYPTED_EXTENSIONS.id(),
            KEYS_MISSING.id(),
            CLOSE.id(),
        ]);
        Self {
            hellos: any(&[CLIENT_HELLO.id(), SERVER_HELLO.id(), CLOSE.id()]),
            handshake: has_keys && (handshake || inside),
            data: has_keys && (streams || inside),
            together: !streams,
        }
    }

    /// Whether anything is needed that takes secrets.
    fn secrets(self) -> bool {
        self.handshake || self.data
    }
}

/// What is known of the encryption.
#[derive(Default)]
pub(super) struct Session {
    keys: Option<Arc<dyn KeySource>>,
    needs: Option<Needs>,
    state: Option<Box<State>>,
    /// Whether the server had the client start again, which it did not do yet.
    retry: bool,
    /// Whether nothing more is to be read.
    over: bool,
}

struct State {
    version: u32,
    /// The client's and the server's keys for the first packets, while those can come.
    initial: Option<[PacketKeys; 2]>,
    /// What they are made from, and what they were made from before the server had the client
    /// start again.
    id: Vec<u8>,
    before: Option<Vec<u8>>,
    /// What the client wants to be known by.
    source: Vec<u8>,
    /// Which side is the client.
    client: usize,
    sides: [Side; 2],
    client_hello: bool,
    /// Whether the server accepted it.
    accepted: bool,
    /// What to find the secrets with.
    random: Option<[u8; 32]>,
    suite: Option<Suite>,
    /// The client's hello, to say whose secrets are missing or what is inside, until that is
    /// known.
    hello: Vec<u8>,
    /// The message with the protocol that the server chose, for the same.
    choice: Vec<u8>,
    /// Whether the application was told that there is something to read.
    opened: bool,
    missing: bool,
    /// Whether the client went on to data, so that it has all of the handshake.
    confirmed: bool,
    /// Whether both sides did, and the handshake's keys are gone.
    established: bool,
    streams: Streams,
    held: Held,
}

#[derive(Default)]
struct Side {
    /// The handshake messages of the first packets, and of those after.
    crypto: [Assembly; 2],
    /// Which of them cannot be followed any more.
    lost: [bool; 2],
    /// The packet number to expect at each level.
    next: [u64; 3],
    handshake: Option<Box<PacketKeys>>,
    data: Option<Box<DataKeys>>,
    /// Packets that there are no keys for yet.
    waiting: Vec<Waiting>,
    failures: u8,
    /// Whether its part of the handshake is complete.
    finished: bool,
    /// Whether nothing more can be read that takes secrets, or nobody wants to.
    off: bool,
}

struct Waiting {
    level: Level,
    /// The length of its header.
    len: usize,
    packet: Vec<u8>,
}

/// How reading a packet went.
enum Read {
    Good(Opened),
    Failed,
    NoKeys,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("needs", &self.needs)
            .field("over", &self.over)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn new(keys: Option<Arc<dyn KeySource>>) -> Self {
        Self {
            keys,
            ..Self::default()
        }
    }

    /// Whether nothing that is wanted can come any more.
    pub fn is_over(&self) -> bool {
        self.over
    }

    /// Reads no more, and gives back its memory.
    fn finish(&mut self, context: &mut StreamContext<'_>) {
        self.over = true;
        self.keys = None;
        if let Some(state) = self.state.take() {
            state.end(context);
        }
    }

    /// What is needed, or `None` if that is nothing more.
    fn needs(&mut self, context: &StreamContext<'_>) -> Option<Needs> {
        let has_keys = self.keys.is_some();
        let needs = *self
            .needs
            .get_or_insert_with(|| Needs::new(has_keys, context));
        self.over |= !needs.hellos && !needs.secrets();
        (!self.over).then_some(needs)
    }

    /// Takes in a packet with a long header.
    pub fn long(
        &mut self,
        at: usize,
        header: &Header,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) {
        let Some(needs) = self.needs(context) else {
            return;
        };
        let packet = &data[..header.end];
        match header.kind {
            Kind::Initial if header.whole => self.initial(at, header, packet, context),
            Kind::Retry => self.retry = true,
            Kind::Handshake => {
                let whole = header.whole.then_some(packet);
                self.protected(at, Level::Handshake, header.len, whole, context);
            }
            _ => {}
        }
        self.check(needs, context);
    }

    /// Takes in a packet with a short header, of `len` bytes.
    pub fn short(&mut self, at: usize, len: usize, data: &[u8], context: &mut StreamContext<'_>) {
        if let Some(needs) = self.needs(context) {
            let wanted = needs.data.then_some(data);
            self.protected(at, Level::Data, len, wanted, context);
            self.check(needs, context);
        }
    }

    /// Finds out whether this was all.
    fn check(&mut self, needs: Needs, context: &mut StreamContext<'_>) {
        let over = self.state.as_ref().is_some_and(|state| {
            let hellos = state.client_hello && state.accepted;
            let sides = &state.sides;
            let handshake = sides.iter().all(|side| side.finished)
                || state.confirmed && sides.iter().all(|side| side.waiting.is_empty());
            match needs {
                Needs { data: true, .. } => {
                    let unread = state.opened && needs.together && !context.wants_streams();
                    unread && handshake || sides.iter().all(|side| side.off)
                }
                Needs {
                    handshake: true, ..
                } => handshake || sides.iter().all(|side| side.off),
                _ => hellos,
            }
        });
        if over {
            self.finish(context);
        }
    }

    fn initial(
        &mut self,
        at: usize,
        header: &Header,
        packet: &[u8],
        context: &mut StreamContext<'_>,
    ) {
        let known = self
            .state
            .as_mut()
            .and_then(|state| state.open_initial(at, header, packet));
        let Some(opened) = known.or_else(|| self.begin(at, header, packet, context)) else {
            return;
        };
        let Some(state) = &mut self.state else {
            return;
        };
        let next = &mut state.sides[at].next[0];
        *next = opened.number.saturating_add(1).max(*next);
        state.frames(
            at,
            Level::Initial,
            opened.payload(),
            0..packet.len(),
            context,
        );
        // Others may have waited for what the server chose.
        if let Some(keys) = &self.keys {
            state.catch_up(at, keys, context);
        }
    }

    /// Takes in a packet that takes secrets. `None` if it is not whole, or of no interest
    /// itself.
    fn protected(
        &mut self,
        at: usize,
        level: Level,
        len: usize,
        packet: Option<&[u8]>,
        context: &mut StreamContext<'_>,
    ) {
        let Some(state) = &mut self.state else {
            // The start was missed.
            return self.finish(context);
        };
        // The client needs the server's hello for those, so nothing more comes after that with
        // the keys of before. The server can have sent some while its hello got lost.
        if at == state.client {
            let Some(keys) = &self.keys else {
                return self.finish(context);
            };
            if state.accepted {
                state.initial = None;
            }
            state.catch_up(at, keys, context);
            state.confirmed |= level == Level::Data && packet.is_none();
        }
        let (Some(keys), Some(packet)) = (&self.keys, packet) else {
            return;
        };
        state.catch_up(at, keys, context);
        if state.sides[at].off {
            return;
        }
        match state.read(at, level, len, packet, keys, context) {
            Read::Good(opened) => {
                state.frames(at, level, opened.payload(), 0..packet.len(), context)
            }
            Read::NoKeys => state.wait(at, level, len, packet, context),
            Read::Failed => {}
        }
    }

    /// Decrypts a client's packet that starts something new: the connection, another try
    /// after the server asked for that, or another connection in its place.
    fn begin(
        &mut self,
        at: usize,
        header: &Header,
        packet: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Option<Opened> {
        let id = &packet[header.destination.clone()];
        if let Some(state) = &self.state {
            let old = state.id == id || state.before.as_deref() == Some(id);
            // A late one from before, or a damaged one.
            if old || state.client != at {
                return None;
            }
        }
        let keys = PacketKeys::initial(header.version, id)?;
        let opened = keys[0].open(packet, header.len, 0)?;
        let source = &packet[header.source.clone()];
        // The server may have asked several times, each time with another identifier, or
        // that was not seen. A client without an identifier might be another one.
        let asked = std::mem::take(&mut self.retry) || !source.is_empty();
        let again = asked && !header.token.is_empty();
        match &mut self.state {
            // The client goes on where it was.
            Some(state) if again && state.source == source && !state.accepted => {
                state.initial = Some(keys);
                state.before = Some(std::mem::replace(&mut state.id, id.to_vec()));
            }
            old => {
                if let Some(old) = old.take() {
                    old.end(context);
                }
                let mut held = Held::default();
                if !held.take(size_of::<State>(), context) {
                    self.over = true;
                    return None;
                }
                *old = Some(Box::new(State {
                    version: header.version,
                    initial: Some(keys),
                    id: id.to_vec(),
                    before: None,
                    source: source.to_vec(),
                    client: at,
                    sides: Default::default(),
                    client_hello: false,
                    accepted: false,
                    random: None,
                    suite: None,
                    hello: Vec::new(),
                    choice: Vec::new(),
                    opened: false,
                    missing: false,
                    confirmed: false,
                    established: false,
                    streams: Streams::default(),
                    held,
                }));
            }
        }
        Some(opened)
    }
}

impl State {
    /// Gives back all memory.
    fn end(mut self, context: &mut StreamContext<'_>) {
        self.streams.clear(&mut self.held, context);
        let all = self.held.0;
        self.held.give_back(all, context);
    }

    fn open_initial(&mut self, at: usize, header: &Header, packet: &[u8]) -> Option<Opened> {
        let side = usize::from(at != self.client);
        let next = self.sides[at].next[0];
        let keys = self.initial.as_ref()?;
        let opened = keys[side].open(packet, header.len, next);
        if opened.is_some() || side == 0 || header.version == self.version {
            return opened;
        }
        // The server can change to another version that the client knows.
        let keys = PacketKeys::initial(header.version, &self.id)?;
        let opened = keys[side].open(packet, header.len, next)?;
        self.version = header.version;
        self.initial = Some(keys);
        Some(opened)
    }

    /// Reads what waited for keys.
    fn catch_up(&mut self, at: usize, keys: &Arc<dyn KeySource>, context: &mut StreamContext<'_>) {
        if self.sides[at].waiting.is_empty() || self.suite.is_none() {
            return;
        }
        // Once one has to go on waiting, so do the others of its level.
        let mut stuck = [false; 2];
        for waiting in std::mem::take(&mut self.sides[at].waiting) {
            let stuck = &mut stuck[usize::from(waiting.level == Level::Data)];
            if !*stuck && !self.sides[at].off {
                let Waiting { level, len, packet } = &waiting;
                match self.read(at, *level, *len, packet, keys, context) {
                    Read::Good(opened) => {
                        self.frames(at, *level, opened.payload(), 0..0, context);
                    }
                    Read::NoKeys => *stuck = true,
                    Read::Failed => {}
                }
            }
            if *stuck && !self.sides[at].off {
                self.sides[at].waiting.push(waiting);
            } else {
                self.held.give_back(waiting.packet.len(), context);
            }
        }
    }

    /// Keeps a packet until there are keys for it.
    fn wait(
        &mut self,
        at: usize,
        level: Level,
        len: usize,
        packet: &[u8],
        context: &mut StreamContext<'_>,
    ) {
        let side = &mut self.sides[at];
        let bytes: usize = side.waiting.iter().map(|one| one.packet.len()).sum();
        let fits = side.waiting.len() < MAX_WAITING
            && bytes + packet.len() <= context.buffer_limit()
            && self.held.take(packet.len(), context);
        if fits {
            side.waiting.push(Waiting {
                level,
                len,
                packet: packet.to_vec(),
            });
        } else {
            self.lose(at, context);
        }
    }

    /// Gives up on what one side encrypts with secrets.
    fn lose(&mut self, at: usize, context: &mut StreamContext<'_>) {
        let side = &mut self.sides[at];
        side.off = true;
        for waiting in std::mem::take(&mut side.waiting) {
            self.held.give_back(waiting.packet.len(), context);
        }
        self.streams.lose(at, &mut self.held, context);
    }

    /// Decrypts a packet that takes secrets.
    fn read(
        &mut self,
        at: usize,
        level: Level,
        len: usize,
        packet: &[u8],
        keys: &Arc<dyn KeySource>,
        context: &mut StreamContext<'_>,
    ) -> Read {
        let is_data = level == Level::Data;
        if !is_data && self.established {
            return Read::Failed;
        }
        let has = match is_data {
            true => self.sides[at].data.is_some(),
            false => self.sides[at].handshake.is_some(),
        };
        if !has && !self.make_keys(at, is_data, keys, context) {
            return match self.sides[at].off {
                true => Read::Failed,
                false => Read::NoKeys,
            };
        }
        let side = &mut self.sides[at];
        let next = side.next[level as usize];
        let opened = match (is_data, &side.handshake, &mut side.data) {
            (false, Some(keys), _) => keys.open(packet, len, next),
            (true, _, Some(keys)) => keys.open(packet, len, next),
            _ => None,
        };
        let Some(opened) = opened else {
            side.failures += 1;
            if side.failures == MAX_FAILURES {
                context.malformed();
                self.lose(at, context);
            }
            return Read::Failed;
        };
        side.failures = 0;
        side.next[level as usize] = opened.number.saturating_add(1).max(next);
        if is_data && self.sides.iter().all(|side| side.data.is_some()) {
            // Both sides are past the handshake.
            self.established = true;
            for side in &mut self.sides {
                if side.handshake.take().is_some() {
                    self.held.give_back(size_of::<PacketKeys>(), context);
                }
            }
        }
        Read::Good(opened)
    }

    /// Makes the keys for what one side sends, if the secret is known.
    fn make_keys(
        &mut self,
        at: usize,
        is_data: bool,
        keys: &Arc<dyn KeySource>,
        context: &mut StreamContext<'_>,
    ) -> bool {
        let (Some(suite), Some(random)) = (self.suite, self.random) else {
            return false;
        };
        let kind = match (at == self.client, is_data) {
            (true, false) => SecretKind::ClientHandshake,
            (true, true) => SecretKind::ClientTraffic,
            (false, false) => SecretKind::ServerHandshake,
            (false, true) => SecretKind::ServerTraffic,
        };
        let Some(secret) = keys.secret(&random, kind) else {
            if !std::mem::replace(&mut self.missing, true) {
                context.unselect();
                context.event_about(KEYS_MISSING, &self.hello, 0..0);
                self.forget_hello(context);
            }
            return false;
        };
        let side = &mut self.sides[at];
        let (size, made) = if is_data {
            side.data = DataKeys::new(self.version, suite, &secret).map(Box::new);
            (size_of::<DataKeys>(), side.data.is_some())
        } else {
            side.handshake = PacketKeys::new(self.version, suite, &secret).map(Box::new);
            (size_of::<PacketKeys>(), side.handshake.is_some())
        };
        // A secret that does not fit the suite is of no use.
        let good = made && self.held.take(size, context);
        if !good {
            (side.data, side.handshake) = (None, None);
            self.lose(at, context);
        } else if is_data {
            self.forget_hello(context);
        }
        good
    }

    /// Forgets the client's hello, unless it is still needed to say what is inside.
    fn forget_hello(&mut self, context: &mut StreamContext<'_>) {
        if !self.opened && context.wants(DECRYPTED) {
            return;
        }
        let choice = std::mem::take(&mut self.choice);
        self.held.give_back(choice.len(), context);
        let hello = std::mem::take(&mut self.hello);
        self.held.give_back(hello.len(), context);
    }

    /// Says that there is something to read from now on.
    fn open(&mut self, context: &mut StreamContext<'_>) {
        self.opened = true;
        if !context.wants(DECRYPTED) {
            return;
        }
        if self.choice.is_empty() {
            // The server's message is late. But it can only accept what was offered.
            let only = tls::only_offer(&self.hello).filter(|protocol| protocol.len() < 200);
            if let Some(protocol) = only {
                let len = protocol.len() as u8;
                let mut choice = [ENCRYPTED_EXTENSIONS_MESSAGE, 0, 0, len + 9, 0, len + 7].to_vec();
                choice.extend([0, 16, 0, len + 3, 0, len + 1, len]);
                choice.extend(protocol);
                if self.held.take(choice.len(), context) {
                    self.choice = choice;
                }
            }
        }
        context.unselect();
        context.forget();
        if context.remember(&self.hello, 0..0) {
            context.remember(&self.choice, 0..0);
        }
        context.open_streams(DECRYPTED);
        context.forget();
        self.forget_hello(context);
    }

    /// Goes through the frames of a packet. `place` is where that is in the datagram.
    fn frames(
        &mut self,
        at: usize,
        level: Level,
        data: &[u8],
        place: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        let mut next = 0;
        while next < data.len() {
            let start = next;
            let Some(frame) = Frame::read(data, &mut next) else {
                context.malformed();
                return;
            };
            let bytes = &data[start..next];
            match frame {
                Frame::Crypto { offset, data } if level != Level::Data => {
                    self.crypto(at, level as usize, offset, data, place.clone(), context);
                }
                Frame::Close => {
                    context.unselect();
                    context.event_about(CLOSE, bytes, place.clone());
                    self.streams.clear(&mut self.held, context);
                    // It sends nothing else from here on.
                    return self.lose(at, context);
                }
                Frame::Other | Frame::Crypto { .. } => {}
                _ if level != Level::Data => {}
                frame => {
                    if !self.opened {
                        self.open(context);
                    }
                    let is_client = at == self.client;
                    let streams = &mut self.streams;
                    streams.frame(at, is_client, frame, bytes, &place, &mut self.held, context);
                }
            }
        }
    }

    /// Takes in a piece of the handshake.
    fn crypto(
        &mut self,
        at: usize,
        level: usize,
        offset: u64,
        piece: &[u8],
        place: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        let side = &mut self.sides[at];
        if side.lost[level] {
            return;
        }
        if side.crypto[level].keep(offset, piece, &mut self.held, context) {
            self.messages(at, level, place, context);
        } else {
            side.lost[level] = true;
            let rest = std::mem::take(&mut side.crypto[level]);
            self.held.give_back(rest.len(), context);
        }
    }

    /// Reports what is complete.
    fn messages(
        &mut self,
        at: usize,
        level: usize,
        place: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        let is_client = at == self.client;
        loop {
            let ready = self.sides[at].crypto[level].ready();
            if ready.len() < MESSAGE_HEADER {
                return;
            }
            let limit = context.buffer_limit();
            let Some(len) = tls::message(ready).filter(|len| *len <= limit) else {
                self.sides[at].lost[level] = true;
                return;
            };
            let Some(message) = ready.get(..len) else {
                return;
            };
            context.unselect();
            let random = message.get(MESSAGE_HEADER + 2..MESSAGE_HEADER + 34);
            match (level, is_client, message[0]) {
                (0, true, CLIENT) => {
                    self.client_hello = true;
                    self.random = random.and_then(|random| random.try_into().ok());
                    context.event_about(CLIENT_HELLO, message, place.clone());
                    let inside = context.wants(DECRYPTED) && !self.opened;
                    if inside || context.wants(KEYS_MISSING) && !self.missing {
                        self.held.give_back(self.hello.len(), context);
                        self.hello.clear();
                        if self.held.take(message.len(), context) {
                            self.hello = message.to_vec();
                        }
                    }
                }
                (0, false, SERVER) => {
                    context.event_about(SERVER_HELLO, message, place.clone());
                    self.accepted = random != Some(&RETRY_RANDOM);
                    if self.accepted {
                        let suite = tls::chosen_suite(message);
                        self.suite = suite.and_then(|suite| Suite::new(suite, true));
                        if self.suite.is_none() {
                            // Nothing that can be read follows.
                            self.sides.iter_mut().for_each(|side| side.off = true);
                        }
                    }
                }
                (1, _, ENCRYPTED_EXTENSIONS_MESSAGE) => {
                    context.event_about(ENCRYPTED_EXTENSIONS, message, place.clone());
                    let inside = context.wants(DECRYPTED) && !self.opened;
                    if inside && self.choice.is_empty() && self.held.take(len, context) {
                        self.choice = message.to_vec();
                    }
                }
                (1, _, CERTIFICATES) => context.event_about(CERTIFICATE, message, place.clone()),
                (1, _, FINISHED) => self.sides[at].finished = true,
                _ => {}
            }
            self.sides[at].crypto[level].consume(len);
            self.held.give_back(len, context);
        }
    }
}
