//! Lists the packets in a capture, with what they contain.

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};

use mola_core::{
    Depth, Discard, Engine, Event, EventKind, Field, Layer, Level, Origin, Packet, PacketBlock,
    Parallel, Piece, ProtocolId, Registry, Settings, Sink, UndissectedReason, Value,
};
use mola_io::{CaptureReader, ChunkReader};

use crate::{Failure, in_file};

/// What to show, and how deep to look.
pub struct Options {
    pub json: bool,
    /// Every field, not just the main ones.
    pub full: bool,
    /// Levels for single protocols, by name.
    pub levels: Vec<(String, String)>,
    /// Protocols whose payload is left alone, by name.
    pub stop_after: Vec<String>,
    /// Threads that analyze packets.
    pub workers: usize,
}

/// Longest run of bytes shown in text, before it is cut short.
const MAX_TEXT_BYTES: usize = 32;

pub fn run(file: &Path, options: &Options) -> Result<(), Failure> {
    let registry = mola_protocols::registry();
    let depth = depth(&registry, options).map_err(Failure::Usage)?;
    if options.workers > 1 {
        return run_parallel(file, options, registry, depth);
    }
    let mut reader = CaptureReader::open(file).map_err(|e| in_file(file, e))?;
    let mut engine = Engine::new(registry.clone(), depth);
    let mut printer = Printer::new(registry, options);
    let mut out = BufWriter::new(io::stdout().lock());
    let mut last = 0;
    loop {
        match reader.next_packet() {
            Ok(Some(packet)) => {
                last = packet.number;
                printer.start(&packet);
                engine.process(&packet, |event| printer.event(event));
                if let Some((_, text)) = printer.finish() {
                    out.write_all(text.as_bytes())?;
                }
            }
            Ok(None) => return Ok(out.flush()?),
            Err(error) => {
                out.flush()?;
                return Err(in_file(file, format!("after packet {last}: {error}")));
            }
        }
    }
}

/// Packets per batch of text that a worker hands to the writer.
const BATCH: usize = 256;
/// Most packets the writer holds while waiting for an earlier one. Past that,
/// it writes what it has, and the late packet comes when it comes.
const MAX_WINDOW: usize = 1 << 20;

/// Analyzes on several threads, and writes in packet order.
fn run_parallel(
    file: &Path,
    options: &Options,
    registry: Registry,
    depth: Depth,
) -> Result<(), Failure> {
    let mut reader = ChunkReader::open(file).map_err(|e| in_file(file, e))?;
    let parallel = Parallel::new(registry.clone(), depth)
        .workers(options.workers)
        .flow_keys(mola_protocols::flow_keys());
    let (send, receive) = sync_channel::<Batch>(options.workers * 4);
    let pool = Arc::new(Mutex::new(Vec::new()));
    // Set when output fails, so that reading stops.
    let stopped = Arc::new(AtomicBool::new(false));
    let writer = {
        let (pool, stopped) = (Arc::clone(&pool), Arc::clone(&stopped));
        std::thread::spawn(move || write_in_order(receive, &pool, &stopped))
    };
    let mut failure = None;
    let mut last = 0;
    let blocks = std::iter::from_fn(|| {
        if stopped.load(Ordering::Relaxed) {
            return None;
        }
        match reader.next_chunk() {
            Ok(Some(chunk)) => {
                last = chunk
                    .len()
                    .checked_sub(1)
                    .map_or(last, |i| chunk.packet(i).number);
                Some(chunk)
            }
            Ok(None) => None,
            Err(error) => {
                failure = Some(error);
                None
            }
        }
    });
    let make_sink = |_| Output {
        printer: Printer::new(registry.clone(), options),
        batch: Batch::default(),
        send: send.clone(),
        pool: Arc::clone(&pool),
    };
    let sinks = parallel.run_blocks(blocks, make_sink);
    let result = sinks.map(|sinks| sinks.into_iter().for_each(Output::close));
    drop(send);
    let written = writer.join().expect("the writer does not panic");
    if let Err(panic) = result {
        return Err(Failure::Other(panic.to_string()));
    }
    written?;
    match failure {
        Some(error) => Err(in_file(file, format!("after packet {last}: {error}"))),
        None => Ok(()),
    }
}

/// Text for some packets: all of it, and where each packet's part ends.
#[derive(Default)]
struct Batch {
    text: String,
    ends: Vec<(u64, usize)>,
}

/// A worker's sink: prints each packet into a batch for the writer.
struct Output {
    printer: Printer,
    batch: Batch,
    send: SyncSender<Batch>,
    pool: Arc<Mutex<Vec<Batch>>>,
}

impl Output {
    fn keep_last(&mut self) {
        if let Some((number, text)) = self.printer.finish() {
            self.batch.text.push_str(text);
            self.batch.ends.push((number, self.batch.text.len()));
        }
    }

    fn send(&mut self) {
        let spare = self.pool.lock().expect("never poisoned").pop();
        let full = std::mem::replace(&mut self.batch, spare.unwrap_or_default());
        // The writer stops listening only once everyone is done.
        let _ = self.send.send(full);
    }

    /// Sends what is left.
    fn close(mut self) {
        self.keep_last();
        if !self.batch.ends.is_empty() {
            self.send();
        }
    }
}

impl Sink for Output {
    fn start(&mut self, packet: &Packet<'_>) {
        self.keep_last();
        if self.batch.ends.len() >= BATCH {
            self.send();
        }
        self.printer.start(packet);
    }

    fn event(&mut self, event: Event<'_>) {
        self.printer.event(event);
    }
}

/// Writes the workers' text in packet order. Packets are numbered from 1 with
/// no gaps, so the next one to write is always known.
fn write_in_order(
    receive: Receiver<Batch>,
    pool: &Mutex<Vec<Batch>>,
    stopped: &AtomicBool,
) -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    let mut result = Ok(());
    // Batches being written, and how many of their packets are still waiting.
    let mut batches: Vec<Option<(Batch, usize)>> = Vec::new();
    // For each packet from `next` on: its batch and where its text is.
    let mut waiting: VecDeque<Option<(usize, usize, usize)>> = VecDeque::new();
    let mut next = 1u64;
    // Packets given up on in the window, written whenever they come.
    let mut skipped = HashSet::new();
    let mut write = |text: &str, result: &mut io::Result<()>| {
        if result.is_ok() {
            *result = out.write_all(text.as_bytes());
            if result.is_err() {
                stopped.store(true, Ordering::Relaxed);
            }
        }
    };
    for batch in receive {
        let slot = batches.iter().position(Option::is_none).unwrap_or_else(|| {
            batches.push(None);
            batches.len() - 1
        });
        let mut start = 0;
        let mut pending = 0;
        for &(number, end) in &batch.ends {
            if number < next || skipped.remove(&number) {
                write(&batch.text[start..end], &mut result);
            } else {
                let at = (number - next) as usize;
                if waiting.len() <= at {
                    waiting.resize(at + 1, None);
                }
                waiting[at] = Some((slot, start, end));
                pending += 1;
            }
            start = end;
        }
        batches[slot] = Some((batch, pending));
        if pending == 0 {
            recycle(&mut batches, slot, pool);
        }
        while waiting.len() > MAX_WINDOW && waiting.front() == Some(&None) {
            waiting.pop_front();
            skipped.insert(next);
            next += 1;
        }
        while let Some(Some((slot, start, end))) = waiting.front().copied() {
            waiting.pop_front();
            next += 1;
            let (batch, pending) = batches[slot].as_mut().expect("still waiting");
            write(&batch.text[start..end], &mut result);
            *pending -= 1;
            if *pending == 0 {
                recycle(&mut batches, slot, pool);
            }
        }
    }
    // A packet that never came; write the rest anyway.
    for (slot, start, end) in waiting.into_iter().flatten() {
        let (batch, _) = batches[slot].as_ref().expect("still waiting");
        write(&batch.text[start..end], &mut result);
    }
    result?;
    out.flush()
}

fn recycle(batches: &mut [Option<(Batch, usize)>], slot: usize, pool: &Mutex<Vec<Batch>>) {
    if let Some((mut batch, _)) = batches[slot].take() {
        batch.text.clear();
        batch.ends.clear();
        pool.lock().expect("never poisoned").push(batch);
    }
}

fn depth(registry: &Registry, options: &Options) -> Result<Depth, String> {
    let protocol = |name: &str| -> Result<ProtocolId, String> {
        registry
            .protocols()
            .find(|p| p.name() == name)
            .ok_or_else(|| {
                let known: Vec<_> = registry.protocols().map(ProtocolId::name).collect();
                format!("unknown protocol {name}; known: {}", known.join(", "))
            })
    };
    let default = if options.full {
        Level::Full
    } else {
        Level::Headers
    };
    let mut settings = Settings::new().default_level(default);
    for (name, level) in &options.levels {
        settings = settings.level(protocol(name)?, parse_level(level)?);
    }
    if !options.stop_after.is_empty() {
        let stops: Result<Vec<_>, _> = options.stop_after.iter().map(|n| protocol(n)).collect();
        settings = settings.stop_after(stops?);
    }
    Ok(Depth::new(settings))
}

fn parse_level(level: &str) -> Result<Level, String> {
    match level {
        "skip" => Ok(Level::Skip),
        "identify" => Ok(Level::Identify),
        "headers" => Ok(Level::Headers),
        "full" => Ok(Level::Full),
        _ => Err(format!(
            "unknown level {level}; known: skip, identify, headers, full"
        )),
    }
}

/// Turns one packet's events into text or JSON, one packet at a time.
struct Printer {
    registry: Registry,
    json: bool,
    full: bool,
    /// The packet being printed, if any.
    number: Option<u64>,
    out: String,
    details: String,
    /// The reassembled payload being printed.
    group: Option<(usize, Option<Piece>)>,
    // For JSON.
    first: bool,
    undissected: String,
    groups: Vec<Group>,
    discarded: Vec<String>,
}

impl Printer {
    fn new(registry: Registry, options: &Options) -> Self {
        Self {
            registry,
            json: options.json,
            full: options.full,
            number: None,
            out: String::new(),
            details: String::new(),
            group: None,
            first: true,
            undissected: String::new(),
            groups: Vec::new(),
            discarded: Vec::new(),
        }
    }

    fn start(&mut self, packet: &Packet<'_>) {
        self.number = Some(packet.number);
        self.out.clear();
        self.details.clear();
        self.group = None;
        self.first = true;
        self.undissected.clear();
        self.undissected.push_str("null");
        self.groups.clear();
        self.discarded.clear();
        if self.json {
            json_start(&mut self.out, packet);
        } else {
            text_start(&mut self.out, packet);
        }
    }

    fn event(&mut self, event: Event<'_>) {
        if self.json {
            self.json_event(&event);
        } else {
            self.text_event(&event);
        }
    }

    /// The packet's number and text, unless none was started.
    fn finish(&mut self) -> Option<(u64, &str)> {
        let number = self.number.take()?;
        if self.json {
            json_finish(
                &mut self.out,
                &self.undissected,
                &self.groups,
                &self.discarded,
            );
        } else {
            self.out.push('\n');
            self.out.push_str(&self.details);
        }
        Some((number, &self.out))
    }

    fn text_event(&mut self, event: &Event<'_>) {
        let (out, details, full) = (&mut self.out, &mut self.details, self.full);
        if let Origin::Reassembled(pieces) = &event.origin {
            if self.group != Some(identity(pieces)) {
                self.group = Some(identity(pieces));
                let packets = packets(pieces);
                let _ = write!(out, "  [reassembled from packets {packets}]");
                if full {
                    let len = pieces.iter().map(|p| p.start + p.len).max().unwrap_or(0);
                    let _ = writeln!(details, "  reassembled from packets {packets}  [0..{len}]");
                }
            }
        }
        match &event.kind {
            EventKind::Layer(layer) => {
                let _ = write!(out, "  {}", layer.protocol);
                let keys = self.registry.keys(layer.protocol).unwrap_or_default();
                let mut separator = '(';
                for field in keys.iter().filter_map(|id| layer.field(*id)) {
                    let _ = write!(out, "{separator}{}=", field.id().name());
                    text(out, &field.value());
                    separator = ' ';
                }
                if let Some(error) = layer.error {
                    let _ = write!(out, "{separator}{error}");
                    separator = ' ';
                }
                if separator == ' ' {
                    out.push(')');
                }
                if full {
                    describe(details, layer);
                }
            }
            EventKind::Undissected {
                reason,
                offset,
                len,
            } => {
                let _ = write!(out, "  +{len} bytes ({reason})");
                if full {
                    let end = offset + len;
                    let _ = writeln!(
                        details,
                        "  {len} bytes not dissected ({reason})  [{offset}..{end}]"
                    );
                }
            }
            EventKind::Discarded(discard) => {
                let Discard {
                    reason,
                    protocol,
                    first_packet,
                    fragments,
                    bytes,
                    ..
                } = discard;
                let _ = write!(
                    out,
                    "  [{protocol} payload discarded: {reason}, {fragments} fragments, \
                     {bytes} bytes, first in packet {first_packet}]"
                );
            }
            _ => {}
        }
    }

    fn json_event(&mut self, event: &Event<'_>) {
        let group = match &event.origin {
            Origin::Reassembled(pieces) => {
                if self
                    .groups
                    .last()
                    .is_none_or(|g| g.identity != identity(pieces))
                {
                    self.groups.push(Group::new(pieces));
                }
                self.groups.last_mut()
            }
            _ => None,
        };
        match (&event.kind, group) {
            (EventKind::Layer(layer), None) => {
                if !std::mem::take(&mut self.first) {
                    self.out.push(',');
                }
                json_layer(&mut self.out, layer);
            }
            (EventKind::Layer(layer), Some(group)) => {
                if !group.layers.is_empty() {
                    group.layers.push(',');
                }
                json_layer(&mut group.layers, layer);
            }
            (
                EventKind::Undissected {
                    reason,
                    offset,
                    len,
                },
                group,
            ) => {
                let text = match group {
                    Some(group) => &mut group.undissected,
                    None => &mut self.undissected,
                };
                text.clear();
                let reason = match reason {
                    UndissectedReason::NoDissector => "no_dissector",
                    UndissectedReason::Fragment => "fragment",
                    UndissectedReason::LayerLimit => "layer_limit",
                    _ => "other",
                };
                let _ = write!(
                    text,
                    "{{\"reason\":\"{reason}\",\"offset\":{offset},\"len\":{len}}}"
                );
            }
            (EventKind::Discarded(discard), _) => self.discarded.push(json_discard(discard)),
            _ => {}
        }
    }
}

fn text_start(out: &mut String, packet: &Packet<'_>) {
    let captured = packet.data.len();
    // Writing to a string cannot fail.
    let _ = write!(out, "{}  ", packet.number);
    match packet.timestamp {
        Some(timestamp) => {
            let _ = write!(out, "{timestamp}");
        }
        None => out.push_str("no timestamp"),
    }
    let _ = write!(out, "  {captured} of {} bytes", packet.original_len);
}

/// Tells apart the reassembled payloads of one packet.
fn identity(pieces: &[Piece]) -> (usize, Option<Piece>) {
    (pieces.len(), pieces.first().copied())
}

/// The packets that pieces came from, such as `1,2,3`.
fn packets(pieces: &[Piece]) -> String {
    let mut numbers: Vec<u64> = pieces.iter().map(|p| p.packet).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let numbers: Vec<String> = numbers.iter().map(u64::to_string).collect();
    numbers.join(",")
}

fn describe(out: &mut String, layer: &Layer<'_>) {
    let end = layer.offset + layer.len;
    let _ = write!(out, "  {}  [{}..{end}]", layer.protocol, layer.offset);
    if let Some(error) = layer.error {
        let _ = write!(out, "  {error}");
    }
    out.push('\n');
    layer.visit_fields(|field| {
        let _ = write!(out, "    {} = ", field.id().name());
        text(out, &field.value());
        let range = field.range();
        let _ = writeln!(out, "  [{}..{}]", range.start, range.end);
    });
}

/// Writes a value for people to read. Long runs of bytes are cut short.
fn text(out: &mut String, value: &Value<'_>) {
    let _ = match value {
        Value::Bytes(bytes) if bytes.len() > MAX_TEXT_BYTES => {
            let start = Value::from(&bytes[..MAX_TEXT_BYTES]);
            write!(out, "{start}... ({} bytes)", bytes.len())
        }
        Value::Text(text) => write!(out, "\"{}\"", text.escape_debug()),
        other => write!(out, "{other}"),
    };
}

/// The start of a packet's JSON object, up to its first layer.
fn json_start(out: &mut String, packet: &Packet<'_>) {
    let Packet {
        number,
        interface,
        original_len,
        ..
    } = packet;
    let link_type = packet.link_type.0;
    let captured_len = packet.data.len();
    let _ = write!(out, "{{\"packet\":{number},\"timestamp\":");
    // A string, because a JSON number would lose nanoseconds in most parsers.
    let _ = match packet.timestamp {
        Some(timestamp) => write!(out, "\"{timestamp}\""),
        None => write!(out, "null"),
    };
    let _ = write!(
        out,
        ",\"interface\":{interface},\"link_type\":{link_type},\
         \"captured_len\":{captured_len},\"original_len\":{original_len},\"layers\":["
    );
}

/// The rest of a packet's JSON object, after its layers.
fn json_finish(out: &mut String, undissected: &str, groups: &[Group], discarded: &[String]) {
    let _ = write!(out, "],\"undissected\":{undissected},\"reassembled\":[");
    for (i, group) in groups.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"pieces\":[{}],\"layers\":[{}],\"undissected\":{}}}",
            group.pieces, group.layers, group.undissected
        );
    }
    let _ = writeln!(out, "],\"discarded\":[{}]}}", discarded.join(","));
}

/// A reassembled payload, as JSON in the making.
struct Group {
    identity: (usize, Option<Piece>),
    pieces: String,
    layers: String,
    undissected: String,
}

impl Group {
    fn new(pieces: &[Piece]) -> Self {
        let identity = identity(pieces);
        let pieces: Vec<String> = pieces
            .iter()
            .map(|p| {
                format!(
                    "{{\"packet\":{},\"offset\":{},\"start\":{},\"len\":{}}}",
                    p.packet, p.offset, p.start, p.len
                )
            })
            .collect();
        Self {
            identity,
            pieces: pieces.join(","),
            layers: String::new(),
            undissected: "null".to_owned(),
        }
    }
}

fn json_discard(discard: &Discard) -> String {
    let reason = discard.reason.to_string().replace(' ', "_");
    format!(
        "{{\"reason\":\"{reason}\",\"protocol\":\"{}\",\"first_packet\":{},\
         \"fragments\":{},\"bytes\":{}}}",
        discard.protocol, discard.first_packet, discard.fragments, discard.bytes
    )
}

fn json_layer(out: &mut String, layer: &Layer<'_>) {
    let error = layer
        .error
        .map_or("null".to_owned(), |e| json_string(&e.to_string()));
    let _ = write!(
        out,
        "{{\"protocol\":\"{}\",\"offset\":{},\"len\":{},\"error\":{error},\"fields\":[",
        layer.protocol, layer.offset, layer.len
    );
    let mut first = true;
    layer.visit_fields(|field| {
        if !std::mem::take(&mut first) {
            out.push(',');
        }
        json_field(out, &field);
    });
    out.push_str("]}");
}

fn json_field(out: &mut String, field: &Field<'_>) {
    let range = field.range();
    let _ = write!(
        out,
        "{{\"name\":\"{}\",\"value\":{},\"range\":[{},{}]}}",
        field.id().name(),
        JsonValue(&field.value()),
        range.start,
        range.end
    );
}

/// The largest integer that JSON parsers commonly read exactly.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A value as JSON, written straight into the output.
struct JsonValue<'a>(&'a Value<'a>);

impl std::fmt::Display for JsonValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Unsigned(n) if *n <= MAX_SAFE_INTEGER => write!(f, "{n}"),
            Value::Signed(n) if n.unsigned_abs() <= MAX_SAFE_INTEGER => write!(f, "{n}"),
            Value::Text(text) => f.write_str(&json_string(text)),
            // Larger numbers, addresses and bytes: as strings, with nothing to
            // escape.
            other => write!(f, "\"{other}\""),
        }
    }
}

fn json_string(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for c in text.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            c if c < ' ' => {
                let _ = write!(quoted, "\\u{:04x}", u32::from(c));
            }
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}
