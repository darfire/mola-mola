//! Lists the packets in a capture, with what they contain.

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};

use mola_core::{
    Capture, DISCARDED, Discard, Field, Layer, Mola, OnLayer, Origin, PACKET, Packet, Piece,
    ProtocolId, Registry, Tap, UNDISSECTED, Undissected, UndissectedReason, Until, Value,
};
use mola_io::{CaptureReader, ChunkReader};

use crate::{Failure, in_file};

/// What to show, and how deep to look.
#[derive(Clone)]
pub struct Options {
    pub json: bool,
    /// Every field, not just the main ones.
    pub full: bool,
    /// Protocols whose payload is left alone, by name.
    pub stop_after: Vec<String>,
    /// Threads that analyze packets.
    pub workers: usize,
}

/// Longest run of bytes shown in text, before it is cut short.
const MAX_TEXT_BYTES: usize = 32;

pub fn run(file: &Path, options: &Options) -> Result<(), Failure> {
    let registry = mola_protocols::registry();
    let stops = stops(&registry, options).map_err(Failure::Usage)?;
    if options.workers > 1 {
        return run_parallel(file, options, registry, stops);
    }
    let mut reader = CaptureReader::open(file).map_err(|e| in_file(file, e))?;
    let printer = Printer::new(registry.clone(), options, stops.clone());
    let tap = events(Tap::new(printer), &registry);
    let (builder, printer) = Mola::new(registry).stop_after(stops).tap(tap);
    let mut mola = builder
        .build()
        .expect("only registered protocols are asked for");
    let mut out = BufWriter::new(io::stdout().lock());
    let mut last = 0;
    loop {
        match reader.next_packet() {
            Ok(Some(packet)) => {
                last = packet.number;
                mola.process(&packet);
                if let Some((_, text)) = mola.state_of_mut(printer).finish() {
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

/// What events are printed to.
trait Print: 'static {
    /// The printer, ready for events of this packet.
    fn at(&mut self, packet: u64) -> &mut Printer;
}

/// Prints every layer, what is left over, and the packets themselves.
fn events<S: Print + Send, K>(tap: Tap<S, K>, registry: &Registry) -> Tap<S, K> {
    let mut tap = tap
        .on(UNDISSECTED, |state: &mut S, rest| {
            state.at(rest.packet).undissected(&rest.origin, &rest.what);
        })
        .on(DISCARDED, |state, discard| {
            state.at(discard.packet).discarded(&discard.what);
        })
        .on(PACKET, |state, event| {
            state.at(event.packet.number).packet(event.packet);
        });
    for protocol in registry.protocols() {
        tap = tap.on(OnLayer::new(protocol), |state, layer| {
            state.at(layer.packet).layer(&layer.origin, &layer.what);
        });
    }
    tap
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
    stops: Vec<ProtocolId>,
) -> Result<(), Failure> {
    let reader = ChunkReader::open(file).map_err(|e| in_file(file, e))?;
    let (send, receive) = sync_channel::<Batch>(options.workers * 4);
    let pool = Arc::new(Mutex::new(Vec::new()));
    // Set when output fails, so that reading stops.
    let stopped = Arc::new(AtomicBool::new(false));
    let writer = {
        let (pool, stopped) = (Arc::clone(&pool), Arc::clone(&stopped));
        std::thread::spawn(move || write_in_order(receive, &pool, &stopped))
    };
    let mut capture = Until::new(reader, stopped);
    let output = {
        let (registry, options, stops) = (registry.clone(), options.clone(), stops.clone());
        let (send, pool) = (send.clone(), Arc::clone(&pool));
        move |_| Output {
            printer: Printer::new(registry.clone(), &options, stops.clone()),
            batch: Batch::default(),
            send: send.clone(),
            pool: Arc::clone(&pool),
        }
    };
    let tap = events(Tap::per_worker(output), &registry);
    let (builder, outputs) = Mola::new(registry).stop_after(stops).tap(tap);
    let parallel = builder
        .parallel(options.workers, crate::keys::distribution_keys())
        .expect("only registered protocols are asked for");
    let result = parallel.run(&mut capture).map(|run| {
        parallel.take(outputs).into_iter().for_each(Output::close);
        run.error
    });
    // The writer stops once every sender is gone, those that the taps kept included.
    drop(parallel);
    drop(send);
    let written = writer.join().expect("the writer does not panic");
    let error = result.map_err(|panic| Failure::Other(panic.to_string()))?;
    written?;
    match error {
        Some(error) => {
            let last = capture.stats().received;
            Err(in_file(file, format!("after packet {last}: {error}")))
        }
        None => Ok(()),
    }
}

/// Text for some packets: all of it, and where each packet's part ends.
#[derive(Default)]
struct Batch {
    text: String,
    ends: Vec<(u64, usize)>,
}

/// A worker's state: prints each packet into a batch for the writer.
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

impl Print for Output {
    fn at(&mut self, packet: u64) -> &mut Printer {
        // Timeouts after a packet still belong to its text.
        if self.printer.number.is_some_and(|last| last != packet) {
            self.keep_last();
            if self.batch.ends.len() >= BATCH {
                self.send();
            }
        }
        self.printer.at(packet)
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

/// The protocols to stop after.
fn stops(registry: &Registry, options: &Options) -> Result<Vec<ProtocolId>, String> {
    let protocol = |name: &String| {
        let found = registry.protocols().find(|p| p.name() == name);
        found.ok_or_else(|| {
            let known: Vec<_> = registry.protocols().map(ProtocolId::name).collect();
            format!("unknown protocol {name}; known: {}", known.join(", "))
        })
    };
    options.stop_after.iter().map(protocol).collect()
}

/// Turns one packet's events into text or JSON, one packet at a time.
struct Printer {
    registry: Registry,
    json: bool,
    full: bool,
    /// The packet being printed, if any.
    number: Option<u64>,
    /// What is known of the packet itself, which comes last.
    head: String,
    out: String,
    details: String,
    /// All of it, once finished.
    whole: String,
    /// The reassembled payload being printed.
    group: Option<(usize, Option<Piece>)>,
    /// Protocols whose payload is left alone.
    stops: Vec<ProtocolId>,
    // For JSON.
    undissected: String,
    groups: Vec<Group>,
    discarded: Vec<String>,
}

impl Print for Printer {
    fn at(&mut self, packet: u64) -> &mut Printer {
        if self.number != Some(packet) {
            self.start(packet);
        }
        self
    }
}

impl Printer {
    fn new(registry: Registry, options: &Options, stops: Vec<ProtocolId>) -> Self {
        Self {
            registry,
            stops,
            json: options.json,
            full: options.full,
            number: None,
            head: String::new(),
            out: String::new(),
            details: String::new(),
            whole: String::new(),
            group: None,
            undissected: String::new(),
            groups: Vec::new(),
            discarded: Vec::new(),
        }
    }

    fn start(&mut self, packet: u64) {
        self.number = Some(packet);
        self.head.clear();
        self.out.clear();
        self.details.clear();
        self.group = None;
        self.undissected.clear();
        self.undissected.push_str("null");
        self.groups.clear();
        self.discarded.clear();
    }

    /// The packet's number and text, unless none was started.
    fn finish(&mut self) -> Option<(u64, &str)> {
        let number = self.number.take()?;
        self.whole.clear();
        self.whole.push_str(&self.head);
        self.whole.push_str(&self.out);
        if self.json {
            json_finish(
                &mut self.whole,
                &self.undissected,
                &self.groups,
                &self.discarded,
            );
        } else {
            self.whole.push('\n');
            self.whole.push_str(&self.details);
        }
        Some((number, &self.whole))
    }

    fn packet(&mut self, packet: &Packet<'_>) {
        if self.json {
            json_start(&mut self.head, packet);
        } else {
            text_start(&mut self.head, packet);
        }
    }

    fn layer(&mut self, origin: &Origin<'_>, layer: &Layer<'_>) {
        let stream = self.stream(layer);
        if self.json {
            let full = self.full;
            let out = match self.json_group(origin) {
                Some(group) => &mut group.layers,
                None => &mut self.out,
            };
            if !out.is_empty() {
                out.push(',');
            }
            json_layer(out, layer, full, stream);
            return;
        }
        self.text_group(origin);
        let out = &mut self.out;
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
        if let Some(stream) = &stream {
            let _ = write!(out, "  +{} bytes of stream", stream.len());
        }
        if self.full {
            describe(&mut self.details, layer);
            if let Some(Range { start, end }) = stream {
                let len = end - start;
                let _ = writeln!(self.details, "  {len} bytes of stream  [{start}..{end}]");
            }
        }
    }

    /// What the layer hands on to its connection's stream, as TCP does, unless that
    /// is left alone or empty.
    fn stream(&self, layer: &Layer<'_>) -> Option<Range<usize>> {
        let connections = self.registry.connections(layer.protocol)?;
        let payload = layer
            .payload
            .clone()
            .filter(|payload| !payload.is_empty())?;
        let wanted = connections.streams && !self.stops.contains(&layer.protocol);
        wanted.then_some(payload)
    }

    fn undissected(&mut self, origin: &Origin<'_>, rest: &Undissected) {
        let Undissected {
            reason,
            offset,
            len,
        } = rest;
        if self.json {
            let text = match self.json_group(origin) {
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
            return;
        }
        self.text_group(origin);
        let _ = write!(self.out, "  +{len} bytes ({reason})");
        if self.full {
            let end = offset + len;
            let _ = writeln!(
                self.details,
                "  {len} bytes not dissected ({reason})  [{offset}..{end}]"
            );
        }
    }

    fn discarded(&mut self, discard: &Discard) {
        if self.json {
            self.discarded.push(json_discard(discard));
            return;
        }
        let Discard {
            reason,
            protocol,
            first_packet,
            fragments,
            bytes,
            ..
        } = discard;
        let _ = write!(
            self.out,
            "  [{protocol} payload discarded: {reason}, {fragments} fragments, \
             {bytes} bytes, first in packet {first_packet}]"
        );
    }

    /// Says where what follows comes from, if it is a reassembled payload that
    /// was not announced yet.
    fn text_group(&mut self, origin: &Origin<'_>) {
        let Origin::Reassembled(pieces) = origin else {
            return;
        };
        if self.group == Some(identity(pieces)) {
            return;
        }
        self.group = Some(identity(pieces));
        let packets = packets(pieces);
        let _ = write!(self.out, "  [reassembled from packets {packets}]");
        if self.full {
            let len = pieces.iter().map(|p| p.start + p.len).max().unwrap_or(0);
            let _ = writeln!(
                self.details,
                "  reassembled from packets {packets}  [0..{len}]"
            );
        }
    }

    /// Where to put what comes from a reassembled payload.
    fn json_group(&mut self, origin: &Origin<'_>) -> Option<&mut Group> {
        let Origin::Reassembled(pieces) = origin else {
            return None;
        };
        let last = self.groups.last();
        if last.is_none_or(|group| group.identity != identity(pieces)) {
            self.groups.push(Group::new(pieces));
        }
        self.groups.last_mut()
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

fn json_layer(out: &mut String, layer: &Layer<'_>, full: bool, stream: Option<Range<usize>>) {
    let error = layer
        .error
        .map_or("null".to_owned(), |e| json_string(&e.to_string()));
    let _ = write!(
        out,
        "{{\"protocol\":\"{}\",\"offset\":{},\"len\":{},\"error\":{error},",
        layer.protocol, layer.offset, layer.len
    );
    if let Some(Range { start, end }) = stream {
        let len = end - start;
        let _ = write!(out, "\"stream\":{{\"offset\":{start},\"len\":{len}}},");
    }
    out.push_str("\"fields\":[");
    let mut first = true;
    layer.visit_fields(|field| {
        if field.id().is_detail() && !full {
            return;
        }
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
