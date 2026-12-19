//! Lists the packets in a capture, with what they contain.

use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use mola_core::{
    Depth, Discard, Engine, EventKind, Field, Layer, Level, Origin, Packet, Piece, ProtocolId,
    Registry, Settings, Value,
};
use mola_io::CaptureReader;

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
}

/// Longest run of bytes shown in text, before it is cut short.
const MAX_TEXT_BYTES: usize = 32;

pub fn run(file: &Path, options: &Options) -> Result<(), Failure> {
    let registry = mola_protocols::registry();
    let depth = depth(&registry, options).map_err(Failure::Usage)?;
    let mut reader = CaptureReader::open(file).map_err(|e| in_file(file, e))?;
    let mut engine = Engine::new(registry.clone(), depth);
    let mut out = BufWriter::new(io::stdout().lock());
    let mut text = String::new();
    let mut details = String::new();
    let mut last = 0;
    loop {
        match reader.next_packet() {
            Ok(Some(packet)) => {
                last = packet.number;
                text.clear();
                if options.json {
                    json(&mut text, &packet, &mut engine);
                } else {
                    summary(
                        &mut text,
                        &mut details,
                        &packet,
                        &mut engine,
                        &registry,
                        options.full,
                    );
                }
                out.write_all(text.as_bytes())?;
            }
            Ok(None) => return Ok(out.flush()?),
            Err(error) => {
                out.flush()?;
                return Err(in_file(file, format!("after packet {last}: {error}")));
            }
        }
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

/// One line per packet, with each layer and its keys. With `full`, every field
/// follows on lines of its own.
fn summary(
    out: &mut String,
    details: &mut String,
    packet: &Packet<'_>,
    engine: &mut Engine,
    registry: &Registry,
    full: bool,
) {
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
    let details = &mut *details;
    details.clear();
    let mut group = None;
    engine.process(packet, |event| {
        if let Origin::Reassembled(pieces) = &event.origin {
            if group != Some(identity(pieces)) {
                group = Some(identity(pieces));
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
                let keys = registry.keys(layer.protocol).unwrap_or_default();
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
    });
    out.push('\n');
    out.push_str(details);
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

/// One JSON object per packet, with every layer and field.
fn json(out: &mut String, packet: &Packet<'_>, engine: &mut Engine) {
    let Packet {
        number,
        interface,
        original_len,
        ..
    } = packet;
    let link_type = packet.link_type.0;
    let captured_len = packet.data.len();
    // A string, because a JSON number would lose nanoseconds in most parsers.
    let timestamp = packet
        .timestamp
        .map_or("null".to_owned(), |t| format!("\"{t}\""));
    let _ = write!(
        out,
        "{{\"packet\":{number},\"timestamp\":{timestamp},\"interface\":{interface},\
         \"link_type\":{link_type},\"captured_len\":{captured_len},\
         \"original_len\":{original_len},\"layers\":["
    );
    let mut first = true;
    let mut undissected = "null".to_owned();
    // Each reassembled payload: its identity, pieces, layers and leftovers.
    let mut groups: Vec<Group> = Vec::new();
    let mut discarded: Vec<String> = Vec::new();
    engine.process(packet, |event| {
        let group = match &event.origin {
            Origin::Reassembled(pieces) => {
                if groups.last().is_none_or(|g| g.identity != identity(pieces)) {
                    groups.push(Group::new(pieces));
                }
                groups.last_mut()
            }
            _ => None,
        };
        match (&event.kind, group) {
            (EventKind::Layer(layer), None) => {
                if !std::mem::take(&mut first) {
                    out.push(',');
                }
                json_layer(out, layer);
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
                let reason = reason.to_string().replace(' ', "_");
                let text = format!("{{\"reason\":\"{reason}\",\"offset\":{offset},\"len\":{len}}}");
                match group {
                    Some(group) => group.undissected = text,
                    None => undissected = text,
                }
            }
            (EventKind::Discarded(discard), _) => discarded.push(json_discard(discard)),
            _ => {}
        }
    });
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
        json_value(&field.value()),
        range.start,
        range.end
    );
}

/// The largest integer that JSON parsers commonly read exactly.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn json_value(value: &Value<'_>) -> String {
    match value {
        Value::Bool(b) => b.to_string(),
        Value::Unsigned(n) if *n <= MAX_SAFE_INTEGER => n.to_string(),
        Value::Signed(n) if n.unsigned_abs() <= MAX_SAFE_INTEGER => n.to_string(),
        // Larger numbers, and everything else, as strings.
        other => json_string(&other.to_string()),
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
