//! Shows everything about each packet, as Wireshark's packet details do: every
//! layer and field, and the bytes that each came from.
//!
//! ```text
//! cargo run --release --example packet_tree -- capture.pcap [packet number]
//! ```
//!
//! A packet alone does not say all. The events registered besides `PACKET` ask for
//! what takes memory between packets: which connection it belongs to, and the DNS
//! and TLS messages that it completes. Byte ranges count from the start of the packet, or of
//! the message.

use std::error::Error;
use std::fmt::{self, Write as _};
use std::io::{self, BufWriter, Write as _};
use std::ops::Range;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{
    BuildError, CONNECTION_START, Field, Mola, Notice, Origin, PACKET, PacketEvent, ProtocolEvent,
    Tap, TapHandle, UNDISSECTED, UndissectedReason, Value,
};
use mola_io::CaptureReader;
use mola_protocols::{dns, registry, tcp, tls};

/// Values of more bytes than this are cut short.
const MAX_BYTES: usize = 24;

#[derive(Default)]
struct Tree {
    /// The packet to show, or all of them.
    only: Option<u64>,
    /// The tree of the current packet.
    text: String,
    /// What was found out about it so far, to go below its layers.
    notes: String,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let file = args.next();
    let only = args.next().map(|n| n.to_str()?.parse().ok());
    let (Some(file), Some(only), None) =
        (file, only.map_or(Some(None), |n| n.map(Some)), args.next())
    else {
        eprintln!("usage: packet_tree <capture> [packet number]");
        return ExitCode::from(2);
    };
    match show(file.as_ref(), only) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader has seen enough, as in `packet_tree file | head`.
        Err(error) if is_broken_pipe(&*error) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("packet_tree: {error}");
            ExitCode::FAILURE
        }
    }
}

fn is_broken_pipe(error: &(dyn Error + 'static)) -> bool {
    let error = error.downcast_ref::<io::Error>();
    error.is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}

fn analyzer(only: Option<u64>) -> Result<(Mola, TapHandle<Tree>), BuildError> {
    let tree = Tree {
        only,
        ..Tree::default()
    };
    let tap = Tap::new(tree)
        // After everything else about the packet, so that the notes are complete.
        .on(PACKET, packet)
        .on(UNDISSECTED, |tree: &mut Tree, rest| {
            let range = rest.offset..rest.offset + rest.len;
            let reason = match rest.reason {
                UndissectedReason::NoDissector => String::new(),
                reason => format!(" ({reason})"),
            };
            tree.note(format_args!(
                "payload, {} bytes{}{reason}",
                rest.len,
                At(&range)
            ));
        })
        .on(CONNECTION_START, |tree, start| {
            tree.note(format_args!(
                "first packet of a {} connection",
                start.connection.protocol
            ));
        })
        .on(tcp::STREAM_RETRANSMISSION, |tree, found| {
            tree.note(format_args!("warning: {} bytes sent again", found.len));
        })
        .on(tcp::STREAM_OUT_OF_ORDER, |tree, found| {
            tree.note(format_args!("warning: {} bytes too early", found.ahead));
        })
        .on(tcp::STREAM_CONFLICT, |tree, found| {
            let len = found.dropped.len();
            tree.note(format_args!(
                "warning: {len} bytes sent again with other contents"
            ));
        })
        .on(tcp::STREAM_GAP, |tree, gap| {
            tree.note(format_args!(
                "warning: {} bytes before this were never seen",
                gap.len
            ));
        })
        .on(tcp::ZERO_WINDOW, |tree, _| {
            tree.note(format_args!("warning: no room for more data"));
        })
        // Those in UDP are layers.
        .on(dns::QUERY, message)
        .on(dns::RESPONSE, message)
        .on(tls::RECORD, message)
        .on(tls::CLIENT_HELLO, message)
        .on(tls::SERVER_HELLO, message)
        .on(tls::CERTIFICATE, message)
        .on(tls::ALERT, message)
        .on(tls::CHANGE_CIPHER_SPEC, message);
    let (builder, tree) = Mola::new(registry()).defragment().tap(tap);
    Ok((builder.build()?, tree))
}

impl Tree {
    fn note(&mut self, what: fmt::Arguments<'_>) {
        let _ = writeln!(self.notes, "  {what}");
    }
}

/// Adds a message found in a stream. It may have started in earlier packets.
fn message(tree: &mut Tree, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    if tree.only.is_some_and(|number| number != event.packet) {
        return;
    }
    let (Some(connection), Origin::Stream { direction, place }) =
        (event.connection(), &event.origin)
    else {
        return;
    };
    tree.note(format_args!(
        "{}, stream bytes {}..{} from {} in connection {}",
        event.id,
        place.start,
        place.end,
        connection.side(*direction),
        connection.id(),
    ));
    event.visit_fields(|f| field(&mut tree.notes, &f));
}

fn packet(tree: &mut Tree, event: &mut PacketEvent<'_>) {
    let packet = event.packet;
    let notes = std::mem::take(&mut tree.notes);
    if tree.only.is_some_and(|number| number != packet.number) {
        return;
    }
    let out = &mut tree.text;
    let _ = write!(
        out,
        "packet {}, {} bytes",
        packet.number, packet.original_len
    );
    if packet.original_len as usize > packet.data.len() {
        let _ = write!(out, " ({} captured)", packet.data.len());
    }
    if let Some(time) = packet.timestamp {
        let _ = write!(out, ", at {time}");
    }
    if let Some(connection) = event.connection() {
        let (id, from, to) = (
            connection.id(),
            connection.initiator(),
            connection.responder(),
        );
        let _ = write!(out, ", connection {id}: {from} to {to}");
    }
    out.push('\n');
    for layer in event.packet_layers() {
        let range = layer.offset..layer.offset + layer.len;
        let _ = write!(out, "  {}{}", layer.protocol, At(&range));
        if let Origin::Reassembled(pieces) = &layer.origin {
            let _ = write!(out, " of a payload from packets");
            for piece in pieces.iter() {
                let _ = write!(out, " {}", piece.packet);
            }
        }
        if let Some(error) = layer.error {
            let _ = write!(out, ", malformed: {error}");
        }
        out.push('\n');
        layer.visit_fields(|f| field(out, &f));
        // What TCP hands on to its stream, which has events of its own.
        let payload = layer.payload.clone().filter(|p| !p.is_empty());
        if let Some(payload) = payload.filter(|_| layer.protocol == tcp::TCP) {
            let _ = writeln!(out, "  stream, {} bytes{}", payload.len(), At(&payload));
        }
    }
    out.push_str(&notes);
    out.push('\n');
}

fn field(out: &mut String, field: &Field<'_>) {
    let _ = write!(out, "    {}: ", field.id().name());
    let _ = match field.value() {
        Value::Bytes(bytes) if bytes.is_empty() => write!(out, "empty"),
        Value::Bytes(bytes) if bytes.len() > MAX_BYTES => {
            let start = Value::from(&bytes[..MAX_BYTES]);
            write!(out, "{start}... ({} bytes)", bytes.len())
        }
        // It can hold anything, such as terminal commands.
        Value::Text(text) => write!(out, "{}", text.replace(char::is_control, "?")),
        value => write!(out, "{value}"),
    };
    if let Some(name) = field.value_name() {
        let _ = write!(out, " ({name})");
    }
    let _ = writeln!(out, "{}", At(&field.range()));
}

/// Where something is.
struct At<'a>(&'a Range<usize>);

impl fmt::Display for At<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, " [{}..{}]", self.0.start, self.0.end)
    }
}

fn show(file: &Path, only: Option<u64>) -> Result<(), Box<dyn Error>> {
    let mut reader = CaptureReader::open(file)?;
    let (mut mola, tree) = analyzer(only)?;
    let mut out = BufWriter::new(io::stdout().lock());
    let mut last = 0;
    let result = loop {
        match reader.next_packet() {
            // Earlier packets count too, for what they say about this one.
            Ok(Some(packet)) if only.is_none_or(|number| packet.number <= number) => {
                last = packet.number;
                mola.process(&packet);
            }
            Ok(_) => break Ok(()),
            Err(error) => break Err(error),
        }
        let text = &mut mola.state_of_mut(tree).text;
        out.write_all(text.as_bytes())?;
        text.clear();
    };
    // Messages that waited for packets that never came.
    let tree = mola.finish().take(tree);
    if only.is_none() && !tree.notes.is_empty() {
        write!(out, "after the last packet\n{}", tree.notes)?;
    }
    out.flush()?;
    match only {
        Some(number) if result.is_ok() && last != number => {
            Err(format!("there is no packet {number}").into())
        }
        _ => Ok(result?),
    }
}
