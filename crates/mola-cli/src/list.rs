//! Lists the packets in a capture.

use std::io::{self, BufWriter, Write};
use std::path::Path;

use mola_core::Packet;
use mola_io::CaptureReader;

use crate::{Failure, in_file};

pub fn run(file: &Path, json: bool) -> Result<(), Failure> {
    let mut reader = CaptureReader::open(file).map_err(|e| in_file(file, e))?;
    let mut out = BufWriter::new(io::stdout().lock());
    let mut last = 0;
    loop {
        match reader.next_packet() {
            Ok(Some(packet)) => {
                last = packet.number;
                print(&mut out, &packet, json)?;
            }
            Ok(None) => return Ok(out.flush()?),
            Err(error) => {
                out.flush()?;
                return Err(in_file(file, format!("after packet {last}: {error}")));
            }
        }
    }
}

fn print(out: &mut impl Write, packet: &Packet<'_>, json: bool) -> io::Result<()> {
    let Packet {
        number,
        interface,
        original_len,
        ..
    } = packet;
    let link_type = packet.link_type.0;
    let captured_len = packet.data.len();
    if json {
        // A string, because a JSON number would lose nanoseconds in most parsers.
        let timestamp = packet
            .timestamp
            .map_or("null".to_owned(), |t| format!("\"{t}\""));
        writeln!(
            out,
            "{{\"packet\":{number},\"timestamp\":{timestamp},\"interface\":{interface},\
             \"link_type\":{link_type},\"captured_len\":{captured_len},\
             \"original_len\":{original_len}}}"
        )
    } else {
        let timestamp = packet
            .timestamp
            .map_or("no timestamp".to_owned(), |t| t.to_string());
        writeln!(
            out,
            "{number}  {timestamp}  interface {interface}  link type {link_type}  \
             {captured_len} of {original_len} bytes"
        )
    }
}
