//! `mola`: a thin demo and test tool for the Mola-mola library.

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use mola_core::Packet;
use mola_io::CaptureReader;

const USAGE: &str = "\
Lists the packets in a pcap or pcapng capture.

Usage: mola [--json] <FILE>

Options:
  --json         Print one JSON object per packet
  -h, --help     Print this help
  -V, --version  Print the version

Exit status: 0 on success, 1 if the capture could not be fully read, 2 if the
arguments are wrong. Errors go to standard error.
";

fn main() -> ExitCode {
    let mut json = false;
    let mut file = None;
    for arg in std::env::args_os().skip(1) {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("-h" | "--help") => return finish(write!(io::stdout(), "{USAGE}")),
            Some("-V" | "--version") => {
                return finish(writeln!(io::stdout(), "mola {}", env!("CARGO_PKG_VERSION")));
            }
            Some(option) if option.starts_with('-') => {
                return usage_error(&format!("unknown option {option}"));
            }
            _ if file.is_some() => return usage_error("more than one file given"),
            _ => file = Some(PathBuf::from(arg)),
        }
    }
    let Some(file) = file else {
        return usage_error("no file given");
    };

    let mut out = BufWriter::new(io::stdout().lock());
    let mut reader = match CaptureReader::open(&file) {
        Ok(reader) => reader,
        Err(error) => return fail(&format!("{}: {error}", file.display())),
    };
    let mut number = 0u64;
    let read_error = loop {
        match reader.next_packet() {
            Ok(Some(packet)) => {
                number += 1;
                if let Err(error) = print(&mut out, number, &packet, json) {
                    return finish(Err(error));
                }
            }
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };
    let status = finish(out.flush());
    match read_error {
        Some(error) => fail(&format!(
            "{}: after packet {number}: {error}",
            file.display()
        )),
        None => status,
    }
}

fn print(out: &mut impl Write, number: u64, packet: &Packet<'_>, json: bool) -> io::Result<()> {
    let Packet {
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

/// Treats a closed pipe, as in `mola file | head`, as success.
fn finish(result: io::Result<()>) -> ExitCode {
    match result {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            fail(&format!("write failed: {error}"))
        }
        _ => ExitCode::SUCCESS,
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("mola: {message}");
    ExitCode::FAILURE
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("mola: {message}\n\n{USAGE}");
    ExitCode::from(2)
}
