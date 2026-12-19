//! `mola`: a thin demo and test tool for the Mola-mola library.

mod allocations;
mod bench;
mod list;

use std::ffi::OsString;
use std::fmt::Display;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
Analyzes pcap and pcapng captures.

Usage:
  mola [OPTIONS] <FILE>                          Decode the packets
  mola bench [--json] [--time <SECONDS>] [--workers <N>] <FILE>
                                                 Measure analysis speed

Options:
  --json                    Print one JSON object per line
  --full                    Show every field, not just the main ones
  --level <PROTO>=<LEVEL>   Decode one protocol at its own level: skip,
                            identify, headers or full. Can be repeated
  --stop-after <PROTO,...>  Leave the payload of these protocols alone
  --workers <N>             Analyze on N threads, spread by addresses and
                            ports [default: 1]. Output stays in packet order
  --time <SECONDS>          How long to measure each mode [default: 1]
  -h, --help                Print this help
  -V, --version             Print the version

Output: one line per packet, with each layer and the fields that identify its
traffic, such as addresses and ports. --full adds every field, with the bytes
of the packet that it comes from. JSON has every layer and field either way.

Benchmark modes:
  capture  Find the packets in the capture, without analyzing them
  layers   Analyze, without looking at any fields
  fields   Analyze, and find every field
  values   Analyze, and decode every field

Exit status: 0 on success, 1 if the capture could not be fully read, 2 if the
arguments are wrong, such as an unknown protocol. Errors go to standard error.
";

/// Why a command failed.
enum Failure {
    /// Writing the results failed.
    Output(io::Error),
    /// The arguments are wrong in a way that only showed later.
    Usage(String),
    /// Anything else, as a message.
    Other(String),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Output(error)
    }
}

struct Args {
    bench: bool,
    list: list::Options,
    time: Duration,
    file: PathBuf,
}

enum Parsed {
    Run(Args),
    Help,
    Version,
}

fn main() -> ExitCode {
    let result = match parse(std::env::args_os().skip(1)) {
        Ok(Parsed::Help) => write!(io::stdout(), "{USAGE}").map_err(Failure::from),
        Ok(Parsed::Version) => {
            writeln!(io::stdout(), "mola {}", env!("CARGO_PKG_VERSION")).map_err(Failure::from)
        }
        Ok(Parsed::Run(args)) if args.bench => {
            bench::run(&args.file, args.list.json, args.time, args.list.workers)
        }
        Ok(Parsed::Run(args)) => list::run(&args.file, &args.list),
        Err(message) => {
            eprintln!("mola: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let message = match result {
        Ok(()) => return ExitCode::SUCCESS,
        // The reader has seen enough, as in `mola file | head`.
        Err(Failure::Output(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
            return ExitCode::SUCCESS;
        }
        Err(Failure::Output(error)) => format!("write failed: {error}"),
        Err(Failure::Usage(message)) => {
            eprintln!("mola: {message}");
            return ExitCode::from(2);
        }
        Err(Failure::Other(message)) => message,
    };
    eprintln!("mola: {message}");
    ExitCode::FAILURE
}

fn parse(args: impl Iterator<Item = OsString>) -> Result<Parsed, String> {
    let mut args = args.peekable();
    let bench = args.next_if(|arg| arg == "bench").is_some();
    let mut list = list::Options {
        json: false,
        full: false,
        levels: Vec::new(),
        stop_after: Vec::new(),
        workers: 1,
    };
    let mut time = None;
    let mut file = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--json") => list.json = true,
            Some("--full") if !bench => list.full = true,
            Some("--level") if !bench => {
                let value = args.next().ok_or("--level needs <PROTO>=<LEVEL>")?;
                let value = value.to_str().unwrap_or_default();
                let (protocol, level) = value
                    .split_once('=')
                    .ok_or_else(|| format!("--level needs <PROTO>=<LEVEL>, not {value}"))?;
                list.levels.push((protocol.to_owned(), level.to_owned()));
            }
            Some("--stop-after") if !bench => {
                let value = args.next().ok_or("--stop-after needs protocols")?;
                let names = value.to_str().unwrap_or_default().split(',');
                list.stop_after.extend(names.map(str::to_owned));
            }
            Some("--workers") => {
                let value = args.next().ok_or("--workers needs a number")?;
                list.workers = value
                    .to_str()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        format!("bad number of workers: {}", PathBuf::from(&value).display())
                    })?;
            }
            Some("--time") if bench => {
                let seconds = args.next().ok_or("--time needs a number of seconds")?;
                time = Some(parse_time(&seconds)?);
            }
            Some("-h" | "--help") => return Ok(Parsed::Help),
            Some("-V" | "--version") => return Ok(Parsed::Version),
            Some(option) if option.starts_with('-') => {
                return Err(format!("unknown option {option}"));
            }
            _ if file.is_some() => return Err("more than one file given".to_owned()),
            _ => file = Some(PathBuf::from(arg)),
        }
    }
    Ok(Parsed::Run(Args {
        bench,
        list,
        time: time.unwrap_or(Duration::from_secs(1)),
        file: file.ok_or("no file given")?,
    }))
}

fn parse_time(seconds: &OsString) -> Result<Duration, String> {
    seconds
        .to_str()
        .and_then(|s| s.parse().ok())
        .and_then(|s| Duration::try_from_secs_f64(s).ok())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| {
            format!(
                "bad number of seconds: {}",
                PathBuf::from(seconds).display()
            )
        })
}

fn in_file(file: &std::path::Path, error: impl Display) -> Failure {
    Failure::Other(format!("{}: {error}", file.display()))
}
