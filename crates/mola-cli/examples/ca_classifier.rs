//! Tells which certificate authority each TLS server uses.
//!
//! ```text
//! cargo run --release --example ca_classifier -- capture.pcap [workers]
//! ```
//!
//! Only looks at TCP port 443, and drops each connection once its certificate was
//! seen. TLS 1.3 and resumed sessions do not show one; those are only counted.

use std::collections::BTreeMap;
use std::error::Error;
use std::process::ExitCode;

use mola_core::{BuildError, Mola, Notice, Origin, Parallel, ProtocolEvent, Value};
use mola_io::ChunkReader;
use mola_protocols::x509::{Certificate, Name};
use mola_protocols::{flow_keys, registry, tcp, tls};

/// What each worker finds.
#[derive(Default)]
struct Found {
    /// Connections by server, its name and its authority.
    servers: BTreeMap<(String, String, String), u64>,
    /// Connections by authority.
    authorities: BTreeMap<String, u64>,
    handshakes: u64,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let file = args.next();
    let workers = args.next().map_or(Some(1), |n| n.to_str()?.parse().ok());
    let (Some(file), Some(workers @ 1..), None) = (file, workers, args.next()) else {
        eprintln!("usage: ca_classifier <capture> [workers]");
        return ExitCode::from(2);
    };
    match classify(file.as_ref(), workers) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ca_classifier: {error}");
            ExitCode::FAILURE
        }
    }
}

fn classifier(workers: usize) -> Result<Parallel<Found>, BuildError> {
    Mola::new(registry())
        .filter(tcp::port(443))
        .on(tls::SERVER_HELLO, |found: &mut Found, hello| {
            // Not if it only asks for another client hello.
            if hello.value(tls::RANDOM) != Some(tls::RETRY_RANDOM[..].into()) {
                found.handshakes += 1;
            }
        })
        .on(tls::CERTIFICATE, certificate)
        // Both sides of a connection go to the same worker. Other packets go to
        // none.
        .parallel(workers, flow_keys())?
        .distribute_only(tcp::port(443))
}

fn certificate(found: &mut Found, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let (Some(connection), Origin::Stream { direction, .. }) = (event.connection(), &event.origin)
    else {
        return;
    };
    let server = connection.side(*direction);
    if server.port() != Some(443) {
        // The client has a certificate too.
        return;
    }
    // Nothing else about this connection matters.
    event.skip_connection();
    // The server's own comes first.
    let Some(Value::Bytes(der)) = event.value(tls::CERTIFICATE_DER) else {
        return;
    };
    let (subject, authority) = match Certificate::parse(&der) {
        Some(c) if c.is_self_issued() => (show(&c.subject), "itself".to_owned()),
        Some(c) => (show(&c.subject), authority(&c.issuer)),
        None => ("?".to_owned(), "unreadable certificate".to_owned()),
    };
    *found.authorities.entry(authority.clone()).or_default() += 1;
    let server = (server.to_string(), subject, authority);
    *found.servers.entry(server).or_default() += 1;
}

/// The organization, or the whole name if there is none.
fn authority(name: &Name<'_>) -> String {
    match name.organization() {
        // Anything could be in there.
        Some(organization) => organization.replace(char::is_control, "?"),
        None => show(name),
    }
}

fn show(name: &Name<'_>) -> String {
    match name.to_string() {
        empty if empty.is_empty() => "(no name)".to_owned(),
        name => name,
    }
}

fn classify(file: &std::path::Path, workers: usize) -> Result<(), Box<dyn Error>> {
    let mut reader = ChunkReader::open(file)?;
    let mut failure = None;
    let chunks = std::iter::from_fn(|| {
        reader.next_chunk().unwrap_or_else(|error| {
            failure = Some(error);
            None
        })
    });
    let workers = classifier(workers)?.run_blocks(chunks, |_| Found::default())?;

    let mut all = Found::default();
    for found in workers {
        all.handshakes += found.handshakes;
        for (server, count) in found.servers {
            *all.servers.entry(server).or_default() += count;
        }
        for (authority, count) in found.authorities {
            *all.authorities.entry(authority).or_default() += count;
        }
    }
    for ((server, subject, authority), count) in &all.servers {
        println!("{server}  {subject}  issued by {authority}  ({count} connections)");
    }
    println!("\nConnections by authority:");
    let mut ranked: Vec<_> = all.authorities.iter().collect();
    ranked.sort_by_key(|(_, count)| std::cmp::Reverse(**count));
    for (authority, count) in &ranked {
        println!("{count:>8}  {authority}");
    }
    let seen: u64 = all.authorities.values().sum();
    let hidden = all.handshakes.saturating_sub(seen);
    println!("{hidden:>8}  no certificate seen (TLS 1.3, a resumed session or lost packets)");
    match failure {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}
