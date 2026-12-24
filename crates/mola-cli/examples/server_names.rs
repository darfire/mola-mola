//! Lists the server names that TLS clients ask for, on any TCP port, and the version
//! that the server chose.
//!
//! ```text
//! cargo run --release --example server_names -- capture.pcap [workers]
//! ```
//!
//! TLS 1.3 encrypts the server's certificate, but the client still sends the name
//! in the clear, in its hello. With Encrypted Client Hello, that is a stand-in,
//! such as the name of a hosting company.

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{BuildError, CONNECTION_END, ConnectionId, Mola, Parallel, Tap, TapHandle, Value};
use mola_io::ChunkReader;
use mola_protocols::{registry, tls};

/// What each worker finds.
#[derive(Default)]
struct Found {
    /// Connections by the name asked for and the version that the server chose, if
    /// it accepted.
    names: BTreeMap<(String, Option<u16>), u64>,
    /// The name asked for in connections that the server has not accepted yet.
    open: HashMap<ConnectionId, String>,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let file = args.next();
    let workers = args.next().map_or(Some(1), |n| n.to_str()?.parse().ok());
    let (Some(file), Some(workers @ 1..), None) = (file, workers, args.next()) else {
        eprintln!("usage: server_names <capture> [workers]");
        return ExitCode::from(2);
    };
    match list(file.as_ref(), workers) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("server_names: {error}");
            ExitCode::FAILURE
        }
    }
}

fn harvester(workers: usize) -> Result<(Parallel, TapHandle<Found>), BuildError> {
    let tap = Tap::per_worker(|_| Found::default())
        .on(tls::CLIENT_HELLO, |found: &mut Found, hello| {
            let Some(id) = hello.connection_id() else {
                return;
            };
            if found.open.contains_key(&id) {
                // The server asked for another hello.
                return;
            }
            let name = hello.value(tls::SERVER_NAME).map(|name| name.to_string());
            // It can hold anything, such as terminal commands.
            let name = name.map(|name| name.replace(char::is_control, "?"));
            let name = name.unwrap_or_else(|| "(no name)".to_owned());
            found.open.insert(id, name);
        })
        .on(tls::SERVER_HELLO, |found, hello| {
            if hello.value(tls::RANDOM) == Some(tls::RETRY_RANDOM[..].into()) {
                return;
            }
            let name = hello.connection_id().and_then(|id| found.open.remove(&id));
            // TLS 1.3 says so in an extension, and claims to be 1.2 otherwise.
            let version = hello.value(tls::SUPPORTED_VERSION);
            let version = match version.or_else(|| hello.value(tls::VERSION)) {
                Some(Value::Unsigned(version)) => version.try_into().ok(),
                _ => None,
            };
            if let Some(name) = name {
                *found.names.entry((name, version)).or_default() += 1;
            }
            // Nothing else about this connection matters.
            if let Some(connection) = hello.connection() {
                connection.skip();
            }
        })
        // For those that the server never accepted.
        .on(CONNECTION_END, |found, end| {
            if let Some(name) = found.open.remove(&end.id) {
                *found.names.entry((name, None)).or_default() += 1;
            }
        });
    let (builder, found) = Mola::new(registry()).tap(tap);
    Ok((builder.parallel(workers, distribution_keys())?, found))
}

fn list(file: &Path, workers: usize) -> Result<(), Box<dyn Error>> {
    let mut capture = ChunkReader::open(file)?;
    let (harvester, found) = harvester(workers)?;
    let run = harvester.run(&mut capture)?;

    let mut all: BTreeMap<(String, Option<u16>), u64> = BTreeMap::new();
    for (key, count) in harvester
        .take(found)
        .into_iter()
        .flat_map(|found| found.names)
    {
        *all.entry(key).or_default() += count;
    }
    println!("connections  version   server name");
    let mut ranked: Vec<_> = all.iter().collect();
    ranked.sort_by_key(|(_, count)| std::cmp::Reverse(**count));
    for ((name, version), count) in ranked {
        println!("{count:>11}  {:<8}  {name}", show(*version));
    }
    match run.error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

/// The version's usual name, or `none` if no server hello was seen.
fn show(version: Option<u16>) -> String {
    match version {
        None => "none".to_owned(),
        Some(version) => {
            let names = tls::VERSION.known_names();
            let name = names.and_then(|names| names.get(version.into()));
            name.map_or_else(|| format!("{version:#06x}"), str::to_owned)
        }
    }
}

/// Spreads conversations over workers by addresses and ports, both directions on one
/// worker: Ethernet, with a VLAN tag or not, then IPv4 or IPv6 and TCP at fixed
/// offsets, and any other shape walked.
fn distribution_keys() -> Vec<mola_core::DistributionKey> {
    use mola_core::DistributionKey;
    use mola_protocols::{ethernet, ipv4, ipv6, tcp, udp, vlan};
    let mut keys: Vec<DistributionKey> = Vec::new();
    for ip in [ipv4::IPV4, ipv6::IPV6] {
        let link = DistributionKey::stack()
            .start(ethernet::ETHERNET)
            .unkeyed()
            .maybe(vlan::VLAN)
            .unkeyed()
            .then(ip);
        keys.push(link.then(tcp::TCP).into());
    }
    let walked = DistributionKey::new()
        .pair(ipv4::SRC, ipv4::DST)
        .pair(ipv6::SRC, ipv6::DST)
        .pair(tcp::SRC_PORT, tcp::DST_PORT)
        .pair(udp::SRC_PORT, udp::DST_PORT)
        .stop_after([tcp::TCP, udp::UDP]);
    keys.push(walked);
    keys
}
