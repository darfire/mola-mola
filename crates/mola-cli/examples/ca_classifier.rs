//! Tells which certificate authority each TLS server uses.
//!
//! ```text
//! cargo run --release --example ca_classifier -- capture.pcap [workers]
//! ```
//!
//! Only looks at TCP port 443, and drops each connection once its certificate was
//! seen. TLS 1.3 and resumed sessions do not show one. If another connection for
//! the same server name did, its authority is assumed, and marked as such.

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::process::ExitCode;

use mola_core::{
    BuildError, CONNECTION_END, ConnectionId, Graph, Mola, Notice, Origin, Parallel, ProtocolEvent,
    Tap, TapHandle, Value,
};
use mola_io::ChunkReader;
use mola_protocols::x509::{Certificate, Name};
use mola_protocols::{over_ip, registry, tcp, tls};

/// What each worker finds.
#[derive(Default)]
struct Found {
    /// Handshakes whose certificate was not seen yet, until their connection ends.
    open: HashMap<ConnectionId, Handshake>,
    /// Connections that showed a certificate, by server, name and authority.
    seen: BTreeMap<(String, String, String), u64>,
    /// Connections that showed none, by server and name.
    hidden: BTreeMap<(String, Option<String>), u64>,
}

#[derive(Default)]
struct Handshake {
    /// The server name that the client asked for.
    name: Option<String>,
    /// The server, once it accepted.
    server: Option<String>,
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

fn classifier(workers: usize) -> Result<(Parallel, TapHandle<Found>), BuildError> {
    let tap = Tap::per_worker(|_| Found::default())
        .graph(|g| g.include(https()))
        .on(tls::CLIENT_HELLO, |found: &mut Found, hello| {
            if let Some(id) = hello.connection_id() {
                let name = hello.value(tls::SERVER_NAME);
                found.open.entry(id).or_default().name = name.map(|n| clean(&n.to_string()));
            }
        })
        .on(tls::SERVER_HELLO, |found, hello| {
            // Not if it only asks for another client hello.
            if hello.value(tls::RANDOM) != Some(tls::RETRY_RANDOM[..].into()) {
                if let Some(connection) = hello.connection() {
                    let handshake = found.open.entry(connection.id()).or_default();
                    handshake.server = sender(hello);
                }
            }
        })
        .on(tls::CERTIFICATE, certificate)
        .on(CONNECTION_END, |found, end| {
            let handshake = found.open.remove(&end.id).unwrap_or_default();
            if let Some(server) = handshake.server {
                *found.hidden.entry((server, handshake.name)).or_default() += 1;
            }
        });
    let (builder, found) = Mola::new(registry()).tap(tap);
    // Both sides of a connection go to the same worker. Other packets go to none.
    let parallel = builder.parallel(workers, distribution_keys())?;
    Ok((parallel.distribute_only([https()])?, found))
}

/// TCP on port 443, over whatever link the capture has.
fn https() -> Graph {
    Graph::build(|graph| {
        over_ip(graph, tcp::TCP).test(tcp::port(443));
    })
}

/// The server's address, if this is from the server.
fn sender(event: &Notice<'_, ProtocolEvent<'_>>) -> Option<String> {
    let Origin::Stream { direction, .. } = event.origin else {
        return None;
    };
    let sender = event.connection()?.side(direction);
    (sender.port() == Some(443)).then(|| sender.to_string())
}

fn certificate(found: &mut Found, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    // The client can have one too.
    let (Some(server), Some(id)) = (sender(event), event.connection_id()) else {
        return;
    };
    // Nothing else about this connection matters.
    if let Some(connection) = event.connection() {
        connection.skip();
    }
    let name = found.open.remove(&id).and_then(|handshake| handshake.name);
    // The server's own comes first.
    let Some(Value::Bytes(der)) = event.value(tls::CERTIFICATE_DER) else {
        return;
    };
    let (subject, authority) = match Certificate::parse(&der) {
        Some(c) if c.is_self_issued() => (show(&c.subject), "itself".to_owned()),
        Some(c) => (show(&c.subject), authority(&c.issuer)),
        None => ("?".to_owned(), "unreadable certificate".to_owned()),
    };
    let key = (server, name.unwrap_or(subject), authority);
    *found.seen.entry(key).or_default() += 1;
}

/// Names from the network can hold anything, such as terminal commands.
fn clean(name: &str) -> String {
    name.replace(char::is_control, "?")
}

/// The organization, or the whole name if there is none.
fn authority(name: &Name<'_>) -> String {
    match name.organization() {
        Some(organization) => clean(&organization),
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
    let mut capture = ChunkReader::open(file)?;
    let (classifier, found) = classifier(workers)?;
    let run = classifier.run(&mut capture)?;

    let mut all = Found::default();
    for found in classifier.take(found) {
        for (key, count) in found.seen {
            *all.seen.entry(key).or_default() += count;
        }
        for (key, count) in found.hidden {
            *all.hidden.entry(key).or_default() += count;
        }
    }
    report(&all);
    match run.error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

fn report(all: &Found) {
    let mut authorities: BTreeMap<&str, u64> = BTreeMap::new();
    // How often each name was seen with each authority.
    let mut known: BTreeMap<&str, BTreeMap<&str, u64>> = BTreeMap::new();
    for ((server, name, authority), count) in &all.seen {
        println!("{count:>8}  {server}  {name}  {authority}");
        *authorities.entry(authority).or_default() += count;
        *known.entry(name).or_default().entry(authority).or_default() += count;
    }
    let (mut assumed, mut unknown) = (0, 0);
    for ((server, name), count) in &all.hidden {
        let shown = name.as_deref().unwrap_or("(no name)");
        let seen = name.as_deref().and_then(|name| known.get(name));
        match seen.and_then(|seen| seen.iter().max_by_key(|(_, count)| **count)) {
            Some((authority, _)) => {
                assumed += count;
                println!("{count:>8}  {server}  {shown}  {authority} (assumed)");
            }
            None => {
                unknown += count;
                println!("{count:>8}  {server}  {shown}  unknown");
            }
        }
    }
    println!("\nConnections by authority, where a certificate was seen:");
    let mut ranked: Vec<_> = authorities.into_iter().collect();
    ranked.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    for (authority, count) in ranked {
        println!("{count:>8}  {authority}");
    }
    println!("\nConnections that showed none (TLS 1.3, a resumed session or lost packets):");
    println!("{assumed:>8}  assumed, from others with the same server name");
    println!("{unknown:>8}  unknown");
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
