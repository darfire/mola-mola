//! Two analyses of one capture, each a [`Tap`] with its own state and graph: the
//! names that DNS clients ask for, and the server names in TLS client hellos.
//!
//! ```text
//! cargo run --release --example taps -- capture.pcap [workers]
//! ```
//!
//! Packets are read and dissected once for both. Each tap only sees the packets
//! of its graph, and packets that neither takes are not dissected at all. The
//! TLS tap is done with each connection after its hello, while the DNS tap
//! never saw it, so the engine stops following it.

use std::collections::HashMap;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{Graph, Mola, PerWorker, Tap};
use mola_io::ChunkReader;
use mola_protocols::{dns, over_ip, registry, tcp, tls, udp};

/// How many times each name was seen.
type Names = HashMap<String, u64>;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let file = args.next();
    let workers = args.next().map_or(Some(1), |n| n.to_str()?.parse().ok());
    let (Some(file), Some(workers @ 1..), None) = (file, workers, args.next()) else {
        eprintln!("usage: taps <capture> [workers]");
        return ExitCode::from(2);
    };
    match list(file.as_ref(), workers) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("taps: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Counts the names that DNS queries ask for.
fn dns_names() -> Tap<Names, PerWorker> {
    Tap::per_worker(|_| Names::new())
        .graph(|g| {
            g.include(Graph::build(|graph| {
                over_ip(graph, udp::UDP).test(udp::port(53));
            }))
        })
        .on(dns::QUERY, |names: &mut Names, query| {
            if let Some(name) = query.value(dns::QUESTION_NAME) {
                *names.entry(clean(&name.to_string())).or_default() += 1;
            }
        })
}

/// Counts the server names that TLS clients ask for, on any TCP port.
fn tls_names() -> Tap<Names, PerWorker> {
    // TLS is in the stream of a connection: the events of other protocols in TCP
    // connections are not for this tap.
    let tls = Graph::build(|graph| {
        over_ip(graph, tcp::TCP).then(tls::TLS);
    });
    Tap::per_worker(|_| Names::new())
        .graph(|g| g.include(tls))
        .on(tls::CLIENT_HELLO, |names: &mut Names, hello| {
            let name = hello.value(tls::SERVER_NAME).map(|name| name.to_string());
            let name = name.map_or_else(|| "(no name)".to_owned(), |name| clean(&name));
            *names.entry(name).or_default() += 1;
            // Nothing else about this connection matters to this tap.
            if let Some(connection) = hello.connection() {
                connection.skip();
            }
        })
}

fn list(file: &Path, workers: usize) -> Result<(), Box<dyn Error>> {
    let (builder, dns) = Mola::new(registry()).tap(dns_names());
    let (builder, tls) = builder.tap(tls_names());
    // Both sides of a connection go to the same worker.
    let parallel = builder.parallel(workers, distribution_keys())?;
    let mut capture = ChunkReader::open(file)?;
    let run = parallel.run(&mut capture)?;

    // Each worker made its own state for each tap.
    show("DNS queries", parallel.take(dns));
    show("TLS client hellos", parallel.take(tls));
    match run.error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

/// The names of all workers, most seen first.
fn show(title: &str, workers: Vec<Names>) {
    let mut all = Names::new();
    for (name, count) in workers.into_iter().flatten() {
        *all.entry(name).or_default() += count;
    }
    let mut ranked: Vec<_> = all.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    println!("{title}: {} names", ranked.len());
    for (name, count) in ranked.iter().take(20) {
        println!("{count:>9}  {name}");
    }
    println!();
}

/// Names can hold anything, such as terminal commands.
fn clean(name: &str) -> String {
    name.replace(char::is_control, "?")
}

/// Spreads conversations over workers by addresses and ports, both directions on one
/// worker: Ethernet, with a VLAN tag or not, then IPv4 or IPv6 and TCP or UDP at fixed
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
        keys.push(link.clone().then(tcp::TCP).into());
        keys.push(link.clone().then(udp::UDP).into());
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
