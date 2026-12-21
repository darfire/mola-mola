//! Two analyses of one capture, each a [`Tap`] with its own state and filter: the
//! names that DNS clients ask for, and the server names in TLS client hellos.
//!
//! ```text
//! cargo run --release --example taps -- capture.pcap [workers]
//! ```
//!
//! Packets are read and dissected once for both. Each tap only sees the packets
//! of its filter, and packets that neither takes are not dissected at all. The
//! TLS tap is done with each connection after its hello, while the DNS tap
//! never saw it, so the engine stops following it.

use std::collections::HashMap;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{Mola, Stack, Tap};
use mola_io::ChunkReader;
use mola_protocols::{
    dns, ethernet, flow_keys, ipv4, ipv6, ipv6_ext, loopback, registry, sll, tcp, tls, udp, vlan,
};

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
fn dns_names() -> Tap<Names> {
    Tap::new(Names::new())
        .filter([ip().layer(udp::UDP).test(udp::port(53))])
        .on(dns::QUERY, |names: &mut Names, query| {
            if let Some(name) = query.value(dns::QUESTION_NAME) {
                *names.entry(clean(&name.to_string())).or_default() += 1;
            }
        })
}

/// Counts the server names that TLS clients ask for, on any TCP port.
fn tls_names() -> Tap<Names> {
    Tap::new(Names::new()).filter([ip().layer(tcp::TCP)]).on(
        tls::CLIENT_HELLO,
        |names: &mut Names, hello| {
            let name = hello.value(tls::SERVER_NAME).map(|name| name.to_string());
            let name = name.map_or_else(|| "(no name)".to_owned(), |name| clean(&name));
            *names.entry(name).or_default() += 1;
            // Nothing else about this connection matters to this tap.
            if let Some(connection) = hello.connection() {
                connection.skip();
            }
        },
    )
}

fn list(file: &Path, workers: usize) -> Result<(), Box<dyn Error>> {
    // The application's own callbacks would see every packet; it has none.
    let (builder, dns) = Mola::new(registry()).tap(dns_names());
    let (builder, tls) = builder.tap(tls_names());
    // Both sides of a connection go to the same worker.
    let parallel = builder.parallel(workers, flow_keys())?;
    let mut capture = ChunkReader::open(file)?;
    let run = parallel.run_capture(&mut capture, |_| ())?;

    // Each worker has its own copy of each tap's state.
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

/// IP, over whatever link the capture has.
fn ip() -> Stack {
    let links = [
        ethernet::ETHERNET,
        sll::SLL,
        sll::v2::SLL2,
        loopback::LOOPBACK,
    ];
    let extensions = [ipv6_ext::IPV6_OPTIONS, ipv6_ext::IPV6_ROUTING];
    Stack::new()
        .maybe(links)
        .repeat(vlan::VLAN)
        .layer([ipv4::IPV4, ipv6::IPV6])
        .repeat(extensions)
}

/// Names can hold anything, such as terminal commands.
fn clean(name: &str) -> String {
    name.replace(char::is_control, "?")
}
