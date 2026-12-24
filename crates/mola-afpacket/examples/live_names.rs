//! Shows the names that machines look up with DNS or ask for with TLS, as it
//! happens, on a network interface or on all of them.
//!
//! ```text
//! cargo build --release --example live_names
//! sudo target/release/examples/live_names <interface | any> [seconds]
//! ```

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("live_names: only for Linux");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::distribution_keys;
    use std::error::Error;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use mola_afpacket::AfPacket;
    use mola_core::{FieldId, GraphBuilder, Metrics, Mola, Notice, ProtocolEvent, Tap, Until};
    use mola_protocols::sll::{Sll, v2::Sll2};
    use mola_protocols::{dns, ethernet, ipv4, ipv6, registry, tcp, tls, udp, vlan};

    const WORKERS: usize = 2;

    pub fn main() -> ExitCode {
        let mut args = std::env::args().skip(1);
        let interface = args.next();
        let seconds = args.next().map(|n| n.parse().ok());
        let (Some(interface), None | Some(Some(_)), None) = (interface, seconds, args.next())
        else {
            eprintln!("usage: live_names <interface | any> [seconds]");
            return ExitCode::from(2);
        };
        match watch(&interface, seconds.flatten()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("live_names: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn watch(interface: &str, seconds: Option<u64>) -> Result<(), Box<dyn Error>> {
        let capture = match interface {
            "any" => AfPacket::open_all()?,
            name => AfPacket::open(name)?,
        };
        // A daemon would set this when it gets a signal.
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(seconds) = seconds {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(seconds));
                stop.store(true, Ordering::Relaxed);
            });
        }
        let mut capture = Until::new(capture, stop);
        // Nothing to keep: each name is shown as it comes.
        let names = Tap::per_worker(|_| ()).graph(graph);
        let (builder, _) = Mola::new(registry()).tap(names);
        let parallel = builder.parallel(WORKERS, distribution_keys())?;
        let metrics = parallel.metrics();
        let current = metrics.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(10));
                report(&current);
            }
        });
        let run = parallel.run(&mut capture)?;
        report(&metrics);
        run.error.map_or(Ok(()), |error| Err(error.into()))
    }

    /// DNS, and TLS, over IP in the frames of any interface, maybe in a VLAN.
    fn graph(g: &GraphBuilder<()>) {
        fn query(_: &mut (), query: &mut Notice<'_, ProtocolEvent<'_>>) {
            show(query, "dns", dns::QUESTION_NAME);
        }
        let frames = [
            g.start(ethernet::Ethernet).untyped(),
            g.start(Sll).untyped(),
            g.start(Sll2).untyped(),
        ];
        let tagged = g.join(frames).maybe(vlan::Vlan);
        for ip in [
            tagged.branch().then(ipv4::Ipv4).untyped(),
            tagged.branch().then(ipv6::Ipv6).untyped(),
        ] {
            ip.branch()
                .then(udp::Udp)
                .then(dns::Dns)
                .on(dns::QUERY, query);
            let tcp = ip.branch().then(tcp::Tcp);
            tcp.branch()
                .then(dns::Dns::over_stream())
                .on(dns::QUERY, query);
            tcp.branch()
                .then(tls::Tls::new())
                .on(tls::CLIENT_HELLO, |(), hello| {
                    show(hello, "tls", tls::SERVER_NAME);
                });
        }
    }

    /// What a daemon would show on a status page.
    fn report(metrics: &Metrics) {
        let now = metrics.read();
        let total = now.total();
        eprintln!(
            "{} packets, {} dropped, {} connections open, {} bytes held",
            now.capture.received,
            now.capture.dropped,
            total.connections.open,
            total.connections.buffered_bytes
        );
    }

    fn show(event: &Notice<'_, ProtocolEvent<'_>>, kind: &str, field: FieldId) {
        let (Some(connection), Some(name)) = (event.connection(), event.value(field)) else {
            return;
        };
        // It can hold anything, such as terminal commands.
        let name = name.to_string().replace(char::is_control, "?");
        println!("{kind}  {}  {name}", connection.initiator());
    }
}

/// Spreads conversations over workers by addresses and ports, both directions on one
/// worker: Ethernet, with a VLAN tag or not, then IPv4 or IPv6 and UDP or TCP at fixed
/// offsets, and any other shape walked.
#[cfg(target_os = "linux")]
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
        keys.push(link.clone().then(udp::UDP).into());
        keys.push(link.clone().then(tcp::TCP).into());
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
