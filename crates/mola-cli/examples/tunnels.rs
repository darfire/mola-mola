//! The hosts that talk through VXLAN tunnels, and the tunnel ends that carry them: a
//! filter whose nodes have [labels](mola_core::NodeMut::label), which tell the outer IP
//! layer from the inner one.
//!
//! ```text
//! cargo run --release --example tunnels -- capture.pcap
//! ```
//!
//! Packets outside VXLAN are not dissected past their UDP layer. Once a pair of inner
//! hosts has sent [`ENOUGH`] packets through a tunnel, its flow is
//! [dropped](mola_core::Notice::drop) by a [key](mola_core::FlowKey) that leaves out the
//! outer layers: the rest of its packets, through any tunnel of the same VNI, are not
//! dissected past the outer layers, and it shows as `ENOUGH+`.

use std::collections::HashMap;
use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{BuildError, Graph, Mola, PACKET, PacketEvent, Tap, TapHandle, Value};
use mola_io::ChunkReader;
use mola_protocols::{ethernet, ipv4, ipv6, registry, udp, vxlan};

/// Packets by the inner addresses and the outer ones, both as `source > destination`.
type Pairs = HashMap<(String, String), u64>;

/// Packets of a pair after which its count no longer matters.
const ENOUGH: u64 = 1000;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(file), None) = (args.next(), args.next()) else {
        eprintln!("usage: tunnels <capture>");
        return ExitCode::from(2);
    };
    match list(file.as_ref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tunnels: {error}");
            ExitCode::FAILURE
        }
    }
}

/// VXLAN over IPv4 or IPv6, with IPv4 or IPv6 inside. The outer Ethernet node is
/// "link", the outer IP nodes "outer4" and "outer6", the inner ones "inner4" and
/// "inner6".
fn in_vxlan() -> Graph {
    Graph::build(|graph| {
        let link = graph.start(ethernet::ETHERNET).label("link").id();
        let udp = graph
            .at(link)
            .then(ipv4::IPV4)
            .label("outer4")
            .then(udp::UDP);
        // Each end of a tunnel picks its own source port, so the ports are no part of
        // the key: both directions of an inner pair are one flow.
        let udp = udp.with(udp::DST_PORT, vxlan::PORT).unkeyed().id();
        graph.at(link).then(ipv6::IPV6).label("outer6").link(udp);
        let inside = graph
            .at(udp)
            .then(vxlan::VXLAN)
            .then(ethernet::ETHERNET)
            .id();
        graph.at(inside).then(ipv4::IPV4).label("inner4");
        graph.at(inside).then(ipv6::IPV6).label("inner6");
    })
}

/// The addresses of the IP layer that matched one of these labels, of IPv4 and IPv6,
/// and that label.
fn ends(
    packet: &PacketEvent<'_>,
    (v4, v6): (&'static str, &'static str),
) -> Option<(String, &'static str)> {
    let address = |label, src, dst| {
        let (src, dst): (Value<'_>, Value<'_>) =
            (packet.value_at(label, src)?, packet.value_at(label, dst)?);
        Some((format!("{src} > {dst}"), label))
    };
    address(v4, ipv4::SRC, ipv4::DST).or_else(|| address(v6, ipv6::SRC, ipv6::DST))
}

fn counter() -> Result<(Mola, TapHandle<Pairs>), BuildError> {
    let tap =
        Tap::new(Pairs::new())
            .filter([in_vxlan()])
            .on(PACKET, |pairs: &mut Pairs, packet| {
                let inner = ends(packet, ("inner4", "inner6"));
                let outer = ends(packet, ("outer4", "outer6"));
                if let (Some((inner, label)), Some((outer, _))) = (inner, outer) {
                    let count = pairs.entry((inner, outer)).or_default();
                    *count += 1;
                    // The flow is dropped both ways, so the count of its replies stops too,
                    // and through any tunnel: whatever the routers and the tunnel ends.
                    if *count == ENOUGH {
                        if let Some(key) = packet.key_at(label) {
                            let key = key
                                .without_label("link")
                                .without_label("outer4")
                                .without_label("outer6");
                            packet.drop(key);
                        }
                    }
                }
            });
    let (builder, pairs) = Mola::new(registry()).tap(tap);
    Ok((builder.build()?, pairs))
}

fn list(file: &Path) -> Result<(), Box<dyn Error>> {
    let (mut mola, pairs) = counter()?;
    mola.run(&mut ChunkReader::open(file)?)?;
    let mut pairs: Vec<_> = mola.finish().take(pairs).into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut out = String::new();
    for ((inner, outer), count) in pairs {
        let count = match count {
            ENOUGH.. => format!("{ENOUGH}+"),
            count => count.to_string(),
        };
        writeln!(out, "{count:>8}  {inner:<40} through {outer}")?;
    }
    print!("{out}");
    Ok(())
}
