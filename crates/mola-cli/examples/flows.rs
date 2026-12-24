//! Every layer of a request's stack, and the key of each: a walk through a stack such
//! as
//!
//! ```text
//! ethernet > vlan > ipv6 > udp > vxlan > ethernet > ipv6 > tcp > tls > http2 >
//!     http2[3] (a CONNECT) > http2 > http2[1]
//! ```
//!
//! ```text
//! cargo run --release --example flows -- capture.pcap
//! ```
//!
//! For the first request it lists the layers of its [stack](mola_core::Stack), each with
//! the [key](mola_core::FlowKey) of the flow up to there, which has every layer before it:
//! the whole key of the first, then what each adds. A layer's own keys count; those of
//! the layers below only if they [add](mola_core::PacketDissector::adds_connection) to
//! what is above them, as IP and VLAN tags do and Ethernet does not. Then the source address of its
//! innermost IPv6, and one line for each request.
//!
//! Layers are named by protocol, such as `vlan` or `http2`, or as `http2[]` for one
//! of its streams; `:2` names the second of the same name from the outside, such as
//! `ipv6:2` for the inner IPv6 of a tunnel.
//!
//! At the end, the streams of each HTTP/2 connection that carried requests, by the key of
//! its HTTP/2 layer: a key as an id of a flow for the program's own state.
//!
//! Its tap's graph follows HTTP/2 over TCP, on Ethernet with or without a VLAN tag, and
//! in VXLAN tunnels; CONNECT streams of HTTP/2 carry [raw](mola_core::Raw) streams, read
//! as HTTP/2 again, so HTTP/2 inside one is dissected too. Requests inside TLS are only seen when it is decrypted, which this
//! example does not set up: its test has HTTP/2 straight on TCP.

use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use mola_core::{Ends, FlowKey, GraphBuilder, Mola, Raw, Stack, StackLayer, Tap};
use mola_io::ChunkReader;
use mola_protocols::http2::Http2;
use mola_protocols::{ethernet, http, http2, ipv4, ipv6, registry, tcp, udp, vlan, vxlan};

#[derive(Default)]
struct Seen {
    /// What to print, in order.
    lines: Vec<String>,
    /// Whether the layers of a request were listed.
    listed: bool,
    /// The streams of each HTTP/2 connection, by the key of its HTTP/2 layer.
    streams: HashMap<FlowKey, BTreeSet<u64>>,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(file), None) = (args.next(), args.next()) else {
        eprintln!("usage: flows <capture>");
        return ExitCode::from(2);
    };
    match walk(file.as_ref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("flows: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The layers of a stack, outermost first, each with its name: `vlan`, `http2`,
/// `http2[]` for a stream, and `:2` and on after the first of the same name.
fn layers<'a>(stack: &Stack<'a>) -> Vec<(String, StackLayer<'a>)> {
    let packet = stack
        .packet()
        .map(|layer| (layer.protocol.to_string(), StackLayer::Packet(layer)));
    let streams = stack.streams().map(|layer| match layer.stream() {
        Some(_) => (format!("{}[]", layer.protocol()), StackLayer::Stream(layer)),
        None => (layer.protocol().to_string(), StackLayer::Stream(layer)),
    });
    let mut named: Vec<(String, StackLayer<'a>)> = Vec::new();
    for (name, layer) in packet.chain(streams) {
        let before = named
            .iter()
            .filter(|(of, _)| of.split(':').next() == Some(name.as_str()))
            .count();
        let name = match before {
            0 => name,
            before => format!("{name}:{}", before + 1),
        };
        named.push((name, layer));
    }
    named
}

/// Whether `name` is the name of a layer, or `name:1` that of the first one.
fn is(named: &str, name: &str) -> bool {
    named == name || name.strip_suffix(":1") == Some(named)
}

/// Ethernet, maybe tagged, then IP, then HTTP/2 over TCP, or the same in VXLAN.
fn graph(g: &GraphBuilder<Seen>) {
    let outer = g.start(ethernet::ETHERNET).maybe(vlan::VLAN);
    for ip in [ipv4::IPV4, ipv6::IPV6] {
        let ip = outer.branch().then(ip);
        http2_over(ip.branch());
        let inner = ip.branch().then(udp::UDP).then(vxlan::VXLAN);
        let inner = inner.then(ethernet::ETHERNET).maybe(vlan::VLAN);
        for ip in [ipv4::IPV4, ipv6::IPV6] {
            http2_over(inner.branch().then(ip));
        }
    }
}

/// HTTP/2 over TCP, and in what its CONNECT streams carry.
fn http2_over<'g>(ip: impl Into<Ends<'g, Seen>>) {
    let outer = ip.into().then(tcp::TCP).then(Http2::new().follow_connect());
    outer.then(Raw::new()).then(Http2::new());
}

fn walk(file: &Path) -> Result<(), Box<dyn Error>> {
    let tap =
        Tap::new(Seen::default())
            .graph(graph)
            .on(http2::REQUEST, |seen: &mut Seen, request| {
                let stack = request.stack();
                let layers = layers(&stack);
                let target = http::value(request, http::TARGET).map(|v| v.to_string());
                seen.lines
                    .push(format!("{stack}  {}", target.unwrap_or_default()));
                if !seen.listed {
                    seen.listed = true;
                    let mut before = Vec::new();
                    for (name, layer) in &layers {
                        let key = layer
                            .key()
                            .map(|key| format!("{key:?}"))
                            .unwrap_or_default();
                        let entries: Vec<String> = key
                            .strip_prefix('[')
                            .and_then(|key| key.strip_suffix(']'))
                            .unwrap_or_default()
                            .split(", ")
                            .map(str::to_owned)
                            .collect();
                        // What the layer adds to the key before it. A stream takes the place
                        // of its protocol: the key of http2[1] ends in it, not in http2 too.
                        let same = before
                            .iter()
                            .zip(&entries)
                            .take_while(|(a, b)| a == b)
                            .count();
                        let added = entries[same..].join(", ");
                        let shown = match (before.is_empty(), before.get(same)) {
                            (true, _) => key.clone(),
                            (false, None) => format!("+ {added}"),
                            (false, Some(instead)) => format!("+ {added} (instead of {instead})"),
                        };
                        seen.lines.push(format!("    {name:<10} {shown}"));
                        before = entries;
                    }
                    // Any field of a layer, here of the innermost IPv6.
                    let inner = stack.find_protocol(ipv6::IPV6);
                    let source = inner.as_ref().and_then(StackLayer::as_packet);
                    if let Some(source) = source.and_then(|layer| layer.value(ipv6::SRC)) {
                        seen.lines
                            .push(format!("    innermost IPv6 source {source}"));
                    }
                }
                // The streams of each HTTP/2 connection: its layer, and the stream after it.
                for pair in layers.windows(2) {
                    let [(name, connection), (_, stream)] = pair else {
                        continue;
                    };
                    let number = stream.as_stream().and_then(|stream| stream.stream());
                    if let (true, Some(key), Some(number)) = (
                        is(name.split(':').next().unwrap_or_default(), "http2"),
                        connection.key(),
                        number,
                    ) {
                        seen.streams.entry(key).or_default().insert(number);
                    }
                }
            });
    let (builder, seen) = Mola::new(registry()).tap(tap);
    let mut mola = builder.build()?;
    mola.run(&mut ChunkReader::open(file)?)?;
    let seen = mola.finish().take(seen);
    for line in &seen.lines {
        println!("{line}");
    }
    let mut connections: Vec<_> = seen
        .streams
        .iter()
        .map(|(key, streams)| (format!("{key:?}"), streams))
        .collect();
    connections.sort();
    println!("streams by HTTP/2 connection:");
    for (key, streams) in connections {
        let streams: Vec<_> = streams.iter().map(u64::to_string).collect();
        println!("    {}  {key}", streams.join(","));
    }
    Ok(())
}
