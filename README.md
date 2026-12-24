<p align="center">
  <img src="assets/logo.svg" width="220" alt="Mola-mola logo: an ocean sunfish">
</p>

# Mola-mola

Mola-mola is a protocol analysis library in Rust: packets in, protocol events out. It is
designed to be fast, and easy to build applications on.

## Motivation

Wireshark is a venerable and widely used network traffic analysis tool, well known to
network engineers and systems developers. However, having been designed
primarily as a UI analysis tool, it is difficult to programmatically use the wealth of knowledge
it exposes, especially its 3000+ protocol dissectors. The main obstacles to embedding it:

- **License.** GPLv2: linking it makes your program GPL too.
- **No stable API.** Its library is internal and changes with every release.
- **One global session.** Settings and state are process-wide; dissection is
  single-threaded.
- **Built for files.** Memory grows with the capture, a poor fit for long-running live
  use.
- **Trees, not events.** You get a protocol tree per packet, and walk it.
- **Heavy to start.** GLib and other libraries; every dissector registers before the
  first packet.
- **C.** A long history of dissector CVEs, now inside your process.
- **tshark instead?** Parsing its text output is slow and fragile.

Mola-mola is a library first: callbacks on events, independent taps in one engine,
threads you choose, bounded memory, and a permissive license.

## The name

The name is a fish first: *Mola mola*, the
[ocean sunfish](https://en.wikipedia.org/wiki/Ocean_sunfish), one of the heaviest bony
fish in the world.

It is also a backronym: _**M**inimal-**O**verhead **L**azy **A**nalysis, **M**any **O**bservers **L**istening **A**long_.

## What sets it apart

- **Lazy.** The engine parses only as much of each packet as your graphs and callbacks
  need; layers and fields are found when somebody asks for them, and events point into the
  packet or the reassembled stream instead of copying.
- **Many observers.** Several analyses (taps) share one engine, each with its own state,
  graph and callbacks, while packets are read and dissected once for all of them. Once
  every tap is done with a connection or a stream, the engine stops following it.
- **Explicit graphs.** A tap's graph is the traffic it wants: layers from the first one on, with branches,
  optional layers and labels, that can go on into the protocols of a connection's streams.
- **Threads when you want them.** `Parallel` spreads packets over workers by distribution
  keys that you choose, so that both sides of a conversation land on the same one.
- **Bounded memory, no I/O in the core.** `unsafe` only in mola-afpacket, for its packet
  socket and the ring it shares with the kernel.

## Protocols

| Kind | Protocols |
|---|---|
| Link | Ethernet, VLAN tags (802.1Q, stacked too), Linux cooked captures (SLL, SLL2), BSD and macOS loopback |
| Network | IPv4, IPv6 and its extension headers, ARP, ICMP, ICMPv6 |
| Transport | TCP, UDP, QUIC |
| Tunnels | VXLAN |
| Network services | DNS, DHCP, DHCPv6 |
| Security | TLS and X.509 certificates, SSH |
| Web | HTTP/1.1, HTTP/2, HTTP/3, WebSocket |
| Messages | gRPC |

With the `decrypt` feature, TLS and QUIC can be read with keys from the application, and
QUIC handshakes, which need none.

## Crates

| Crate | What it is |
|---|---|
| `mola-core` | The engine: layers, fields, connections, streams, events, graphs, taps and threads. No protocols by name, no I/O, no dependencies. |
| `mola-protocols` | The built-in dissectors, and `registry()`, which registers them all. |
| `mola-io` | pcap and pcapng readers. |
| `mola-afpacket` | Live capture on Linux, through packet sockets. |
| `mola-cli` | The `mola` tool and the examples; off until its redesign, outside the workspace. |

The crates are not on crates.io yet; depend on them by path or git.

## Using it

Count the server names that TLS clients ask for:

```rust
use std::collections::HashMap;

use mola_core::{Mola, Tap};
use mola_io::ChunkReader;
use mola_protocols::tls::{self, Tls};
use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, registry, tcp::Tcp};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An analysis: its state, and the layers it wants, with callbacks on their events.
    let names = Tap::new(HashMap::new()).graph(|g| {
        g.start(Ethernet::new())
            .then(Ipv4::new())
            .then(Tcp::new())
            .then(Tls::new())
            .on(tls::CLIENT_HELLO, |names: &mut HashMap<String, u64>, hello| {
                if let Some(name) = hello.value(tls::SERVER_NAME) {
                    *names.entry(name.to_string()).or_default() += 1;
                }
            });
    });
    let (builder, names) = Mola::new(registry()).tap(names);
    let mut mola = builder.build()?;

    mola.run(&mut ChunkReader::open("capture.pcap")?)?;
    for (name, count) in mola.finish().take(names) {
        println!("{count:>6}  {name}");
    }
    Ok(())
}
```

Only TLS client hellos are asked for, so the engine reassembles TCP streams only as far as
the hellos need, and parses nothing else. A callback on a node gets only that node's
events, and compiles only for events of its protocol; `g.on` takes those of the engine,
such as `PACKET` or `CONNECTION_END`.

### Graphs, labels and flows

A tap's graph names the layers it wants; packets that leave it cause that tap nothing.
Each node is a protocol, such as `Tcp::new()` for packets or `Http2::new()` for what
streams carry, or a protocol by its id, parsed by the registered dissector. A label names a node, so that callbacks can ask for
its layer, its values, or the key of the flow up to there:

```rust
use std::collections::HashMap;

use mola_core::{FlowKey, Mola, PACKET, Tap};
use mola_protocols::ethernet::Ethernet;
use mola_protocols::udp::{self, Udp};
use mola_protocols::{ipv4::Ipv4, registry, tcp::Tcp, vxlan::Vxlan};

let flows = Tap::new(HashMap::new())
    // TCP inside VXLAN; only the inner layers make up the flow.
    .graph(|g| {
        g.start(Ethernet::new())
            .then(Ipv4::new()).adds_connection(false)
            .then(Udp::new()).with(udp::DST_PORT, 4789u16)
            .then(Vxlan::new()).adds_connection(false)
            .then(Ethernet::new())
            .then(Ipv4::new())
            .then(Tcp::new()).label("inner");
        g.on(PACKET, |seen: &mut HashMap<FlowKey, u64>, packet| {
            let Some(key) = packet.key_at("inner") else { return };
            *seen.entry(key).or_default() += 1;
        });
    });
let (builder, flows) = Mola::new(registry()).tap(flows);
let mut mola = builder.build()?;
```

Both directions of a flow have the same key. A key can leave out labelled layers, as in
`key.without_label("outer")` for an inner flow whatever the tunnel, or be made `one_way()`.

What a protocol opens is read only where the graph follows it, and the graph branches on
what the protocol says it hands over: TLS what it decrypted, as the application protocol
both sides agreed on; an HTTP/2 stream gRPC or WebSocket if its headers say so; an HTTP
`CONNECT` tunnel, or a stream that does not say, a raw stream of no known protocol, read as
the node after a `Raw` one:

```text
Tcp::new() -> Tls::new() -> Http2::new().follow_connect() -> Raw::new() -> Tls::new()
```

One node after forces its protocol; several are a guess by the first bytes.

### Several threads

`Parallel` takes the keys that decide which packets go together. Each worker makes its
own state for each tap, with `Tap::per_worker`; a tap with a single state, from `Tap::new`,
leaves no `parallel` to call. A stack key is read at
fixed offsets, which is the fastest; there are also keys that walk the packet's layers, and
custom ones:

```rust
use mola_core::{DistributionKey, Mola, Tap};
use mola_io::ChunkReader;
use mola_protocols::{ethernet, ipv4, ipv6, registry, tcp, tls, vlan};
use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, ipv6::Ipv6, tcp::Tcp, tls::Tls, vlan::Vlan};

// Ethernet, a VLAN tag or not, IPv4 or IPv6, then TCP: both directions of a
// connection go to the same worker. The first key that fits a packet counts.
let keys = [ipv4::IPV4, ipv6::IPV6].map(|ip| {
    DistributionKey::stack()
        .start(ethernet::ETHERNET).unkeyed()
        .maybe(vlan::VLAN).unkeyed()
        .then(ip)
        .then(tcp::TCP)
        .into()
});
let hellos = Tap::per_worker(|_worker| 0u64).graph(|g| {
    let tagged = g.start(Ethernet::new()).maybe(Vlan::new());
    let ips = [
        tagged.branch().then(Ipv4::new()).untyped(),
        tagged.branch().then(Ipv6::new()).untyped(),
    ];
    for ip in ips {
        let tls = ip.then(Tcp::new()).then(Tls::new());
        tls.on(tls::CLIENT_HELLO, |hellos, _| *hellos += 1);
    }
});
let (builder, hellos) = Mola::new(registry()).tap(hellos);
let parallel = builder.parallel(4, keys)?;

let mut capture = ChunkReader::open("capture.pcap")?;
parallel.run(&mut capture)?;
println!("{} client hellos", parallel.take(hellos).iter().sum::<u64>());
```

Packets that fit no key go to any worker.

## Examples

```sh
cargo run --release -p mola-afpacket --example live_names -- lo 10
```

The two of mola-afpacket run; the others are in mola-cli, off with it until its
redesign.

| Example | What it shows |
|---|---|
| `server_names` | The server names that TLS clients ask for, on any TCP port, and the version the server chose. |
| `taps` | Two analyses of one capture, each a tap with its own state and graph. |
| `tunnels` | The hosts that talk through VXLAN tunnels, and the tunnel ends that carry them, with labels. |
| `flows` | Each layer of a request's stack and its flow key, through tunnels and HTTP/2 inside a CONNECT. |
| `dns_answers` | DNS responses matched to their queries, over UDP and TCP, with how long each took. |
| `ca_classifier` | Which certificate authority each TLS server uses. |
| `packet_tree` | Every layer and field of each packet, and the bytes each came from. |
| `live_names` (mola-afpacket) | The names that machines look up with DNS or ask for with TLS, live. |
| `site_log` (mola-afpacket) | The websites that programs on this machine visit, and who vouches for each. |

## The `mola` tool

Off for now: it is outside the workspace until it is redesigned for graphs, and what
follows describes it as it was.

A thin demo and test tool over the library:

```sh
cargo run --release -p mola-cli -- capture.pcap
cargo run --release -p mola-cli -- --json --full capture.pcap
cargo run --release -p mola-cli -- --workers 4 capture.pcap
cargo run --release -p mola-cli -- bench capture.pcap
```

It prints one line per packet, with each layer and the fields that identify its traffic:

```text
2  1700000000.001000000  254 of 254 bytes  ethernet(src=02:00:00:00:00:01 dst=02:00:00:00:00:02)  ipv4(src=10.0.0.2 dst=10.1.0.2)  tcp(src_port=40001 dst_port=443)
```

## Roadmap

| Item | Description | Status |
|---|---|---|
| Filters that grow while running | A callback adds a layer to its tap's graph for one flow it expects, such as an FTP data connection, RTP after SIP, or what an HTTP `CONNECT` opens. | Someday |
| Scripting and agents | Bindings for scripting languages, and an interface that AI agents can use to ask questions of a capture. | Planned |
| More protocols | SMB, Kerberos, LDAP, NTLM, RDP; SMTP, IMAP, POP3 with STARTTLS, FTP; SIP, RTP, RTCP; NTP, SNMP, syslog, RADIUS, BGP, OSPF, NetFlow and IPFIX; GRE, Geneve, MPLS, IP-in-IP, GTP; PostgreSQL, MySQL, Redis, Kafka, MQTT; Wi-Fi with radiotap; Modbus and other industrial protocols. | Planned |
| More decryption and formats | WPA2 and WPA3, IPsec ESP and Kerberos; compressed captures, snoop and ERF. Already there: TLS and QUIC decryption, pcap and pcapng. | Planned |
| Text graphs | Graphs written as text rather than built in code. | Planned |
| What user interfaces need | Random access into a capture, to dissect one packet again with the state of its connection at that point; a catalogue of every field, with its name, type and description; names for MAC vendors, hosts and services. Already there: each field's bytes in the packet, names for the values of fields. | Partial |
| Deeper analysis | TCP duplicate ACKs, full windows, keep-alives and round-trip times; conversations and endpoints, the protocol hierarchy, and traffic over time; following a stream, and exporting the files it carries. Already there: retransmissions, out-of-order segments, gaps, conflicts and zero windows; reassembled streams. | Partial |
| Writing captures | Of the packets that a graph keeps. | Planned |
| Fuzzing support | Fuzz targets for every dissector. Already there: panics are caught and counted, and hostile traffic is tested. | Planned |
| More capture sources | libpcap, for macOS, the BSDs, and Windows through Npcap; `AF_XDP` and NFLOG on Linux; DPDK for the highest rates; and remote sources: mirrored cloud traffic over VXLAN, ERSPAN, and remote pcap. Already there: files, packets in memory, and `AF_PACKET` on Linux. | Partial |
| Filtering in the kernel | Classic BPF compiled from the taps' graphs, so that live capture copies only what some tap may want; then, with `AF_XDP`, eBPF that spreads packets over the workers' queues by the distribution keys. | Planned |

## Building

Rust 1.85 or later. From the repository root:

```sh
cargo build --release
cargo test --workspace --all-features
```

[ARCHITECTURE.md](ARCHITECTURE.md) describes the main structures and how they relate.

## License

MIT or Apache-2.0, at your option: [LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE).
