//! Runs the example programs, most of them on a small capture of real handshakes,
//! made with OpenSSL: TLS 1.2 and 1.3, for several server names.

use std::path::{Path, PathBuf};
use std::process::Command;

const CAPTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/tls.pcap");

/// Cargo builds the examples next to the program when it runs every test.
fn example(name: &str) -> PathBuf {
    let programs = Path::new(env!("CARGO_BIN_EXE_mola")).parent().unwrap();
    let path = programs.join("examples").join(name);
    assert!(path.exists(), "not built: run `cargo build --examples`");
    path
}

/// What it prints, as words, for any number of workers.
fn run(name: &str, capture: &str) -> Vec<Vec<String>> {
    let outputs = ["1", "3"].map(|workers| {
        let output = Command::new(example(name))
            .args([capture, workers])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    });
    assert_eq!(outputs[0], outputs[1]);
    let words = |line: &str| line.split_whitespace().map(str::to_owned).collect();
    let lines = outputs[0].lines().filter(|line| !line.is_empty());
    lines.map(words).collect()
}

fn words<const N: usize>(lines: [&str; N]) -> Vec<Vec<String>> {
    let words = |line: &str| line.split_whitespace().map(str::to_owned).collect();
    lines.map(words).into()
}

#[test]
fn authorities() {
    assert_eq!(
        run("ca_classifier", CAPTURE),
        words([
            "1 10.0.0.2:443 example.org Mola Test CA",
            "1 10.0.0.3:443 example.org Mola Test CA (assumed)",
            "1 10.0.0.4:443 only13.example unknown",
            "1 10.0.0.4:443 retry.example unknown",
            "1 10.0.0.5:443 (no name) unknown",
            "Connections by authority, where a certificate was seen:",
            "1 Mola Test CA",
            "Connections that showed none (TLS 1.3, a resumed session or lost packets):",
            "1 assumed, from others with the same server name",
            "3 unknown",
        ])
    );
}

#[test]
fn server_names() {
    assert_eq!(
        run("server_names", CAPTURE),
        words([
            "connections version server name",
            // One of them on another port.
            "2 TLS 1.3 only13.example",
            "1 TLS 1.3 (no name)",
            // Refused by the server.
            "1 none example.org",
            "1 TLS 1.2 example.org",
            "1 TLS 1.3 example.org",
            "1 TLS 1.3 retry.example",
        ])
    );
}

/// A DNS message with a question for an address, and an answer to it.
fn dns(id: u8, name: &str, code: Option<u8>, answer: Option<u8>) -> Vec<u8> {
    let flags = code.map_or(0, |code| 0x8000 | u16::from(code));
    let mut message = vec![0, id];
    for number in [flags, 1, answer.is_some().into(), 0, 0] {
        message.extend(number.to_be_bytes());
    }
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend(label.as_bytes());
    }
    message.extend([0, 0, 1, 0, 1]);
    if let Some(answer) = answer {
        message.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 192, 0, 2, answer]);
    }
    message
}

/// An IPv4 packet between a client and the DNS server.
fn packet(client: u8, reply: bool, protocol: u8, transport: &[u8], data: &[u8]) -> Vec<u8> {
    let (from, to) = if reply { (53, client) } else { (client, 53) };
    let ports = if reply { [53, 5000u16] } else { [5000, 53] };
    let len = 24 + transport.len() + data.len();
    let mut packet = vec![0x45, 0, 0, len as u8, 0, 0, 0, 0, 64, protocol, 0, 0];
    packet.extend([10, 0, 0, from, 10, 0, 0, to]);
    packet.extend(ports.iter().flat_map(|port| port.to_be_bytes()));
    packet.extend(transport);
    packet.extend(data);
    packet
}

#[test]
fn dns_answers() {
    let udp = |client, reply, message: Vec<u8>| {
        let len = 8 + message.len() as u8;
        packet(client, reply, 17, &[0, len, 0, 0], &message)
    };
    let tcp = |reply, message: Vec<u8>| {
        let data = [&[0, message.len() as u8][..], &message].concat();
        let transport = [0, 0, 0, 9, 0, 0, 0, 0, 0x50, 0x10, 9, 9, 0, 0, 0, 0];
        packet(4, reply, 6, &transport, &data)
    };
    // Milliseconds, and what was sent.
    let packets = [
        (0, udp(1, false, dns(7, "one.example", None, None))),
        // Another client, with the same ID.
        (1, udp(2, false, dns(7, "two.example", None, None))),
        (5, udp(2, true, dns(7, "two.example", Some(3), None))),
        // Sent again.
        (10, udp(1, false, dns(7, "one.example", None, None))),
        // The right ID, but another question.
        (11, udp(1, true, dns(7, "bad.example", Some(0), Some(66)))),
        (12, udp(1, true, dns(7, "ONE.example", Some(0), Some(1)))),
        (13, udp(3, false, dns(8, "lost.example", None, None))),
        (20, tcp(false, dns(9, "tcp.example", None, None))),
        (22, tcp(true, dns(9, "tcp.example", Some(0), Some(9)))),
    ];
    let mut capture = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 228] {
        capture.extend(word.to_le_bytes());
    }
    for (time, packet) in packets {
        let len = packet.len() as u32;
        for word in [1, time * 1000, len, len] {
            capture.extend(word.to_le_bytes());
        }
        capture.extend(packet);
    }
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dns.pcap");
    std::fs::write(&path, capture).unwrap();
    assert_eq!(
        run("dns_answers", path.to_str().unwrap()),
        words([
            "packet milliseconds result type name, answers",
            "1 12.000 NOERROR A one.example 192.0.2.1",
            "2 4.000 NXDOMAIN A two.example",
            "7 - no answer A lost.example",
            "8 2.000 NOERROR A tcp.example 192.0.2.9",
            "1 responses to no waiting query",
        ])
    );
}

fn tree(packet: &[&str]) -> String {
    let output = Command::new(example("packet_tree"))
        .arg(CAPTURE)
        .args(packet)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn packet_trees() {
    let all = tree(&[]);
    assert_eq!(all.matches("\npacket ").count() + 1, 104);
    for protocol in ["ipv4", "tcp"] {
        assert_eq!(all.matches(&format!("\n  {protocol} [")).count(), 104);
    }
    assert_eq!(all.matches("first packet of a tcp connection").count(), 7);
    assert!(all.contains("server_name: retry.example"));

    // Completes a certificate that began in the packet before. Asking for one
    // packet shows the same as asking for all.
    let one = tree(&["5"]);
    assert!(all.contains(&one));
    for expected in [
        "packet 5, 571 bytes, at 1700000000.000500000, connection 0: 10.0.0.1:41000 to 10.0.0.2:443\n",
        "\n  tcp [20..571]\n    src_port: 443 [20..22]\n",
        "\n  tls.certificate, stream bytes 71..1922 from 10.0.0.2:443 in connection 0\n    certificate_der: 30",
        "... (985 bytes) [",
        "\n  stream, 531 bytes [40..571]\n",
    ] {
        assert!(one.contains(expected), "{expected:?} in {one}");
    }
}

#[test]
fn mistakes_are_explained() {
    for name in [
        "ca_classifier",
        "server_names",
        "packet_tree",
        "dns_answers",
    ] {
        let status = |args: &[&str]| {
            let output = Command::new(example(name)).args(args).output().unwrap();
            assert!(output.stdout.is_empty());
            assert!(!output.stderr.is_empty());
            output.status.code()
        };
        assert_eq!(status(&[]), Some(2));
        assert_eq!(status(&[CAPTURE, "x"]), Some(2));
        assert_eq!(status(&[CAPTURE, "1", "2"]), Some(2));
        assert_eq!(status(&["/nonexistent"]), Some(1));
    }
}

/// An HTTP/2 frame.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// HTTP/2 headers, not compressed.
fn headers(stream: u32, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.extend([0x40, name.len() as u8]);
        block.extend(name.bytes());
        block.push(value.len() as u8);
        block.extend(value.bytes());
    }
    frame(1, 4, stream, &block)
}

fn request(stream: u32, path: &str) -> Vec<u8> {
    let fields = [
        (":method", "GET"),
        (":authority", "a.example"),
        (":path", path),
    ];
    headers(stream, &fields)
}

/// What an HTTP/2 client starts with.
fn opening() -> Vec<u8> {
    let settings = frame(4, 0, 0, &[]);
    [&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], &settings].concat()
}

/// Ethernet, a VLAN, IPv6, UDP and VXLAN, then Ethernet, IPv6 and TCP from this port,
/// from the client or to it.
fn in_tunnel((vlan, port): (u8, u16), reply: bool, seq: u32, data: &[u8]) -> Vec<u8> {
    let swap = |a: Vec<u8>, b: Vec<u8>| {
        if reply {
            [b, a].concat()
        } else {
            [a, b].concat()
        }
    };
    let ipv6 = |net: u8, next: u8, payload: &[u8]| {
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend((payload.len() as u16).to_be_bytes());
        packet.extend([next, 64]);
        let address = |host| [&[0xfd, net][..], &[0; 13], &[host]].concat();
        packet.extend(swap(address(1), address(2)));
        packet.extend(payload);
        packet
    };
    let macs = |first: u8| swap(vec![2, 0, 0, 0, 0, first + 1], vec![2, 0, 0, 0, 0, first]);
    let mut tcp = swap(port.to_be_bytes().into(), 80u16.to_be_bytes().into());
    tcp.extend(seq.to_be_bytes());
    tcp.extend([0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
    tcp.extend(data);
    let inner = [macs(3), vec![0x86, 0xdd], ipv6(1, 6, &tcp)].concat();
    let mut udp = swap(50000u16.to_be_bytes().into(), 4789u16.to_be_bytes().into());
    udp.extend((16 + inner.len() as u16).to_be_bytes());
    udp.extend([0, 0, 8, 0, 0, 0, 0, 0, 7, 0]);
    udp.extend(inner);
    [
        macs(1),
        vec![0x81, 0, 0, vlan, 0x86, 0xdd],
        ipv6(0, 17, &udp),
    ]
    .concat()
}

/// A capture of HTTP/2 in a VXLAN tunnel on VLAN 10, from port 40000: requests on
/// streams 3 and 5, and HTTP/2 through a CONNECT on stream 1, with requests on its
/// streams 1 and 3. Then the same tunnel from port 40001, and VLAN 20 from the same
/// port: another connection, as its VLAN tells it apart.
fn tunneled_http2() -> String {
    let connect = [(":method", "CONNECT"), (":authority", "b.example:443")];
    let inner = [opening(), request(1, "/in-1"), request(3, "/in-3")].concat();
    let main = (10, 40000);
    let one = |at, path| [(at, false, opening()), (at, false, request(1, path))];
    let parts = [
        (main, false, opening()),
        (main, true, frame(4, 0, 0, &[])),
        (
            main,
            false,
            [headers(1, &connect), request(3, "/out-3")].concat(),
        ),
        (main, true, headers(1, &[(":status", "200")])),
        (main, false, frame(0, 0, 1, &inner)),
        (main, false, request(5, "/out-5")),
    ];
    let others = [
        one((10, 40001), "/port-40001"),
        one((20, 40000), "/vlan-20"),
    ];
    let mut capture = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        capture.extend(word.to_le_bytes());
    }
    let mut seqs = std::collections::HashMap::new();
    for (time, (at, reply, data)) in parts
        .into_iter()
        .chain(others.into_iter().flatten())
        .enumerate()
    {
        let seq = seqs.entry((at, reply)).or_insert(1u32);
        let packet = in_tunnel(at, reply, *seq, &data);
        *seq += data.len() as u32;
        let len = packet.len() as u32;
        for word in [1, time as u32, len, len] {
            capture.extend(word.to_le_bytes());
        }
        capture.extend(packet);
    }
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tunneled-http2.pcap");
    std::fs::write(&path, capture).unwrap();
    path.to_str().unwrap().to_owned()
}

fn flows(args: &[&str]) -> String {
    let output = Command::new(example("flows"))
        .arg(tunneled_http2())
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The targets of the requests that it printed.
fn targets(output: &str) -> Vec<&str> {
    let requests = output
        .lines()
        .filter(|line| !line.starts_with(" ") && line.contains("]  "));
    requests
        .filter_map(|line| line.rsplit(' ').next())
        .collect()
}

#[test]
fn flows_through_every_layer() {
    let all = flows(&[]);
    let listed: Vec<_> = all.lines().skip(1).take(11).map(str::trim).collect();
    assert_eq!(
        listed,
        [
            "ethernet   [ethernet src=02:00:00:00:00:01 dst=02:00:00:00:00:02]",
            // Ethernet and the outer UDP add nothing to what is above them.
            "vlan       + ethernet, vlan id=10 (instead of ethernet src=02:00:00:00:00:01 dst=02:00:00:00:00:02)",
            "ipv6       + ipv6 src=fd00::1 dst=fd00::2",
            "udp        + udp src_port=50000 dst_port=4789",
            "vxlan      + udp, vxlan vni=7 (instead of udp src_port=50000 dst_port=4789)",
            "ethernet:2 + ethernet src=02:00:00:00:00:03 dst=02:00:00:00:00:04",
            "ipv6:2     + ethernet, ipv6 src=fd01::1 dst=fd01::2 (instead of ethernet src=02:00:00:00:00:03 dst=02:00:00:00:00:04)",
            "tcp        + tcp src_port=40000 dst_port=80",
            "http2      + http2",
            "http2[]    + http2[1] (instead of http2)",
            "innermost IPv6 source fd01::1",
        ]
    );
    let requests = ["b.example:443", "/out-3", "/in-1", "/in-3", "/out-5"];
    let others = ["/port-40001", "/vlan-20"];
    assert_eq!(targets(&all), [&requests[..], &others].concat());
    assert!(all.contains("http2 > http2[1] > http2 > http2[3]  /in-3"));
    // The inner HTTP/2, the outer, and those from port 40001 and on VLAN 20.
    let summary = all
        .lines()
        .skip_while(|line| !line.starts_with("streams by"));
    let streams: Vec<_> = summary
        .skip(1)
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(streams, ["1,3", "1,3,5", "1", "1"]);
    // At the CONNECT, or at /in-1 for the inner layers. A packet layer takes what came
    // in the same packet too.
    for (layer, seen) in [
        ("ethernet", &["b.example:443"][..]),
        // Not the other VLAN.
        ("vlan", &["b.example:443", "/vlan-20"]),
        // The VLAN 20 copy is in the same tunnel, but its key differs before.
        ("ipv6:2", &["b.example:443", "/vlan-20"]),
        ("tcp", &["b.example:443", "/port-40001", "/vlan-20"]),
        ("http2", &["b.example:443", "/port-40001", "/vlan-20"]),
        // The CONNECT's stream, with all inside it.
        (
            "http2[]",
            &[
                "b.example:443",
                "/out-3",
                "/out-5",
                "/port-40001",
                "/vlan-20",
            ],
        ),
        // The inner HTTP/2, after its first request.
        (
            "http2:2",
            &[
                "b.example:443",
                "/out-3",
                "/in-1",
                "/out-5",
                "/port-40001",
                "/vlan-20",
            ],
        ),
        // The stream of /in-1, which was already seen.
        ("http2[]:2", &[&requests[..], &others].concat()),
    ] {
        let output = flows(&[layer]);
        assert_eq!(targets(&output), seen, "{layer}");
        assert!(
            output.contains(&format!("dropped at {layer} (true)")),
            "{output}"
        );
    }
    // Not in the stack: nothing is dropped.
    assert_eq!(targets(&flows(&["dns"])), targets(&all));
}
