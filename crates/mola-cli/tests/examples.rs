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
        "\n  payload, 531 bytes [40..571]\n",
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
