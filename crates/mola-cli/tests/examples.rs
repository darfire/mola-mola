//! Runs the example programs on a small capture of real handshakes, made with
//! OpenSSL: TLS 1.2 and 1.3, for several server names.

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
fn run(name: &str) -> Vec<Vec<String>> {
    let outputs = ["1", "3"].map(|workers| {
        let output = Command::new(example(name))
            .args([CAPTURE, workers])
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
        run("ca_classifier"),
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
        run("server_names"),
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
    for name in ["ca_classifier", "server_names", "packet_tree"] {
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
