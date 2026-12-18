//! Runs the `mola` command.

use std::path::PathBuf;
use std::process::{Command, Output};

/// A pcap capture of two three-byte packets.
fn capture() -> Vec<u8> {
    let mut bytes = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        bytes.extend(word.to_le_bytes());
    }
    for seconds in [1u32, 2] {
        for word in [seconds, 5, 3, 9] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.extend(b"abc");
    }
    bytes
}

fn file(name: &str, contents: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

fn mola(args: &[&str], file: Option<&PathBuf>) -> (Option<i32>, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_mola"))
        .args(args)
        .args(file)
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (status.code(), text(stdout), text(stderr))
}

#[test]
fn lists_packets_as_json() {
    let file = file("list.pcap", &capture());
    let (code, out, err) = mola(&["--json"], Some(&file));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let expected = "{\"packet\":1,\"timestamp\":\"1.000005000\",\"interface\":0,\
                    \"link_type\":1,\"captured_len\":3,\"original_len\":9}";
    assert_eq!(out.lines().count(), 2);
    assert_eq!(out.lines().next(), Some(expected));
}

#[test]
fn a_cut_capture_lists_what_it_can_and_fails() {
    let capture = capture();
    let file = file("cut.pcap", &capture[..capture.len() - 1]);
    let (code, out, err) = mola(&[], Some(&file));
    assert_eq!((code, out.lines().count()), (Some(1), 1));
    assert!(err.contains("after packet 1"), "{err}");
}

#[test]
fn bench_reports_every_mode() {
    let file = file("bench.pcap", &capture());
    let (code, out, _) = mola(&["bench", "--json", "--time", "0.01"], Some(&file));
    assert_eq!(code, Some(0));
    let modes = ["capture", "lazy", "lazy-read", "eager-read"];
    assert_eq!(out.lines().count(), modes.len());
    for (line, mode) in out.lines().zip(modes) {
        let start = format!("{{\"mode\":\"{mode}\",\"packets\":2,\"bytes\":6,");
        assert!(line.starts_with(&start), "{line}");
        assert!(
            line.ends_with("\"allocations_per_packet\":0.000}"),
            "{line}"
        );
    }
}

#[test]
fn wrong_arguments_exit_with_2() {
    let file = file("args.pcap", &capture());
    for args in [
        &["--time", "1"][..],
        &["bench", "--time", "0"],
        &["bench", "--time", "x"],
        &["--nope"],
    ] {
        let (code, out, err) = mola(args, Some(&file));
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}: {err}");
    }
    assert_eq!(mola(&["bench"], None).0, Some(2));
}

#[test]
fn an_empty_capture_cannot_be_measured() {
    let file = file("empty.pcap", &capture()[..24]);
    let (code, _, err) = mola(&["bench"], Some(&file));
    assert_eq!(code, Some(1));
    assert!(err.contains("no packets"), "{err}");
}
