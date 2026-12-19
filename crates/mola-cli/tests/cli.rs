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
    // Three bytes are too few for Ethernet, so its layer is cut short.
    let expected = "{\"packet\":1,\"timestamp\":\"1.000005000\",\"interface\":0,\
                    \"link_type\":1,\"captured_len\":3,\"original_len\":9,\
                    \"layers\":[{\"protocol\":\"ethernet\",\"offset\":0,\"len\":3,\
                    \"error\":\"data ended early\",\"fields\":[]}],\"undissected\":null,\
                    \"reassembled\":[],\"discarded\":[]}";
    assert_eq!(out.lines().count(), 2);
    assert_eq!(out.lines().next(), Some(expected));
}

/// An Ethernet frame with an IPv4 packet with a UDP datagram for port 53.
fn query() -> Vec<u8> {
    let mut frame = vec![0xff; 6];
    frame.extend([2, 0, 0, 0, 0, 1, 0x08, 0x00]);
    frame.extend([0x45, 0, 0, 31, 0x12, 0x34, 0, 0, 64, 17, 0xab, 0xcd]);
    frame.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend([0xc3, 0x50, 0, 53, 0, 11, 0, 0]);
    frame.extend(b"abc");
    let mut bytes = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1, 1, 5] {
        bytes.extend(word.to_le_bytes());
    }
    for _ in 0..2 {
        bytes.extend((frame.len() as u32).to_le_bytes());
    }
    bytes.extend(frame);
    bytes
}

#[test]
fn shows_each_layer_with_its_keys() {
    let file = file("query.pcap", &query());
    let (code, out, err) = mola(&[], Some(&file));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let expected = "1  1.000005000  45 of 45 bytes  \
                    ethernet(src=02:00:00:00:00:01 dst=ff:ff:ff:ff:ff:ff)  \
                    ipv4(src=10.0.0.1 dst=10.0.0.2)  \
                    udp(src_port=50000 dst_port=53)  +3 bytes (no dissector)\n";
    assert_eq!(out, expected);
}

#[test]
fn full_shows_every_field_with_its_bytes() {
    let file = file("query-full.pcap", &query());
    let (code, out, _) = mola(&["--full"], Some(&file));
    assert_eq!(code, Some(0));
    for line in [
        "  ipv4  [14..45]",
        "    ttl = 64  [22..23]",
        "    checksum = 43981  [24..26]",
        "    dst_port = 53  [36..38]",
        "  3 bytes not dissected (no dissector)  [42..45]",
    ] {
        assert!(out.lines().any(|l| l == line), "{line:?} in\n{out}");
    }
}

#[test]
fn json_has_every_layer_and_field() {
    let file = file("query-json.pcap", &query());
    let (code, out, _) = mola(&["--json"], Some(&file));
    assert_eq!(code, Some(0));
    for part in [
        "{\"protocol\":\"udp\",\"offset\":34,\"len\":11,\"error\":null,\"fields\":[",
        "{\"name\":\"dst_port\",\"value\":53,\"range\":[36,38]}",
        "{\"name\":\"src\",\"value\":\"10.0.0.1\",\"range\":[26,30]}",
        "{\"name\":\"dst\",\"value\":\"ff:ff:ff:ff:ff:ff\",\"range\":[0,6]}",
        "\"undissected\":{\"reason\":\"no_dissector\",\"offset\":42,\"len\":3},",
    ] {
        assert!(out.contains(part), "{part} in {out}");
    }
    // Details only with --full.
    assert!(!out.contains("\"checksum\""));
    let (_, full, _) = mola(&["--json", "--full"], Some(&file));
    assert!(full.contains("{\"name\":\"checksum\",\"value\":43981,"));
}

/// The datagram of [`query`], with 16 more bytes, split in two fragments.
fn fragments() -> Vec<u8> {
    let mut udp = vec![0xc3, 0x50, 0, 53, 0, 27, 0, 0];
    udp.extend(b"abcdefghijklmnopqrs");
    let mut bytes = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        bytes.extend(word.to_le_bytes());
    }
    for (i, (flags, piece)) in [(0x2000u16, &udp[..16]), (2, &udp[16..])]
        .into_iter()
        .enumerate()
    {
        let mut frame = vec![0xff; 6];
        frame.extend([2, 0, 0, 0, 0, 1, 0x08, 0x00]);
        frame.extend([0x45, 0]);
        frame.extend((20 + piece.len() as u16).to_be_bytes());
        frame.extend([0, 7]);
        frame.extend(flags.to_be_bytes());
        frame.extend([64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend(piece);
        for word in [i as u32 + 1, 0, frame.len() as u32, frame.len() as u32] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.extend(frame);
    }
    bytes
}

#[test]
fn reassembled_payloads_follow_the_last_fragment() {
    let file = file("fragments.pcap", &fragments());
    let (code, out, _) = mola(&[], Some(&file));
    assert_eq!(code, Some(0));
    let second = out.lines().nth(1).unwrap();
    let expected = "ipv4(src=10.0.0.1 dst=10.0.0.2)  +11 bytes (fragment)  \
                    [reassembled from packets 1,2]  udp(src_port=50000 dst_port=53)  \
                    +19 bytes (no dissector)";
    assert!(second.ends_with(expected), "{second}");

    let (_, json, _) = mola(&["--json"], Some(&file));
    let second = json.lines().nth(1).unwrap();
    for part in [
        "\"reassembled\":[{\"pieces\":[{\"packet\":1,\"offset\":34,\"start\":0,\"len\":16},\
         {\"packet\":2,\"offset\":34,\"start\":16,\"len\":11}],\"layers\":[{\"protocol\":\"udp\"",
        "\"undissected\":{\"reason\":\"no_dissector\",\"offset\":8,\"len\":19}}],\"discarded\":[]}",
    ] {
        assert!(second.contains(part), "{part} in {second}");
    }
}

#[test]
fn several_workers_print_the_same_in_packet_order() {
    // Many packets, so that several workers each get some.
    let mut bytes = query();
    let frame = bytes[40..].to_vec();
    let mut many = bytes[..24].to_vec();
    for n in 0..2000u32 {
        let mut frame = frame.clone();
        // A different source port each time, so the packets spread.
        frame[34..36].copy_from_slice(&(n as u16).to_be_bytes());
        for word in [n, 0, frame.len() as u32, frame.len() as u32] {
            many.extend(word.to_le_bytes());
        }
        many.extend(frame);
    }
    bytes.clear();
    for (name, capture) in [("many.pcap", many), ("fragments-w.pcap", fragments())] {
        let file = file(name, &capture);
        for args in [&[][..], &["--json"], &["--full"]] {
            let (code, one, _) = mola(args, Some(&file));
            assert_eq!(code, Some(0));
            let with = [args, &["--workers", "3"]].concat();
            let (code, three, err) = mola(&with, Some(&file));
            assert_eq!((code, err.as_str()), (Some(0), ""));
            assert!(one == three, "{name} {args:?}");
        }
    }
}

#[test]
fn depth_can_be_chosen() {
    let file = file("query-depth.pcap", &query());
    let line = |args: &[&str]| mola(args, Some(&file)).1;
    let stopped = line(&["--stop-after", "vlan,ipv4"]);
    assert!(
        stopped
            .trim_end()
            .ends_with("ipv4(src=10.0.0.1 dst=10.0.0.2)"),
        "{stopped}"
    );
    let identified = line(&["--level", "udp=identify"]);
    assert!(identified.contains("  udp  +3 bytes"), "{identified}");
    let skipped = line(&["--level", "ipv4=skip"]);
    assert!(
        skipped.trim_end().ends_with("dst=ff:ff:ff:ff:ff:ff)"),
        "{skipped}"
    );
}

#[test]
fn unknown_protocols_and_levels_exit_with_2() {
    let file = file("query-wrong.pcap", &query());
    for args in [
        &["--stop-after", "nope"][..],
        &["--level", "nope=full"],
        &["--level", "udp=deep"],
        &["--level", "udp"],
    ] {
        let (code, out, err) = mola(args, Some(&file));
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}: {err}");
    }
    let (_, _, err) = mola(&["--stop-after", "nope"], Some(&file));
    assert!(err.contains("known: ethernet,"), "{err}");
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
    let modes = ["capture", "layers", "fields", "values"];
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
        &["bench", "--full"],
        &["--workers", "0"],
        &["--workers", "x"],
        &["--workers"],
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
