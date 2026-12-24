//! SSH: a recorded connection, and handmade ones.

use mola_core::*;

mod common;
use common::{Pair, pair};
use mola_protocols::{ipv4::Ipv4, registry, ssh, tcp::Tcp};

/// Whether the server sent it, and what.
type Part = (bool, Vec<u8>);
type Log = Vec<String>;

fn run(builder: Pair<Log>, port: u16, parts: &[Part], size: usize) -> (Log, Stats) {
    let mut mola = builder.build().unwrap();
    let mut next = [1u32; 2];
    for (reply, data) in parts {
        for piece in data.chunks(size) {
            let seq = &mut next[usize::from(*reply)];
            let mut packet = vec![0x45, 0];
            packet.extend((40 + piece.len() as u16).to_be_bytes());
            packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
            let (hosts, ports) = match reply {
                true => ([10, 0, 0, 2, 10, 0, 0, 1], [port, 40000]),
                false => ([10, 0, 0, 1, 10, 0, 0, 2], [40000, port]),
            };
            packet.extend(hosts);
            packet.extend(ports.map(u16::to_be_bytes).concat());
            packet.extend(seq.to_be_bytes());
            packet.extend([0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
            packet.extend(piece);
            *seq += piece.len() as u32;
            mola.process(&Packet {
                number: 0,
                timestamp: None,
                link_type: LinkType::IPV4,
                interface: 0,
                original_len: packet.len() as u32,
                checksums: Checksums::Unknown,
                data: &packet,
            });
        }
    }
    let stats = mola.stats();
    (mola.finish(), stats)
}

/// SSH over TCP, its node set up by `setup`.
fn over_tcp(setup: impl for<'g> FnOnce(Node<'g, Log, ssh::Ssh>)) -> Pair<Log> {
    pair(registry(), Default::default()).graph(|g| {
        setup(g.start(Ipv4).then(Tcp).then(ssh::Ssh::new()));
    })
}

/// Logs an event: its side, name and fields.
fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let Origin::Stream { direction, .. } = event.origin else {
        panic!("{:?}", event.origin);
    };
    let side = match direction {
        Direction::FromInitiator => '<',
        Direction::FromResponder => '>',
    };
    let mut line = format!("{side} {}", event.id.name());
    event.visit_fields(|field| line += &format!(" {}={}", field.id().name(), field.value()));
    log.push(line);
}

fn events() -> Pair<Log> {
    over_tcp(|n| {
        for event in [
            ssh::VERSION,
            ssh::ALGORITHMS,
            ssh::HOST_KEY,
            ssh::ENCRYPTED,
            ssh::DISCONNECT,
        ] {
            n.on(event, log);
        }
    })
}

/// On any port, in segments of any size, which must not matter.
fn run_all(parts: &[Part]) -> Log {
    let found = run(events(), 22, parts, 1400).0;
    for (port, size) in [(2222, 1400), (22, 1), (2222, 1), (80, 3), (22, 100)] {
        let (again, stats) = run(events(), port, parts, size);
        assert_eq!(again, found, "{port} {size}");
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
    found
}

fn packet(payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32 + 1 + 4;
    [&len.to_be_bytes()[..], &[4], payload, &[0; 4]].concat()
}

fn string(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u32).to_be_bytes()[..], data].concat()
}

fn algorithms(kex: &str) -> Vec<u8> {
    let mut payload = [&[20][..], &[7; 16]].concat();
    for list in [kex, "ssh-rsa", "a,b", "c", "d", "", "none", "zlib", "", ""] {
        payload.extend(string(list.as_bytes()));
    }
    payload.extend([0; 5]);
    packet(&payload)
}

/// By OpenSSH 9.2 as the client, and a server made with the `ssh2` library.
fn recording() -> Vec<Part> {
    let part = |line: &str| {
        let hex = &line[2..];
        let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        let data = (0..hex.len()).step_by(2).map(byte).collect();
        (line.starts_with('>'), data)
    };
    include_str!("data/ssh.txt").lines().map(part).collect()
}

#[test]
fn a_recorded_connection() {
    let found = run_all(&recording());
    let start = |text: &str| found.iter().filter(|line| line.starts_with(text)).count();
    assert_eq!(found.len(), 7, "{found:?}");
    assert_eq!(
        start("< version protocol_version=2.0 software=OpenSSH_9.2p1"),
        1
    );
    assert_eq!(
        start("> version protocol_version=2.0 software=test_0 comments=note 0"),
        1
    );
    assert_eq!(start("< algorithms key_exchanges=sntrup761x25519"), 1);
    assert_eq!(start("> algorithms key_exchanges=curve25519-sha256"), 1);
    // What ssh-keygen says about the key.
    let key = format!(
        "> host_key key_type=ssh-ed25519 fingerprint={}",
        include_str!("data/ssh_fingerprint.txt").trim()
    );
    assert!(found.contains(&key), "{key} {found:?}");
    assert_eq!((start("< encrypted"), start("> encrypted")), (1, 1));
}

#[test]
fn messages_in_the_clear() {
    let blob = [string(b"ssh-rsa"), string(b"\x03"), string(b"\x05")].concat();
    let reply = |code| [&[code][..], &string(&blob), &string(b"rest")].concat();
    let gone = [&[1, 0, 0, 0, 3][..], &string(b"no match"), &string(b"")].concat();
    let parts = [
        (false, b"SSH-2.0-tiny\n".to_vec()),
        (
            true,
            b"Welcome!\r\nNo guests.\nSSH-1.99-Server_1 a b\r\n".to_vec(),
        ),
        (false, algorithms("x,y")),
        (true, algorithms("y")),
        // Ignored, then a group, which is no key.
        (true, packet(&[&[2][..], &string(b"fill")].concat())),
        (
            true,
            packet(&[&[31][..], &string(&[0, 0xff, 1, 9]), &string(&[5])].concat()),
        ),
        (true, packet(&reply(33))),
        (true, packet(&reply(31))),
        (true, packet(&gone)),
        (true, packet(&[21])),
        (false, packet(&[21])),
        (false, vec![0xff; 5000]),
        (true, vec![0xee; 5000]),
    ];
    let print = "SHA256:";
    let found = run_all(&parts);
    let lists = "host_key_algorithms=ssh-rsa ciphers_to_server=a,b ciphers_to_client=c \
                 macs_to_server=d macs_to_client= compression_to_server=none \
                 compression_to_client=zlib";
    assert_eq!(
        found[..4],
        [
            "< version protocol_version=2.0 software=tiny".into(),
            "> version protocol_version=1.99 software=Server_1 comments=a b".into(),
            format!("< algorithms key_exchanges=x,y {lists}"),
            format!("> algorithms key_exchanges=y {lists}"),
        ]
    );
    let key = format!("> host_key key_type=ssh-rsa fingerprint={print}");
    assert!(found[4].starts_with(&key) && found[4] == found[5]);
    assert_eq!(found[4].len(), key.len() + 43);
    let rest = [
        "> disconnect reason=3 description=no match",
        "> encrypted",
        "< encrypted",
    ];
    assert_eq!(found[6..], rest);
    let reason = Field::new(ssh::REASON, 3u32);
    assert_eq!(reason.value_name(), Some("key exchange failed"));
}

#[test]
fn others() {
    let hello = |text: &str| (false, text.as_bytes().to_vec());
    // An old version is not read beyond that.
    let old = [hello("SSH-1.5-old\n"), (false, vec![0; 100])];
    let expected = ["< version protocol_version=1.5 software=old"];
    assert_eq!(run_all(&old), expected);
    // Somewhere in a connection: that is no error.
    let (found, stats) = run(events(), 22, &[(false, vec![9, 1, 200, 4, 10, 8])], 1400);
    assert_eq!((found, stats.errors), (vec![], vec![]));
    // Not SSH at all.
    for text in ["a\n".repeat(100), "a".repeat(3000)] {
        let (found, stats) = run(events(), 22, &[hello(&text)], 100);
        assert_eq!((found.len(), stats.errors.len()), (0, 1));
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
    for packet in [[0xff; 8], [0, 0, 0, 5, 9, 20, 0, 0]] {
        let parts = [hello("SSH-2.0-a\r\n"), (false, packet.to_vec())];
        assert_eq!(run(events(), 22, &parts, 1400).1.errors.len(), 1);
    }
}

#[test]
fn damage_does_no_harm() {
    let parts = recording();
    for part in 0..parts.len().min(8) {
        for at in (0..parts[part].1.len()).step_by(3) {
            for bit in [0, 7] {
                let mut parts = parts.clone();
                parts[part].1[at] ^= 1 << bit;
                // A wrong length can wait for more, but not for much.
                let stats = run(events(), 22, &parts, 1400).1;
                assert!(stats.connections.buffered_bytes < 36_000);
            }
        }
    }
}

#[test]
fn only_versions() {
    let builder = over_tcp(|n| {
        n.on(ssh::VERSION, |log: &mut Log, version| {
            log.push(version.value(ssh::SOFTWARE).unwrap().to_string());
        });
    });
    let (found, stats) = run(builder, 22, &recording(), 1400);
    assert_eq!(found.len(), 2);
    assert_eq!(stats.errors, []);
}
