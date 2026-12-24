//! Captures on the loopback interface of a network of its own, which nobody else
//! sees and which goes away with the test. Never touches the machine's interfaces.
//!
//! Making one takes root, or a system where users may. Without it, these tests say
//! that they were skipped.

#![cfg(target_os = "linux")]

use std::ffi::{c_int, c_void};
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use mola_afpacket::{AfPacket, Block, Settings};
use mola_core::{
    CONNECTION_END, Capture, Captured, Checksums, ConnectionLimits, EndReason, LinkType, Mola,
    PacketBlock, Tap, Until,
};
use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, tcp, udp};

#[cfg(target_env = "musl")]
type Request = c_int;
#[cfg(not(target_env = "musl"))]
type Request = std::ffi::c_ulong;

unsafe extern "C" {
    fn unshare(flags: c_int) -> c_int;
    fn ioctl(fd: c_int, request: Request, ...) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn sendto(
        fd: c_int,
        data: *const c_void,
        len: usize,
        flags: c_int,
        address: *const c_void,
        address_len: u32,
    ) -> isize;
    fn close(fd: c_int) -> c_int;
}

/// Moves this thread, and those it starts, to a new network with only a loopback
/// interface.
fn own_network() -> bool {
    const NETWORK: c_int = 0x4000_0000;
    const USER: c_int = 0x1000_0000;
    // SAFETY: takes no pointers.
    let moved = unsafe { unshare(NETWORK) == 0 || unshare(USER | NETWORK) == 0 };
    if !moved {
        eprintln!("skipped: not allowed to make a network");
        return false;
    }
    loopback(true);
    true
}

fn loopback(up: bool) {
    const SET_FLAGS: Request = 0x8914;
    set_up(SET_FLAGS, up.into());
}

/// Changes a property of the loopback interface.
fn set_up(what: Request, value: i32) {
    // `struct ifreq`: a name, then the value. Flags are shorter, but come first in
    // memory on little-endian machines.
    let mut request = [0u8; 40];
    request[..2].copy_from_slice(b"lo");
    request[16..20].copy_from_slice(&value.to_le_bytes());
    let any = UdpSocket::bind("0.0.0.0:0").unwrap();
    // SAFETY: the request has the size and shape that this call expects.
    let result = unsafe { ioctl(any.as_raw_fd(), what, request.as_mut_ptr()) };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn block(capture: &mut AfPacket) -> Block {
    match capture.next(soon()) {
        Ok(Captured::Block(block)) => block,
        other => panic!("{other:?}"),
    }
}

/// What UDP datagrams over IPv4 on Ethernet carry.
fn payloads(block: &Block) -> Vec<Vec<u8>> {
    let payload = |i| block.packet(i).data[42..].to_vec();
    (0..block.len()).map(payload).collect()
}

#[test]
fn each_packet_comes_once_and_in_order() {
    if !own_network() {
        return;
    }
    let mut capture = AfPacket::open("lo").unwrap();
    let start = Instant::now();
    let quiet = capture.next(start + Duration::from_millis(30));
    assert!(matches!(quiet, Ok(Captured::Idle)), "{quiet:?}");
    assert!(start.elapsed() >= Duration::from_millis(30));

    let to = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sent: Vec<Vec<u8>> = (0..200u8)
        .map(|n| vec![n; 1 + usize::from(n) * 100])
        .collect();
    for data in &sent {
        from.send_to(data, to.local_addr().unwrap()).unwrap();
    }
    let mut seen = Vec::new();
    let mut number = 0;
    while seen.len() < sent.len() {
        let block = block(&mut capture);
        for i in 0..block.len() {
            let packet = block.packet(i);
            number += 1;
            assert_eq!(packet.number, number);
            assert_eq!(packet.link_type, LinkType::ETHERNET);
            assert_eq!(packet.original_len as usize, packet.data.len());
            let now = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos() as i64;
            let age = now - packet.timestamp.unwrap().as_nanos();
            assert!((-1_000_000_000..60_000_000_000).contains(&age), "{age}");
        }
        seen.extend(payloads(&block));
    }
    assert!(seen == sent);
    let stats = capture.stats();
    assert_eq!((stats.received, stats.dropped), (200, 0));
}

#[test]
fn vlan_tags_are_put_back() {
    if !own_network() {
        return;
    }
    let mut capture = AfPacket::open_all().unwrap();
    let mut frame = vec![0; 12];
    frame[5] = 1;
    frame[11] = 2;
    // Priority 5, VLAN 42, then a type that nobody listens to.
    frame.extend([0x81, 0x00, 0xa0, 42, 0x88, 0xb5]);
    frame.extend(b"tagged");
    // SAFETY: takes no pointers.
    let raw = unsafe { socket(17, 3, 0) };
    assert!(raw >= 0);
    // `struct sockaddr_ll`, for interface 1, the loopback.
    let mut address = [0u8; 20];
    address[..2].copy_from_slice(&17u16.to_ne_bytes());
    address[4..8].copy_from_slice(&1i32.to_ne_bytes());
    // SAFETY: both are valid for reads of their length.
    let sent = unsafe {
        let to = address.as_ptr().cast();
        sendto(raw, frame.as_ptr().cast(), frame.len(), 0, to, 20)
    };
    assert_eq!(sent, frame.len() as isize);
    let block = block(&mut capture);
    assert_eq!(block.len(), 1);
    let packet = block.packet(0);
    assert_eq!(packet.data, frame);
    assert_eq!(packet.original_len as usize, frame.len());
    assert_eq!(packet.interface, 1);
    // SAFETY: opened above, and not used again.
    unsafe { close(raw) };
}

#[test]
fn blocks_in_use_are_left_alone() {
    if !own_network() {
        return;
    }
    let settings = Settings {
        memory: 4 * (64 << 10),
        block_size: 64 << 10,
        latency: Duration::from_millis(1),
        ..Settings::default()
    };
    let mut capture = AfPacket::with_settings(Some("lo"), settings).unwrap();
    let to = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut next = 0u32;
    let mut send = |count: u32| {
        for _ in 0..count {
            let data = next.to_be_bytes().repeat(250);
            from.send_to(&data, to.local_addr().unwrap()).unwrap();
            next += 1;
        }
    };
    // Far more than fits.
    send(1000);
    let held: Vec<Block> = (0..4).map(|_| block(&mut capture)).collect();
    let before: Vec<_> = held.iter().map(payloads).collect();
    send(1000);
    // Every block is in use, so there is nothing, and it is no endless loop.
    let start = Instant::now();
    let none = capture.next(start + Duration::from_millis(50));
    assert!(matches!(none, Ok(Captured::Idle)), "{none:?}");
    assert!(before == held.iter().map(payloads).collect::<Vec<_>>());
    let stats = capture.stats();
    assert!(stats.dropped > 0, "{stats:?}");
    let seen: usize = held.iter().map(Block::len).sum();
    assert_eq!(stats.received, seen as u64);
    // Asking again does not forget.
    assert_eq!(capture.stats(), stats);

    // Given back in another order, they are filled again.
    let mut held = held;
    held.reverse();
    drop(held);
    send(3);
    let mut last = Vec::new();
    while last
        .last()
        .is_none_or(|data: &Vec<u8>| data[..4] != 2002u32.to_be_bytes())
    {
        last.extend(payloads(&block(&mut capture)));
    }
    // They outlive the capture.
    send(1);
    let kept = block(&mut capture);
    drop(capture);
    assert_eq!(payloads(&kept)[0][..4], 2003u32.to_be_bytes());
}

#[test]
fn workers_follow_connections_until_stopped() {
    if !own_network() {
        return;
    }
    for workers in [1, 3] {
        let stop = Arc::new(AtomicBool::new(false));
        let mut capture = Until::new(AfPacket::open("lo").unwrap(), Arc::clone(&stop));
        let traffic = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            for _ in 0..10 {
                let mut client = std::net::TcpStream::connect(address).unwrap();
                let (mut server, _) = listener.accept().unwrap();
                client.write_all(b"question").unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();
                server.read_to_end(&mut Vec::new()).unwrap();
                server.write_all(b"answer").unwrap();
                drop(server);
                client.read_to_end(&mut Vec::new()).unwrap();
            }
            // Time for the last packets to arrive.
            std::thread::sleep(Duration::from_millis(300));
            stop.store(true, Ordering::Relaxed);
            Instant::now()
        });
        let tap = Tap::per_worker(|_| (0, Vec::new()))
            .graph(|g| {
                g.start(Ethernet).then(Ipv4).then(tcp::Tcp);
            })
            .on(tcp::LAYER, |found: &mut (usize, Vec<EndReason>), _| {
                found.0 += 1;
            })
            .on(CONNECTION_END, |found, end| found.1.push(end.reason));
        let (builder, found) = Mola::new(mola_protocols::registry())
            .connection_limits(ConnectionLimits {
                linger: Duration::from_millis(1),
                ..ConnectionLimits::default()
            })
            .tap(tap);
        let parallel = builder.parallel(workers, distribution_keys()).unwrap();
        let run = parallel.run(&mut capture).unwrap();
        let found = parallel.take(found);
        let stopped = traffic.join().unwrap().elapsed();
        assert!(stopped < Duration::from_secs(1), "{stopped:?}");
        assert!(run.error.is_none());
        let packets: usize = found.iter().map(|found| found.0).sum();
        assert_eq!(packets as u64, capture.stats().received);
        let ends: Vec<_> = found.into_iter().flat_map(|found| found.1).collect();
        assert_eq!(ends, [EndReason::Closed; 10], "{workers} workers");
    }
}

#[test]
fn fragments_are_put_together() {
    if !own_network() {
        return;
    }
    const SET_MTU: Request = 0x8922;
    set_up(SET_MTU, 1500);
    let mut capture = AfPacket::open("lo").unwrap();
    let to = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    from.send_to(&[7; 65_507], to.local_addr().unwrap())
        .unwrap();
    let udp = |g: &mola_core::GraphBuilder<Vec<(u64, usize)>>| {
        g.start(Ethernet).then(Ipv4).then(udp::Udp);
    };
    let tap =
        Tap::new(Vec::new())
            .graph(udp)
            .on(udp::LAYER, |found: &mut Vec<(u64, usize)>, layer| {
                found.push((layer.packet, layer.len));
            });
    let (builder, found) = Mola::new(mola_protocols::registry()).tap(tap);
    let mut mola = builder.build().unwrap();
    while mola.state_of(found).is_empty() {
        let block = block(&mut capture);
        for i in 0..block.len() {
            assert!(block.packet(i).data.len() <= 1514);
            mola.process(&block.packet(i));
        }
    }
    // 1,480 bytes of it fit in each packet.
    assert_eq!(mola.finish().take(found), [(45, 65_515)]);
}

#[test]
fn the_kernel_says_which_checksums_are_unfinished() {
    if !own_network() {
        return;
    }
    let mut capture = AfPacket::open("lo").unwrap();
    let to = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Nothing goes over a wire, so the kernel does not fill this one in.
    from.send_to(b"hello", to.local_addr().unwrap()).unwrap();
    let sent = block(&mut capture);
    let packet = sent.packet(0);
    assert_eq!(packet.checksums, Checksums::Unfinished);

    // The same again as a frame made by hand, which nobody vouches for.
    // SAFETY: takes no pointers.
    let raw = unsafe { socket(17, 3, 0) };
    assert!(raw >= 0);
    let mut address = [0u8; 20];
    address[..2].copy_from_slice(&17u16.to_ne_bytes());
    address[4..8].copy_from_slice(&1i32.to_ne_bytes());
    // SAFETY: both are valid for reads of their length.
    let result = unsafe {
        let to = address.as_ptr().cast();
        sendto(
            raw,
            packet.data.as_ptr().cast(),
            packet.data.len(),
            0,
            to,
            20,
        )
    };
    assert_eq!(result, packet.data.len() as isize);
    let again = block(&mut capture);
    assert_eq!(again.packet(0).data, packet.data);
    assert_eq!(again.packet(0).checksums, Checksums::Final);
    // SAFETY: opened above, and not used again.
    unsafe { close(raw) };

    let tap = Tap::new(0)
        .graph(|g| {
            g.start(Ethernet).then(Ipv4).then(udp::Udp);
        })
        .on(udp::BAD_CHECKSUM, |found: &mut usize, _| *found += 1);
    let (builder, found) = Mola::new(mola_protocols::registry()).tap(tap);
    let mut mola = builder.build().unwrap();
    mola.process(&packet);
    assert_eq!(*mola.state_of(found), 0);
    mola.process(&again.packet(0));
    assert_eq!(mola.finish().take(found), 1);
}

#[test]
fn problems_are_explained() {
    let error = AfPacket::open("no such interface").unwrap_err().to_string();
    assert!(error.starts_with("interface no such"), "{error}");
    if !own_network() {
        return;
    }
    let mut capture = AfPacket::open("lo").unwrap();
    loopback(false);
    let error = capture.next(soon()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NetworkDown, "{error}");
    assert!(matches!(capture.next(soon()), Ok(Captured::End)));
}

/// Spreads conversations over workers by addresses and ports, both directions on one
/// worker: Ethernet, with a VLAN tag or not, then IPv4 or IPv6 and TCP or UDP at fixed
/// offsets, and any other shape walked.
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
        keys.push(link.clone().then(tcp::TCP).into());
        keys.push(link.clone().then(udp::UDP).into());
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
