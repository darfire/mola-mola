//! What tells connections apart beyond their endpoints: VLANs, VXLAN networks, outer
//! addresses, and what the nodes of a graph say.

use mola_core::*;

mod common;
use common::{Pair, pair};
use mola_protocols::ethernet::Ethernet;
use mola_protocols::ipv4::Ipv4;
use mola_protocols::udp::Udp;
use mola_protocols::{ethernet, ipv4, registry, udp, vlan, vxlan};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];
const C: [u8; 4] = [192, 168, 0, 3];
const D: [u8; 4] = [192, 168, 0, 4];

fn ipv4(protocol: u8, (src, dst): ([u8; 4], [u8; 4]), payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 7, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend(src);
    packet.extend(dst);
    packet.extend(payload);
    packet
}

fn udp((src, dst): (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend(src.to_be_bytes());
    datagram.extend(dst.to_be_bytes());
    datagram.extend((8 + data.len() as u16).to_be_bytes());
    datagram.extend([0, 0]);
    datagram.extend(data);
    datagram
}

/// A datagram from A:5000 to B:53, or back.
fn datagram(reply: bool) -> Vec<u8> {
    match reply {
        false => ipv4(17, (A, B), &udp((5000, 53), b"hi")),
        true => ipv4(17, (B, A), &udp((53, 5000), b"hi")),
    }
}

/// An Ethernet frame of IPv4, in this VLAN if any.
fn frame(reply: bool, vlan: Option<u8>, ip: &[u8]) -> Vec<u8> {
    let (src, dst) = if reply { (2, 1) } else { (1, 2) };
    let mut frame = vec![2, 0, 0, 0, 0, dst, 2, 0, 0, 0, 0, src];
    if let Some(vlan) = vlan {
        frame.extend([0x81, 0, 0, vlan]);
    }
    frame.extend([0x08, 0]);
    frame.extend(ip);
    frame
}

/// The datagram in a VXLAN tunnel between C and D, in this network. Each tunnel end
/// picks its own source port.
fn in_vxlan(reply: bool, vni: u8) -> Vec<u8> {
    let mut vxlan = vec![8, 0, 0, 0, 0, 0, vni, 0];
    vxlan.extend(frame(reply, None, &datagram(reply)));
    let (ends, port) = if reply {
        ((D, C), 60001)
    } else {
        ((C, D), 50000)
    };
    frame(reply, None, &ipv4(17, ends, &udp((port, 4789), &vxlan)))
}

fn packets(link_type: LinkType, datas: &[Vec<u8>]) -> Vec<Packet<'_>> {
    datas
        .iter()
        .enumerate()
        .map(|(i, data)| Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
            link_type,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

/// How many connections these packets make.
fn connections(
    graph: impl FnOnce(&GraphBuilder<usize>),
    link_type: LinkType,
    datas: &[Vec<u8>],
) -> usize {
    counted(graph, link_type, datas, |_| true)
}

/// How many connections these packets make whose stack `counts`.
fn counted(
    graph: impl FnOnce(&GraphBuilder<usize>),
    link_type: LinkType,
    datas: &[Vec<u8>],
    counts: fn(&Stack<'_>) -> bool,
) -> usize {
    let builder = engine().graph(|g| {
        g.on(CONNECTION_START, move |count, start| {
            if counts(&start.stack()) {
                *count += 1;
            }
        });
        graph(g);
    });
    let mut mola = builder.build().unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(link_type, datas)));
    mola.finish()
}

fn engine() -> Pair<usize> {
    pair(registry(), Default::default())
}

#[test]
fn vlans_tell_connections_apart() {
    let datas = [
        frame(false, Some(10), &datagram(false)),
        frame(false, Some(20), &datagram(false)),
        frame(false, None, &datagram(false)),
        // The reply, in the same VLAN.
        frame(true, Some(10), &datagram(true)),
    ];
    let graph = |g: &GraphBuilder<usize>| {
        g.start(Ethernet).maybe(vlan::Vlan).then(Ipv4).then(Udp);
    };
    assert_eq!(connections(graph, LinkType::ETHERNET, &datas), 3);
}

#[test]
fn vxlan_networks_tell_connections_apart() {
    let datas = [in_vxlan(false, 7), in_vxlan(false, 8), in_vxlan(true, 7)];
    // The reply, from another outer port and the other end, is the same. Each
    // direction of the outer UDP is a connection of its own, which does not count here.
    let inside = |stack: &Stack<'_>| stack.contains(vxlan::VXLAN);
    let graph = |g: &GraphBuilder<usize>| {
        let outer = g.start(Ethernet).then(Ipv4).then(Udp);
        outer.then(vxlan::Vxlan).then(Ethernet).then(Ipv4).then(Udp);
    };
    assert_eq!(counted(graph, LinkType::ETHERNET, &datas, inside), 2);
}

#[test]
fn a_node_can_leave_its_layer_out() {
    let datas = [
        frame(false, Some(10), &datagram(false)),
        frame(true, Some(20), &datagram(true)),
    ];
    // Each direction in its own VLAN, as on a capture of several links.
    let graph = |g: &GraphBuilder<usize>| {
        g.start(Ethernet).then(vlan::Vlan).then(Ipv4).then(Udp);
    };
    assert_eq!(connections(graph, LinkType::ETHERNET, &datas), 2);
    let graph = |g: &GraphBuilder<usize>| {
        g.start(ethernet::ETHERNET)
            .then_with(vlan::VLAN, |n| n.adds_connection(false))
            .then(ipv4::IPV4)
            .then(udp::UDP);
    };
    assert_eq!(connections(graph, LinkType::ETHERNET, &datas), 1);
}

#[test]
fn outer_addresses_count() {
    let tunnel = |(src, dst), reply| ipv4(4, (src, dst), &datagram(reply));
    let datas = [
        tunnel((C, B), false),
        tunnel((D, B), false),
        // A reply through the first tunnel.
        tunnel((B, C), true),
    ];
    // Each tunnel is told apart by its ends.
    let graph = |g: &GraphBuilder<usize>| {
        g.start(Ipv4).then(Ipv4).then(Udp);
    };
    assert_eq!(connections(graph, LinkType::IPV4, &datas), 2);
    // Unless the outer layer adds nothing, as for tunnels whose ends differ by path.
    let graph = |g: &GraphBuilder<usize>| {
        g.start(ipv4::IPV4)
            .adds_connection(false)
            .then(ipv4::IPV4)
            .then(udp::UDP);
    };
    assert_eq!(connections(graph, LinkType::IPV4, &datas), 1);
}

/// A tap that notes the connections it sees start.
fn starts(outer: Option<bool>) -> Tap<Vec<ConnectionId>> {
    Tap::new(Vec::new()).graph(move |g| {
        let ip = g.start(ipv4::IPV4);
        let ip = match outer {
            Some(adds) => ip.adds_connection(adds),
            None => ip,
        };
        ip.then(ipv4::IPV4).then(udp::UDP);
        g.on(CONNECTION_START, |ids, start| ids.push(start.connection.id));
    })
}

#[test]
fn taps_tell_connections_apart_their_own_way() {
    let tunnel = |(src, dst), reply| ipv4(4, (src, dst), &datagram(reply));
    let datas = [
        tunnel((C, B), false),
        tunnel((D, B), false),
        tunnel((B, C), true),
    ];
    let (builder, ends) = pair(registry(), ()).tap(starts(None));
    let (builder, inner) = builder.tap(starts(Some(false)));
    // As the protocol says anyway: the same connections, in a table of its own.
    let (builder, same) = builder.tap(starts(Some(true)));
    let mut mola = builder.build().unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(LinkType::IPV4, &datas)));
    let (ends, inner, same) = (
        mola.state_of(ends),
        mola.state_of(inner),
        mola.state_of(same),
    );
    assert_eq!((ends.len(), inner.len()), (2, 1));
    assert_eq!(same.len(), 2);
    assert!(same.iter().all(|id| !ends.contains(id)));
    // Connections have numbers of their own, whichever table has them.
    assert!(inner.iter().all(|id| !ends.contains(id)));
}
