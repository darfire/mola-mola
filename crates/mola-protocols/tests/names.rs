//! What the numbers in fields stand for.

use mola_core::*;
use mola_protocols::{arp, ethernet, icmp, icmpv6, ipv4, ipv6, tcp, tls, vlan};

fn name(field: FieldId, number: u16) -> Option<&'static str> {
    Field::new(field, number).value_name()
}

#[test]
fn numbers_have_names() {
    assert_eq!(name(ethernet::TYPE, 0x86dd), Some("IPv6"));
    assert_eq!(name(vlan::TYPE, 0x0800), Some("IPv4"));
    assert_eq!(name(arp::OPERATION, 2), Some("reply"));
    assert_eq!(name(ipv4::PROTOCOL, 6), Some("TCP"));
    assert_eq!(name(ipv6::NEXT_HEADER, 58), Some("ICMPv6"));
    assert_eq!(name(ipv4::DSCP, 46), Some("EF"));
    assert_eq!(name(icmp::TYPE, 8), Some("echo request"));
    assert_eq!(name(icmpv6::TYPE, 135), Some("neighbor solicitation"));
    assert_eq!(name(tls::VERSION, 0x0303), Some("TLS 1.2"));
    assert_eq!(name(tls::SUPPORTED_VERSION, 0x0304), Some("TLS 1.3"));
    assert_eq!(
        name(tls::CIPHER_SUITE, 0x1301),
        Some("TLS_AES_128_GCM_SHA256")
    );
    assert_eq!(name(tls::SUPPORTED_GROUP, 29), Some("x25519"));
    assert_eq!(name(tls::ALERT_DESCRIPTION, 40), Some("handshake_failure"));
}

#[test]
fn others_have_none() {
    assert_eq!(name(ipv4::PROTOCOL, 250), None);
    assert_eq!(name(tcp::SRC_PORT, 80), None);
    assert!(tcp::SRC_PORT.known_names().is_none());
    // Too short for a number, or no number at all.
    let bytes = Field::new(ipv4::PROTOCOL, &[6u8][..]);
    assert_eq!(bytes.value_name(), None);
    // Names do not tell fields apart.
    assert_eq!(
        FieldId::new(ipv4::IPV4, "protocol", decode::unsigned),
        ipv4::PROTOCOL
    );
}

#[test]
#[should_panic(expected = "ascending")]
fn tables_must_be_in_order() {
    Names::new(&[(1, "one"), (1, "again")]);
}
