//! Names in certificates. The two used here were made with OpenSSL.

use mola_protocols::x509::Certificate;

const LEAF: &[u8] = include_bytes!("data/leaf.der");
const ROOT: &[u8] = include_bytes!("data/root.der");

#[test]
fn issuer_and_subject() {
    let leaf = Certificate::parse(LEAF).unwrap();
    assert_eq!(leaf.subject.common_name().unwrap(), "example.org");
    assert_eq!(leaf.subject.organization().unwrap(), "Exemplu Ștefan");
    assert_eq!(leaf.issuer.organization().unwrap(), "Mola Test CA");
    let issuer = "C=RO, O=Mola Test CA, OU=Roots, CN=Mola Root";
    assert_eq!(leaf.issuer.to_string(), issuer);
    assert!(!leaf.is_self_issued());

    let root = Certificate::parse(ROOT).unwrap();
    assert!(root.is_self_issued());
    assert_eq!(root.subject, leaf.issuer);
}

/// A DER element with a short length.
fn element(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    [&[tag, contents.len() as u8], &contents[..]].concat()
}

/// A certificate whose names have one attribute, a string of this type.
fn named(tag: u8, value: &[u8]) -> Vec<u8> {
    let kind = element(6, &[&[0x55, 4, 10]]);
    let attribute = element(0x30, &[&kind, &element(tag, &[value])]);
    let name = element(0x30, &[&element(0x31, &[&attribute])]);
    let empty = element(0x30, &[]);
    // The first version, which is not mentioned.
    let signed = element(0x30, &[&element(2, &[&[1]]), &empty, &name, &empty, &name]);
    element(0x30, &[&signed])
}

#[test]
fn every_kind_of_string() {
    let organization = |tag, value: &[u8]| {
        let der = named(tag, value);
        let name = Certificate::parse(&der).unwrap().issuer;
        assert_eq!(name.common_name(), None);
        name.organization().unwrap().into_owned()
    };
    assert_eq!(organization(0x0c, "Bäcker".as_bytes()), "Bäcker");
    assert_eq!(organization(0x13, b"Baker"), "Baker");
    assert_eq!(organization(0x14, b"B\xe4cker"), "Bäcker");
    assert_eq!(organization(0x1e, &[0, b'B', 0x01, 0x03]), "Bă");
    assert_eq!(organization(0x0c, b"B\xffd"), "B\u{fffd}d");
}

#[test]
fn control_characters_are_not_shown_as_they_are() {
    let der = named(0x0c, b"a\x1b[2Jb\n");
    let name = Certificate::parse(&der).unwrap().issuer;
    assert_eq!(name.to_string(), "O=a\\u{1b}[2Jb\\n");
}

#[test]
fn damaged_certificates_do_no_harm() {
    for certificate in [LEAF, ROOT] {
        for len in 0..certificate.len() {
            assert_eq!(Certificate::parse(&certificate[..len]), None);
        }
        for at in 0..certificate.len() {
            for value in [0, 0x30, 0x7f, 0x80, 0x84, 0xff] {
                let mut broken = certificate.to_vec();
                broken[at] = value;
                if let Some(certificate) = Certificate::parse(&broken) {
                    let _ = format!("{certificate:?}");
                }
            }
        }
    }
}
