//! Names in X.509 certificates, such as those that TLS carries.
//!
//! Reads who a certificate is for and who issued it. Verifies nothing: anyone can
//! write any name.

use std::borrow::Cow;
use std::fmt;

/// DER tags.
const INTEGER: u8 = 0x02;
const OBJECT: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const VERSION: u8 = 0xa0;

/// Attribute types: 2.5.4, then this.
const COMMON_NAME: &[u8] = &[0x55, 4, 3];
const COUNTRY: &[u8] = &[0x55, 4, 6];
const ORGANIZATION: &[u8] = &[0x55, 4, 10];
const UNIT: &[u8] = &[0x55, 4, 11];

/// The names in a certificate, borrowed from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// Who issued it: the certificate authority.
    pub issuer: Name<'a>,
    /// Who it is for.
    pub subject: Name<'a>,
}

impl<'a> Certificate<'a> {
    /// Finds the names in a certificate in DER, such as
    /// [`CERTIFICATE_DER`](crate::tls::CERTIFICATE_DER). `None` if it is not one.
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let mut certificate = Der(Der(der).next(SEQUENCE)?);
        let mut signed = Der(certificate.next(SEQUENCE)?);
        // Left out by the first version.
        let _ = signed.next(VERSION);
        signed.next(INTEGER)?;
        let _algorithm = signed.next(SEQUENCE)?;
        let issuer = Name(signed.next(SEQUENCE)?);
        let _validity = signed.next(SEQUENCE)?;
        let subject = Name(signed.next(SEQUENCE)?);
        Some(Self { issuer, subject })
    }

    /// Whether issuer and subject are the same, as in self-signed certificates and
    /// those of root authorities.
    pub fn is_self_issued(&self) -> bool {
        self.issuer == self.subject
    }
}

/// The name of an issuer or a subject. Shown as `C=US, O=Example, CN=example.org`,
/// with only the usual attributes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name<'a>(&'a [u8]);

impl<'a> Name<'a> {
    /// The organization.
    pub fn organization(&self) -> Option<Cow<'a, str>> {
        self.attribute(ORGANIZATION)
    }

    /// The common name: often a host for a subject, and a certificate's name for an
    /// authority.
    pub fn common_name(&self) -> Option<Cow<'a, str>> {
        self.attribute(COMMON_NAME)
    }

    /// The first attribute of a type, given by its object identifier in DER.
    pub fn attribute(&self, kind: &[u8]) -> Option<Cow<'a, str>> {
        self.attributes()
            .find_map(|(of, value)| (of == kind).then_some(value))
    }

    /// Every attribute in order: its object identifier in DER, and its value.
    pub fn attributes(&self) -> impl Iterator<Item = (&'a [u8], Cow<'a, str>)> + use<'a> {
        let mut sets = Der(self.0);
        let mut set = Der(&[]);
        std::iter::from_fn(move || {
            loop {
                let Some(attribute) = set.next(SEQUENCE) else {
                    set = Der(sets.next(SET)?);
                    continue;
                };
                let mut attribute = Der(attribute);
                let kind = attribute.next(OBJECT);
                if let (Some(kind), Some((tag, value))) = (kind, attribute.any()) {
                    return Some((kind, text(tag, value)));
                }
            }
        })
    }
}

impl fmt::Display for Name<'_> {
    /// Control characters are escaped, since names can hold anything.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (kind, value) in self.attributes() {
            let label = match kind {
                COMMON_NAME => "CN",
                COUNTRY => "C",
                ORGANIZATION => "O",
                UNIT => "OU",
                _ => continue,
            };
            let separator = if first { "" } else { ", " };
            write!(f, "{separator}{label}=")?;
            first = false;
            for c in value.chars() {
                match c.is_control() {
                    true => write!(f, "{}", c.escape_default())?,
                    false => write!(f, "{c}")?,
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

/// Decodes a string by its type.
fn text(tag: u8, value: &[u8]) -> Cow<'_, str> {
    match tag {
        // Teletex, in practice Latin-1.
        0x14 => value.iter().map(|byte| char::from(*byte)).collect(),
        // Two bytes per character.
        0x1e => {
            let units = value.chunks(2).map(|c| match *c {
                [high, low] => u16::from_be_bytes([high, low]),
                _ => u16::from(b'?'),
            });
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        // UTF-8, and subsets of ASCII.
        _ => String::from_utf8_lossy(value),
    }
}

/// Reads DER elements one after another.
#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The contents of the next element, if it has this tag. Otherwise stays where
    /// it is.
    fn next(&mut self, tag: u8) -> Option<&'a [u8]> {
        let mut ahead = *self;
        let (found, value) = ahead.any()?;
        if found != tag {
            return None;
        }
        *self = ahead;
        Some(value)
    }

    /// The tag and contents of the next element.
    fn any(&mut self) -> Option<(u8, &'a [u8])> {
        let (&[tag, short], mut rest) = self.0.split_first_chunk()?;
        let mut len = usize::from(short);
        if short >= 0x80 {
            // That many bytes of length follow.
            let (bytes, after) = rest.split_at_checked(usize::from(short & 0x7f))?;
            if bytes.is_empty() || bytes.len() > 4 {
                return None;
            }
            let number = bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
            len = usize::try_from(number).ok()?;
            rest = after;
        }
        let (value, after) = rest.split_at_checked(len)?;
        self.0 = after;
        Some((tag, value))
    }
}
