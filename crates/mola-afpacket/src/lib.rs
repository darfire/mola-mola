//! Live capture on Linux, for `mola-core`.
//!
//! [`AfPacket`] is a [`Capture`](mola_core::Capture) that reads packets from memory
//! shared with the kernel, through a packet socket (`AF_PACKET`, `TPACKET_V3`).
//! Workers read them right there, so nothing is copied after the kernel's own copy.
//!
//! Capturing takes root, or the `CAP_NET_RAW` capability:
//! `setcap cap_net_raw+ep program`.
//!
//! This is the only crate of Mola-mola with unsafe code. On other systems, it is
//! empty.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/favicon.png"
)]
#![cfg(target_os = "linux")]

mod ring;
mod socket;
mod sys;

pub use ring::Block;
pub use socket::{AfPacket, Settings};
