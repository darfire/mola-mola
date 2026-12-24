//! VXLAN, which carries Ethernet frames over UDP.

use mola_core::{
    Carries, DissectError, FieldId, LayerContext, Layout, LinkType, Next, NextProtocol, OnLayer,
    PacketDissector, ProtocolId, Require, Selector, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{ethernet, udp};

/// VXLAN.
pub const VXLAN: ProtocolId = ProtocolId::new("vxlan");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Vxlan> = OnLayer::of(VXLAN);

fields! {
    /// Every field of VXLAN.
    pub const FIELDS;

    /// Set when the network identifier is valid, as it must be.
    pub const VALID = FieldId::new(VXLAN, "valid", decode::flag::<3>).at(0..1).detail();
    /// The virtual network the frame belongs to.
    pub const VNI = FieldId::new(VXLAN, "vni", decode::unsigned).at(4..7);
}

/// The UDP port that IANA assigned to VXLAN.
pub const PORT: u16 = 4789;

const HEADER: usize = 8;

/// The VXLAN dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Vxlan;

impl Vxlan {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Vxlan {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Vxlan {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        &[(
            mola_core::Selector::LinkType(mola_core::LinkType::ETHERNET),
            crate::ethernet::ETHERNET,
        )]
    }

    fn protocol(&self) -> ProtocolId {
        VXLAN
    }

    fn adds_connection(&self) -> bool {
        true
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::LinkType(LinkType::ETHERNET)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[VNI]
    }

    fn identity(&self) -> &'static [FieldId] {
        &[VNI]
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < HEADER {
            return Err(DissectError::Truncated);
        }
        context.select(Selector::LinkType(LinkType::ETHERNET));
        Ok(Next::Payload(HEADER..data.len()))
    }

    fn layout(&self) -> Option<Layout> {
        Some(Layout {
            len: HEADER,
            // The valid flag.
            requires: &[Require {
                at: 0..1,
                mask: 0x08,
                value: 0x08,
            }],
            next: NextProtocol::Always(ethernet::ETHERNET),
            fragments: &[],
        })
    }
}

/// Selects VXLAN for a UDP payload on its port.
pub const fn selector() -> Selector {
    udp::service(PORT)
}
