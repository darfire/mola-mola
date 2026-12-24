//! IEEE 802.1Q VLAN tags, including stacked ones.

use mola_core::{
    Carries, DissectError, FieldId, FieldList, LayerContext, Layout, Next, NextProtocol, OnLayer,
    PacketDissector, ProtocolId, Test, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{ethernet, names};

/// A VLAN tag.
pub const VLAN: ProtocolId = ProtocolId::new("vlan");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Vlan> = OnLayer::of(VLAN);

fields! {
    /// Every field of a VLAN tag.
    pub const FIELDS;

    /// Priority, from 0 to 7.
    pub const PRIORITY = FieldId::new(VLAN, "priority", decode::bits::<13, 3>).at(0..2).detail();
    /// Whether the frame may be dropped under congestion.
    pub const DROP_ELIGIBLE = FieldId::new(VLAN, "drop_eligible", decode::flag::<12>).at(0..2).detail();
    /// Number of the VLAN.
    pub const ID = FieldId::new(VLAN, "id", decode::bits::<0, 12>).at(0..2);
    /// Type of the payload.
    pub const TYPE = FieldId::new(VLAN, "type", decode::unsigned).names(&names::ETHER_TYPES);
    /// Length of the payload, in IEEE 802.3 frames.
    pub const LENGTH = FieldId::new(VLAN, "length", decode::unsigned);
}

/// For a VLAN node of a [`Graph`](mola_core::Graph): in this VLAN.
pub fn id(id: u16) -> Test {
    Test::Is(ID, id.into())
}

/// The VLAN dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Vlan;

impl Vlan {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Vlan {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Vlan {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ethernet::NEXT
    }

    fn protocol(&self) -> ProtocolId {
        VLAN
    }

    fn adds_connection(&self) -> bool {
        true
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(crate::ethernet::ETHERNET)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[ID]
    }

    fn identity(&self) -> &'static [FieldId] {
        &[ID]
    }

    fn layout(&self) -> Option<Layout> {
        // Its type is an Ethernet type.
        Some(Layout {
            len: 4,
            requires: &[],
            next: NextProtocol::Number(2..4, crate::ethernet::ETHERNET),
            fragments: &[],
        })
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 4 {
            return Err(DissectError::Truncated);
        }
        ethernet::payload(data, 2, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        ethernet::type_or_length(data, 2, TYPE, LENGTH, list);
    }
}
