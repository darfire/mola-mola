//! IEEE 802.1Q VLAN tags, including stacked ones.

use mola_core::{
    DissectError, FieldId, FieldList, Filter, LayerContext, Next, PacketDissector, ProtocolId,
    decode,
};

use crate::ethernet;

/// A VLAN tag.
pub const VLAN: ProtocolId = ProtocolId::new("vlan");
/// Priority, from 0 to 7.
pub const PRIORITY: FieldId = FieldId::new(VLAN, "priority", decode::bits::<13, 3>);
/// Whether the frame may be dropped under congestion.
pub const DROP_ELIGIBLE: FieldId = FieldId::new(VLAN, "drop_eligible", decode::flag::<12>);
/// Number of the VLAN.
pub const ID: FieldId = FieldId::key(VLAN, "id", decode::bits::<0, 12>);
/// Type of the payload.
pub const TYPE: FieldId = FieldId::new(VLAN, "type", decode::unsigned);
/// Length of the payload, in IEEE 802.3 frames.
pub const LENGTH: FieldId = FieldId::new(VLAN, "length", decode::unsigned);

/// Matches traffic in a VLAN. With stacked tags, any of them will do.
pub fn id(id: u16) -> Filter {
    Filter::Field(ID, id.into())
}

/// The VLAN dissector.
#[derive(Debug, Clone, Copy)]
pub struct Vlan;

impl PacketDissector for Vlan {
    fn protocol(&self) -> ProtocolId {
        VLAN
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 4 {
            return Err(DissectError::Truncated);
        }
        context.key(ID, 0..2);
        ethernet::payload(data, 2, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list.detail(PRIORITY, 0..2);
        list.detail(DROP_ELIGIBLE, 0..2);
        list.header(ID, 0..2);
        ethernet::type_or_length(data, 2, TYPE, LENGTH, list);
    }
}
