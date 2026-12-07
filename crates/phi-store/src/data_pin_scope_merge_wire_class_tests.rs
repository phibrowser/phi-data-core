//! The wire class of kind-31 v23 with the Pin split fields of wider splits
//! slice 6 (Mac `461fd42d`): the merge key decides the member list and the
//! layout by their local values, so their stamps and values leave the class;
//! an unknown field inside them stays, as for every other field.
use super::*;
use phi_core::wire::{EntityKind, PhiEntity, PinTabEntity};

fn seed(list_stamp: i64, layout_stamp: i64, unknown: &[u8]) -> Seed {
    let pin = PinTabEntity {
        pin_uuid: "00000000-0000-0000-0000-000000000001".into(),
        title: Some(SettingValue::string("t", 10)),
        url: Some(SettingValue::string("https://t.test/", 10)),
        split_partner_uuid: Some(SettingValue::string("", 10)),
        split_pane_uuids: Some(SettingValue {
            unknown: unknown.to_vec(),
            ..SettingValue::string(
                "[\"00000000-0000-0000-0000-000000000001\",\"00000000-0000-0000-0000-000000000002\",\"00000000-0000-0000-0000-000000000003\"]",
                list_stamp,
            )
        }),
        split_layout: Some(SettingValue::string("horizontal", layout_stamp)),
        ..Default::default()
    };
    Seed::new(
        PhiEntity {
            kind: Some(EntityKind::PinTab(pin)),
            unknown: Vec::new(),
        }
        .encode(),
    )
    .unwrap()
}

/// Copies equal in members and layout and different only in those fields'
/// stamps have one wire class (they merge, as on the legacy client); an
/// unknown field inside the list keeps them apart. Before part 2 the stamps
/// were part of the class.
#[test]
fn the_split_fields_stamps_are_not_part_of_the_wire_class() {
    let a = wire_class(Some(&seed(20, 30, &[]))).unwrap();
    assert_eq!(a, wire_class(Some(&seed(21, 31, &[]))).unwrap());
    assert_ne!(
        a,
        wire_class(Some(&seed(20, 30, &[0xa0, 0x06, 0x05]))).unwrap()
    );
}
