use phi_core::{
    rank::StoredRank,
    wire::{Scalar, SettingValue},
};
#[test]
fn stamped_rank_storage_preserves_wire_evidence_and_rejects_invalid_local_edits() {
    let bytes = [1, 8, 7, 26, 1, b'V', 0xa0, 6, 1];
    let rank = StoredRank::decode(&bytes).unwrap();
    assert_eq!(rank.encode(), bytes);
    assert_eq!(rank.legal_value(), Some("V"));
    assert_eq!(rank.stamp(), 7);
    assert_eq!(rank.as_wire().unknown, vec![0xa0, 6, 1]);
    for raw in ["", "0", "a0", "é", "a\0"] {
        assert!(StoredRank::new(raw.into(), 9).is_err());
        let kept = StoredRank::from_wire(SettingValue::string(raw, 9));
        assert_eq!(kept.legal_value(), None);
        assert_eq!(StoredRank::decode(&kept.encode()).unwrap(), kept);
    }
    let future = StoredRank::from_wire(SettingValue {
        value: Some(Scalar::Bool(true)),
        updated_at_ms: i64::MIN,
        unknown: vec![],
    });
    assert_eq!(future.legal_value(), None);
    assert_eq!(StoredRank::decode(&future.encode()).unwrap(), future);
    for bad in [&[][..], &[2][..], &[1, 0xff][..]] {
        assert!(StoredRank::decode(bad).is_err());
    }
}
