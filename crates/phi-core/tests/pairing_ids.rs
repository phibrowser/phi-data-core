use phi_core::ids::{
    OperationId, StoreId, generate_pairing_key_operation, generate_pairing_profile_effect,
};

#[test]
fn pairing_child_id_domains_match_independent_sha256_vectors() {
    // Python hashlib/uuid: SHA256(domain || store || parent || ordinal_be_u64),
    // first 16 bytes, UUID version 8 and RFC variant bits. Not Rust-produced.
    let store = StoreId::from_bytes([2; 16]);
    let operation = OperationId::from_bytes([71; 16]);
    for (ordinal, key, native) in [
        (
            0,
            "9bf69acb-09e2-84fa-a4b2-99a8b6db5faf",
            "c385ddf8-a07d-8bf4-a333-d91be65de7c8",
        ),
        (
            1,
            "5ad40ad2-97fd-8b0a-bd4c-46162b962429",
            "9e1df2bf-4219-8279-987f-e8281db956a1",
        ),
        (
            u64::MAX,
            "37abd402-5702-8373-b5d2-bc399a1b3dae",
            "92ecc05e-f8bf-8b0b-ab34-1f9554ca8278",
        ),
    ] {
        assert_eq!(
            generate_pairing_key_operation(store, operation, ordinal).to_lowercase(),
            key
        );
        assert_eq!(
            generate_pairing_profile_effect(store, operation, ordinal).to_lowercase(),
            native
        );
        assert_ne!(
            generate_pairing_key_operation(StoreId::from_bytes([3; 16]), operation, ordinal)
                .to_lowercase(),
            key
        );
        assert_ne!(
            generate_pairing_profile_effect(store, OperationId::from_bytes([72; 16]), ordinal)
                .to_lowercase(),
            native
        );
    }
}
