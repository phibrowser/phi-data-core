use phi_core::ids::{OperationId, StoreId, generate_profile_uuid, generate_space_uuid};

#[test]
fn profile_identity_matches_independent_python_sha256_vectors() {
    // hashlib SHA-256(domain || store || operation || 0u64be), first 16 bytes,
    // UUID version 8 / RFC variant. These are not legacy random UUID fixtures.
    for (store, op, expected) in [
        (2, 1, "9ae39275-aef3-8be1-93f6-b8645f44eede"),
        (2, 2, "4b024195-4352-8bce-9d37-c97b313af747"),
        (3, 1, "b29909f2-9dd6-8285-90fb-7b205be14478"),
    ] {
        let store = StoreId::from_bytes([store; 16]);
        let op = OperationId::from_bytes([op; 16]);
        assert_eq!(generate_profile_uuid(store, op).as_str(), expected);
        assert_ne!(
            generate_profile_uuid(store, op).as_str(),
            generate_space_uuid(store, op, 0).as_str()
        );
    }
}
