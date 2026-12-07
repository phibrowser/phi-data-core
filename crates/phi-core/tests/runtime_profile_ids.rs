use phi_core::ids::{
    OperationId, StoreId, generate_runtime_profile_effect, generate_runtime_profile_key_operation,
};
#[test]
fn runtime_children_match_independent_domain_separated_sha256_vectors() {
    // Python hashlib SHA256(domain || store || parent || ordinal_be_u64=0),
    // first 16 bytes with UUID v8 and RFC variant. No Rust-generated oracle.
    let store = StoreId::from_bytes([1; 16]);
    let parent = OperationId::from_bytes([2; 16]);
    assert_eq!(
        generate_runtime_profile_key_operation(store, parent).to_lowercase(),
        "119635d0-bbb9-8ac8-bea8-6ee88938c8dc"
    );
    assert_eq!(
        generate_runtime_profile_effect(store, parent).to_lowercase(),
        "6ee6f3a5-9221-8a59-bc7d-bc7ba0fcbac5"
    );
}
