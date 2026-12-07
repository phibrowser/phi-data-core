use phi_core::ids::{OperationId, StoreId, generate_local_profile_guid};
#[test]
fn independent_profile_guid_vector() {
    // Python hashlib SHA-256(domain || store || operation || u64 BE ordinal),
    // first 16 bytes, UUID version 8 / RFC variant, uppercase. No Rust oracle.
    assert_eq!(
        generate_local_profile_guid(
            StoreId::from_bytes([1; 16]),
            OperationId::from_bytes([2; 16]),
            7
        ),
        "8FEB155A-6CF1-849C-A64C-7BFB63200780"
    );
}
