use phi_core::ids::{LocalSpaceId, StoreId, generate_runtime_space_uuid};

#[test]
fn runtime_space_ids_match_independent_epoch_and_exact_utf8_vectors() {
    // Python hashlib over the documented domain/store/epoch/length/UTF-8,
    // truncated to 16 bytes with UUIDv8/RFC variant. Never a Rust oracle.
    for (epoch, local, expected) in [
        (1, "local", "ab3ed5d4-9911-824e-8709-21e8e187823c"),
        (2, "local", "7a05b7c9-8e24-8305-8b3a-8e13dd2746ed"),
        (1, "é", "7f318482-4a60-87c0-b636-04d09ba1ce84"),
        (1, "e\u{301}", "9c0b8462-8d58-8747-a74d-7f0b5c1835f6"),
        (1, "a\0b", "1694af0e-d510-8bd9-9317-0fe78a2bca14"),
    ] {
        assert_eq!(
            generate_runtime_space_uuid(
                StoreId::from_bytes([2; 16]),
                epoch,
                &LocalSpaceId::new(local.into()).unwrap()
            )
            .as_str(),
            expected
        );
    }
}
