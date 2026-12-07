//! Test-only Phi service model for the Store's replica witnesses. The
//! protocol part is `data_sync_replica_service_model.rs`, which the runtime's
//! tests include as well; this file adds what needs a store, and the model's
//! own witnesses.
use super::*;
use phi_core::wire::commits;

#[path = "data_sync_replica_service_model.rs"]
mod model;
pub(in crate::data::tests) use model::Service;

impl Service {
    pub fn seed_profile(&mut self, store: &Store<'_, '_>) {
        let (profile, name) = metadata_tests::mapped(store);
        let payload = metadata_tests::profile(&profile, &name, 100);
        self.seed(commits::Kind::Profile, &payload);
    }
}

#[test]
fn replica_service_model_keeps_tag_identity_and_checks_cas_before_content_equality() {
    fn request(tag: &str, id: Option<&str>, version: i64, content: Option<u8>) -> Vec<u8> {
        let specifics = content.map(|v| commits::specifics(&[v]).unwrap());
        commits::Request::new(
            &[commits::Entry {
                kind: commits::Kind::UrlRule,
                tag,
                server_id: id,
                base_version: version,
                specifics: specifics.as_deref(),
                deleted: content.is_none(),
            }],
            "birthday",
            "synthetic-cache",
        )
        .unwrap()
        .body()
        .to_vec()
    }
    let mut service = Service::default();
    let create = request("tag-a", None, 0, Some(1));
    service.commit("a", &create);
    let first = service.rows["tag-a"].clone();
    service.commit("b", &create);
    assert_eq!(
        (
            service.deliveries.last().unwrap().replies[0].code,
            service.rows["tag-a"].version
        ),
        (1, first.version)
    );
    service.commit("b", &request("tag-a", None, 0, Some(2)));
    assert_eq!(service.deliveries.last().unwrap().replies[0].code, 2);
    assert_eq!(service.rows["tag-a"].specifics, first.specifics);
    // Updates ignore a conflicting client tag; they use the server association.
    let update = request(
        "ignored-update-tag",
        Some(&first.id),
        first.version as i64,
        Some(2),
    );
    service.commit("a", &update);
    let second = service.rows["tag-a"].clone();
    assert!(second.version > first.version);
    assert_eq!(second.id, first.id);
    assert_eq!(service.rows.len(), 1);
    service.commit("a", &update);
    assert_eq!(
        (
            service.deliveries.last().unwrap().replies[0].code,
            service.rows["tag-a"].version
        ),
        (2, second.version)
    );
    service.commit(
        "a",
        &request("tag-a", Some(&first.id), second.version as i64, Some(2)),
    );
    assert_eq!(
        (
            service.deliveries.last().unwrap().replies[0].code,
            service.rows["tag-a"].version
        ),
        (1, second.version)
    );
    service.commit(
        "a",
        &request("tag-a", Some(&first.id), second.version as i64, None),
    );
    let tomb = service.rows["tag-a"].clone();
    assert!(tomb.deleted);
    assert_eq!(tomb.specifics, bytes(2000, &[]));
    service.commit("b", &create);
    assert!(!service.rows["tag-a"].deleted);
    assert_eq!(service.rows["tag-a"].id, first.id);
    assert!(service.rows["tag-a"].version > tomb.version);
    // The pull is a view of latest rows, not an append-only mutation log.
    let response = service.pull(
        &phi_core::wire::updates::request(&[], "birthday").unwrap(),
        1,
    );
    let page = phi_core::wire::updates::decode_response(&response, &[]).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert!(!page.more);
    assert_eq!(
        page.entries[0].version,
        service.rows["tag-a"].version as i64
    );
    let empty = service.pull(
        &phi_core::wire::updates::request(&page.marker, "birthday").unwrap(),
        1,
    );
    let next = phi_core::wire::updates::decode_response(&empty, &page.marker).unwrap();
    assert!(next.entries.is_empty());
    assert_eq!(next.marker, page.marker);
}

/// The model's decision table mirrors sync-service `f82283c`
/// `TestResetOperationHTTPDecisionTable` and its malformed-request cases.
#[test]
fn replica_service_model_resets_only_for_the_last_active_device_without_a_receipt() {
    const OP: &str = "5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e";
    let path = format!("/keys/v1/reset-operations/{OP}");
    let body = |d: &str| format!(r#"{{"device_key_id":"{d}"}}"#).into_bytes();
    let code = |reply: &[u8]| -> String {
        serde_json::from_slice::<serde_json::Value>(reply).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut service = Service::default();
    service.enroll(&["first-device", "second-device"]);
    service.seed(commits::Kind::Space, &bookmark_tests::space());
    let (status, reply) = service.reset(&path, &body("first-device"));
    assert_eq!((status, code(&reply).as_str()), (409, "not_last_device"));
    let (status, reply) = service.reset(&path, &body("unknown-device"));
    assert_eq!((status, code(&reply).as_str()), (404, "device_not_found"));
    assert_eq!((service.rows.len(), service.birthday_generation), (1, 0));
    service.revoke("second-device");
    // The second call is a retry after a lost response.
    for _ in 0..2 {
        let (status, reply) = service.reset(&path, &body("first-device"));
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&reply).unwrap(),
            serde_json::json!({"operation_id": OP, "device_key_id": "first-device", "outcome": "reset"})
        );
    }
    assert!(service.rows.is_empty() && service.devices.is_empty() && !service.key_state);
    for (path, body) in [
        (
            "/keys/v1/reset-operations/not-a-uuid".to_owned(),
            body("first-device"),
        ),
        (
            format!("/keys/v1/reset-operations/{}", OP.to_uppercase()),
            body("first-device"),
        ),
        (path.clone(), b"{}".to_vec()),
        (path.clone(), body("bad id")),
        (path.clone(), br#""not an object""#.to_vec()),
    ] {
        assert_eq!(service.reset(&path, &body).0, 400, "{path}");
    }
}
