//! App rule hosts (`app:<bundle id>`, Mac 48d4c4a6) land, keep the exact server
//! envelope and survive reopen; malformed `app:` forms stay refused.
use super::*;

#[test]
fn app_rule_hosts_land_with_exact_server_bytes_and_malformed_forms_stay_refused() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let original = rule(
        "app-rule",
        "incognito-space",
        "APP:Com.Example.Mail",
        false,
        200,
    );
    let malformed = rule("app-colon", "incognito-space", "app:a:b", false, 200);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"app-rules",
            false,
            &[arrival(1, &original), arrival(1, &malformed)],
        ),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    let check = |store: &Store<'_, '_>| {
        assert_eq!(count(store), 1);
        let host: String = store
            .db
            .query_row("SELECT host FROM url_rules", [], |r| r.get(0))
            .unwrap();
        assert_eq!(host, "app:com.example.mail");
        let (server, merged): (Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(server, original);
        let Some(EntityKind::UrlRule(r)) = PhiEntity::decode(&merged).unwrap().kind else {
            panic!()
        };
        assert_eq!(
            wire::value(&r.host),
            &SettingValue::string("app:com.example.mail", 200)
        );
        assert_eq!(r.unknown, vec![0x78, 2]);
    };
    check(&store);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    check(&store);
}

#[test]
fn a_local_app_rule_is_created_and_kept_like_any_host() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let id = local_rule(&mut store, 241, "APP:com.tinyspeck.slackmacgap");
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    let host: String = store
        .db
        .query_row(
            "SELECT host FROM url_rules WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(host, "app:com.tinyspeck.slackmacgap");
}
