//! M4 review fixes, G2 follower (2026-11-04), review R-g2-4: unknown-kind
//! input and the pending Pin scope choice. Synthetic temporary Stores and
//! encrypted synthetic pages only.
use super::*;

/// An entity with no recognized kind (a future client's kind), sealed under
/// the current domain key.
fn unknown_kind(version: u64) -> Vec<u8> {
    unknown_kind_tag("future-kind:1", version)
}
fn unknown_kind_tag(tag: &str, version: u64) -> Vec<u8> {
    let raw = phi_core::wire::PhiEntity {
        kind: None,
        unknown: vec![0xfa, 0x06, 3, 1, 2, 3],
    }
    .encode();
    entity(
        &phi_core::merge::client_tag_hash(tag),
        version,
        false,
        &phi_core::keys::seal_symmetric(&raw, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap(),
    )
}
fn unknown_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind IS NULL AND reason=2 AND disposition=0",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn markers(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=39",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// Unknown-kind input recorded before the choice is stable-scope input that
/// cannot be a conversion source: Apply proceeds on the first Wake, writes no
/// marker, and the input stays raw for ordinary landing afterwards. The same
/// input first recorded while the choice is pending could be a newer client's
/// Pin: it holds Apply as `UnreadableInput` across another page and a reopen
/// (its kind-39 marker binds it to the choice), and Cancel is its exit while
/// no decoder supports it. A later choice treats it as earlier input and
/// applies. A tampered marker refuses mount.
#[test]
fn rg2_unknown_kind_input_holds_apply_only_when_recorded_during_the_choice() {
    for before in [true, false] {
        let ctx = format!("recorded before the choice={before}");
        let future = unknown_kind(1);
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("wait-known", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        if before {
            land(
                &mut store,
                &private,
                &proof,
                b"future",
                std::slice::from_ref(&future),
            );
        }
        choose(&mut store, Scope::Profile, 242);
        if !before {
            let proof = fresh(&mut store, &private);
            land(
                &mut store,
                &private,
                &proof,
                b"future",
                std::slice::from_ref(&future),
            );
        }
        assert_eq!(unknown_rows(&store), 1, "{ctx}");
        if before {
            assert_eq!(markers(&store), 0, "{ctx}");
            applied(&mut store, 0);
            assert_eq!(unknown_rows(&store), 1, "{ctx}: stays raw after Apply");
            let proof = fresh(&mut store, &private);
            land(&mut store, &private, &proof, b"after", &[]);
            assert_eq!(
                unknown_rows(&store),
                1,
                "{ctx}: ordinary landing keeps it raw"
            );
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
            continue;
        }
        assert_eq!(markers(&store), 1, "{ctx}");
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}"
        );
        let proof = fresh(&mut store, &private);
        land(
            &mut store,
            &private,
            &proof,
            b"again",
            std::slice::from_ref(&future),
        );
        assert_eq!(
            markers(&store),
            1,
            "{ctx}: a replay writes no second marker"
        );
        assert_eq!(
            waiting(&mut store, 10_000),
            vec![Dependency::UnreadableInput],
            "{ctx}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}: after reopen"
        );
        let pending = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap();
        cancel_scope(&mut store, &pending);
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
        // A second choice: the input marked during the first choice now
        // predates it and no longer gates, while a fresh unknown-kind arrival
        // during the second choice does.
        choose(&mut store, Scope::Profile, 243);
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"empty", &[]);
        let second = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap();
        land(
            &mut store,
            &private,
            &proof,
            b"future-2",
            &[unknown_kind_tag("future-kind:2", 1)],
        );
        assert_eq!(markers(&store), 2, "{ctx}");
        assert_eq!(unknown_rows(&store), 2, "{ctx}");
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}: choice 2"
        );
        let request = Request {
            operation: OperationId::from_bytes([248; 16]),
            store: store.token.store,
            expected_revision: None,
            command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
                transition: second.operation,
                desired_revision: second.revision,
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        // A third choice with both rows earlier than it applies.
        choose(&mut store, Scope::Profile, 244);
        applied(&mut store, 0);
        assert_eq!(unknown_rows(&store), 2, "{ctx}: still raw");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
        // A current-context marker must name an existing ledger row.
        {
            let db = f.connection();
            let saved: Vec<Vec<rusqlite::types::Value>> = {
                let mut q = db
                    .prepare("SELECT * FROM unreadable_arrivals WHERE tag_hash=?")
                    .unwrap();
                let width = q.column_count();
                q.query_map([phi_core::merge::client_tag_hash("future-kind:2")], |r| {
                    (0..width).map(|i| r.get(i)).collect()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
            };
            assert_eq!(saved.len(), 1);
            db.execute_batch(&format!(
                "DELETE FROM unreadable_arrivals WHERE tag_hash='{}'; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                phi_core::merge::client_tag_hash("future-kind:2")
            ))
            .unwrap();
            let reopened = Store::open(&mut control, &f.path).map(|_| ());
            assert!(
                matches!(reopened, Err(Error::InvalidData)),
                "{ctx}: dangling marker {reopened:?}"
            );
            let marks = vec!["?"; saved[0].len()].join(",");
            db.execute(
                &format!("INSERT INTO unreadable_arrivals VALUES({marks})"),
                rusqlite::params_from_iter(saved[0].iter()),
            )
            .unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
            Store::open(&mut control, &f.path).unwrap();
        }
        // Tampering with the marker refuses mount.
        // Data ahead of the control checkpoint: mount validates the record.
        f.connection()
            .execute_batch(
                "UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=39; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            )
            .unwrap();
        let reopened = Store::open(&mut control, &f.path).map(|_| ());
        assert!(matches!(reopened, Err(Error::InvalidData)), "{reopened:?}");
    }
}

const DIR: &str = "PHI_RG2_UNKNOWN_DIR";
const PHASE: &str = "PHI_RG2_UNKNOWN_PHASE";

/// Child: begin a round, then land the unknown-kind page and exit before its
/// COMMIT (`uncommitted`, via the commit hook) or right after it (`committed`).
#[test]
fn rg2_unknown_kind_page_exit_child() {
    let Ok(dir) = std::env::var(DIR) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let phase = std::env::var(PHASE).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(88) }))
            .unwrap();
    }
    finish(
        &mut store,
        &h,
        &private,
        &page(b"future", false, &[unknown_kind(1)]),
    )
    .unwrap();
    std::process::exit(88);
}

/// Review R-g2-4 with a real process exit around the page that writes the
/// marker: before its COMMIT neither the ledger row nor the marker exists and
/// a replay during the choice records both; after it both exist. Either way
/// the reopened follower waits on exactly `UnreadableInput`.
#[test]
fn rg2_unknown_kind_marker_page_survives_process_exit() {
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            let h = drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &pin("wait-known", "", "V", 100))],
            );
            claim_tests::settle_empty(&mut store, &h, &private);
            choose(&mut store, Scope::Profile, 242);
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::pin_tests::publication_tests::retired_scope_tests::wait_tests::g2::rg2::rg2_unknown_kind_page_exit_child",
                "--nocapture",
            ])
            .env(DIR, &f.dir)
            .env(PHASE, phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(88),
            "{phase}\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let committed = phase == "committed";
        assert_eq!(unknown_rows(&store), i64::from(committed), "{phase}");
        assert_eq!(markers(&store), i64::from(committed), "{phase}");
        if !committed {
            let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
            let proof = fresh(&mut store, &private);
            land(&mut store, &private, &proof, b"future", &[unknown_kind(1)]);
            assert_eq!((unknown_rows(&store), markers(&store)), (1, 1), "{phase}");
        }
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{phase}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{phase}: reopen"
        );
    }
}

const DECISION_DIR: &str = "PHI_RG2B_DECISION_DIR";
const DECISION_PHASE: &str = "PHI_RG2B_DECISION_PHASE";
const DECISION_VERSION: &str = "PHI_RG2B_DECISION_VERSION";

/// A settled App store whose page under test carries a peer's Profile scope
/// decision (Settings v3) and an unknown-kind entity at `version`.
fn decision_store(store: &mut Store<'_, '_>) -> DevicePrivateKey {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-known", "", "V", 100))],
    );
    claim_tests::settle_empty(store, &h, &private);
    private
}
fn decision_page(future: &[u8]) -> Vec<Vec<u8>> {
    vec![
        arrival(3, &scope_setting("profile", 3_000_000_000)),
        future.to_vec(),
    ]
}

/// Child: land the decision page and exit before its COMMIT (`uncommitted`,
/// via the commit hook) or right after it (`committed`).
#[test]
fn rg2b_decision_page_exit_child() {
    let Ok(dir) = std::env::var(DECISION_DIR) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let phase = std::env::var(DECISION_PHASE).unwrap();
    let version: u64 = std::env::var(DECISION_VERSION).unwrap().parse().unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(89) }))
            .unwrap();
    }
    let entries = decision_page(&unknown_kind(version));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"decision", false, &entries),
    )
    .unwrap();
    std::process::exit(89);
}

/// Review R-g2-10: one page carries a peer's scope decision and an
/// unknown-kind entity (at v1, and at v2 ahead of any earlier version). The
/// page registers the pending choice and writes the kind-39 marker at its own
/// revision, which is the choice's revision, so the page lands (it was
/// refused with `InvalidData` on every retry). The unknown-kind input then
/// holds Apply as `UnreadableInput`, also after reopen; a byte-identical
/// replay writes no second marker. A real process exit before the page's
/// COMMIT leaves neither the choice nor the row nor the marker, and a replay
/// of the page then lands; after the COMMIT all three exist. Either way the
/// reopened follower waits on exactly `UnreadableInput`.
#[test]
fn rg2b_decision_and_unknown_kind_in_one_page_land_and_gate() {
    for version in [1, 2] {
        let ctx = format!("unknown kind at v{version}");
        let entries = decision_page(&unknown_kind(version));
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = decision_store(&mut store);
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"decision", &entries);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let pending = state.pending.expect("the decision registers the choice");
        assert_eq!(markers(&store), 1, "{ctx}");
        let revision: i64 = store
            .db
            .query_row(
                "SELECT expected_revision FROM lifecycle_journals WHERE kind=39",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            revision,
            pending.revision.get(),
            "{ctx}: marked in the choice's own page"
        );
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}"
        );
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"decision", &entries);
        assert_eq!(
            markers(&store),
            1,
            "{ctx}: a replay writes no second marker"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}: reopen"
        );
    }
    for (version, phase) in [
        (1, "uncommitted"),
        (1, "committed"),
        (2, "uncommitted"),
        (2, "committed"),
    ] {
        let ctx = format!("v{version} {phase}");
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            decision_store(&mut store);
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::pin_tests::publication_tests::retired_scope_tests::wait_tests::g2::rg2::rg2b_decision_page_exit_child",
                "--nocapture",
            ])
            .env(DECISION_DIR, &f.dir)
            .env(DECISION_PHASE, phase)
            .env(DECISION_VERSION, version.to_string())
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(89),
            "{ctx}\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let committed = phase == "committed";
        let pending = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .is_some();
        assert_eq!(
            pending, committed,
            "{ctx}: the choice commits with the page"
        );
        assert_eq!(unknown_rows(&store), i64::from(committed), "{ctx}");
        assert_eq!(markers(&store), i64::from(committed), "{ctx}");
        if !committed {
            let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
            let proof = fresh(&mut store, &private);
            land(
                &mut store,
                &private,
                &proof,
                b"decision",
                &decision_page(&unknown_kind(version)),
            );
            assert_eq!(
                (unknown_rows(&store), markers(&store)),
                (1, 1),
                "{ctx}: replay"
            );
        }
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            waiting(&mut store, 0),
            vec![Dependency::UnreadableInput],
            "{ctx}: reopen"
        );
    }
}
