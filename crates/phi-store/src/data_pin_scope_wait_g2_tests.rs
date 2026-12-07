//! M4 acceptance G2 wait-category witnesses (2026-11-03). Each witness reaches
//! its category through the production follower, reopens the Store mid-wait to
//! prove the category is reconstructed from durable state alone, and then lets
//! the named owner event end the wait. Synthetic temporary Stores only.
use super::*;
use phi_core::pins::Owner;

/// Reopen the Store and return it with the dependencies a fresh mount reports.
macro_rules! reopened {
    ($f:expr, $control:expr, $store:ident, $now:expr) => {{
        let scan = $f.scan();
        drop($store);
        let mut store = Store::open(&mut $control, &$f.path).unwrap();
        assert_eq!($f.scan(), scan, "reopen alone writes nothing");
        let deps = waiting(&mut store, $now);
        (store, deps)
    }};
}

/// `UnsentRequest` (owner: publication owner; resume: withdrawal of the
/// never-dispatched reservation). A prepared but never issued Pin request is
/// retained across the scope choice. The category survives a reopen and the
/// publication owner's withdrawal ends it; Apply then lands without Cancel.
#[test]
fn wait_unsent_request_survives_reopen_and_clears_on_withdrawal() {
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
        &[arrival(1, &pin("wait-unsent", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "wait-unsent", 205);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"prepare-unsent", false, &[]),
    )
    .unwrap();
    let Preparation::Ready(_prepared) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([210; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!("live Pin preparation")
    };
    let batch = BatchId::from_bytes([210; 16]);
    assert_eq!(
        journal::read(&store.db, batch).unwrap().unwrap().status,
        journal::Status::Prepared
    );
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::UnsentRequest]);
    let (mut store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
    // Publication owner event: the next preparation withdraws the obsolete
    // never-dispatched reservation.
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"withdraw-unsent", false, &[]),
    )
    .unwrap();
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([216; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::PinScope)
    ));
    assert_eq!(
        journal::read(&store.db, batch).unwrap().unwrap().status,
        journal::Status::WithdrawnUnsent
    );
    applied(&mut store, 1);
}

/// A Pin envelope sealed with a domain key the Store does not hold yet.
fn foreign_key_arrival(version: u64, payload: &[u8], key: u8) -> Vec<u8> {
    let tag = phi_core::sync::prepared::EntityKey::from_payload(payload)
        .unwrap()
        .tag()
        .unwrap();
    let ciphertext =
        phi_core::keys::seal_symmetric(payload, &SymmetricKey::from_bytes(&[key; 32]).unwrap())
            .unwrap();
    entity(&tag, version, false, &ciphertext)
}

/// A fresh device authorization whose domain-key read returns `key`: the key
/// owner's real read path, with a different key epoch.
fn fresh_with_key(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    key: u8,
) -> DeviceAuthorization {
    let bootstrap = live_operation(store, 1).unwrap_or_else(registration_tests::bootstrap);
    let registration =
        live_operation(store, 2).unwrap_or_else(|| OperationId::from_bytes([191; 16]));
    let draft = store
        .inspect_bootstrap(store.token(), bootstrap)
        .unwrap()
        .unwrap()
        .draft;
    let (proof, ark) = registration_tests::authorize_at(store, &draft, private, registration);
    let domain = current_domain(store);
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[key; 32]).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    let a = store.issue_key_read(store.token(), domain, &proof).unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), private)
        .unwrap();
    proof
}

fn unreadable_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE disposition=0 AND reason IN(1,2)",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

/// `UnreadableInput` (owner: key/decoder owner; resume: usable key material).
/// Pin input sealed under another key epoch arrives while the choice is
/// pending. The category survives a reopen; the key owner's read of the new
/// key epoch replays the held envelope, which then decrypts, and the wait ends
/// without Cancel.
#[test]
fn wait_unreadable_input_survives_reopen_and_clears_on_the_key_change_replay() {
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
        &[arrival(1, &pin("wait-readable", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"other-epoch",
        &[foreign_key_arrival(
            1,
            &pin("wait-sealed", "", "W", 100),
            35,
        )],
    );
    assert_eq!(unreadable_rows(&store), 1);
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::UnreadableInput]);
    let (mut store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
    // Key owner event: the domain-key read now yields the new epoch. The next
    // round replays held envelopes under the new key.
    let proof = fresh_with_key(&mut store, &private, 35);
    land(&mut store, &private, &proof, b"after-key", &[]);
    assert_eq!(unreadable_rows(&store), 0, "the held envelope decrypted");
    applied(&mut store, 1);
}

fn create_pin(store: &mut Store<'_, '_>, owner: Owner, title: &str, operation: u8) -> LocalTabId {
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner,
            scope_generation: generation,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: title.into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                    "https://{title}.test/"
                )),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    };
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    let Outcome::Created { ids, .. } = outcome else {
        panic!("created pin: {outcome:?}")
    };
    ids[0].clone()
}

fn create_space(store: &mut Store<'_, '_>, op: u8) -> LocalSpaceId {
    let outcome = store
        .execute_at(
            store.token(),
            &Request {
                operation: OperationId::from_bytes([op; 16]),
                store: store.token().store,
                expected_revision: None,
                command: Command::CreateSpace(phi_core::commands::CreateSpace {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    name: format!("Local {op}"),
                    color_hex: "#123".into(),
                    icon_name: "work".into(),
                    root_title: "Bookmarks".into(),
                    after: None,
                }),
            },
            date(),
        )
        .unwrap();
    let Outcome::SpaceCreated { id, .. } = outcome else {
        panic!("{outcome:?}")
    };
    id
}

fn space_mapped(store: &Store<'_, '_>, space: &LocalSpaceId) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?)",
            [space.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}

/// `OwnerMapping` (owner: mapping owner; resume: the mapping becomes usable).
/// Under Space scope a Pin lives in a local Space that has no account mapping
/// yet. Held Pin input makes the conversion input-bearing, so the planner needs
/// an exact binding for every output owner and refuses. The category survives a
/// reopen. The Space publication owner's initial preparation allocates the
/// mapping (no timer, no Cancel) and the next Wake applies. A Profile-owned
/// variant cannot hold input: a sync round pauses (`MappingPaused`) while any
/// available Profile is unmapped, and without held input the conversion keeps
/// its offline admission and applies.
#[test]
fn wait_owner_mapping_survives_reopen_and_clears_on_the_mapping_event() {
    for target in [Scope::Profile, Scope::App] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .commit_lifecycle(|db| {
                fixture_pin_scope(db, 2)?;
                Ok(())
            })
            .unwrap();
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let space = create_space(&mut store, 91);
        create_pin(
            &mut store,
            Owner::Space {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Space(space.clone()),
            },
            "unmapped-space-pin",
            201,
        );
        assert!(!space_mapped(&store, &space));
        choose(&mut store, target, 242);
        let proof = fresh(&mut store, &private);
        land(
            &mut store,
            &private,
            &proof,
            b"held",
            &[arrival(1, &pin("wait-mapping-held", "", "V", 100))],
        );
        let deps = waiting(&mut store, 0);
        assert_eq!(deps, vec![Dependency::OwnerMapping], "{target:?}");
        let (mut store, again) = reopened!(f, control, store, 0);
        assert_eq!(again, deps, "{target:?}: reconstructed from durable state");
        // Mapping owner event: the initial Space publication allocates the
        // account mapping while the choice is still pending.
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"publish-space", false, &[]),
        )
        .unwrap();
        assert!(matches!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([120; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Ready(_)
        ));
        assert!(space_mapped(&store, &space), "{target:?}");
        assert!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .is_some()
        );
        applied(&mut store, 1);
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .actual,
            target
        );
    }
}

// G2.12 restart reconstruction for categories whose positive witness lives in
// `data_pin_scope_wait_tests.rs`: the same setup, then a reopen mid-wait.

/// `RequestOutcome` survives a reopen while the dispatched request is still
/// unsettled. Resume after restart by exact retry and ACK is
/// `scope_follower_resumes_after_real_inflight_ack_or_exact_restart_retry`.
#[test]
fn wait_request_outcome_is_reconstructed_after_reopen() {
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
        &[arrival(1, &pin("wait-request", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "wait-request", 205);
    let h = empty_round(&mut store, &private, &proof);
    issue(&mut store, &h, &private, 210);
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::RequestOutcome]);
    let (_store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
}

/// `RequestSize` survives a reopen: the oversized (413) batch is durable.
#[test]
fn wait_request_size_is_reconstructed_after_reopen() {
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
        &[arrival(1, &pin("wait-size", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    edit(&mut store, "wait-size", 205);
    let h = empty_round(&mut store, &private, &proof);
    let (attempt, _) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        store
            .finish_sync_commit(
                attempt,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time(),
                    },
                    status: 413,
                    body: b"encoded request too large",
                },
            )
            .unwrap(),
        publish::Progress::Blocked(publish::Block::Oversized)
    );
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::RequestSize]);
    let (_store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
}

/// `Settings` survives a reopen; after the restart the supported newer
/// Setting still resumes the conversion.
#[test]
fn wait_settings_is_reconstructed_after_reopen_and_still_resumes() {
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
        &[arrival(1, &pin("wait-settings", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"future-setting",
        &[arrival(3, &scope_setting("future-scope", 3_000_000_000))],
    );
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::Settings]);
    let (mut store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"supported-setting",
        &[arrival(4, &scope_setting("profile", 4_000_000_000))],
    );
    applied(&mut store, 1);
}

/// `PartnerInput` survives a reopen; after the restart the arriving partner
/// still resumes the conversion.
#[test]
fn wait_partner_input_is_reconstructed_after_reopen_and_still_resumes() {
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
        &[arrival(1, &pin("wait-left", "wait-right", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::PartnerInput]);
    let (mut store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"partner",
        &[arrival(1, &pin("wait-right", "wait-left", "W", 100))],
    );
    applied(&mut store, 1);
}

/// A claimed source with an equal-version contradiction (two different v2
/// payloads) while the choice is pending.
fn contradiction(f: &Fixture, control: &mut ControlStore<'_>) -> DevicePrivateKey {
    let mut store = Store::open(control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("wait-contradiction", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"contradiction",
        &[
            arrival(2, &pin("wait-contradiction", "", "V", 200)),
            arrival(2, &pin("wait-contradiction", "", "W", 200)),
        ],
    );
    private
}

/// `ContradictoryInput` for a claimed conversion source survives a reopen.
#[test]
fn wait_contradictory_input_is_reconstructed_after_reopen() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    contradiction(&f, &mut control);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let deps = waiting(&mut store, 0);
    assert_eq!(deps, vec![Dependency::ContradictoryInput]);
    let (_store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
}

/// Every Pin ledger row of one source: (server version, reason, disposition,
/// resolver version).
fn source_rows(store: &Store<'_, '_>, source: &str) -> Vec<(i64, i64, i64, Option<i64>)> {
    let entity = phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: key(source),
    };
    let tag = entity.tag().unwrap();
    store
        .db
        .prepare("SELECT server_version,reason,disposition,resolved_by_version FROM unreadable_arrivals WHERE tag_hash=? ORDER BY server_version")
        .unwrap()
        .query_map([tag], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn cursor_version(store: &Store<'_, '_>, source: &str) -> Option<i64> {
    store
        .db
        .query_row(
            "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
            [key(source)],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

/// Fixed by M4 G2 fixes (2026-11-03), witness G2.4 (claimed source). The
/// documented resume event of `ContradictoryInput` is newer authenticated
/// evidence, and held input never waits on Cancel. A newer authenticated
/// version of the same claimed source arrives while the choice is pending: it
/// resolves the equal-version contradiction (disposition 4, resolver v3) and
/// stays held as the newest held update. The state survives a reopen between
/// the arrival and Apply; Apply then merges v3 into the source inside the
/// conversion, without Cancel.
#[test]
fn wait_contradictory_input_resumes_on_a_newer_authenticated_version() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let private = contradiction(&f, &mut control);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(waiting(&mut store, 0), vec![Dependency::ContradictoryInput]);
    assert_eq!(
        source_rows(&store, "wait-contradiction"),
        vec![(1, 3, 10, None), (2, 4, 0, None)]
    );
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"newer",
        &[arrival(3, &pin("wait-contradiction", "", "X", 300))],
    );
    let resolved = vec![(1, 3, 10, None), (2, 4, 4, Some(3)), (3, 3, 0, None)];
    assert_eq!(source_rows(&store, "wait-contradiction"), resolved);
    assert_eq!(cursor_version(&store, "wait-contradiction"), Some(1));
    // Reopen between the newer version's arrival and Apply.
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan, "reopen alone writes nothing");
    assert_eq!(source_rows(&store, "wait-contradiction"), resolved);
    applied(&mut store, 1);
    assert_eq!(
        source_rows(&store, "wait-contradiction"),
        vec![(1, 3, 10, None), (2, 4, 4, Some(3)), (3, 3, 10, None)],
        "Apply merged the newest held update"
    );
    assert_eq!(cursor_version(&store, "wait-contradiction"), Some(3));
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, Scope::Profile);
    assert!(state.pending.is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// G2.4, unclaimed source: an equal-version contradiction of a source this
/// Store never claimed, then a newer authenticated version, while the choice
/// is pending. The newer version resolves the contradiction and stays held;
/// after a reopen, Apply proceeds (unclaimed input does not change the
/// conversion's sources). The App-owned v2 is outside the new Profile scope,
/// so it stays raw for the stable-scope owner afterwards, exactly like other
/// unclaimed held input.
#[test]
fn wait_contradictory_input_of_an_unclaimed_source_resumes_on_a_newer_authenticated_version() {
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
        &[arrival(1, &pin("wait-claimed", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    choose(&mut store, Scope::Profile, 242);
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"unclaimed-contradiction",
        &[
            arrival(1, &pin("wait-unclaimed", "", "V", 100)),
            arrival(1, &pin("wait-unclaimed", "", "W", 100)),
        ],
    );
    assert_eq!(cursor_version(&store, "wait-unclaimed"), None);
    assert_eq!(waiting(&mut store, 0), vec![Dependency::ContradictoryInput]);
    land(
        &mut store,
        &private,
        &proof,
        b"unclaimed-newer",
        &[arrival(2, &pin("wait-unclaimed", "", "X", 200))],
    );
    let resolved = vec![(1, 4, 4, Some(2)), (2, 3, 0, None)];
    assert_eq!(source_rows(&store, "wait-unclaimed"), resolved);
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan, "reopen alone writes nothing");
    assert_eq!(source_rows(&store, "wait-unclaimed"), resolved);
    applied(&mut store, 1);
    assert_eq!(
        source_rows(&store, "wait-unclaimed"),
        resolved,
        "still held"
    );
    let proof = fresh(&mut store, &private);
    land(&mut store, &private, &proof, b"after-apply", &[]);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, Scope::Profile);
    assert!(state.pending.is_none());
    assert_eq!(source_rows(&store, "wait-unclaimed"), resolved);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// G2.4 negative: a newer version sealed under another key epoch is not
/// authenticated evidence for this Store. It is held unreadable and does not
/// resolve the contradiction; Apply stays blocked with `ContradictoryInput`
/// (plus `UnreadableInput`), including after a reopen. When the key owner
/// delivers that epoch, the replayed version decrypts, resolves the
/// contradiction and Apply proceeds without Cancel.
#[test]
fn wait_contradictory_input_is_not_resolved_by_a_newer_version_under_another_key_epoch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let private = contradiction(&f, &mut control);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    land(
        &mut store,
        &private,
        &proof,
        b"foreign-newer",
        &[foreign_key_arrival(
            3,
            &pin("wait-contradiction", "", "X", 300),
            35,
        )],
    );
    assert_eq!(
        source_rows(&store, "wait-contradiction"),
        vec![(1, 3, 10, None), (2, 4, 0, None), (3, 1, 0, None)]
    );
    let deps = waiting(&mut store, 0);
    assert_eq!(
        deps,
        vec![Dependency::UnreadableInput, Dependency::ContradictoryInput]
    );
    let (mut store, again) = reopened!(f, control, store, 0);
    assert_eq!(again, deps, "reconstructed from durable state");
    let proof = fresh_with_key(&mut store, &private, 35);
    land(&mut store, &private, &proof, b"key-epoch", &[]);
    assert_eq!(
        source_rows(&store, "wait-contradiction"),
        vec![(1, 3, 10, None), (2, 4, 4, Some(3)), (3, 3, 0, None)]
    );
    applied(&mut store, 1);
    assert_eq!(cursor_version(&store, "wait-contradiction"), Some(3));
}

#[path = "data_pin_scope_wait_rg2_tests.rs"]
mod rg2;
