//! Retained projections are not current owner claims, including offline fan-in.
use super::*;
use crate::values::PinSeedValue;
use phi_core::pin_identity::Seed;

pub(super) fn seeded_fixture(split: bool) -> Fixture {
    let f = if split {
        split_variant_fixture(true)
    } else {
        variant_fixture()
    };
    with_seeds(f)
}

pub(super) fn with_seeds(f: Fixture) -> Fixture {
    let db = f.connection();
    let rows=db.prepare("SELECT t.local_id,t.pin_lineage,t.profile_id,t.title,t.url,p.pin_lineage FROM tab_rows t LEFT JOIN tab_rows p ON p.local_id=t.split_partner WHERE t.row_kind=3 ORDER BY t.local_id").unwrap().query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,Option<Vec<u8>>>(5)?))).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
    for (id, lineage, owner, title, url, partner) in rows {
        let mut title = wire::SettingValue::string(&title, 80);
        title.unknown = vec![0x78, 51];
        let mut partner = wire::SettingValue::string(
            partner
                .map(|p| String::from_utf8(p).unwrap())
                .unwrap_or_default(),
            85,
        );
        partner.unknown = vec![0x78, 52];
        let seed = Seed::new(
            wire::PhiEntity {
                kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
                    pin_uuid: String::from_utf8(lineage).unwrap(),
                    owner: wire::PinOwner::Profile(format!("prior-{owner}")),
                    title: Some(title),
                    url: Some(wire::SettingValue::string(&url, 70)),
                    split_partner_uuid: Some(partner),
                    rank: Some(wire::SettingValue::string("V", 60)),
                    created_at_ms: 42,
                    source: 3,
                    split_pane_uuids: None,
                    split_layout: None,
                    unknown: vec![0x78, 53],
                })),
                unknown: vec![0x78, 54],
            }
            .encode(),
        )
        .unwrap();
        db.execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![PinSeedValue(seed), id],
        )
        .unwrap();
    }
    drop(db);
    f
}

#[test]
fn seeded_scope_variants_preserve_projection_fields_and_remap_only_new_identity_and_reference() {
    for split in [false, true] {
        let f = seeded_fixture(split);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = images(&store);
        let (choice, result) = choose(&mut store, Scope::App, 241);
        let apply = application(&choice, &result, 242);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(done, Outcome::Changed(_)),
            "split={split}: {done:?}"
        );
        let sources = if split {
            vec!["pin-a", "peer-a", "other-pin", "peer-b"]
        } else {
            vec!["pin-a", "other-pin"]
        };
        let after = images(&store);
        assert_eq!(after.len(), sources.len() * 2);
        for (i, source) in sources.iter().enumerate() {
            assert_eq!(after[*source].original, before[*source].original);
            let old: PinSeedValue = store
                .db
                .query_row(
                    "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
                    [source],
                    |r| r.get(0),
                )
                .unwrap();
            let id =
                phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, i as u64);
            let (seed, lineage): (PinSeedValue, Vec<u8>) = store
                .db
                .query_row(
                    "SELECT pin_projection_seed,pin_lineage FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let lineage = String::from_utf8(lineage).unwrap();
            assert_eq!(seed.0.key().lineage(), lineage);
            let mut expected = old.0.entity().clone();
            let Some(wire::EntityKind::PinTab(pin)) = &mut expected.kind else {
                panic!("pin")
            };
            pin.pin_uuid = lineage.clone();
            assert_eq!(seed.0.entity(), &expected);
            assert_eq!(seed.0.key().owner(), old.0.key().owner());
            if split && i >= 2 {
                let intent: ContentIntentValue = store
                    .db
                    .query_row(
                        "SELECT content_intent FROM tab_rows WHERE local_id=?",
                        [id.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                let field = intent.0.get(Field::SplitPartner).unwrap();
                let actual:Vec<u8>=store.db.query_row("SELECT p.pin_lineage FROM tab_rows t JOIN tab_rows p ON p.local_id=t.split_partner WHERE t.local_id=?",[id.as_str()],|r|r.get(0)).unwrap();
                assert_eq!(field.str().as_bytes(), actual);
                assert!(field.updated_at_ms > 85);
            }
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            done
        );
        assert_eq!(images(&store), after);
    }
}

#[test]
fn seeded_scope_history_cannot_downgrade_or_rewrite_source_and_output_carriers() {
    // Rewrites a fresh record as an older body: a record written before
    // kind-31 v22, so the legacy writer order (A27, 2026-11-03) produces it.
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    for corruption in 0..3 {
        let f = seeded_fixture(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 241);
        assert!(matches!(
            store
                .execute_at(store.token(), &application(&choice, &result, 242), date())
                .unwrap(),
            Outcome::Changed(_)
        ));
        let mut raw: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(raw.starts_with(b"phi-pin-scope-conversion-v5\0"));
        let mut version = 5;
        match corruption {
            0 => {
                raw[..b"phi-pin-scope-conversion-v4\0".len()]
                    .copy_from_slice(b"phi-pin-scope-conversion-v4\0");
                version = 4;
            }
            1 | 2 => {
                let offsets = raw
                    .windows(2)
                    .enumerate()
                    .filter_map(|(i, v)| (v == [0x78, 54]).then_some(i))
                    .collect::<Vec<_>>();
                let at = if corruption == 1 {
                    offsets[0]
                } else {
                    *offsets.last().unwrap()
                };
                raw[at + 1] = 55;
            }
            _ => unreachable!(),
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        store.db.execute("UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=31",params![version,raw,digest.as_slice()]).unwrap();
        let before = f.scan();
        assert!(validate_local_subset(&store.db).is_err(), "{corruption}");
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn seeded_scope_conversion_rolls_back_projections_references_and_history_together() {
    for failure in (0..=18).map(Failure::PinScope).chain([
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]) {
        let f = seeded_fixture(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, result) = choose(&mut store, Scope::App, 241);
        let apply = application(&choice, &result, 242);
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        let reserved = store.control.state().unwrap().high_water;
        assert!(reserved > high);
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if failure == Failure::Commit {
            assert_eq!(store.control.state().unwrap().high_water, reserved);
        } else {
            assert!(store.control.state().unwrap().high_water > reserved);
        }
        assert_eq!(images(&store).len(), 8);
    }
}

#[test]
fn seeded_scope_process_exit_reuses_only_committed_projection_and_reference_evidence() {
    for phase in ["uncommitted", "committed"] {
        let f = seeded_fixture(true);
        let (apply, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, result) = choose(&mut store, Scope::App, 161);
            (application(&choice, &result, 162), f.scan())
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::pins::scope::conversion::actual_scope_conversion_crash_child",
                "--nocapture",
            ])
            .env("PHI_SCOPE_CRASH_DIR", &f.dir)
            .env("PHI_SCOPE_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let current = f.scan();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        if phase == "committed" {
            assert_eq!(f.scan().digest(), current.digest());
        }
        assert_eq!(images(&store).len(), 8);
    }
}
