use super::*;
use crate::{
    control::Authority,
    data::Store,
    migration::{
        self, AuthorityKind,
        tests::{Account, FIRST, identity},
    },
    migration_import::tests::{Codec, Export, TARGET, wide_records},
};
use phi_core::legacy_export::{Body, Record};
use phi_core::legacy_verify::Mismatch;
use rusqlite::{Connection, params};

fn scan() -> snapshot::Control {
    snapshot::Control::default()
}

/// The wide reference records without what needs the sync state (M6-4): no
/// bookmark or rule sync identity, merge partner or deleted rule.
pub(crate) fn mountable() -> Vec<Record> {
    let mut records = wide_records();
    for record in records.iter_mut() {
        match &mut record.body {
            Body::MacTab(t) => t.sync_id = None,
            Body::MacUrlRule(rule) => {
                rule.sync_id = None;
                rule.merge_partner_sync_id = None;
                rule.deleted_date = None;
            }
            _ => {}
        }
    }
    records
}

impl Account {
    /// A sealed export of `records`, staged and built.
    pub(crate) fn built(&self, codec: &Codec, records: Vec<Record>) -> Export {
        let export = self.sealed_export(codec, records);
        self.build(export.digest, TARGET, codec).unwrap();
        export
    }
    pub(crate) fn verify(&self, export: &Export, codec: &Codec) -> Result<Status, Error> {
        verify(
            &mut self.lock(),
            &identity(),
            &self.data(),
            FIRST,
            export.digest,
            codec,
            &scan(),
        )
    }
    pub(crate) fn activate(&self, digest: [u8; 32]) -> Result<Status, Error> {
        activate(
            &mut self.lock(),
            &identity(),
            &self.data(),
            FIRST,
            digest,
            &scan(),
        )
    }
    fn halted_activation(&self, digest: [u8; 32], step: Step) {
        let result = run_activate(
            &mut self.lock(),
            &identity(),
            &self.data(),
            FIRST,
            digest,
            &scan(),
            Some(step),
        );
        assert_eq!(result, Err(Error::Halted), "{step:?}");
    }
    pub(crate) fn verified(&self, codec: &Codec, records: Vec<Record>) -> [u8; 32] {
        let export = self.built(codec, records);
        let status = self.verify(&export, codec).unwrap();
        let attempt = status.attempt.unwrap();
        assert_eq!(attempt.stage, Stage::Verified);
        attempt.verification_digest.unwrap()
    }
    fn authority(&self) -> Authority {
        let mut lock = self.lock();
        let control = ControlStore::open(&mut lock, &identity()).unwrap();
        control.state().unwrap().authority
    }
    fn staged_names(&self) -> Vec<String> {
        let directory = self
            .control_directory()
            .join("migrations")
            .join("03".repeat(16))
            .join("export");
        let mut names: Vec<String> = fs::read_dir(directory)
            .map(|entries| {
                entries
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }
    /// The mount's own open of the account's data file.
    pub(crate) fn mounts(&self) -> bool {
        let mut lock = self.lock();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        Store::open_with_verification(&mut control, &self.data(), &scan(), |_| {}).is_ok()
    }
}

#[test]
fn a_verified_import_activates_retains_and_mounts_as_an_ordinary_store() {
    let account = Account::new();
    let codec = Codec::default();
    let legacy_before = account.legacy_digests();
    let digest = account.verified(&codec, mountable());
    // Repeated, the verification answers the status.
    let export_digest = migration::status(&mut account.lock(), &identity(), &account.data())
        .unwrap()
        .attempt
        .unwrap()
        .export_digest
        .unwrap();
    let again = verify(
        &mut account.lock(),
        &identity(),
        &account.data(),
        FIRST,
        export_digest,
        &codec,
        &scan(),
    )
    .unwrap();
    assert_eq!(again.attempt.unwrap().verification_digest, Some(digest));
    assert_eq!(account.authority(), Authority::Legacy);

    let status = account.activate(digest).unwrap();
    let attempt = status.attempt.clone().unwrap();
    assert_eq!(attempt.stage, Stage::Retained);
    assert_eq!(status.authority, Some(AuthorityKind::Core));
    assert!(
        matches!(account.authority(), Authority::Core { store_uuid, .. } if store_uuid == TARGET)
    );
    assert!(account.data().exists() && !account.building().exists());
    // The staged export keeps its manifest only; the legacy files are as they were.
    assert_eq!(account.staged_names(), vec!["manifest.bin".to_owned()]);
    assert_eq!(account.legacy_digests(), legacy_before);
    // An abort after activation is refused; a repeated activation answers.
    assert_eq!(
        migration::abort(&mut account.lock(), &identity(), &account.data(), FIRST),
        Err(Error::Refused(Refusal::AlreadyCore))
    );
    assert_eq!(account.activate(digest).unwrap(), status);
    // A mount opens it as an ordinary core store; it is not a fresh store,
    // so the host's first-rows command does not apply to it.
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    let imported: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles) AND EXISTS(SELECT 1 FROM store_meta WHERE migration_uuid IS NOT NULL)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(imported);
    let state: i64 = db
        .query_row("SELECT state FROM store_meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, 1, "the first mount marks the prepared header active");
}

#[test]
fn the_verifier_names_each_planted_fault() {
    let codec = Codec::default();
    // Each fault is planted in a complete build; the verifier names it and
    // writes nothing.
    let faults: [(&str, &[(&str, &str)]); 12] = [
        (
            "UPDATE tab_rows SET override_title=NULL WHERE local_id=(SELECT min(local_id) FROM tab_rows WHERE override_title IS NOT NULL)",
            &[("TabDataModel", "overrideTitle")],
        ),
        (
            "UPDATE tab_rows SET title=url, url=title WHERE local_id=(SELECT min(local_id) FROM tab_rows WHERE title<>url)",
            &[("TabDataModel", "title"), ("TabDataModel", "url")],
        ),
        (
            "UPDATE tab_rows SET override_title='' WHERE local_id=(SELECT min(local_id) FROM tab_rows WHERE override_title IS NULL)",
            &[("TabDataModel", "overrideTitle")],
        ),
        (
            "UPDATE tab_rows SET created_at=x'01023ff0000000000000' WHERE local_id=(SELECT min(local_id) FROM tab_rows)",
            &[("TabDataModel", "createdDate")],
        ),
        (
            "INSERT INTO url_rules SELECT 'planted-rule',host,path_prefix,target_kind,space_id,ask,sort_order,created_at,NULL,content_edited_at,target_edited_at,content_stamp,target_stamp,deleted_at,delete_decided_at,pending_local_edit,NULL,rank,revision FROM url_rules LIMIT 1",
            &[("SpaceURLRule", "row")],
        ),
        (
            "DELETE FROM url_rules WHERE local_id=(SELECT min(local_id) FROM url_rules)",
            &[("SpaceURLRule", "id")],
        ),
        (
            "UPDATE tab_rows SET content_stamp=5 WHERE local_id=(SELECT min(local_id) FROM tab_rows)",
            &[("tab_rows", "content_stamp")],
        ),
        (
            "INSERT INTO allocator_state VALUES('planted',1)",
            &[("allocator_state", "row")],
        ),
        // The first values of unattributed settings (the owner's decision of
        // 2026-12-03 on question 2): derived seeds of the device's values.
        (
            "UPDATE setting_values SET stamp=5 WHERE key='layoutMode'",
            &[("setting_values", "layoutMode")],
        ),
        (
            "UPDATE setting_values SET adoption_state=2 WHERE key='layoutMode'",
            &[("setting_values", "layoutMode")],
        ),
        (
            "UPDATE setting_values SET text_value='comfortable' WHERE key='layoutMode'",
            &[("setting_values", "layoutMode")],
        ),
        (
            "DELETE FROM setting_values WHERE key='PhiCurrentThemeId'",
            &[
                ("setting_values", "PhiCurrentThemeId"),
                ("setting_values", "row"),
            ],
        ),
    ];
    for (sql, expected) in faults {
        let account = Account::new();
        let export = account.built(&codec, mountable());
        let db = Connection::open(account.building()).unwrap();
        assert_eq!(db.execute(sql, []).unwrap(), 1, "{sql}");
        drop(db);
        let before = migration::status(&mut account.lock(), &identity(), &account.data()).unwrap();
        let Err(Error::Unverified(mismatches)) = account.verify(&export, &codec) else {
            panic!("{sql}");
        };
        let named: Vec<(&str, &str)> = mismatches
            .iter()
            .map(
                |Mismatch {
                     entity, property, ..
                 }| (entity.as_str(), property.as_str()),
            )
            .collect();
        for pair in expected {
            assert!(named.contains(pair), "{sql}: {named:?}");
        }
        assert_eq!(
            migration::status(&mut account.lock(), &identity(), &account.data()).unwrap(),
            before
        );
    }
}

/// Damage of the target that the verifier does not compare and the mount
/// refuses. No export makes such a target (import as shown).
fn unmountable(account: &Account) {
    let db = Connection::open(account.building()).unwrap();
    db.execute("UPDATE store_meta SET view_revision=0", [])
        .unwrap();
}

#[test]
fn a_target_that_would_not_mount_stays_before_activation() {
    let account = Account::new();
    let codec = Codec::default();
    let legacy_before = account.legacy_digests();
    let export = account.built(&codec, mountable());
    unmountable(&account);
    assert_eq!(
        account.verify(&export, &codec),
        Err(Error::NotMountable(MountRefusal::InvalidData))
    );
    let status = migration::status(&mut account.lock(), &identity(), &account.data()).unwrap();
    assert_eq!(status.attempt.unwrap().stage, Stage::Building);
    assert_eq!(account.authority(), Authority::Legacy);
    assert_eq!(account.legacy_digests(), legacy_before);
}

#[test]
fn verification_and_activation_refuse_out_of_order() {
    let account = Account::new();
    let codec = Codec::default();
    let export = account.built(&codec, mountable());
    // Activation before verification.
    assert_eq!(
        account.activate([7; 32]),
        Err(Error::Refused(Refusal::WrongStage))
    );
    // A build that is not complete is not verified.
    fs::remove_file(account.building()).unwrap();
    assert_eq!(
        account.verify(&export, &codec),
        Err(Error::Refused(Refusal::BuildIncomplete))
    );
    account.build(export.digest, TARGET, &codec).unwrap();
    let digest = account
        .verify(&export, &codec)
        .unwrap()
        .attempt
        .unwrap()
        .verification_digest
        .unwrap();
    // Another digest is refused; nothing moved.
    assert_eq!(
        account.activate([7; 32]),
        Err(Error::Refused(Refusal::VerificationMismatch))
    );
    assert!(account.building().exists() && !account.data().exists());
    // A target changed after its verification is not activated.
    let db = Connection::open(account.building()).unwrap();
    db.execute(
        "UPDATE tab_rows SET title=title||'x' WHERE local_id=(SELECT min(local_id) FROM tab_rows)",
        params![],
    )
    .unwrap();
    drop(db);
    assert_eq!(account.activate(digest), Err(Error::RecoveryRequired));
    assert_eq!(account.authority(), Authority::Legacy);
}

#[test]
fn every_interruption_of_an_activation_ends_legacy_or_activated() {
    for step in [
        Step::ActivationRenamed,
        Step::ActivationScanned,
        Step::Activated,
        Step::ExportRetained,
    ] {
        for abort in [false, true] {
            let account = Account::new();
            let codec = Codec::default();
            let digest = account.verified(&codec, mountable());
            account.halted_activation(digest, step);
            let activated = matches!(step, Step::Activated | Step::ExportRetained);
            assert_eq!(
                matches!(account.authority(), Authority::Core { .. }),
                activated,
                "{step:?}"
            );
            if !activated {
                // Legacy stays authoritative: the data file is not mounted.
                let status =
                    migration::status(&mut account.lock(), &identity(), &account.data()).unwrap();
                assert_eq!(status.authority, Some(AuthorityKind::Legacy));
            }
            if abort {
                let aborted =
                    migration::abort(&mut account.lock(), &identity(), &account.data(), FIRST);
                if activated {
                    assert_eq!(
                        aborted,
                        Err(Error::Refused(Refusal::AlreadyCore)),
                        "{step:?}"
                    );
                } else {
                    aborted.unwrap();
                    assert!(
                        !account.data().exists() && !account.building().exists(),
                        "{step:?}"
                    );
                    assert_eq!(account.authority(), Authority::Legacy);
                    continue;
                }
            }
            let status = account.activate(digest).unwrap();
            assert_eq!(status.attempt.unwrap().stage, Stage::Retained, "{step:?}");
            assert!(account.mounts(), "{step:?}");
        }
    }
}

#[test]
fn the_journal_seals_verification_and_retention_to_their_stages() {
    let account = Account::new();
    let codec = Codec::default();
    account.built(&codec, mountable());
    {
        let mut lock = account.lock();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        // Another target, then a second verification.
        assert_eq!(
            control.verify_build(FIRST, [9; 16], &[1; 32]),
            Err(crate::control::Error::JournalConflict)
        );
        control.verify_build(FIRST, TARGET, &[1; 32]).unwrap();
        assert_eq!(
            control.verify_build(FIRST, TARGET, &[2; 32]),
            Err(crate::control::Error::JournalConflict)
        );
        // Retention before activation.
        assert_eq!(
            control.retain_import(FIRST),
            Err(crate::control::Error::JournalConflict)
        );
    }
    // A verification digest at `Building` breaks the journal's rule.
    let db = Connection::open(account.control_directory().join("control.sqlite")).unwrap();
    db.execute("UPDATE migration_journal SET stage=3", [])
        .unwrap();
    drop(db);
    let mut lock = account.lock();
    assert!(ControlStore::open(&mut lock, &identity()).is_err());
}

/// The reference records as a store that never synced holds them (M6-4a):
/// no bookmark sync identity, the rules' minted identities kept, no merge
/// partner, the deleted rule kept.
pub(crate) fn never_synced() -> Vec<Record> {
    let mut records = wide_records();
    for record in records.iter_mut() {
        match &mut record.body {
            Body::MacTab(t) => t.sync_id = None,
            Body::MacUrlRule(rule) => {
                rule.merge_partner_sync_id = None;
                if rule.sync_id.is_none() {
                    rule.sync_id = Some("4c1e2a3b-0000-4000-8000-000000000001".into());
                }
            }
            _ => {}
        }
    }
    records
}

/// A copy of the target, so that a planted fault never touches it.
fn copy_of(target: &std::path::Path, name: &str) -> std::path::PathBuf {
    let copy = target.with_file_name(name);
    let _ = fs::remove_file(&copy);
    let db = Connection::open(target).unwrap();
    db.execute("VACUUM INTO ?", [copy.to_str().unwrap()])
        .unwrap();
    copy
}

/// M6-4a: a never-synced store with live and deleted rules, bookmarks,
/// folders, Pins and Spaces verifies, activates and mounts; every visible
/// item is publishable by the Store's own projections (the gate); a copy
/// from which one family's state is removed fails the gate for that family
/// only; and the mounted store names no item as missing its state.
#[test]
fn a_never_synced_store_activates_with_every_visible_item_publishable() {
    let account = Account::new();
    let codec = Codec::default();
    let export = account.built(&codec, never_synced());
    let target = account.building();
    assert_eq!(
        crate::data::import_gate::unpublishable(&target, &Default::default()).unwrap(),
        [0; 4]
    );
    for (family, fault) in [
        (
            0,
            "UPDATE tab_rows SET rank=NULL WHERE row_kind IN (1,2) AND rank IS NOT NULL",
        ),
        (1, "UPDATE tab_rows SET rank=NULL WHERE row_kind=3"),
        (2, "DELETE FROM space_local_state"),
        (3, "UPDATE url_rules SET rank=NULL WHERE deleted_at IS NULL"),
    ] {
        let copy = copy_of(&target, &format!("gate-{family}.sqlite"));
        Connection::open(&copy).unwrap().execute(fault, []).unwrap();
        let counts = crate::data::import_gate::unpublishable(&copy, &Default::default()).unwrap();
        for (index, count) in counts.iter().enumerate() {
            assert_eq!(*count > 0, index == family, "{fault}: {counts:?}");
        }
        let db = Connection::open(&copy).unwrap();
        assert!(
            crate::data::sync::publish::local_state::missing(&db).unwrap() || family == 2,
            "{fault}"
        );
        drop(db);
        fs::remove_file(&copy).unwrap();
    }
    let status = account.verify(&export, &codec).unwrap();
    let digest = status.attempt.unwrap().verification_digest.unwrap();
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    assert!(!crate::data::sync::publish::local_state::missing(&db).unwrap());
    // The rules stand as the core's own unpublished rules: one cursor each,
    // the deleted one deleted before its publication.
    let cursors: Vec<(Option<String>, bool)> = db
        .prepare("SELECT local_claim,deleted_before_publish FROM entity_cursors WHERE kind=5 ORDER BY identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(cursors, [(Some("active-rule".into()), false), (None, true)]);
}

/// A deleted rule whose Space the export does not hold (the legacy client
/// keeps a deleted Space's rules until their tombstones are published, and
/// for good on a store that never syncs): with no sync state nothing is owed
/// to an account, so the rule is not imported, with or without a sync
/// identity; the target verifies, activates and mounts with the other rule
/// alone. A live rule of a missing Space stays refused.
#[test]
fn a_deleted_rule_of_a_missing_space_is_not_imported_from_a_store_without_sync_state() {
    let moved = |identity: bool| {
        let mut records = never_synced();
        for record in records.iter_mut() {
            if let Body::MacUrlRule(rule) = &mut record.body
                && rule.id == "deleted-rule"
            {
                assert!(rule.deleted_date.is_some());
                rule.space_id = "deleted-space".into();
                if !identity {
                    rule.sync_id = None;
                }
            }
        }
        records
    };
    for identity in [true, false] {
        let account = Account::new();
        let codec = Codec::default();
        let digest = account.verified(&codec, moved(identity));
        account.activate(digest).unwrap();
        assert!(account.mounts(), "{identity}");
        let db = Connection::open(account.data()).unwrap();
        let rules: Vec<String> = db
            .prepare("SELECT local_id FROM url_rules ORDER BY local_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rules, ["active-rule"], "{identity}");
        let cursors: Vec<(Option<String>, bool)> = db
            .prepare("SELECT local_claim,deleted_before_publish FROM entity_cursors WHERE kind=5 ORDER BY identity")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(cursors, [(Some("active-rule".into()), false)], "{identity}");
    }
    // The same rule live: the legacy editor lists it as "Target Space
    // unavailable" and never routes it; the Store holds no rule without its
    // Space, so it is dropped although shown, and counted (import as shown).
    let mut records = moved(true);
    for record in records.iter_mut() {
        if let Body::MacUrlRule(rule) = &mut record.body
            && rule.id == "deleted-rule"
        {
            rule.deleted_date = None;
        }
    }
    let account = Account::new();
    let codec = Codec::default();
    let export = account.sealed_export(&codec, records);
    let attempt = account
        .build(export.digest, TARGET, &codec)
        .unwrap()
        .attempt
        .unwrap();
    assert_eq!(attempt.stage, migration::Stage::Building);
    assert!(attempt.dispositions.iter().any(|d| d.reason
        == phi_core::legacy_import::RefusalReason::RuleSpaceMissing
        && d.record == phi_core::legacy_import::RefusedRecordKind::UrlRule
        && d.action == phi_core::legacy_normalize::Action::DroppedAlthoughShown
        && d.count == 1));
    let verified = account.verify(&export, &codec).unwrap().attempt.unwrap();
    assert_eq!(verified.stage, migration::Stage::Verified);
}

/// A live rule that routes to the Kiosk window. The legacy client mints a
/// sync identity for every rule at its insertion, the kiosk rules included,
/// and never publishes a kiosk rule, whose target no account Space names;
/// the Store holds such a rule as the device's own in the same way
/// (`data_rule_projection.rs`: the kiosk has no account owner). The gate
/// does not count it, in a store that never synced and in one that carries
/// sync state: the target verifies, activates and mounts with the rule.
#[test]
fn a_kiosk_rule_with_a_sync_identity_passes_the_gate() {
    for synced in [false, true] {
        let to_kiosk = |records: &mut Vec<Record>| {
            for record in records.iter_mut() {
                if let Body::MacUrlRule(rule) = &mut record.body
                    && rule.id == "active-rule"
                {
                    assert!(rule.deleted_date.is_none());
                    rule.sync_id
                        .get_or_insert("4c1e2a3b-0000-4000-8000-000000000002".into());
                    rule.space_id = "__phi_kiosk__".into();
                }
            }
        };
        let records = if synced {
            sync_tests::synced_records(true, to_kiosk)
        } else {
            let mut records = never_synced();
            to_kiosk(&mut records);
            records
        };
        let account = Account::new();
        let codec = Codec::default();
        let digest = account.verified(&codec, records);
        account.activate(digest).unwrap();
        assert!(account.mounts(), "{synced}");
        let db = Connection::open(account.data()).unwrap();
        let rule: (i64, Option<String>, bool) = db
            .query_row(
                "SELECT target_kind,space_id,sync_uuid IS NOT NULL FROM url_rules WHERE local_id='active-rule' AND deleted_at IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(rule, (2, None, true), "{synced}");
        // The rule stands as a kiosk rule that the Store made itself: its
        // state is whole, so no round is reported as blocked on it.
        assert!(
            !crate::data::sync::publish::local_state::missing(&db).unwrap(),
            "{synced}"
        );
    }
}

/// M6-4a: a target whose verifier-checked state was planted wrong is
/// refused by name: a bookmark's content stamp, a rule's cursor.
#[test]
fn the_verifier_recomputes_the_import_state() {
    for (fault, entity, property) in [
        (
            "UPDATE tab_rows SET content_stamp=content_stamp+1 WHERE local_id='bookmark'",
            "tab_rows",
            "content_stamp",
        ),
        (
            "UPDATE entity_cursors SET local_claim='x' WHERE kind=5",
            "entity_cursors",
            "local_claim",
        ),
        (
            "UPDATE space_local_state SET revision=0",
            "space_local_state",
            "revision",
        ),
    ] {
        let account = Account::new();
        let codec = Codec::default();
        let export = account.built(&codec, never_synced());
        Connection::open(account.building())
            .unwrap()
            .execute(fault, [])
            .unwrap();
        match account.verify(&export, &codec) {
            Err(Error::Unverified(mismatches)) => assert!(
                mismatches
                    .iter()
                    .any(|m| m.entity == entity && m.property == property),
                "{fault}: {mismatches:?}"
            ),
            other => panic!("{fault}: {other:?}"),
        }
    }
}

/// The coordinator's ruling of 2026-12-02: a first attempt that waits (its
/// target is not mountable) is aborted, the legacy source changes, and a
/// second attempt of the changed source builds, verifies, activates and
/// mounts; the control names the source of the current attempt, and the
/// journal keeps both digests. A begin under `Core` authority still refuses.
#[test]
fn a_changed_source_after_an_aborted_attempt_activates_with_its_own_digest() {
    use crate::migration_export::{submit_chunk, submit_manifest};
    use crate::migration_import::tests::export_of;
    let account = Account::new();
    let codec = Codec::default();
    // The first attempt waits: its target would not mount.
    let waiting = account.built(&codec, mountable());
    unmountable(&account);
    match account.verify(&waiting, &codec) {
        Err(Error::NotMountable(_)) => {}
        other => panic!("{other:?}"),
    }
    migration::abort(&mut account.lock(), &identity(), &account.data(), FIRST).unwrap();
    assert_eq!(account.state().1, migration::tests::mac(1).digest);
    // The legacy client wrote its store meanwhile: a fresh snapshot.
    let changed = migration::tests::mac(2);
    account.begin(migration::tests::SECOND, changed).unwrap();
    let export = export_of(
        &codec,
        migration::tests::SECOND,
        changed.digest,
        never_synced(),
    );
    submit_manifest(
        &mut account.lock(),
        &identity(),
        migration::tests::SECOND,
        &export.manifest,
        &codec,
    )
    .unwrap();
    for (index, bytes) in export.chunks.iter().enumerate() {
        submit_chunk(
            &mut account.lock(),
            &identity(),
            migration::tests::SECOND,
            export.digest,
            index as u32,
            bytes,
            &codec,
        )
        .unwrap();
    }
    crate::migration_import::build(
        &mut account.lock(),
        &identity(),
        &account.data(),
        migration::tests::SECOND,
        export.digest,
        [9; 16],
        &codec,
    )
    .unwrap();
    let status = verify(
        &mut account.lock(),
        &identity(),
        &account.data(),
        migration::tests::SECOND,
        export.digest,
        &codec,
        &scan(),
    )
    .unwrap();
    let digest = status.attempt.unwrap().verification_digest.unwrap();
    let activated = activate(
        &mut account.lock(),
        &identity(),
        &account.data(),
        migration::tests::SECOND,
        digest,
        &scan(),
    )
    .unwrap();
    assert_eq!(activated.authority, Some(AuthorityKind::Core));
    assert!(account.mounts());
    // The journal keeps both digests; the control names the activated one.
    let mut lock = account.lock();
    let control = ControlStore::open(&mut lock, &identity()).unwrap();
    let sources: Vec<[u8; 32]> = control
        .attempts()
        .unwrap()
        .iter()
        .map(|a| a.source.digest)
        .collect();
    assert_eq!(sources, [[1; 32], [2; 32]]);
    assert_eq!(control.source_digest().unwrap(), [2; 32]);
    drop(control);
    drop(lock);
    // Under `Core` authority a begin refuses and the digest stays.
    assert_eq!(
        account.begin([5; 16], migration::tests::mac(3)),
        Err(Error::Refused(Refusal::AlreadyCore))
    );
    assert_eq!(account.state().1, [2; 32]);
}

#[path = "migration_sync_tests.rs"]
pub(crate) mod sync_tests;
