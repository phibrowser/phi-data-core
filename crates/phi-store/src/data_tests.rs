use super::*;
use phi_core::{
    commands::{EmptyTitle, RenameBookmark},
    ids::{BookmarkUuid, LocalTabId},
};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

// Synthetic imported physical rows must carry a coherent native mirror. This
// helper is only for fixture construction, never a simulated scope command. It
// cannot rewrite adopted account evidence or an explicit pending choice.
fn fixture_pin_scope(db: &Connection, scope: i64) -> Result<(), Error> {
    let had_seed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM setting_values WHERE key='PhiPinnedTabScope')",
        [],
        |r| r.get(0),
    )?;
    if had_seed {
        assert!(db.query_row(
            "SELECT adoption_state=0 AND stamp=0 AND pending_intent IS NULL FROM setting_values WHERE key='PhiPinnedTabScope'",
            [], |r| r.get::<_,bool>(0),
        )?);
        assert!(!db.query_row(
            "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1)",
            [],
            |r| r.get::<_, bool>(0),
        )?);
        db.execute(
            "DELETE FROM setting_values WHERE key='PhiPinnedTabScope'",
            [],
        )?;
    }
    db.execute("INSERT INTO data_settings VALUES(1,?1,?1,0,0,NULL,NULL) ON CONFLICT(singleton) DO UPDATE SET actual_pin_scope=?1,desired_pin_scope=?1", [scope])?;
    if had_seed {
        let seed =
            crate::data::settings::pin_scope::initialization(db)?.ok_or(Error::InvalidData)?;
        crate::data::settings::pin_scope::initialize(db, &seed, header(db)?.0 + 1)?;
    }
    Ok(())
}

thread_local! {
    /// Forces new coupled scope repair captures to the legacy kind-35 v4
    /// policy (`OrdinalZero::Refuse`) so tests can create pre-v5 cases.
    pub(super) static LEGACY_COUPLED_POLICY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Forces new scope conversions and coupled repair captures to the legacy
    /// ordinal order (no kind-31 v22 wrapper, kind-35 v5) so frozen proofs and
    /// legacy-mount tests can write pre-v22 records.
    pub(super) static LEGACY_ORDINAL_ORDER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Restores the pre-R-g2-8b P4 carrier rule (every held input of the
    /// awaited lineage is a live carrier, also a copy under the conversion's
    /// target scope) so tests can record kind-31 and kind-35 evidence under the
    /// old rule and mount it under the current one.
    pub(super) static PRE_RG2_8B_CARRIERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes the page owner's origin generation predicate exclude every scope
    /// origin written at the current generation, so D3 tests can create a
    /// hidden sibling (an origin excluded by generation) on a real replica.
    pub(super) static HIDE_PAGE_ORIGINS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Turns the settle pass off (M5, settlement of Pin repair cases), so a
    /// witness of the M4 case machinery (record, decide, apply, replace,
    /// gates) keeps the open case that it is about. Test builds only: the
    /// switch does not exist in a library build, so no host can reach it.
    pub(crate) static KEEP_PIN_REPAIR_CASES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes the settle pass decide by the literal rule of slice S2 (both
    /// kept where only one side changed), as the build of S2 recorded, so a
    /// test can write such a settlement and mount it under slice S4. Test
    /// builds only.
    pub(crate) static LITERAL_SETTLEMENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes the settle pass keep this device's content in every kept copy,
    /// as the builds before slice S6j8 recorded it (a half of a kept pair
    /// that only the account changed kept this device's version), so a test
    /// can write such a settlement and mount it under slice S6j8. Test builds
    /// only.
    pub(crate) static FORMER_KEPT_CONTENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Holds a member of a split whose siblings' cases gate it, as the
    /// builds before slice S5b did, so a test can leave such a held arrival
    /// and show that a later page picks it up. Test builds only.
    pub(crate) static HOLD_SPLIT_MEMBERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Plans no kind-31 version 24 (slice S6b) on this thread, so a witness
    /// of the M4 and 4b/4c scope case machinery keeps the scope case it is
    /// about. Test builds only.
    pub(crate) static KEEP_SCOPE_CASES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Counts a change of a held row's local place against the repair gates,
    /// as the builds before slice S6i did, so a test can leave a page's Pin
    /// input held by a re-numbering and show that a later page lands it.
    /// Test builds only.
    pub(crate) static PLACE_HOLDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Leaves a kept Pin whose identity the account deleted as the builds
    /// before slice S6k did (the row stays and the death stays held), so a
    /// test can make such a store and show that the next page or mount heals
    /// it. Test builds only.
    pub(crate) static KEEP_KEPT_DEATHS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Refuses a page's whole Pin landing when its planner refuses one split
    /// component, as the builds before slice S6j2 did, so a test can make a
    /// frozen store and show that the next page thaws it. Test builds only.
    pub(crate) static WHOLE_PAGE_REFUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Leaves a component whose kept Pin's copy names a new Pin of this page
    /// unclosed, as the builds before slice S6j3 did (the copies stay held and
    /// no case is staged), so a test can make such a store and show that the
    /// next page settles it. Test builds only.
    pub(crate) static FRESH_UNCLOSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Keeps open Pin repair cases on this thread (see `KEEP_PIN_REPAIR_CASES`).
pub(crate) fn keep_pin_repair_cases() {
    KEEP_PIN_REPAIR_CASES.with(|keep| keep.set(true));
}

/// The framed body of a kind-31 v22 wrapper (A27 owner-identity order), read
/// from the documented layout: magic, u64-BE length, the body, nothing else.
pub(super) fn v22_body(raw: &[u8]) -> &[u8] {
    const V22: &[u8] = b"phi-pin-scope-conversion-v22\0";
    assert!(raw.starts_with(V22), "v22 wrapper");
    let n = u64::from_be_bytes(raw[V22.len()..V22.len() + 8].try_into().unwrap()) as usize;
    let body = &raw[V22.len() + 8..];
    assert_eq!(body.len(), n, "one framed body, no other field");
    body
}

/// Magic and pending journal format of a new non-coupled scope repair source
/// with completed-repair history under the active writer order: source v7
/// (format 8), or v3 (format 4) under the legacy writer.
pub(super) fn history_source() -> (&'static [u8], i64) {
    if LEGACY_ORDINAL_ORDER.with(std::cell::Cell::get) {
        (b"phi-pin-scope-repair-source-v3\0", 4)
    } else {
        (b"phi-pin-scope-repair-source-v7\0", 8)
    }
}

/// The single kind-31 record's journal format and the version of the body it
/// carries: a v22 record (A27 owner-identity order) names its framed body's
/// version, any other record its own format.
pub(super) fn scope_formats(db: &Connection) -> (i64, i64) {
    let (format, raw): (i64, Vec<u8>) = db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    if format != 22 {
        return (format, format);
    }
    let body = v22_body(&raw);
    let magic = b"phi-pin-scope-conversion-v";
    assert!(body.starts_with(magic));
    let end = body.iter().position(|b| *b == 0).unwrap();
    let version = std::str::from_utf8(&body[magic.len()..end])
        .unwrap()
        .parse()
        .unwrap();
    (format, version)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Failure {
    SyncPage(usize),
    SyncRule(usize),
    SyncBookmark(usize),
    SyncPin(usize),
    SyncPinRepair(usize),
    SyncPinMatch(usize),
    SyncScopeInput(usize),
    SyncPinRepairRefresh(usize),
    SyncBookmarkClaim(usize),
    SyncPinClaim(usize),
    SyncBookmarkDeleteCapture,
    SyncPinDeleteCapture,
    SyncPinUnassociated(usize),
    SyncPinRevocation(usize),
    SyncPinCursorRetention(usize),
    SyncPrepared(usize),
    SyncRuleCapture,
    SyncRuleRetention(usize),
    SyncRuleCursorRetention(usize),
    SyncBookmarkCursorRetention(usize),
    SyncSetting(usize),
    SyncCommit(usize),
    SyncReplay,
    /// Between the round-entry replay arming and the acceptance latch.
    SyncAcceptanceLatch,
    SyncNative(usize),
    SyncSpace(usize),
    SyncMetadataReceipt(usize),
    SyncReconciliation(usize),
    SyncRebatch(usize),
    SyncClaim(usize),
    SyncRegistration(usize),
    SpacePresentation(usize),
    SyncProfileSeed,
    SyncSpaceSeed(usize),
    CleanupStage(usize),
    CleanupJournal(usize),
    CleanupRotation,
    PairingKey(usize),
    PairingMetadata(usize),
    PairingMapping(usize),
    PairingEnrollment,
    PinRow(usize),
    PinScope(usize),
    PinScopeJournal,
    PinScopeRepairJournal,
    PinScopeRepairCompletion,
    LateDeathPropagation,
    PinLink(usize),
    PinIntent(usize),
    PinCursor(usize),
    PinArrival(usize),
    RuleRow(usize),
    RuleIntent(usize),
    Asset(usize),
    /// After the bookmark at this position of `CreateFolderWithBookmarks`.
    FolderBookmark(usize),
    /// After a conversion copied its favicons, and after its deletion half.
    ConversionAssets,
    ConversionDeleted,
    /// After the copy at this position, and after the copies' local members.
    CloneRow(usize),
    CloneLocals,
    /// After the imported row at this position, and after the sources.
    ImportRow(usize),
    ImportSources,
    /// After the copies of the listed owner at this position.
    ImportPinsOwner(usize),
    MoveRow(usize),
    DeleteRow(usize),
    Reservation,
    Row,
    Intent,
    Sequence,
    Receipt,
    Commit,
    /// Before the n-th part of a guest's transfer.
    GuestPart(usize),
    /// Every row of a guest's transfer is written, its record is not.
    GuestRecord,
    /// The guest is retired and the record still holds the mappings.
    GuestRetired,
}
impl Store<'_, '_> {
    pub(super) fn fail(&self, point: Failure) -> Result<(), Error> {
        fail(self.failure, point)
    }
}
pub(super) fn fail(failure: Option<Failure>, point: Failure) -> Result<(), Error> {
    if failure == Some(point) {
        Err(Error::Storage(None))
    } else {
        Ok(())
    }
}
static NEXT: AtomicU64 = AtomicU64::new(0);
#[path = "data_a23_issuer_tests.rs"]
mod a23_tests;
#[path = "data_account_deletion_tests.rs"]
mod account_deletion_tests;
#[path = "data_admission_tests.rs"]
mod admission;
#[path = "data_approval_registration_tests.rs"]
mod approval_registration_tests;
#[path = "data_approval_tests.rs"]
mod approval_tests;
#[path = "data_bookmark_create_tests.rs"]
mod bookmark_creation;
#[path = "data_bookmark_projection_tests.rs"]
mod bookmark_projection_tests;
#[path = "data_cleanup_tests.rs"]
mod cleanup_tests;
#[path = "data_create_tests.rs"]
mod creation;
#[path = "data_delete_tests.rs"]
mod deletion;
#[path = "data_domain_key_tests.rs"]
mod domain_key_tests;
#[path = "data_edit_tests.rs"]
mod editing;
#[path = "data_enrollment_tests.rs"]
mod enrollment_tests;
#[path = "data_first_rows_tests.rs"]
mod first_rows;
#[path = "data_folder_bookmarks_tests.rs"]
mod folder_bookmarks;
#[path = "data_golden_fixture_tests.rs"]
mod golden_fixtures;
#[path = "data_guest_transfer_tests.rs"]
mod guest_transfer;
#[path = "data_local_space_deletion_tests.rs"]
mod local_space_deletion;
#[path = "data_local_tabs_tests.rs"]
mod local_tabs;
#[path = "data_migration_v13_tests.rs"]
mod migration_v13_tests;
#[path = "data_mount_phases_tests.rs"]
mod mount_phases;
#[path = "data_move_tests.rs"]
mod movement;
#[path = "data_pairing_completion_tests.rs"]
mod pairing_completion_tests;
#[path = "data_pairing_key_tests.rs"]
mod pairing_key_tests;
#[path = "data_pairing_operation_tests.rs"]
mod pairing_operation_tests;
#[path = "data_pairing_preview_tests.rs"]
mod pairing_preview_tests;
#[path = "data_pairing_profile_tests.rs"]
mod pairing_profile_tests;
#[path = "data_pairing_resume_tests.rs"]
mod pairing_resume_tests;
#[path = "data_pairing_review_tests.rs"]
mod pairing_review_tests;
#[path = "data_pin_tests.rs"]
mod pins;
#[path = "data_profile_deletion_tests.rs"]
mod profile_deletion_tests;
#[path = "data_profile_key_tests.rs"]
mod profile_key_tests;
#[path = "data_read_tests.rs"]
mod read_models;
#[path = "data_recovery_registration_tests.rs"]
mod recovery_registration_tests;
#[path = "data_registration_tests.rs"]
mod registration_tests;
#[path = "data_review_regression_tests.rs"]
mod review_regressions;
#[path = "data_rotation_tests.rs"]
mod rotation_tests;
#[path = "data_rule_tests.rs"]
mod rules;
#[path = "data_selection_tests.rs"]
mod selection;
#[path = "data_setting_tests.rs"]
mod settings;
#[path = "data_space_create_tests.rs"]
mod space_create;
#[path = "data_start_over_tests.rs"]
mod start_over_tests;
#[path = "data_sync_tests.rs"]
mod sync_tests;
/// The native list of the test device as a host gives it: `Default` named
/// "Local", and each available device-only row with its mark (none unless a
/// test made one).
fn native_list(db: &Connection) -> Vec<pairing_review::NativeProfile> {
    let mut list = vec![pairing_review::NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }];
    let mut q = db
        .prepare("SELECT local_id,coalesce(display_name,local_id) FROM profiles WHERE scope=1 AND availability=0 ORDER BY local_id")
        .unwrap();
    list.extend(
        q.query_map([], |r| {
            Ok(pairing_review::NativeProfile {
                id: LocalProfileId::new(r.get(0)?).unwrap(),
                name: r.get(1)?,
                device_only: true,
            })
        })
        .unwrap()
        .map(Result::unwrap),
    );
    list
}
struct Fixture {
    dir: PathBuf,
    path: PathBuf,
    identity: control::Identity,
}
impl Fixture {
    fn new() -> Self {
        Self::new_named("account")
    }
    fn new_named(account: &str) -> Self {
        Self::new_replica(account, [2; 16])
    }
    fn new_replica(account: &str, store_uuid: [u8; 16]) -> Self {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-command-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("data.sqlite");
        let identity = control::Identity::new("backend".into(), account.into()).unwrap();
        let mut lock = locking::AccountLock::acquire(&dir).unwrap();
        drop(ControlStore::bootstrap_legacy(&mut lock, &identity, [1; 32], 50).unwrap());
        // Synthetic established-authority fixture. Production activation remains
        // the M6 journal; these tests do not exercise or bypass it in a client.
        let control = Connection::open(dir.join("control.sqlite")).unwrap();
        control.execute("UPDATE control_meta SET authority_kind=1,store_uuid=?,data_schema=13,activation_sequence=7",[&store_uuid[..]]).unwrap();
        drop(control);
        let mut db = Connection::open(&path).unwrap();
        crate::schema::create_data(&mut db).unwrap();
        db.execute(
            "INSERT INTO store_meta VALUES(1,?,'backend','account',13,13,NULL,0,1,NULL,1,7,1)",
            [&store_uuid[..]],
        )
        .unwrap();
        db.execute("UPDATE store_meta SET account_storage_id=?", [account])
            .unwrap();
        db.execute(
            "INSERT INTO schema_history VALUES(13,?,0)",
            [&crate::schema::definition_digest()[..]],
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO profiles VALUES('Default','profile-guid',NULL,NULL,NULL,0,0,0);",
        )
        .unwrap();
        let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
        for (id, parent, kind, sync) in [
            ("root", None, 2, None),
            (
                "a",
                Some("root"),
                1,
                Some(BookmarkUuid::from_uuid_bytes([3; 16]).as_bytes().to_vec()),
            ),
        ] {
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,pin_dormant,sync_uuid,content_stamp,location_stamp,parent_id,revision) VALUES(?,?,0,'é','https://example.test/',0,?,?,0,'',0,0,0,'Default',0,0,?,40,30,?,0)",params![id,kind,date,date,sync,parent]).unwrap();
        }
        db.execute_batch("INSERT INTO bookmark_roots VALUES('Default',0,'','root')")
            .unwrap();
        let projection = wire::PhiEntity {
            kind: Some(wire::EntityKind::Bookmark(wire::BookmarkEntity {
                bookmark_uuid: BookmarkUuid::from_uuid_bytes([3; 16]).as_str().to_owned(),
                title: Some(wire::SettingValue {
                    value: Some(wire::Scalar::String("é".into())),
                    updated_at_ms: 40,
                    unknown: vec![0x78, 9],
                }),
                url: Some(wire::SettingValue::string("https://example.test/", 40)),
                rank: Some(wire::SettingValue::string("a", 20)),
                created_at_ms: i64::MAX,
                unknown: vec![0x60, 7],
                ..Default::default()
            })),
            unknown: vec![0xa0, 6, 1],
        }
        .encode();
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,?,'server-a',1,?,?,1,'a',0,0,0,0,0,0,0,0,0)",params![BookmarkUuid::from_uuid_bytes([3;16]).as_bytes(),projection,projection]).unwrap();
        drop(db);
        let snapshot = verification::scan(&path, &snapshot::Control::default(), |_| {}).unwrap();
        ControlStore::open(&mut lock, &identity)
            .unwrap()
            .save_checkpoint(&snapshot)
            .unwrap();
        Self {
            dir,
            path,
            identity,
        }
    }
    fn connection(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }
    fn scan(&self) -> verification::StoreSnapshot {
        verification::scan(&self.path, &snapshot::Control::default(), |_| {}).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn request(operation: u8, title: &str) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::RenameBookmark(RenameBookmark {
            id: LocalTabId::new("a".into()).unwrap(),
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
            title: title.into(),
            empty_title: EmptyTitle::Preserve,
        }),
    }
}
fn date() -> LocalTimestamp {
    LocalTimestamp::from_unix_seconds_and_nanoseconds(1, 123456789).unwrap()
}
fn title(db: &Connection) -> String {
    db.query_row("SELECT title FROM tab_rows WHERE local_id='a'", [], |r| {
        r.get(0)
    })
    .unwrap()
}

#[test]
fn rename_commits_row_exact_date_stamped_intent_revision_and_receipt_together() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.control.state().unwrap().high_water,
        50,
        "creation time is not a logical stamp"
    );
    let request = request(4, "new");
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    assert_eq!(header(&store.db).unwrap(), (1, 2));
    assert_eq!(title(&store.db), "new");
    let (raw, stamp): (TimestampValue, i64) = store
        .db
        .query_row(
            "SELECT content_edited_at,content_stamp FROM tab_rows WHERE local_id='a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(raw.0, date());
    assert_eq!(stamp, 1123);
    let bytes: Vec<u8> = store
        .db
        .query_row("SELECT pending_outbound FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let payload = wire::PhiEntity::decode(&bytes).unwrap();
    assert_eq!(payload.unknown, vec![0xa0, 6, 1]);
    let Some(wire::EntityKind::Bookmark(entity)) = payload.kind else {
        panic!()
    };
    assert_eq!(entity.unknown, vec![0x60, 7]);
    let title = entity.title.unwrap();
    assert_eq!(title.str(), "new");
    assert_eq!(title.updated_at_ms, stamp);
    assert_eq!(title.unknown, vec![0x78, 9]);
    assert_eq!(entity.url.unwrap().updated_at_ms, 40);
    assert_eq!(entity.rank.unwrap().updated_at_ms, 20);
    assert_eq!(
        store.receipt(store.token(), request.operation).unwrap(),
        Some(outcome.clone())
    );
    let previous_high = store.control.state().unwrap().high_water;
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(header(&store.db).unwrap(), (1, 2));
    assert_eq!(store.control.state().unwrap().high_water, previous_high);
    let mut conflict = request.clone();
    let Command::RenameBookmark(edit) = &mut conflict.command else {
        panic!("expected rename")
    };
    edit.title = "other".into();
    assert_eq!(
        store.execute_at(store.token(), &conflict, date()),
        Err(Error::OperationIdConflict)
    );
}

#[test]
fn canonical_noop_and_domain_rejections_only_advance_storage_sequence() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let initial: Vec<u8> = store
        .db
        .query_row(
            "SELECT updated_at FROM tab_rows WHERE local_id='a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        store
            .execute_at(store.token(), &request(4, "e\u{301}"), date())
            .unwrap(),
        Outcome::Unchanged(StoreRevision::new(0).unwrap())
    );
    let cases = [
        Rejection::StaleRevision,
        Rejection::NotFound,
        Rejection::WrongOwner,
        Rejection::ProtectedRoot,
    ];
    for (index, reason) in cases.into_iter().enumerate() {
        let mut request = request(index as u8 + 5, "change");
        let Command::RenameBookmark(edit) = &mut request.command else {
            panic!("expected rename")
        };
        match reason {
            Rejection::StaleRevision => {
                request.expected_revision = Some(StoreRevision::new(9).unwrap())
            }
            Rejection::NotFound => edit.id = LocalTabId::new("missing".into()).unwrap(),
            Rejection::WrongOwner => edit.profile = LocalProfileId::new("other".into()).unwrap(),
            Rejection::ProtectedRoot => edit.id = LocalTabId::new("root".into()).unwrap(),
            _ => unreachable!(),
        }
        let result = Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason,
        };
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(
            store.receipt(store.token(), request.operation).unwrap(),
            Some(result)
        );
    }
    assert_eq!(header(&store.db).unwrap(), (0, 6));
    assert_eq!(title(&store.db), "é");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT updated_at FROM tab_rows WHERE local_id='a'",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        initial
    );
    assert_eq!(store.control.state().unwrap().high_water, 50);
}

#[test]
fn every_precommit_fault_rolls_back_data_and_receipt_but_not_reserved_clock() {
    for point in [
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = Fixture::new();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let token = store.token();
        store.failure = Some(point);
        let request = request(4, "change");
        assert_eq!(
            store.execute_at(token, &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert!(store.db.is_autocommit());
        assert_eq!(fixture.scan().digest(), before);
        assert_eq!(store.receipt(token, request.operation).unwrap(), None);
        assert_eq!(store.control.state().unwrap().high_water, 1123);
        store.failure = None;
        assert!(matches!(
            store.execute_at(token, &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(store.control.state().unwrap().high_water, 1124);
    }
}

#[test]
fn lost_success_is_recovered_before_stale_revision_and_old_mount_is_rejected() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let token = store.token();
    let request = request(4, "committed");
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(token, &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    assert_eq!(store.receipt(token, request.operation), Err(Error::Fenced));
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(token, &request, date()),
        Err(Error::StaleSession)
    );
    let recovered = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(recovered, Outcome::Changed(StoreRevision::new(1).unwrap()));
    assert_eq!(header(&store.db).unwrap(), (1, 2));
    assert_eq!(title(&store.db), "committed");
}

#[test]
fn actual_commit_abort_fences_until_reopen_and_original_uuid_can_retry() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = request(4, "change");
    store.db.commit_hook(Some(|| true)).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::Fenced)
    );
    drop(store);
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(title(&store.db), "é");
    assert_eq!(header(&store.db).unwrap(), (0, 1));
    assert_eq!(
        store.receipt(store.token(), request.operation).unwrap(),
        None
    );
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

#[test]
fn checkpoint_and_domain_failures_never_admit_a_writer_or_repair_evidence() {
    for change in [
        "UPDATE tab_rows SET title='unauthorized' WHERE local_id='a'",
        "UPDATE store_meta SET storage_commit_sequence=0",
        "UPDATE store_meta SET state=0",
        "UPDATE store_meta SET account_storage_id='wrong'",
        "UPDATE tab_rows SET parent_id='a' WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=2",
        "UPDATE entity_cursors SET pending_outbound=x'ff'; UPDATE store_meta SET storage_commit_sequence=2",
        "DELETE FROM entity_cursors; UPDATE store_meta SET storage_commit_sequence=2",
        "UPDATE entity_cursors SET local_claim='root'; UPDATE store_meta SET storage_commit_sequence=2",
        "UPDATE tab_rows SET url='https://unprojected.test/' WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=2",
        "UPDATE entity_cursors SET pending_delete=1; UPDATE store_meta SET storage_commit_sequence=2",
        "INSERT INTO data_settings VALUES(1,0,1,0,0,NULL,NULL); UPDATE store_meta SET storage_commit_sequence=2",
    ] {
        let fixture = Fixture::new();
        fixture.connection().execute_batch(change).unwrap();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        assert!(
            Store::open(&mut control, &fixture.path).is_err(),
            "{change}"
        );
        assert_eq!(fixture.scan().digest(), before);
    }
}

#[test]
fn busy_and_unreceipted_rejections_are_retryable_without_partial_data() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let other = fixture.connection();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let change = request(4, "change");
    assert_eq!(
        store.execute_at(store.token(), &change, date()),
        Err(Error::Busy)
    );
    assert!(store.db.is_autocommit());
    assert_eq!(
        store.receipt(store.token(), change.operation).unwrap(),
        None
    );
    other.execute_batch("ROLLBACK").unwrap();
    let mut rejected = request(5, "change");
    rejected.expected_revision = Some(StoreRevision::new(9).unwrap());
    store.failure = Some(Failure::Receipt);
    assert_eq!(
        store.execute_at(store.token(), &rejected, date()),
        Err(Error::Storage(None))
    );
    assert_eq!(
        store.receipt(store.token(), rejected.operation).unwrap(),
        None
    );
    assert_eq!(header(&store.db).unwrap(), (0, 1));
    assert_eq!(title(&store.db), "é");
    store.failure = None;
    assert!(matches!(
        store.execute_at(store.token(), &change, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

#[test]
fn overlapping_ids_and_generations_in_two_accounts_do_not_authorize_cross_account_requests() {
    let first = Fixture::new_named("first");
    let second = Fixture::new_named("second");
    let mut first_lock = locking::AccountLock::acquire(&first.dir).unwrap();
    let mut second_lock = locking::AccountLock::acquire(&second.dir).unwrap();
    let mut first_control = ControlStore::open(&mut first_lock, &first.identity).unwrap();
    let mut second_control = ControlStore::open(&mut second_lock, &second.identity).unwrap();
    let first_store = Store::open(&mut first_control, &first.path).unwrap();
    let mut second_store = Store::open(&mut second_control, &second.path).unwrap();
    assert_eq!(
        second_store.execute_at(first_store.token(), &request(4, "cross-account"), date()),
        Err(Error::StaleSession)
    );
    assert_eq!(title(&second_store.db), "é");
    assert_eq!(header(&second_store.db).unwrap(), (0, 1));
}

#[test]
fn empty_title_policy_is_explicit_and_unknown_carrier_does_not_erase_other_pending_fields() {
    let fixture = Fixture::new();
    let db = fixture.connection();
    let bytes: Vec<u8> = db
        .query_row("SELECT server_payload FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut server = wire::PhiEntity::decode(&bytes).unwrap();
    let mut pending = server.clone();
    pending.unknown = vec![0xa0, 6, 99];
    if let Some(wire::EntityKind::Bookmark(entity)) = &mut pending.kind {
        entity.url = Some(wire::SettingValue::string("https://offline.test/", 60));
        entity.secondary_title = None;
    }
    if let Some(wire::EntityKind::Bookmark(entity)) = &mut server.kind {
        entity.title.as_mut().unwrap().unknown.clear();
        entity.url.as_mut().unwrap().unknown = vec![0x78, 21];
        entity.secondary_title = Some(wire::SettingValue::string("server-known", 1));
    }
    db.execute(
        "UPDATE entity_cursors SET server_payload=?,pending_outbound=?",
        params![server.encode(), pending.encode()],
    )
    .unwrap();
    db.execute_batch("UPDATE tab_rows SET url='https://offline.test/' WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=2").unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut change = request(4, "");
    let Command::RenameBookmark(edit) = &mut change.command else {
        panic!("expected rename")
    };
    edit.empty_title = EmptyTitle::UseUrl;
    assert!(matches!(
        store.execute_at(store.token(), &change, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(title(&store.db), "https://offline.test/");
    let bytes: Vec<u8> = store
        .db
        .query_row("SELECT pending_outbound FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let intent = wire::PhiEntity::decode(&bytes).unwrap();
    assert_eq!(intent.unknown, vec![0xa0, 6, 1]);
    let Some(wire::EntityKind::Bookmark(entity)) = intent.kind else {
        panic!()
    };
    assert!(entity.title.unwrap().unknown.is_empty());
    let url = entity.url.unwrap();
    assert_eq!(url.str(), "https://offline.test/");
    assert_eq!(url.updated_at_ms, 60);
    assert_eq!(url.unknown, vec![0x78, 21]);
    assert!(entity.secondary_title.is_none());
    let mut clear = request(5, "");
    clear.expected_revision = Some(StoreRevision::new(1).unwrap());
    assert!(matches!(
        store.execute_at(store.token(), &clear, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(title(&store.db), "");
}

#[test]
fn local_rank_intent_is_reseeded_even_when_not_yet_in_a_cursor() {
    let fixture = Fixture::new();
    let db = fixture.connection();
    let rank = crate::values::RankValue(phi_core::rank::StoredRank::new("V".into(), 9000).unwrap());
    db.execute(
        "UPDATE tab_rows SET rank=? WHERE local_id='a'",
        params![rank],
    )
    .unwrap();
    db.execute_batch("UPDATE store_meta SET storage_commit_sequence=2")
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(store.control.state().unwrap().high_water, 9000);
    drop(store);
    fixture.connection().execute_batch("UPDATE tab_rows SET rank=x'02' WHERE local_id='a'; UPDATE store_meta SET storage_commit_sequence=3").unwrap();
    assert!(matches!(
        Store::open(&mut control, &fixture.path),
        Err(Error::RecoveryRequired)
    ));
}

impl Store<'_, '_> {
    fn finish_test_cleanup_revoke(
        &mut self,
        attempt: cleanup::Attempt,
        result: cleanup::RevokeResult,
    ) -> Result<cleanup::Cleanup, Error> {
        use cleanup::{RevokeOutcome as O, RevokeResult as R};
        if attempt.cleanup().recoverable_revoke {
            let outcome = match result {
                R::Acknowledged => Some(O::Revoked),
                R::LastActiveDevice => Some(O::LastActiveDevice),
                R::NotFound => Some(O::Missing),
                _ => None,
            };
            if let Some(outcome) = outcome {
                let operation = attempt.cleanup().operation;
                let device = attempt.cleanup().device.id();
                return self.finish_cleanup_revoke_receipt(attempt, operation, &device, outcome);
            }
        }
        self.finish_cleanup_revoke(attempt, result)
    }
}
