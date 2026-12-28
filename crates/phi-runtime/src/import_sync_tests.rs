//! M6-4 on the real path: a store that the legacy import made from a legacy
//! Mac client's synced store goes on syncing in its account. The whole path
//! is the real one: the export of legacy records with the account's `sync/`
//! files and defaults, the import session (build, verification, activation),
//! the mount, the unlock with the legacy client's device key, and the rounds
//! against the in-process key service and the replica model of the sync
//! service. The account's rows are those that a legacy client published
//! (the legacy-shaped peer), seeded into the service and edited there, as a
//! peer outside the replicas under test does (`Service::revise`,
//! `Service::tombstone`). The coordinator's rulings of 2026-12-02 name the
//! witnesses ("Witnesses on the real path", (i)-(vi)). Keys and accounts are
//! synthetic.
use super::*;
use phi_core::keys::{
    RecoveryEntropy, SymmetricKey, profiles, recovery, registration::DeviceEnvelope, seal_symmetric,
};
use phi_core::legacy_export::{
    Body, DefaultValue, DefaultsDomain, FileKind, FilePart, default_handle, file_part_handle,
};
use phi_core::legacy_import::{RefusalReason, RefusedRecordKind};
use phi_core::legacy_normalize::{Action, Disposition};
use phi_core::sync::prepared::EntityKey;
use phi_core::wire::{
    BookmarkEntity, EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, ProfileEntity,
    SettingValue, SpaceEntity, commits,
};

/// The Keychain key of the legacy client on the imported device.
const LEGACY_KEY: [u8; 32] = [113; 32];
/// The account's recovery key, its Phi data key (the replica model's), the
/// key of its one Profile, and the entropy of its recovery code.
const ARK: [u8; 32] = [62; 32];
const DATA_KEY: [u8; 32] = [34; 32];
const PROFILE_KEY: [u8; 32] = [39; 32];
const ENTROPY: [u8; 16] = [24; 16];
/// The account's Profile, which the native Profile `Default` is mapped to.
const PROFILE: &str = "5f0e0d1c-0000-4000-8000-00000000000a";
/// The global UUID of the Space `m6space`.
const M6_SPACE: &str = "5f0e0d1c-0000-4000-8000-00000000000b";
/// The sync identities of the bookmarks and the folder.
const B_FOLDER: &str = "0b0e0d1c-0000-4000-8000-000000000001";
const B_IN_FOLDER: &str = "0b0e0d1c-0000-4000-8000-000000000002";
const B_AT_ROOT: &str = "0b0e0d1c-0000-4000-8000-000000000003";
const B_IN_M6: &str = "0b0e0d1c-0000-4000-8000-000000000004";
/// The Pin's lineage (`records_of`'s default) and its cursor key.
const PIN_LINEAGE: &str = "lineage-pin";
/// The legacy enrollment's replay token.
const REPLAY_TOKEN: &str = "7A1C6E2B-0000-4000-8000-00000000000C";
/// The stamp of every field that the legacy peer published.
const PUBLISHED: i64 = 5;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn s(value: &str) -> Option<SettingValue> {
    Some(SettingValue::string(value, PUBLISHED))
}

fn entity(kind: EntityKind) -> Vec<u8> {
    PhiEntity {
        kind: Some(kind),
        unknown: Vec::new(),
    }
    .encode()
}

fn tag(payload: &[u8]) -> String {
    EntityKey::from_payload(payload).unwrap().tag().unwrap()
}

fn public(key: &[u8; 32]) -> phi_core::keys::DevicePublicKey {
    DevicePrivateKey::from_bytes(key)
        .unwrap()
        .public_key()
        .unwrap()
}

/// The creation time in milliseconds of a legacy row created `seconds` after
/// `records_of`'s base date (2001's reference date plus 780,000,000 s).
fn created(seconds: i64) -> i64 {
    (978_307_200 + 780_000_000 + seconds) * 1000
}

fn bookmark(uuid: &str, space: &str, parent: &str, rank: &str, title: &str, url: &str) -> Vec<u8> {
    let index = match uuid {
        B_FOLDER => 2,
        B_IN_FOLDER => 3,
        B_AT_ROOT => 4,
        _ => 5,
    };
    entity(EntityKind::Bookmark(BookmarkEntity {
        created_at_ms: created(index),
        bookmark_uuid: uuid.into(),
        space_uuid: s(space),
        parent_uuid: s(parent),
        rank: s(rank),
        is_folder: uuid == B_FOLDER,
        title: s(title),
        url: s(url),
        secondary_url: s(""),
        secondary_title: s(""),
        ..Default::default()
    }))
}

/// The rows that the legacy peer published, as entities: the Profile, the
/// two Spaces, the folder and the three bookmarks, the Pin; each with the
/// content that `records_of(&Legacy::default())` holds.
fn published_entities() -> Vec<(commits::Kind, Vec<u8>)> {
    let space = |uuid: &str, name: &str, color: &str, icon: &str, rank: &str| {
        entity(EntityKind::Space(SpaceEntity {
            created_at_ms: created(i64::from(uuid == M6_SPACE)),
            space_uuid: uuid.into(),
            name: s(name),
            color_hex: s(color),
            icon_name: s(icon),
            rank: s(rank),
            profile_uuid: s(PROFILE),
            ..Default::default()
        }))
    };
    let mut settings = phi_core::wire::SettingEntity::default();
    for key in phi_core::settings::ALL {
        let value = key.default_value().unwrap_or_else(|| {
            phi_core::wire::Scalar::String(
                match key {
                    phi_core::settings::Key::PinScope => "profile",
                    _ => "default-space",
                }
                .into(),
            )
        });
        settings.values.insert(
            key.as_str().into(),
            SettingValue {
                value: Some(value),
                updated_at_ms: PUBLISHED,
                ..SettingValue::default()
            },
        );
    }
    vec![
        (
            commits::Kind::Settings,
            entity(EntityKind::Setting(settings)),
        ),
        (
            commits::Kind::Profile,
            entity(EntityKind::Profile(ProfileEntity {
                profile_uuid: PROFILE.into(),
                name: s("Me"),
                created_at_ms: created(0),
                ..Default::default()
            })),
        ),
        (
            commits::Kind::Space,
            space(
                "default-space",
                "Default",
                "#3A6FF8",
                "phi:phi-icon-view-grid-add",
                "U",
            ),
        ),
        (
            commits::Kind::Space,
            space(M6_SPACE, "M6Space", "#808080", "default", "V"),
        ),
        (
            commits::Kind::Bookmark,
            bookmark(
                B_FOLDER,
                "default-space",
                "",
                "U",
                "Folder",
                "https://example.com/",
            ),
        ),
        (
            commits::Kind::Bookmark,
            bookmark(
                B_IN_FOLDER,
                "default-space",
                B_FOLDER,
                "U",
                "InFolder",
                "https://in-folder.example/",
            ),
        ),
        (
            commits::Kind::Bookmark,
            bookmark(
                B_AT_ROOT,
                "default-space",
                "",
                "V",
                "AtRoot",
                "https://at-root.example/",
            ),
        ),
        (
            commits::Kind::Bookmark,
            bookmark(B_IN_M6, M6_SPACE, "", "U", "InM6", "https://in-m6.example/"),
        ),
        (
            commits::Kind::Pin,
            entity(EntityKind::PinTab(PinTabEntity {
                pin_uuid: PIN_LINEAGE.into(),
                created_at_ms: created(6),
                owner: PinOwner::Profile(PROFILE.into()),
                rank: s("U"),
                title: s("ImportedPin"),
                url: s("https://imported-pin.example/"),
                split_partner_uuid: s(""),
                ..Default::default()
            })),
        ),
    ]
}

/// The payload of the published bookmark `uuid`.
fn published_bookmark(uuid: &str) -> Vec<u8> {
    published_entities()
        .into_iter()
        .map(|(_, payload)| payload)
        .find(|payload| {
            matches!(
                PhiEntity::decode(payload).unwrap().kind,
                Some(EntityKind::Bookmark(ref b)) if b.bookmark_uuid == uuid
            )
        })
        .unwrap()
}

/// The rule that the legacy peer published in the whole-shape and the
/// deletion witnesses.
const RULE: &str = "6b1f1d2e-0000-4000-8000-000000000001";
fn published_rule() -> Vec<u8> {
    entity(EntityKind::UrlRule(phi_core::wire::UrlRuleEntity {
        rule_uuid: RULE.into(),
        host: s("live.example"),
        path_prefix: s(""),
        ask: Some(SettingValue {
            value: Some(phi_core::wire::Scalar::Bool(false)),
            updated_at_ms: PUBLISHED,
            ..SettingValue::default()
        }),
        target_space_uuid: s("default-space"),
        rank: s("U"),
        created_at_ms: created(20),
        ..Default::default()
    }))
}

/// The account of the legacy client: its key service (keys that a legacy
/// client created, the legacy device registered with its envelope of the
/// account key, the Phi data key, the Profile key record) and its sync
/// service with the rows that the legacy peer published. Returns them with
/// the account's recovery code.
fn legacy_account() -> (Service, sync_service::Service, String) {
    let standard = base64::engine::general_purpose::STANDARD;
    let ark = SymmetricKey::from_bytes(&ARK).unwrap();
    let entropy = RecoveryEntropy::from_bytes(&ENTROPY).unwrap();
    let salt = [9u8; 16];
    let sealed = seal_symmetric(&ARK, &recovery::derive_key(&entropy, &salt).unwrap()).unwrap();
    let mut service = Service {
        account: Some(serde_json::json!({
            "recovery_salt": standard.encode(salt),
            "kdf_version": "hkdf-sha256-v1",
            "kdf_params": {},
            "recovery_ark_envelope": standard.encode(sealed),
        })),
        ..Service::default()
    };
    let device = public(&LEGACY_KEY);
    service.devices.push(serde_json::json!({
        "device_key_id": device.id(),
        "public_key": standard.encode(device.as_bytes()),
        "name": "Legacy Mac",
        "platform": "macos",
        "status": "active",
        "ark_envelope": standard.encode(DeviceEnvelope::seal(&ark, &device).unwrap().envelope()),
    }));
    service.domain = Some(
        standard.encode(
            profiles::seal(
                &SymmetricKey::from_bytes(&DATA_KEY).unwrap(),
                "phi",
                None,
                &ark,
            )
            .unwrap(),
        ),
    );
    service.profiles.push((
        PROFILE.into(),
        standard.encode(
            profiles::seal(
                &SymmetricKey::from_bytes(&PROFILE_KEY).unwrap(),
                "Me",
                Some(true),
                &ark,
            )
            .unwrap(),
        ),
    ));
    let mut sync = sync_service::Service::default();
    sync.enroll(&[&device.id()]);
    for (kind, payload) in published_entities() {
        sync.seed(kind, &payload);
    }
    (
        service,
        sync,
        recovery::encode(&entropy).expose().to_owned(),
    )
}

/// The legacy cursor of a published owned item (`PhiOwnedItemCursor`): its
/// server row and the exact payload as both baselines, and its owner (a
/// bookmark's Space, a Pin's owner key; `PhiSyncEngine` refreshes it at
/// each snapshot), as a legacy client of the reviewed version writes it.
fn owned_cursor(sync: &sync_service::Service, payload: &[u8]) -> serde_json::Value {
    let row = &sync.rows[&tag(payload)];
    let owner = match PhiEntity::decode(payload).unwrap().kind.unwrap() {
        EntityKind::Bookmark(b) => phi_core::wire::value(&b.space_uuid).str().to_owned(),
        EntityKind::PinTab(_) => PROFILE.to_owned(),
        EntityKind::UrlRule(r) => phi_core::wire::value(&r.target_space_uuid).str().to_owned(),
        other => panic!("{other:?}"),
    };
    serde_json::json!({
        "entityId": row.id,
        "ownerUuid": owner,
        "version": row.version,
        "reconciled": b64(payload),
        "server": b64(payload),
        "pendingTombstone": false,
        "pendingDelete": false,
        "deleteDecidedAtMs": 0,
        "deleteRejectRounds": 0,
    })
}

/// The inner bytes of a Space's or a Profile's envelope: the bare entity
/// that the legacy client keeps as its baseline.
fn bare(payload: &[u8]) -> Vec<u8> {
    match PhiEntity::decode(payload).unwrap().kind.unwrap() {
        EntityKind::Space(space) => space.encode(),
        EntityKind::Profile(profile) => profile.encode(),
        other => panic!("{other:?}"),
    }
}

fn metadata_cursor(sync: &sync_service::Service, payload: &[u8]) -> serde_json::Value {
    let row = &sync.rows[&tag(payload)];
    serde_json::json!({
        "entityId": row.id,
        "version": row.version,
        "reconciled": b64(&bare(payload)),
        "server": b64(&bare(payload)),
        "pendingDelete": false,
        "deleteRejectRounds": 0,
        "pendingTombstone": false,
    })
}

/// The legacy sync state of the imported device, as JSON values that a
/// witness may change before the records are made: the three cursor files,
/// the marker file, and the account defaults.
pub(super) struct SyncState {
    pub(super) bookmarks: serde_json::Value,
    pub(super) pins: serde_json::Value,
    pub(super) rules: Option<serde_json::Value>,
    pub(super) marker: serde_json::Value,
    pub(super) spaces: serde_json::Value,
    pub(super) space_mappings: serde_json::Value,
    pub(super) profile_mappings: serde_json::Value,
    pub(super) enrollment: Option<serde_json::Value>,
    /// Further account defaults, each as its key and JSON.
    pub(super) defaults: Vec<(&'static str, serde_json::Value)>,
}

/// The state of a legacy device that published every row of the account
/// and is paired, with the account's birthday.
fn synced_state(sync: &sync_service::Service) -> SyncState {
    let entities = published_entities();
    let payload = |kind: commits::Kind, n: usize| {
        entities
            .iter()
            .filter(|(k, _)| *k == kind)
            .nth(n)
            .unwrap()
            .1
            .clone()
    };
    let bookmark_cursors: serde_json::Map<String, serde_json::Value> =
        [B_FOLDER, B_IN_FOLDER, B_AT_ROOT, B_IN_M6]
            .iter()
            .enumerate()
            .map(|(n, uuid)| {
                (
                    (*uuid).to_owned(),
                    owned_cursor(sync, &payload(commits::Kind::Bookmark, n)),
                )
            })
            .collect();
    let mut profile_cursor = metadata_cursor(sync, &payload(commits::Kind::Profile, 0));
    profile_cursor["tombstoneDeferRounds"] = 0.into();
    profile_cursor["localNameAtBaseline"] = "Me".into();
    let mut default_space = metadata_cursor(sync, &payload(commits::Kind::Space, 0));
    default_space["hidden"] = false.into();
    let mut m6_space = metadata_cursor(sync, &payload(commits::Kind::Space, 1));
    m6_space["hidden"] = false.into();
    SyncState {
        bookmarks: serde_json::json!({"formatVersion": 1, "cursors": bookmark_cursors}),
        pins: serde_json::json!({"formatVersion": 1, "cursors": {
            format!("{PIN_LINEAGE}:{PROFILE}"): owned_cursor(sync, &payload(commits::Kind::Pin, 0)),
        }}),
        rules: None,
        marker: serde_json::json!({
            "formatVersion": 1,
            "marker": b64(b"v1|legacy"),
            "storeBirthday": sync.birthday(),
        }),
        spaces: serde_json::json!({
            "formatVersion": 2,
            "inboundAcceptanceVersion": 1,
            "cursors": {"default-space": default_space, M6_SPACE: m6_space},
            "profileCursors": {PROFILE: profile_cursor},
            "drainInProgress": false,
            "hasDrainedFullReplay": true,
            "hadRecords": true,
            "spaceSectionEnabled": true,
            "markerMovedWhileGateShut": false,
            "didReplayForEmptyTable": false,
            "unreadableTagHashes": {},
            "bookmarksHadRecords": true,
            "pinsHadRecords": true,
            "urlRulesHadRecords": false,
            "lastEnrollmentReplayToken": REPLAY_TOKEN,
            "lastDrainedBirthday": sync.birthday(),
            "bookmarksReplayedForEmptyTable": false,
            "pinsReplayedForEmptyTable": false,
            "urlRulesReplayedForEmptyTable": false,
            "profilesReplayedForEmptyTable": false,
            "unmatchedTombstones": [],
        }),
        space_mappings: serde_json::json!({"m6space": M6_SPACE}),
        profile_mappings: serde_json::json!({"Default": PROFILE}),
        enrollment: Some(serde_json::json!({
            "version": 1,
            "deviceKeyID": public(&LEGACY_KEY).id(),
            "paired": true,
            "spaceReplayToken": REPLAY_TOKEN,
            "recoveryConfirmationRequired": false,
        })),
        defaults: Vec::new(),
    }
}

/// A binary property list whose one object is `data`, as the legacy client
/// keeps a codable value in its account's defaults.
fn plist_data(data: &[u8]) -> Vec<u8> {
    let mut out = b"bplist00".to_vec();
    out.push(0x4F);
    out.push(0x13);
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
    let offset_table = out.len() as u64;
    out.extend_from_slice(&8u64.to_be_bytes()[7..]);
    let mut trailer = vec![0u8; 6];
    trailer.extend_from_slice(&[1, 1]);
    trailer.extend_from_slice(&1u64.to_be_bytes());
    trailer.extend_from_slice(&0u64.to_be_bytes());
    trailer.extend_from_slice(&offset_table.to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

fn file_record(name: &str, value: &serde_json::Value) -> Record {
    Record {
        handle: file_part_handle(FileKind::MacSync, name, 0),
        body: Body::FilePart(FilePart {
            kind: FileKind::MacSync,
            name: name.into(),
            offset: 0,
            content: serde_json::to_vec(value).unwrap(),
        }),
        extensions: Vec::new(),
    }
}

fn account_default(key: &str, value: &serde_json::Value) -> Record {
    Record {
        handle: default_handle(DefaultsDomain::Account, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Account,
            key: key.into(),
            value: plist_data(&serde_json::to_vec(value).unwrap()),
        }),
        extensions: Vec::new(),
    }
}

/// The records of the legacy device: `records_of(legacy)` with the sync
/// identities of its published bookmarks, and its sync state.
pub(super) fn synced_records(legacy: &Legacy, state: &SyncState) -> Vec<Record> {
    let mut records = records_of(legacy);
    for record in records.iter_mut() {
        if let Body::MacTab(tab) = &mut record.body {
            tab.sync_id = match tab.guid.as_str() {
                "folder" => Some(B_FOLDER.into()),
                "in-folder" => Some(B_IN_FOLDER.into()),
                "at-root" => Some(B_AT_ROOT.into()),
                "in-m6" => Some(B_IN_M6.into()),
                _ => tab.sync_id.take(),
            };
        }
    }
    records.push(file_record("bookmarks-cursors.json", &state.bookmarks));
    records.push(file_record("pins-cursors.json", &state.pins));
    if let Some(rules) = &state.rules {
        records.push(file_record("urlrules-cursors.json", rules));
    }
    records.push(file_record("marker.json", &state.marker));
    records.push(account_default("sync.phiSpaces", &state.spaces));
    records.push(account_default(
        "sync.spaceGlobalUuids",
        &state.space_mappings,
    ));
    records.push(account_default(
        "sync.profileGlobalUuids",
        &state.profile_mappings,
    ));
    if let Some(enrollment) = &state.enrollment {
        records.push(account_default("sync.pairingEnrollment", enrollment));
    }
    for (key, value) in &state.defaults {
        records.push(account_default(key, value));
    }
    records
}

/// What an import of `records` ended with: the store mounted, or the answer
/// of the first step that was not done.
enum Imported {
    Mounted(Box<Host>),
    Stopped(Box<MigrationAnswer>),
}

fn import(records: Vec<Record>) -> Imported {
    import_disposed(records).0
}

/// [`import`], with the dispositions that the build answered.
fn import_disposed(records: Vec<Record>) -> (Imported, Vec<Disposition>) {
    let mut dispositions = Vec::new();
    let account = Account::new();
    let runtime = Runtime::new();
    let export = export(records);
    let mut config = account.config();
    config.migration = true;
    let handle = runtime.open(config).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Mount(MountStatus::Migration(_))
    ));
    let steps = [
        MigrationWork::Begin {
            migration: IMPORT,
            source: Source {
                digest: [5; 32],
                kind: JournalSource::Mac,
                schema_version: 15,
            },
        },
        MigrationWork::SubmitManifest {
            migration: IMPORT,
            manifest: export.manifest.clone(),
        },
        MigrationWork::ImportChunk {
            migration: IMPORT,
            export_digest: export.digest,
            index: 0,
            chunk: export.chunks[0].clone(),
        },
        MigrationWork::BuildTarget {
            migration: IMPORT,
            export_digest: export.digest,
        },
        MigrationWork::VerifyTarget {
            migration: IMPORT,
            export_digest: export.digest,
        },
    ];
    let mut verification = None;
    for work in steps {
        let answer = migration_step(&runtime, handle, work);
        let attempt = answer.status.as_ref().and_then(|s| s.attempt.as_ref());
        if answer.outcome != MigrationOutcome::Done
            || attempt.is_some_and(|a| a.stage == phi_store::migration::Stage::Blocked)
        {
            let _ = close(&runtime, handle);
            return (Imported::Stopped(Box::new(answer)), dispositions);
        }
        if let Some(a) = attempt
            && !a.dispositions.is_empty()
        {
            dispositions = a.dispositions.clone();
        }
        verification = attempt.and_then(|a| a.verification_digest);
    }
    let answer = migration_step(
        &runtime,
        handle,
        MigrationWork::ActivateTarget {
            migration: IMPORT,
            verification_digest: verification.unwrap(),
        },
    );
    assert_eq!(answer.outcome, MigrationOutcome::Done, "{answer:?}");
    let _ = close(&runtime, handle);
    let handle = runtime.open(account.config()).unwrap();
    let store = match next(&runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    let natives = vec![NativeProfileName {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Me".into(),
        device_only: false,
    }];
    (
        Imported::Mounted(Box::new(Host::mounted(
            account, runtime, handle, store, natives,
        ))),
        dispositions,
    )
}

/// [`imported_in`], with the dispositions that the build answered.
fn imported_disposed(
    service: Service,
    sync: sync_service::Service,
    records: Vec<Record>,
) -> (Host, Vec<(RefusalReason, RefusedRecordKind, Action)>) {
    let (imported, dispositions) = import_disposed(records);
    let mut host = match imported {
        Imported::Mounted(host) => *host,
        Imported::Stopped(answer) => panic!("{answer:?}"),
    };
    host.service = service;
    host.sync = sync;
    host.key = LEGACY_KEY;
    let dispositions = dispositions
        .iter()
        .map(|d| (d.reason, d.record, d.action))
        .collect();
    (host, dispositions)
}

/// The imported device in its legacy account, mounted.
fn imported_in(service: Service, sync: sync_service::Service, records: Vec<Record>) -> Host {
    let mut host = match import(records) {
        Imported::Mounted(host) => *host,
        Imported::Stopped(answer) => panic!("{answer:?}"),
    };
    host.service = service;
    host.sync = sync;
    host.key = LEGACY_KEY;
    host
}

/// The tags of every entry that the sync service took from a commit, with
/// how many times each came.
fn committed(sync: &sync_service::Service) -> std::collections::BTreeMap<String, usize> {
    let mut out = std::collections::BTreeMap::new();
    for delivery in &sync.deliveries {
        for entry in commits::Request::restore(&delivery.body).unwrap().entries() {
            *out.entry(entry.tag.clone()).or_default() += 1;
        }
    }
    out
}

/// The account's live bookmark titles (not folders), sorted.
fn account_titles(sync: &sync_service::Service) -> Vec<String> {
    let mut titles: Vec<String> = sync
        .entities(commits::Kind::Bookmark)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::Bookmark(b)) if !b.is_folder => {
                Some(phi_core::wire::value(&b.title).str().to_owned())
            }
            _ => None,
        })
        .collect();
    titles.sort();
    titles
}

impl Host {
    /// Renames the only bookmark titled `title` in its Space.
    fn retitles_bookmark(&mut self, title: &str, to: &str) {
        use phi_core::bookmarks::editing::{EditBookmark, Patch};
        let row = self
            .bookmark_rows()
            .into_iter()
            .find(|row| row.title == title)
            .unwrap();
        self.next_operation += 1;
        let edited = self.commands(
            self.next_operation,
            Command::EditBookmark(EditBookmark {
                id: row.id,
                owner: row.owner,
                title: Some(to.into()),
                url: None,
                empty_title: phi_core::commands::EmptyTitle::Preserve,
                secondary_url: Patch::Keep,
                secondary_title: Patch::Keep,
                layout: Patch::Keep,
                icon: None,
                assets: [Patch::Keep, Patch::Keep],
                extra_panes: Patch::Keep,
            }),
        );
        assert!(matches!(edited, Outcome::Changed(_)), "{edited:?}");
    }
}

/// (i) An imported synced device and the legacy peer converge: the unlock
/// binds the legacy key without a new key or registration, the replay lands
/// the account's rows over the carried cursors, nothing is published again
/// and nothing doubles; a later edit of the peer reaches the device and an
/// edit of the device reaches the account, each once.
#[test]
fn an_imported_synced_device_and_the_legacy_peer_converge() {
    let (service, sync, _) = legacy_account();
    let state = synced_state(&sync);
    let rows = sync.rows.len();
    let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert!(!asked.iter().any(|a| a == "create key"), "{asked:?}");
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(b.service.devices.len(), 1);
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
    assert_eq!(b.pin_family().2, ["ImportedPin"]);
    assert_eq!(b.space_names(), ["Default", "M6Space"]);
    // Nothing was published again: no row was added and no entry was sent.
    assert_eq!(
        b.sync.rows.len(),
        rows,
        "{:?}",
        b.sync
            .rows
            .values()
            .map(|r| (&r.kind, &r.tag))
            .collect::<Vec<_>>()
    );
    assert_eq!(committed(&b.sync), Default::default(), "{asked:?}");
    // The peer renames a bookmark; the device renames another one.
    b.sync.revise(&entity(EntityKind::Bookmark(BookmarkEntity {
        title: Some(SettingValue::string("ByPeer", 1_800_000_000_000)),
        ..match PhiEntity::decode(&published_bookmark(B_AT_ROOT))
            .unwrap()
            .kind
            .unwrap()
        {
            EntityKind::Bookmark(b) => b,
            _ => unreachable!(),
        }
    })));
    b.syncs();
    assert_eq!(b.leaf_titles(), ["ByPeer", "InFolder", "InM6"]);
    b.retitles_bookmark("InFolder", "ByDevice");
    b.syncs();
    assert_eq!(b.leaf_titles(), ["ByDevice", "ByPeer", "InM6"]);
    assert_eq!(account_titles(&b.sync), b.leaf_titles());
    assert_eq!(b.sync.rows.len(), rows);
    let sent = committed(&b.sync);
    assert_eq!(
        sent.into_iter().collect::<Vec<_>>(),
        [(tag(&published_bookmark(B_IN_FOLDER)), 1)]
    );
}

/// Removes the tab `guid` from the records, with every reference to it.
fn drop_tab(records: &mut Vec<Record>, guid: &str) {
    records.retain(|r| !matches!(&r.body, Body::MacTab(t) if t.guid == guid));
    for record in records.iter_mut() {
        match &mut record.body {
            Body::MacTab(t) => t.children.retain(|c| c != guid.as_bytes()),
            Body::MacProfile(p) => p.tabs.retain(|c| c != guid.as_bytes()),
            _ => {}
        }
    }
}

/// Gives the tab `guid` the title `title`, as a local edit of the legacy
/// client that it had not published.
fn retitle(records: &mut [Record], guid: &str, title: &str) {
    for record in records.iter_mut() {
        if let Body::MacTab(t) = &mut record.body
            && t.guid == guid
        {
            t.title = title.into();
        }
    }
}

/// The kinds of the entries that the sync service took, in order.
fn committed_kinds(sync: &sync_service::Service) -> Vec<commits::Kind> {
    sync.deliveries
        .iter()
        .flat_map(|d| {
            commits::Request::restore(&d.body)
                .unwrap()
                .entries()
                .iter()
                .map(|e| e.kind)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The account's live Pin titles, sorted.
fn account_pins(sync: &sync_service::Service) -> Vec<String> {
    let mut titles: Vec<String> = sync
        .entities(commits::Kind::Pin)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::PinTab(p)) => Some(phi_core::wire::value(&p.title).str().to_owned()),
            _ => None,
        })
        .collect();
    titles.sort();
    titles
}

/// A peer's edit of the bookmark `uuid`: its title `title`, stamped after
/// every stamp of the fixture.
fn peer_retitled(uuid: &str, title: &str) -> Vec<u8> {
    let Some(EntityKind::Bookmark(b)) = PhiEntity::decode(&published_bookmark(uuid)).unwrap().kind
    else {
        unreachable!()
    };
    entity(EntityKind::Bookmark(BookmarkEntity {
        title: Some(SettingValue::string(title, 1_800_000_000_000)),
        ..b
    }))
}

/// (ii) What the legacy client had not published yet (a local title edit,
/// a local deletion with its cursor's pending deletion, a bookmark made
/// after its last round) is published exactly once, and a later round sends
/// nothing again.
#[test]
fn unpublished_legacy_work_is_published_exactly_once() {
    let (service, mut sync, _) = legacy_account();
    sync.seed(commits::Kind::UrlRule, &published_rule());
    let mut state = synced_state(&sync);
    let decided = 1_758_400_000_000i64;
    for pending in [
        &mut state.bookmarks["cursors"][B_IN_M6],
        &mut state.pins["cursors"][format!("{PIN_LINEAGE}:{PROFILE}")],
    ] {
        pending["pendingDelete"] = true.into();
        pending["deleteDecidedAtMs"] = decided.into();
    }
    let mut rule = owned_cursor(&sync, &published_rule());
    rule["pendingDelete"] = true.into();
    rule["deleteDecidedAtMs"] = decided.into();
    state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {RULE: rule}}));
    let rows = sync.rows.len();
    let mut records = synced_records(
        &Legacy {
            bookmarks: vec![("NewHere", "https://new-here.example/", None)],
            // The legacy client keeps a deleted rule with its date.
            rules: vec![("rule-live", RULE, "live.example", true)],
            ..Legacy::default()
        },
        &state,
    );
    drop_tab(&mut records, "in-m6");
    drop_tab(&mut records, "pin");
    retitle(&mut records, "at-root", "EditedHere");
    let mut b = imported_in(service, sync, records);
    assert_eq!(b.leaf_titles(), ["EditedHere", "InFolder", "NewHere"]);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    let sent = committed(&b.sync);
    let pin = published_entities()
        .into_iter()
        .find(|(k, _)| *k == commits::Kind::Pin)
        .unwrap()
        .1;
    for deleted in [published_bookmark(B_IN_M6), pin, published_rule()] {
        assert_eq!(sent.get(&tag(&deleted)), Some(&1), "{asked:?}");
        assert!(b.sync.rows[&tag(&deleted)].deleted);
    }
    assert_eq!(sent.get(&tag(&published_bookmark(B_AT_ROOT))), Some(&1));
    assert_eq!(sent.len(), 5, "{sent:?} {asked:?}");
    assert!(sent.values().all(|n| *n == 1), "{sent:?}");
    assert_eq!(
        account_titles(&b.sync),
        ["EditedHere", "InFolder", "NewHere"]
    );
    // Each deletion is a tombstone of its row; the new bookmark is the one
    // row added. Nothing deleted comes back.
    assert_eq!(b.sync.rows.len(), rows + 1);
    b.syncs();
    assert_eq!(committed(&b.sync), sent);
    assert_eq!(b.leaf_titles(), ["EditedHere", "InFolder", "NewHere"]);
    assert_eq!(b.pin_family().2, Vec::<String>::new());
    assert_eq!(b.rule_hosts(), Vec::<String>::new());
}

/// (iii) The full replay drains before the first publication (the pull pages
/// of every row come before the first commit), and a cursor older than the
/// server's row skips nothing: the three inbound states that the import does
/// not carry (ruling R4) are re-delivered and land by the core's rules. A
/// cursor whose legacy client held the newer row unapplied (`pendingApply`),
/// a server tombstone that it held unlanded (`pendingTombstone`), and a Pin
/// that it parked for its scope; plus a plain stale cursor.
#[test]
fn the_replay_drains_first_and_a_stale_cursor_skips_no_server_row() {
    let (service, mut sync, _) = legacy_account();
    let mut state = synced_state(&sync);
    // After the legacy client's last pull, the peer renamed the folder (a
    // plain stale cursor) and InFolder (held unapplied), deleted InM6 (held
    // unlanded) and pinned a page in the Space M6Space (parked: the scope is
    // the Profile's).
    sync.revise(&peer_retitled(B_FOLDER, "PeerFolder"));
    let held = peer_retitled(B_IN_FOLDER, "PeerInFolder");
    sync.revise(&held);
    state.bookmarks["cursors"][B_IN_FOLDER]["pendingApply"] = b64(&held).into();
    sync.tombstone(&tag(&published_bookmark(B_IN_M6)));
    state.bookmarks["cursors"][B_IN_M6]["pendingTombstone"] = true.into();
    let parked = entity(EntityKind::PinTab(PinTabEntity {
        pin_uuid: "lineage-parked".into(),
        owner: PinOwner::Space(M6_SPACE.into()),
        rank: s("U"),
        title: s("ParkedPin"),
        url: s("https://parked.example/"),
        split_partner_uuid: s(""),
        created_at_ms: created(7),
        ..Default::default()
    }));
    sync.seed(commits::Kind::Pin, &parked);
    let row = &sync.rows[&tag(&parked)];
    state.pins["cursors"][format!("lineage-parked:{M6_SPACE}")] = serde_json::json!({
        "entityId": row.id,
        "version": row.version,
        "pendingApply": b64(&parked),
        "parkedForScope": true,
        "parkReason": "ineligibleSpaceOwner",
        "pendingTombstone": false,
        "pendingDelete": false,
        "deleteDecidedAtMs": 0,
        "deleteRejectRounds": 0,
    });
    let rows = sync.rows.len();
    let mut records = synced_records(&Legacy::default(), &state);
    retitle(&mut records, "at-root", "EditedHere");
    let mut b = imported_in(service, sync, records);
    b.pull_limit = 2;
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    let first_commit = asked.iter().position(|a| a.starts_with("commit")).unwrap();
    let pulls = asked[..first_commit]
        .iter()
        .filter(|a| *a == "pull")
        .count();
    assert!(pulls >= rows.div_ceil(2), "{asked:?}");
    assert_eq!(b.leaf_titles(), ["EditedHere", "PeerInFolder"]);
    assert!(
        b.bookmark_rows()
            .iter()
            .any(|r| r.folder && r.title == "PeerFolder")
    );
    assert_eq!(b.pin_family().2, ["ImportedPin"]);
    // Only the device's own edit was sent: nothing that the peer changed was
    // overwritten, InM6 was not raised again, the parked Pin not re-sent.
    let sent = committed(&b.sync);
    assert_eq!(
        sent.into_iter().collect::<Vec<_>>(),
        [(tag(&published_bookmark(B_AT_ROOT)), 1)]
    );
    assert_eq!(b.sync.rows.len(), rows);
    assert_eq!(account_titles(&b.sync), ["EditedHere", "PeerInFolder"]);
}

/// (iv) A family with legacy sync state beside a family without any (here
/// the URL rules, whose cursor file the legacy client never wrote): the
/// synced bookmarks and Pin are not sent again, and the rule takes the state
/// of a create (M6-4a) and is published once.
#[test]
fn a_family_without_sync_state_beside_families_with_it() {
    let (service, sync, _) = legacy_account();
    let state = synced_state(&sync);
    let records = synced_records(
        &Legacy {
            rules: vec![(
                "rule-live",
                "6b1f1d2e-0000-4000-8000-000000000001",
                "live.example",
                false,
            )],
            ..Legacy::default()
        },
        &state,
    );
    let mut b = imported_in(service, sync, records);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed_kinds(&b.sync), [commits::Kind::UrlRule]);
    let hosts: Vec<String> = b
        .sync
        .rules()
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::UrlRule(r)) => Some(phi_core::wire::value(&r.host).str().to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(hosts, ["live.example"]);
    b.syncs();
    assert_eq!(committed_kinds(&b.sync), [commits::Kind::UrlRule]);
    assert_eq!(b.rule_hosts(), ["live.example"]);
}

/// (v) Negative controls on the real path: sync state that this build used
/// to refuse, each from its own part, imports as shown (its bookkeeping
/// dropped and counted, nothing sent twice or deleted); the settings of
/// another account (`phi.sync.cursorAccount`), kept as evidence and never
/// sent; and a missing device key, with which the store shows its data and
/// sends nothing.
#[test]
fn negative_controls_are_refused_by_class_or_kept_apart() {
    use phi_core::legacy_import::{RefusalReason as R, RefusedRecordKind as K};
    let (service, sync, _) = legacy_account();
    // Since import as shown (ABI 1.70) these are no longer refused: the
    // bookkeeping that cannot be used is dropped, the content stays, and
    // nothing is published twice or deleted. The planner's refusals are
    // witnessed in phi-core.
    // A Pin cursor whose owner names no Profile, Space or the app, with the
    // baseline of a real cursor.
    let mut state = synced_state(&sync);
    state.pins["cursors"]["lineage-pin:unknown-owner"] =
        state.pins["cursors"][format!("{PIN_LINEAGE}:{PROFILE}")].clone();
    // A cursor file of another format.
    let mut other_format = synced_state(&sync);
    other_format.bookmarks["formatVersion"] = 2.into();
    // A bookmark's sync identity that no cursor holds (the legacy client's
    // crash window).
    let mut missing = synced_state(&sync);
    missing.bookmarks["cursors"]
        .as_object_mut()
        .unwrap()
        .remove(B_AT_ROOT);
    let rows = sync.rows.len();
    let mut account = Some((service, sync));
    for (state, expected) in [
        (
            state,
            vec![(
                R::PinCursorOwnerUnmapped,
                K::FilePart,
                Action::BookkeepingDropped,
            )],
        ),
        (
            other_format,
            vec![(
                R::SyncPartFormatUnknown,
                K::FilePart,
                Action::BookkeepingDropped,
            )],
        ),
        (missing, Vec::new()),
    ] {
        let (service, sync) = account.take().unwrap();
        let (mut b, dispositions) =
            imported_disposed(service, sync, synced_records(&Legacy::default(), &state));
        assert_eq!(dispositions, expected);
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
        assert_eq!(b.pin_family().2, ["ImportedPin"]);
        assert_eq!(b.sync.rows.len(), rows, "{asked:?}");
        assert!(b.sync.rows.values().all(|r| !r.deleted));
        let (service, sync, _) = legacy_account();
        account = Some((service, sync));
    }
    let (service, sync, _) = legacy_account();

    // Another account's settings: no register, nothing sent for them.
    let state = synced_state(&sync);
    let mut records = synced_records(&Legacy::default(), &state);
    records.extend(device_settings("someone-else", &sync, true));
    let mut b = imported_in(service, sync, records);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed_kinds(&b.sync), []);
    let (service, sync) = (std::mem::take(&mut b.service), std::mem::take(&mut b.sync));

    // No device key: the data is there, nothing is asked of the service.
    let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
    let (start, asked) = b.unlocks_with(None);
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(asked, ["read key"]);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::DeviceKeyMissing));
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
    assert_eq!(b.pin_family().2, ["ImportedPin"]);
    assert!(b.sync.deliveries.is_empty());
}

/// Moves the URL rule `id` of `records` to a Space that the export does not
/// hold, as the legacy client leaves a deleted Space's rules.
fn to_missing_space(records: &mut [Record], id: &str) {
    for record in records.iter_mut() {
        if let Body::MacUrlRule(rule) = &mut record.body
            && rule.id == id
        {
            rule.space_id = "deleted-space".into();
        }
    }
}

/// A deleted URL rule whose Space the user deleted (the legacy client keeps
/// it until its tombstone is published). While the account still awaits its
/// deletion (a carried cursor with a pending deletion), the Store cannot
/// publish the tombstone (it does so only from the rule's row or from its own
/// record of the Space's removal): since import as shown the rule is dropped
/// and the pending deletion is given up and counted, and nothing is sent for
/// it. When nothing is owed (never published, or its deletion final), the
/// rule is not imported, the store mounts and nothing of it is sent. A live
/// rule of a missing Space, which the legacy client never routed, is dropped
/// although shown and counted; nothing is sent for it either.
#[test]
fn a_deleted_rule_of_a_deleted_space_is_dropped_unless_the_account_awaits_its_deletion() {
    use phi_core::legacy_import::{RefusalReason as R, RefusedRecordKind as K};
    let deleted = |live: bool| Legacy {
        rules: vec![("rule-live", RULE, "live.example", !live)],
        ..Legacy::default()
    };
    // Owed: the cursor holds the deletion, not yet published.
    for (live, pending, expected) in [
        (
            false,
            true,
            (
                R::RuleTombstoneSpaceMissing,
                K::UrlRule,
                Action::PendingDeletionGivenUp,
            ),
        ),
        // A live rule of a missing Space, with the same cursor.
        (
            true,
            false,
            (
                R::RuleSpaceMissing,
                K::UrlRule,
                Action::DroppedAlthoughShown,
            ),
        ),
    ] {
        let (service, mut sync, _) = legacy_account();
        sync.seed(commits::Kind::UrlRule, &published_rule());
        let mut state = synced_state(&sync);
        let mut cursor = owned_cursor(&sync, &published_rule());
        cursor["pendingDelete"] = pending.into();
        if pending {
            cursor["deleteDecidedAtMs"] = 1_758_400_000_000i64.into();
        }
        state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {RULE: cursor}}));
        let rows = sync.rows.len();
        let mut records = synced_records(&deleted(live), &state);
        to_missing_space(&mut records, "rule-live");
        let (mut b, dispositions) = imported_disposed(service, sync, records);
        assert!(dispositions.contains(&expected), "{dispositions:?}");
        assert_eq!(b.rule_hosts(), Vec::<String>::new());
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
        assert_eq!(b.sync.rows.len(), rows);
        assert!(b.sync.rows.values().all(|r| !r.deleted));
    }

    // Not owed: the deletion is final (the legacy cursor names its date).
    let (service, mut sync, _) = legacy_account();
    sync.seed(commits::Kind::UrlRule, &published_rule());
    let mut state = synced_state(&sync);
    let mut cursor = owned_cursor(&sync, &published_rule());
    cursor["deletedAtMs"] = 1_758_400_000_000i64.into();
    state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {RULE: cursor}}));
    let rows = sync.rows.len();
    let mut records = synced_records(&deleted(false), &state);
    to_missing_space(&mut records, "rule-live");
    let mut b = imported_in(service, sync, records);
    assert_eq!(b.rule_hosts(), Vec::<String>::new());
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
    assert_eq!(b.sync.rows.len(), rows);

    // Not owed: never published (no cursor file for the rules).
    let (service, sync, _) = legacy_account();
    let state = synced_state(&sync);
    let mut records = synced_records(&deleted(false), &state);
    to_missing_space(&mut records, "rule-live");
    let mut b = imported_in(service, sync, records);
    assert_eq!(b.rule_hosts(), Vec::<String>::new());
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
}

/// The content of the `sync/` file `name`, replaced by `content`.
fn file_text(records: &mut [Record], name: &str, content: String) {
    for record in records.iter_mut() {
        if let Body::FilePart(p) = &mut record.body
            && p.name == name
        {
            p.content = content.into_bytes();
            return;
        }
    }
    panic!("no file {name}");
}

/// A deletion that the legacy client would not send is not sent by the
/// import: of two contradicting cursors of one identity that client reads the
/// first, and it sends no deletion of a cursor that holds a deletion date.
/// Both are counted. Nor does it send one of a cursor without a server ID or a
/// version. The bookmark has no row here, so a deletion that was carried would
/// reach the account at the first round.
#[test]
fn a_deletion_that_the_legacy_client_would_not_send_is_not_sent() {
    let malformed = RefusalReason::SyncPartMalformed;
    let inconsistent = RefusalReason::BookmarkCursorDeleteInconsistent;
    for (case, sends, reason) in [
        ("live, then deleted", false, malformed),
        ("deleted, then live", true, malformed),
        ("an escaped spelling", false, malformed),
        ("a repeated table", false, malformed),
        ("a repeated member", false, malformed),
        ("deleted at a date", false, inconsistent),
        ("no server ID", false, inconsistent),
        ("no version", false, inconsistent),
        ("neither", false, inconsistent),
    ] {
        let (service, sync, _) = legacy_account();
        let mut state = synced_state(&sync);
        let live = state.bookmarks["cursors"][B_IN_M6].clone();
        let mut deleted = live.clone();
        deleted["pendingDelete"] = true.into();
        deleted["deleteDecidedAtMs"] = 1_758_400_000_000i64.into();
        let others = state.bookmarks["cursors"].as_object_mut().unwrap();
        others.remove(B_IN_M6);
        let others = serde_json::to_string(others).unwrap();
        let others = others.trim_start_matches('{').trim_end_matches('}');
        // Balanced again: the last cursor's own brace was trimmed as well.
        let others = format!("{others}}}");
        let escaped = format!("\\u{:04x}{}", B_IN_M6.as_bytes()[0], &B_IN_M6[1..]);
        let cursors = match case {
            "live, then deleted" => {
                format!(r#"{{"{B_IN_M6}":{live},{others},"{B_IN_M6}":{deleted}}}"#)
            }
            "deleted, then live" => {
                format!(r#"{{"{B_IN_M6}":{deleted},{others},"{B_IN_M6}":{live}}}"#)
            }
            "an escaped spelling" => {
                format!(r#"{{"{B_IN_M6}":{live},{others},"{escaped}":{deleted}}}"#)
            }
            "a repeated table" => format!(
                r#"{{"{B_IN_M6}":{live},{others}}},"cursors":{{"{B_IN_M6}":{deleted},{others}}}"#
            ),
            "a repeated member" => {
                let twice = live
                    .to_string()
                    .replacen('{', r#"{"pendingDelete":false,"#, 1)
                    .replace(
                        r#""pendingDelete":false,"pendingTombstone""#,
                        r#""pendingDelete":true,"pendingTombstone""#,
                    );
                format!(r#"{{"{B_IN_M6}":{twice},{others}}}"#)
            }
            _ => {
                match case {
                    "no server ID" => deleted["entityId"] = "".into(),
                    "no version" => deleted["version"] = 0.into(),
                    "neither" => {
                        deleted["entityId"] = "".into();
                        deleted["version"] = 0.into();
                    }
                    _ => deleted["deletedAtMs"] = 1_758_400_000_000i64.into(),
                }
                format!(r#"{{"{B_IN_M6}":{deleted},{others}}}"#)
            }
        };
        let mut records = synced_records(&Legacy::default(), &state);
        drop_tab(&mut records, "in-m6");
        file_text(
            &mut records,
            "bookmarks-cursors.json",
            format!(r#"{{"formatVersion":1,"cursors":{cursors}}}"#),
        );
        let (mut b, dispositions) = imported_disposed(service, sync, records);
        assert!(
            dispositions.iter().any(|d| d.0 == reason),
            "{case}: {dispositions:?}"
        );
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        let row = tag(&published_bookmark(B_IN_M6));
        assert_eq!(b.sync.rows[&row].deleted, sends, "{case}: {asked:?}");
        assert_eq!(
            committed(&b.sync).len(),
            usize::from(sends),
            "{case}: {asked:?}"
        );
        // What was not deleted is delivered again and shown.
        assert_eq!(
            b.leaf_titles().contains(&"InM6".to_owned()),
            !sends,
            "{case}"
        );
    }
}

/// A pending deletion whose decision has no time, or one before the entity
/// that the device deleted, neither stops the sync of the other rows nor loses
/// the deletion: the account's unchanged copy is deleted, as the legacy client
/// deletes it, and a copy that a peer edited since comes back. Without a
/// baseline nothing tells which of the two the copy is, so it comes back.
fn deletes_without_a_usable_time(item: &str) {
    let pin = published_entities()
        .into_iter()
        .find(|(k, _)| *k == commits::Kind::Pin)
        .unwrap()
        .1;
    let usable = PUBLISHED + 1;
    for decided in [0, PUBLISHED - 1, PUBLISHED, usable] {
        for (baseline, edited) in [
            ("both", false),
            ("both", true),
            ("no server copy", false),
            ("no baseline", false),
            ("neither", false),
        ] {
            let case = format!("{item}, decided {decided}, {baseline}, edited {edited}");
            let (service, mut sync, _) = legacy_account();
            sync.seed(commits::Kind::UrlRule, &published_rule());
            let mut state = synced_state(&sync);
            state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {
                RULE: owned_cursor(&sync, &published_rule()),
            }}));
            let deleted = match item {
                "in a Space" => vec![published_bookmark(B_IN_M6)],
                "at a root" => vec![published_bookmark(B_AT_ROOT)],
                "in a folder" => vec![published_bookmark(B_IN_FOLDER)],
                "a folder" => vec![
                    published_bookmark(B_FOLDER),
                    published_bookmark(B_IN_FOLDER),
                ],
                "a Pin" => vec![pin.clone()],
                _ => vec![published_rule()],
            };
            for payload in &deleted {
                let cursor = match PhiEntity::decode(payload).unwrap().kind.unwrap() {
                    EntityKind::Bookmark(b) => &mut state.bookmarks["cursors"][b.bookmark_uuid],
                    EntityKind::PinTab(_) => {
                        &mut state.pins["cursors"][format!("{PIN_LINEAGE}:{PROFILE}")]
                    }
                    _ => &mut state.rules.as_mut().unwrap()["cursors"][RULE],
                };
                cursor["pendingDelete"] = true.into();
                cursor["deleteDecidedAtMs"] = decided.into();
                let cursor = cursor.as_object_mut().unwrap();
                if matches!(baseline, "no server copy" | "neither") {
                    cursor.remove("server");
                }
                if matches!(baseline, "no baseline" | "neither") {
                    cursor.remove("reconciled");
                }
            }
            let mut records = synced_records(
                &Legacy {
                    rules: vec![("rule-live", RULE, "live.example", item == "a rule")],
                    ..Legacy::default()
                },
                &state,
            );
            for guid in match item {
                "in a Space" => vec!["in-m6"],
                "at a root" => vec!["at-root"],
                "in a folder" => vec!["in-folder"],
                "a folder" => vec!["in-folder", "folder"],
                "a Pin" => vec!["pin"],
                _ => Vec::new(),
            } {
                drop_tab(&mut records, guid);
            }
            if edited {
                // A peer's edit of what was deleted, after the last round.
                let payload = deleted.last().unwrap();
                let later = Some(SettingValue::string("byPeer", 1_800_000_000_000));
                let kind = match PhiEntity::decode(payload).unwrap().kind.unwrap() {
                    EntityKind::Bookmark(b) => {
                        EntityKind::Bookmark(BookmarkEntity { title: later, ..b })
                    }
                    EntityKind::PinTab(p) => EntityKind::PinTab(PinTabEntity { title: later, ..p }),
                    EntityKind::UrlRule(r) => {
                        EntityKind::UrlRule(phi_core::wire::UrlRuleEntity { host: later, ..r })
                    }
                    other => panic!("{other:?}"),
                };
                sync.revise(&entity(kind));
            }
            let (mut b, _) = imported_disposed(service, sync, records);
            let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
            assert_eq!(start, UnlockStart::Started);
            assert_eq!(
                b.statuses.last(),
                Some(&SyncStatus::Ready),
                "{case}: {asked:?}"
            );

            // The other rows still sync, in both directions.
            let (here, there, uuid) = match item {
                "in a Space" => ("InFolder", "AtRoot", B_AT_ROOT),
                "at a root" => ("InFolder", "InM6", B_IN_M6),
                _ => ("AtRoot", "InM6", B_IN_M6),
            };
            b.retitles_bookmark(here, "EditedHere");
            b.sync.revise(&peer_retitled(uuid, "EditedThere"));
            b.syncs();
            b.syncs();
            let titles = b.leaf_titles();
            assert!(
                titles.contains(&"EditedHere".to_owned()),
                "{case}: {titles:?}"
            );
            assert!(
                titles.contains(&"EditedThere".to_owned()),
                "{case}: {titles:?} {there}"
            );
            assert_eq!(account_titles(&b.sync), titles, "{case}");

            // What becomes of the deletion itself.
            let known = matches!(baseline, "both" | "no server copy");
            let gone = !edited && known;
            let last = tag(deleted.last().unwrap());
            assert_eq!(b.sync.rows[&last].deleted, gone, "{case}");
            let shown = match item {
                "a Pin" => !b.pin_family().2.is_empty(),
                "a rule" => !b.rule_hosts().is_empty(),
                _ => titles.len() == 3,
            };
            // A rule keeps its deleted row, so one whose deletion is given up
            // stays deleted on this device.
            let back = !gone && (known || item != "a rule");
            assert_eq!(shown, back, "{case}: {titles:?}");
        }
    }
}

#[test]
fn a_bookmark_deleted_without_a_usable_time_does_not_stop_the_sync() {
    for item in ["in a Space", "at a root", "in a folder"] {
        deletes_without_a_usable_time(item);
    }
}

#[test]
fn a_folder_deleted_without_a_usable_time_does_not_stop_the_sync() {
    deletes_without_a_usable_time("a folder");
}

#[test]
fn a_pin_deleted_without_a_usable_time_does_not_stop_the_sync() {
    deletes_without_a_usable_time("a Pin");
}

#[test]
fn a_rule_deleted_without_a_usable_time_does_not_stop_the_sync() {
    deletes_without_a_usable_time("a rule");
}

/// Every place of a JSON value, as the keys that lead to it.
fn places(value: &serde_json::Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    for (key, inner) in value.as_object().into_iter().flatten() {
        at.push(key.clone());
        out.push(at.clone());
        places(inner, at, out);
        at.pop();
    }
}

/// One sync part with one place damaged, and what was done.
type Damage = (&'static str, serde_json::Value, String);

fn damages(name: &'static str, part: &serde_json::Value) -> Vec<Damage> {
    let mut all = Vec::new();
    places(part, &mut Vec::new(), &mut all);
    let mut out = Vec::new();
    for place in all {
        for value in [
            None,
            Some(serde_json::json!(null)),
            Some(serde_json::json!(0)),
            Some(serde_json::json!(1)),
            Some(serde_json::json!(50)),
            Some(serde_json::json!(-1)),
            Some(serde_json::json!(i64::MAX)),
            Some(serde_json::json!("")),
            Some(serde_json::json!("eA==")),
            Some(serde_json::json!(true)),
            Some(serde_json::json!(false)),
            Some(serde_json::json!({})),
        ] {
            let mut damaged = part.clone();
            let (last, path) = place.split_last().unwrap();
            let mut object = &mut damaged;
            for key in path {
                object = &mut object[key];
            }
            let object = object.as_object_mut().unwrap();
            let case = format!("{name} {}: {value:?}", place.join("."));
            match value {
                Some(value) if object[last] != value => {
                    object.insert(last.clone(), value);
                }
                Some(_) => continue,
                None => {
                    object.remove(last);
                }
            }
            out.push((name, damaged, case));
        }
    }
    out
}

/// Imports a device with one damaged sync part and syncs it. Returns what is
/// wrong afterwards: a device that syncs has to send its edits and to receive
/// those of a peer, and nothing but what the user deleted may be deleted in the
/// account. `None` when the device has to be set up again or all is well.
fn wrong_after(damage: &Damage, deletions: bool) -> Option<String> {
    let (service, mut sync, _) = legacy_account();
    sync.seed(commits::Kind::UrlRule, &published_rule());
    let mut state = damage_base(&sync, deletions);
    let (name, part, _) = damage;
    *part_of(&mut state, name) = part.clone();
    let mut records = synced_records(
        &Legacy {
            rules: vec![("rule-live", RULE, "live.example", deletions)],
            ..Legacy::default()
        },
        &state,
    );
    if deletions {
        drop_tab(&mut records, "in-m6");
        drop_tab(&mut records, "pin");
    }
    let (mut b, dispositions) = imported_disposed(service, sync, records);
    let (_, asked) = b.unlocks_with(Some(LEGACY_KEY));
    if b.statuses.last() != Some(&SyncStatus::Ready) {
        return committed_kinds(&b.sync)
            .first()
            .map(|kind| format!("sent {kind:?} without a setup: {asked:?}"));
    }
    b.retitles_bookmark("InFolder", "EditedHere");
    b.sync.revise(&peer_retitled(B_AT_ROOT, "EditedThere"));
    b.syncs();
    b.syncs();
    let here = b.leaf_titles();
    let there = account_titles(&b.sync);
    let mut wrong = Vec::new();
    for title in ["EditedHere", "EditedThere"] {
        if !here.contains(&title.to_owned()) || !there.contains(&title.to_owned()) {
            wrong.push(format!("{title} is missing"));
        }
    }
    if here != there {
        wrong.push("the two sides differ".to_owned());
    }
    // A Profile of the account that the device does not hold, since its mapping
    // named another, is adopted with its Pins at the next startup at the latest.
    if b.pin_family().2 != account_pins(&b.sync) {
        b.starts(None);
        b.syncs();
    }
    if b.pin_family().2 != account_pins(&b.sync) {
        wrong.push("the Pins differ".to_owned());
    }
    let pin = published_entities().pop().unwrap().1;
    let may = [published_bookmark(B_IN_M6), pin, published_rule()].map(|p| tag(&p));
    for row in b.sync.rows.values().filter(|r| r.deleted) {
        if !deletions || !may.contains(&row.tag) {
            wrong.push(format!("deleted {:?}", row.kind));
        }
    }
    (!wrong.is_empty()).then(|| format!("{wrong:?} {here:?} {there:?} {dispositions:?}"))
}

/// A server ID or a version that the account does not hold gives way to the
/// account's, as in the legacy client, and the device goes on syncing.
#[test]
fn a_server_association_that_the_account_contradicts_gives_way() {
    let pin = format!("{PIN_LINEAGE}:{PROFILE}");
    for deletions in [false, true] {
        for (name, table, key) in [
            ("bookmarks", "cursors", B_IN_FOLDER),
            ("bookmarks", "cursors", B_AT_ROOT),
            ("bookmarks", "cursors", B_IN_M6),
            ("pins", "cursors", pin.as_str()),
            ("rules", "cursors", RULE),
            ("spaces", "cursors", "default-space"),
            ("spaces", "profileCursors", PROFILE),
        ] {
            for (field, value) in [
                ("entityId", serde_json::json!("another")),
                ("version", 50.into()),
                ("version", i64::MAX.into()),
                // Read by the legacy client only of a pending deletion.
                ("deleteDecidedAtMs", i64::MAX.into()),
            ] {
                if field == "deleteDecidedAtMs" && name == "spaces" {
                    continue;
                }
                let (_, mut sync, _) = legacy_account();
                sync.seed(commits::Kind::UrlRule, &published_rule());
                let mut state = damage_base(&sync, deletions);
                let mut part = part_of(&mut state, name).clone();
                part[table][key][field] = value;
                let damage = (name, part, String::new());
                assert_eq!(
                    wrong_after(&damage, deletions),
                    None,
                    "{name} {key} {field}, deletions {deletions}"
                );
            }
        }
    }
}

/// The legacy sync state that the damages are made in: all published, or with
/// three deletions that were not sent yet.
fn damage_base(sync: &sync_service::Service, deletions: bool) -> SyncState {
    let mut state = synced_state(sync);
    state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {
        RULE: owned_cursor(sync, &published_rule()),
    }}));
    if deletions {
        for cursor in [
            &mut state.bookmarks["cursors"][B_IN_M6],
            &mut state.pins["cursors"][format!("{PIN_LINEAGE}:{PROFILE}")],
            &mut state.rules.as_mut().unwrap()["cursors"][RULE],
        ] {
            cursor["pendingDelete"] = true.into();
            cursor["deleteDecidedAtMs"] = 1_758_400_000_000i64.into();
        }
    }
    state
}

const DAMAGED_PARTS: [&str; 8] = [
    "bookmarks",
    "pins",
    "rules",
    "marker",
    "spaces",
    "space mappings",
    "profile mappings",
    "enrollment",
];

fn part_of<'a>(state: &'a mut SyncState, name: &str) -> &'a mut serde_json::Value {
    match name {
        "bookmarks" => &mut state.bookmarks,
        "pins" => &mut state.pins,
        "rules" => state.rules.as_mut().unwrap(),
        "marker" => &mut state.marker,
        "spaces" => &mut state.spaces,
        "space mappings" => &mut state.space_mappings,
        "profile mappings" => &mut state.profile_mappings,
        "enrollment" => state.enrollment.as_mut().unwrap(),
        _ => unreachable!(),
    }
}

/// No single damage of the legacy sync state leaves a device that looks synced
/// and does not sync, or that deletes what the user did not delete.
#[test]
#[ignore = "imports and syncs a device for each damage, some minutes; run with --ignored"]
fn no_single_damage_of_the_sync_state_stops_the_sync_after_the_import() {
    let mut cases = Vec::new();
    for deletions in [false, true] {
        let (_, mut sync, _) = legacy_account();
        sync.seed(commits::Kind::UrlRule, &published_rule());
        let mut state = damage_base(&sync, deletions);
        for name in DAMAGED_PARTS {
            for damage in damages(name, part_of(&mut state, name)) {
                cases.push((damage, deletions));
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let wrong = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                while let Some((damage, deletions)) =
                    cases.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                {
                    let found = std::panic::catch_unwind(|| wrong_after(damage, *deletions))
                        .unwrap_or_else(|_| Some("panicked".to_owned()));
                    if let Some(found) = found {
                        let line = format!("{} (deletions {deletions}): {found}", damage.2);
                        println!("{line}");
                        wrong.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(
        wrong.is_empty(),
        "{} of {}: {wrong:#?}",
        wrong.len(),
        cases.len()
    );
}

/// A title that the user changed while sync waited for a new setup does not
/// reach the account by the import, whatever form the marker has that asks
/// for the setup and that the legacy client reads.
#[test]
fn an_edit_behind_a_required_setup_is_not_uploaded() {
    for marker in [
        r#"{"formatVersion":1,"storeBirthday":"b","requires\u0052econfiguration":true,}"#,
        r#"{"formatVersion":1,"storeBirthday":"b","storeBirthday":"c","\u0072emovalPendin\u0067":true}"#,
        r#"{"formatVersion":2,"storeBirthday":"b","requiresReconfiguration":true,"x":1e999}"#,
    ] {
        let (service, sync, _) = legacy_account();
        let state = synced_state(&sync);
        let mut records = synced_records(&Legacy::default(), &state);
        retitle(&mut records, "at-root", "EditedHere");
        file_text(&mut records, "marker.json", marker.to_owned());
        let mut b = imported_in(service, sync, records);
        let (_, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(committed_kinds(&b.sync), [], "{marker}: {asked:?}");
        assert!(b.leaf_titles().contains(&"EditedHere".to_owned()));
    }
}

/// A binary property list of one object, given its marker byte(s) and body.
fn plist_object(object: &[u8]) -> Vec<u8> {
    let mut out = b"bplist00".to_vec();
    out.extend_from_slice(object);
    let offset_table = out.len() as u64;
    out.push(8);
    let mut trailer = vec![0u8; 6];
    trailer.extend_from_slice(&[1, 1]);
    trailer.extend_from_slice(&1u64.to_be_bytes());
    trailer.extend_from_slice(&0u64.to_be_bytes());
    trailer.extend_from_slice(&offset_table.to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}
fn plist_bool(v: bool) -> Vec<u8> {
    plist_object(&[if v { 0x09 } else { 0x08 }])
}
fn plist_int(v: i64) -> Vec<u8> {
    let mut o = vec![0x13];
    o.extend_from_slice(&v.to_be_bytes());
    plist_object(&o)
}
fn plist_string(v: &str) -> Vec<u8> {
    assert!(v.len() < 15 && v.is_ascii());
    let mut o = vec![0x50 | v.len() as u8];
    o.extend_from_slice(v.as_bytes());
    plist_object(&o)
}

fn device_default(key: &str, value: Vec<u8>) -> Record {
    Record {
        handle: default_handle(DefaultsDomain::Device, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Device,
            key: key.into(),
            value,
        }),
        extensions: Vec::new(),
    }
}

/// The device's legacy settings state for the account `account`: the
/// settings cursor of the account's settings row and its sidecars. As a real
/// device holds it (`real`): `lastEntity` is the account's whole entity, every
/// synced key has its sidecars, and the persistent domain holds the values
/// of the owner keys only (the others are the client's registered defaults).
/// Otherwise a baseline that the registers carry: one established value
/// with its sidecars and a `lastEntity` of that value only.
fn device_settings(account: &str, sync: &sync_service::Service, real: bool) -> Vec<Record> {
    let (_, settings) = published_entities().remove(0);
    let row = &sync.rows[&tag(&settings)];
    let Some(EntityKind::Setting(mut last)) = PhiEntity::decode(&settings).unwrap().kind else {
        unreachable!()
    };
    if !real {
        last.values.retain(|key, _| key == "alwaysShowURLPath");
    }
    let mut out = vec![
        device_default("phi.sync.cursorAccount", plist_string(account)),
        device_default("phi.sync.hasAdopted", plist_bool(true)),
        device_default("phi.sync.entityId", plist_string(&row.id)),
        device_default("phi.sync.version", plist_int(row.version as i64)),
        device_default("phi.sync.lastEntity", plist_data(&last.encode())),
        device_default("phi.sync.hlcMax", plist_int(4_000)),
    ];
    for (key, value) in &last.values {
        out.push(device_default(
            &format!("{key}.phiSyncTs"),
            plist_int(PUBLISHED),
        ));
        out.push(device_default(
            &format!("{key}.phiSyncVal"),
            plist_data(
                &SettingValue {
                    updated_at_ms: 0,
                    ..value.clone()
                }
                .encode(),
            ),
        ));
    }
    if real {
        out.push(device_default("PhiPinnedTabScope", plist_string("profile")));
        out.push(device_default(
            "PhiDefaultSpaceUuid",
            plist_string("default-space"),
        ));
    } else {
        out.push(device_default("alwaysShowURLPath", plist_bool(false)));
    }
    out
}

/// (vi) Imported cursors against a server that lost everything (its sync
/// data reset, a new birthday, no row), with the account's birthday known
/// and with none: nothing local is deleted, whatever the rounds do.
#[test]
fn imported_cursors_against_a_server_that_lost_everything_delete_nothing() {
    for known in [true, false] {
        let (service, mut sync, _) = legacy_account();
        let mut state = synced_state(&sync);
        if !known {
            state.marker["storeBirthday"] = "".into();
        }
        sync.rows.clear();
        sync.birthday_generation += 1;
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started, "{known}");
        for _ in 0..2 {
            assert_eq!(
                b.leaf_titles(),
                ["AtRoot", "InFolder", "InM6"],
                "{known} {asked:?} {:?}",
                b.statuses
            );
            assert_eq!(b.pin_family().2, ["ImportedPin"], "{known}");
            assert_eq!(b.space_names(), ["Default", "M6Space"], "{known}");
            let request = b.requests_round();
            eprintln!("M64B (vi) known={known}: round {request:?}");
        }
        eprintln!(
            "M64B (vi) known={known}: statuses {:?}; sent {:?}; asked {asked:?}",
            b.statuses,
            committed_kinds(&b.sync)
        );
    }
}

/// Answers the unlock of the imported store as `unlocks_with` does, but
/// gives the service's device list `failure`.
impl Host {
    fn unlocks_with_device_list(&mut self, failure: HttpAnswer) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        let mut asked = Vec::new();
        // Until the worker rests (`Rest`), as `unlocks_with` waits.
        let mut rest = Rest::default();
        loop {
            let Some(event) = rest.next(&self.runtime, self.handle, self.store) else {
                return asked;
            };
            match event {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Unlock(answer),
                } if answered == ticket => assert_eq!(answer, UnlockStart::Started),
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } if request.path == "/keys/v1/devices" => {
                    asked.push("devices (failed)".to_owned());
                    self.answer(token, failure.clone());
                }
                Event::Effect {
                    effect: Effect::CreateDeviceKey,
                    ..
                } => panic!("a key created for an imported enrollment"),
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } | Event::PinScopeApplied { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// The stage of the imported enrollment's record and whether it holds a
    /// public key, read from the closed store; the store is mounted again.
    fn imported_key(&mut self) -> (i64, bool) {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let row = rusqlite::Connection::open(self.account.directory.join("data.sqlite"))
            .unwrap()
            .query_row(
                "SELECT stage,public_key_identity IS NOT NULL FROM lifecycle_journals WHERE kind=41",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
        row
    }

    /// Asks for a round, whatever the answer, and does what the rounds ask.
    fn requests_round(&mut self) -> SyncRequest {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Sync(request),
                } if answered == ticket => {
                    self.settles();
                    return request;
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                Event::Changed { .. } => {}
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The stage of the imported enrollment's record, read from the closed
    /// store; the store is mounted again.
    fn imported_stage(&mut self) -> i64 {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let stage = rusqlite::Connection::open(self.account.directory.join("data.sqlite"))
            .unwrap()
            .query_row(
                "SELECT stage FROM lifecycle_journals WHERE kind=41",
                [],
                |r| r.get(0),
            )
            .unwrap();
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
        stage
    }
}

/// From the review of step 3: a device list that the service refuses
/// (Unauthorized) or that does not come (Unavailable) leaves the imported
/// record waiting for its status: nothing is bound, sent or created, and the
/// next unlock asks again and binds it.
#[test]
fn a_failed_device_list_leaves_the_imported_record_waiting() {
    for failure in [
        HttpAnswer::Response {
            status: 401,
            body: br#"{"code":"unauthorized","message":"m"}"#.to_vec(),
            date: Vec::new(),
            retry_after: Vec::new(),
        },
        HttpAnswer::NoResponse,
    ] {
        let (service, sync, _) = legacy_account();
        let state = synced_state(&sync);
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        let asked = b.unlocks_with_device_list(failure.clone());
        assert!(
            asked.starts_with(&["device key".to_owned(), "devices (failed)".to_owned()]),
            "{asked:?}"
        );
        assert!(!asked.iter().any(|a| a == "pull"), "{asked:?}");
        assert_ne!(b.statuses.last(), Some(&SyncStatus::Ready));
        assert!(b.sync.deliveries.is_empty());
        assert_eq!(b.service.devices.len(), 1);
        // Stage 1: needs its status.
        assert_eq!(b.imported_stage(), 1, "{failure:?}");
        b.statuses.clear();
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        assert_eq!(b.imported_stage(), 5);
    }
}

/// The records of a legacy device in state 5: the first device of the
/// account, registered, whose recovery code was not confirmed yet.
fn unconfirmed_records(sync: &sync_service::Service) -> Vec<Record> {
    let mut state = synced_state(sync);
    state.enrollment = Some(serde_json::json!({
        "version": 1,
        "deviceKeyID": public(&LEGACY_KEY).id(),
        "paired": false,
        "recoveryConfirmationRequired": true,
    }));
    synced_records(&Legacy::default(), &state)
}

/// The records of a legacy device in form A: its removal was under way.
fn removal_records(sync: &sync_service::Service) -> Vec<Record> {
    let mut state = synced_state(sync);
    state.marker["removalPending"] = true.into();
    synced_records(&Legacy::default(), &state)
}

/// State 5 while inactive: the unlock finds no enrollment, asks nothing and
/// runs no round.
#[test]
fn the_inactive_import_runs_no_round_and_asks_for_no_key() {
    let (service, sync, _) = legacy_account();
    let records = unconfirmed_records(&sync);
    let mut b = imported_in(service, sync, records);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!((start, asked.len()), (UnlockStart::NotEnrolled, 0));
    assert!(b.sync.deliveries.is_empty());
    assert_eq!(b.imported_stage(), 9);
}

/// State 5, then the reset: the account's sync data is deleted, and the
/// first setup of a new account publishes the kept data exactly once.
#[test]
fn the_inactive_import_is_reset_and_its_first_setup_publishes_the_kept_data_once() {
    let (service, sync, _) = legacy_account();
    let records = unconfirmed_records(&sync);
    let mut b = imported_in(service, sync, records);
    assert_eq!(
        b.cleans_up(CleanupMode::ResetAccountSyncData),
        CleanupOutcome::AccountSyncDataDeleted
    );
    // The service deletes the account's sync data with its keys.
    b.sync.purge();
    b.remount();
    let code = b.code();
    let ticket = b.confirm_with_key(&code);
    b.serves_create();
    assert_eq!(b.recovery(ticket), Recovery::Confirmed);
    b.check_device();
    b.reviews_nothing();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    // The new account's data key is the core's own: the rows are counted by
    // kind, each sent once.
    let sent = committed(&b.sync);
    assert!(sent.values().all(|n| *n == 1), "{sent:?}");
    let live = |sync: &sync_service::Service, kind: commits::Kind| {
        sync.rows
            .values()
            .filter(|r| r.kind == kind && !r.deleted)
            .count()
    };
    assert_eq!(live(&b.sync, commits::Kind::Bookmark), 4);
    assert_eq!(live(&b.sync, commits::Kind::Pin), 1);
    assert_eq!(live(&b.sync, commits::Kind::Space), 2);
    b.syncs();
    assert_eq!(committed(&b.sync), sent);
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
}

/// Joins the legacy account with its recovery code as a new key of this
/// device and pairs by merge (`joins_imported`), and runs the rounds.
fn rejoins(b: &mut Host, code: &str) {
    b.key = [114; 32];
    b.joins_imported(code);
    b.syncs_cleanly();
}

/// The form-A rejoin (ruling P1) and the join of state 5: the device's kept
/// bookmarks and Pin meet the account's copies, nothing is doubled.
#[test]
fn a_device_imported_without_an_active_setup_joins_without_doubling() {
    for unconfirmed in [false, true] {
        let (service, sync, code) = legacy_account();
        let rows = sync.rows.len();
        let records = if unconfirmed {
            unconfirmed_records(&sync)
        } else {
            removal_records(&sync)
        };
        let mut b = imported_in(service, sync, records);
        rejoins(&mut b, &code);
        assert_eq!(
            account_titles(&b.sync),
            ["AtRoot", "InFolder", "InM6"],
            "{unconfirmed}"
        );
        assert_eq!(account_pins(&b.sync), ["ImportedPin"], "{unconfirmed}");
        assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
        assert_eq!(b.pin_family().2, ["ImportedPin"]);
        assert_eq!(b.sync.rows.len(), rows, "{unconfirmed}");
    }
}

/// From the review of step 3: a join over the inactive record that is
/// cancelled leaves the record as it was; the device joins again.
#[test]
fn a_cancelled_join_over_the_inactive_record_keeps_it() {
    let (service, sync, code) = legacy_account();
    let records = unconfirmed_records(&sync);
    let mut b = imported_in(service, sync, records);
    b.key = [114; 32];
    assert_eq!(b.joins(&code).1, Join::Joined);
    assert!(matches!(
        b.cancels_join(),
        JoinCancellation::Cancelled { .. }
    ));
    assert_eq!(b.stage(), SetupStage::JoinRequired);
    assert_eq!(b.imported_stage(), 9);
    assert_eq!(b.joins(&code).1, Join::Joined);
}

/// From the review of step 3: a removal that learned the device's public key
/// from the service's list and then stopped leaves the inactive record with
/// that key; a join by recovery code is admitted over it.
#[test]
fn a_join_after_a_learned_key_on_the_inactive_record() {
    let (service, sync, code) = legacy_account();
    let records = unconfirmed_records(&sync);
    let mut b = imported_in(service, sync, records);
    b.key = LEGACY_KEY;
    // The legacy device is the account's last: the service refuses its
    // removal after the store learned the key from the list.
    assert_eq!(
        b.cleans_up(CleanupMode::RemoveThisDevice),
        CleanupOutcome::LastActiveDevice
    );
    assert_eq!(b.imported_key(), (9, true));
    b.remount();
    // A join with another key is refused: the learned key is the store's
    // device identity, which only a rotation changes (the accepted rule of
    // `rotation::admit_identity`); the way out is a reset with its linked
    // rotation. With the key that the record names the join is admitted.
    b.key = [114; 32];
    assert_eq!(b.joins(&code).1, Join::NotJoinable);
    b.key = LEGACY_KEY;
    assert_eq!(b.joins(&code).1, Join::Joined);
}

/// From the review of step 3: the whole shape mounts and syncs, with a
/// carried cursor of every kind (settings, Space, bookmark, Pin, rule,
/// Profile) and the settings of the proven account.
#[test]
fn the_whole_shape_with_every_cursor_kind_mounts_and_syncs() {
    let (service, mut sync, _) = legacy_account();
    let rule = published_rule();
    sync.seed(commits::Kind::UrlRule, &rule);
    let mut state = synced_state(&sync);
    let cursor = owned_cursor(&sync, &rule);
    state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {
        "6b1f1d2e-0000-4000-8000-000000000001": cursor,
    }}));
    let rows = sync.rows.len();
    let mut records = synced_records(
        &Legacy {
            rules: vec![(
                "rule-live",
                "6b1f1d2e-0000-4000-8000-000000000001",
                "live.example",
                false,
            )],
            ..Legacy::default()
        },
        &state,
    );
    records.extend(device_settings("account", &sync, false));
    let mut b = imported_in(service, sync, records);
    let closed = close(&b.runtime, b.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    let kinds: Vec<i64> = rusqlite::Connection::open(b.account.directory.join("data.sqlite"))
        .unwrap()
        .prepare("SELECT DISTINCT kind FROM entity_cursors ORDER BY kind")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(kinds, [1, 2, 3, 4, 5, 6]);
    b.handle = b.runtime.open(b.account.config()).unwrap();
    b.store = match next(&b.runtime, b.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(b.sync.rows.len(), rows);
    assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
    assert_eq!(b.rule_hosts(), ["live.example"]);
}

/// The settings of a proven account as a real device holds them: the
/// baseline names keys that the import gives no register (the owner keys,
/// the registered defaults), so no settings cursor is carried; the store
/// mounts, the replay lands the account's settings, and nothing is sent.
#[test]
fn a_real_settings_state_mounts_without_its_cursor_and_sends_nothing() {
    let (service, sync, _) = legacy_account();
    let state = synced_state(&sync);
    let mut records = synced_records(&Legacy::default(), &state);
    records.extend(device_settings("account", &sync, true));
    let mut b = imported_in(service, sync, records);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
}

/// Ruling P4: finalized deletions are not carried, and an item that the
/// legacy client knew as deleted, hidden or purged is never published as a
/// create by the import, whatever the replay delivers. Here the replay
/// delivers no tombstone at all: for the Space M6Space that the legacy client
/// held hidden, for an account Profile that it knew as deleted, and for a
/// bookmark whose cursor holds its deletion (`deletedAtMs`). Nothing is
/// published for them and no local data is deleted.
#[test]
fn a_replay_without_tombstones_publishes_nothing_that_the_legacy_client_knew_deleted() {
    let (service, mut sync, _) = legacy_account();
    let gone_profile = entity(EntityKind::Profile(ProfileEntity {
        profile_uuid: "5f0e0d1c-0000-4000-8000-00000000000d".into(),
        name: s("Gone"),
        created_at_ms: created(30),
        ..Default::default()
    }));
    sync.seed(commits::Kind::Profile, &gone_profile);
    let gone_bookmark = bookmark(
        "0b0e0d1c-0000-4000-8000-000000000009",
        "default-space",
        "",
        "W",
        "GoneHere",
        "https://gone.example/",
    );
    sync.seed(commits::Kind::Bookmark, &gone_bookmark);
    let mut state = synced_state(&sync);
    state.spaces["cursors"][M6_SPACE]["hidden"] = true.into();
    let mut deleted = metadata_cursor(&sync, &gone_profile);
    deleted["tombstoneDeferRounds"] = 0.into();
    deleted["deletedAtMs"] = 1_758_400_000_000i64.into();
    state.spaces["profileCursors"]["5f0e0d1c-0000-4000-8000-00000000000d"] = deleted;
    let mut finalized = owned_cursor(&sync, &gone_bookmark);
    finalized["deletedAtMs"] = 1_758_400_000_000i64.into();
    state.bookmarks["cursors"]["0b0e0d1c-0000-4000-8000-000000000009"] = finalized;
    let rows = sync.rows.len();
    let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    let sent = committed(&b.sync);
    for item in [
        published_entities()[3].1.clone(),
        gone_profile.clone(),
        gone_bookmark.clone(),
    ] {
        assert_eq!(sent.get(&tag(&item)), None, "{asked:?}");
    }
    assert_eq!(b.sync.rows.len(), rows, "{asked:?}");
    // No local data is deleted: the hidden Space and its bookmark stay (the
    // accepted limit: visible until the replay lands its tombstone).
    assert!(b.space_names().contains(&"M6Space".to_owned()));
    for title in ["AtRoot", "InFolder", "InM6"] {
        assert!(b.leaf_titles().contains(&title.to_owned()), "{title}");
    }
    assert_eq!(b.pin_family().2, ["ImportedPin"]);
    let (leaves, spaces) = (b.leaf_titles(), b.space_names());
    eprintln!(
        "M64B P4: statuses {:?}; leaves {leaves:?}; spaces {spaces:?}; sent {:?}",
        b.statuses,
        committed_kinds(&b.sync)
    );
}

/// C7, the Profile present: a deletion intent of the legacy client
/// (`sync.profileDeletionIntents`) names the account Profile of the native
/// Profile `Default`, which this device still has. The import is not refused
/// and never runs the intent (it stays evidence in the sealed export); the
/// Profile, its mapping and its data stay, and nothing is deleted or sent
/// for it. The same holds in form A, where an intent is never run.
#[test]
fn a_profile_deletion_intent_of_a_present_profile_stays_evidence() {
    for active in [true, false] {
        let (service, sync, _) = legacy_account();
        let mut state = synced_state(&sync);
        if !active {
            state.marker["removalPending"] = true.into();
        }
        state.defaults.push((
            "sync.profileDeletionIntents",
            serde_json::json!({PROFILE: "Default"}),
        ));
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"], "{active}");
        assert_eq!(b.space_names(), ["Default", "M6Space"], "{active}");
        if active {
            let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
            assert_eq!(start, UnlockStart::Started);
            assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
            assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
            assert!(
                !b.sync.rows[&tag(&published_entities()[1].1)].deleted,
                "the account Profile stays"
            );
            assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
        }
    }
}

/// C7, the Profile gone: the legacy client had deleted the native Profile
/// `Work` and its rows, and the tombstone of its account Profile waited for
/// publication (an intent, a mapping to the gone Profile, a Profile cursor
/// with its pending deletion). The import is not refused and keeps the
/// intent as evidence; the mapping and the cursor are not carried. As built,
/// the deletion is not run: no tombstone is sent, the account Profile stays,
/// and the replay lands it as a Profile of the account that this device does
/// not map. Nothing local is deleted. (The ruling on C7 carries this case as
/// the core's own Profile deletion that waits for publication; that form is
/// not built, see the testing record.)
#[test]
fn a_profile_deletion_intent_of_a_gone_profile_is_not_run() {
    const GONE: &str = "5f0e0d1c-0000-4000-8000-00000000000e";
    let (service, mut sync, _) = legacy_account();
    let gone = entity(EntityKind::Profile(ProfileEntity {
        profile_uuid: GONE.into(),
        name: s("Work"),
        created_at_ms: created(40),
        ..Default::default()
    }));
    sync.seed(commits::Kind::Profile, &gone);
    let mut state = synced_state(&sync);
    let mut cursor = metadata_cursor(&sync, &gone);
    cursor["tombstoneDeferRounds"] = 0.into();
    cursor["localNameAtBaseline"] = "Work".into();
    cursor["pendingDelete"] = true.into();
    state.spaces["profileCursors"][GONE] = cursor;
    state.profile_mappings["Work"] = GONE.into();
    state.defaults.push((
        "sync.profileDeletionIntents",
        serde_json::json!({GONE: "Work"}),
    ));
    let rows = sync.rows.len();
    let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
    assert_eq!(committed_kinds(&b.sync), [], "{asked:?}");
    assert!(!b.sync.rows[&tag(&gone)].deleted);
    assert_eq!(b.sync.rows.len(), rows);
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
    assert_eq!(b.pin_family().2, ["ImportedPin"]);
}

/// A Profile cursor of a legacy client that had not recorded the local name
/// at its baseline yet (`localNameAtBaseline` absent, as before its next
/// pass records it): the cursor takes the Profile's current name, the store
/// mounts, and nothing is sent, as with a recorded name equal to the current
/// one.
#[test]
fn a_profile_cursor_takes_its_local_name_at_the_baseline() {
    for recorded in [None, Some("Me")] {
        let (service, sync, _) = legacy_account();
        let mut state = synced_state(&sync);
        let cursor = &mut state.spaces["profileCursors"][PROFILE];
        match recorded {
            None => {
                cursor
                    .as_object_mut()
                    .unwrap()
                    .remove("localNameAtBaseline");
            }
            Some(name) => cursor["localNameAtBaseline"] = name.into(),
        }
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        assert_eq!(committed_kinds(&b.sync), [], "{recorded:?} {asked:?}");
    }
}

/// The key service's requests among what a work asked for, in order, with
/// the operation in a path written as `<operation>`.
fn requests(asked: &[String]) -> Vec<String> {
    asked
        .iter()
        .filter(|name| {
            name.starts_with("GET /keys/")
                || name.starts_with("PUT /keys/")
                || name.starts_with("POST /keys/")
        })
        .map(|name| match name.rsplit_once('/') {
            Some((head, _)) if head.ends_with("-operations") => format!("{head}/<operation>"),
            _ => name.clone(),
        })
        .collect()
}

/// The ways an imported record's enrollment ends that a join by recovery
/// code is admitted over (the coordinator's rulings R2 of 2026-12-02 and of
/// 2026-12-03).
#[derive(Clone, Copy, Debug)]
enum Ended {
    /// The host's key has another ID than the record's.
    ForeignKey,
    /// The service does not list the device.
    Unknown,
    /// The service revoked the device.
    Revoked,
}

/// An imported synced device whose enrollment ended as `ended` joins its
/// account by recovery code, as a device that must join again: the join runs
/// the cleanup of the sync setup first (a reconfiguration; for a revoked
/// device the removal, whose linked rotation mints the key that the join
/// registers), then joins, registers and pairs by merge. The kept bookmarks
/// and Pin meet the account's copies: nothing is published again and
/// nothing is doubled. Before the join's read of the account the service is
/// asked nothing that changes it, but for the revoked device the revocation
/// of this device itself.
#[test]
fn an_imported_record_that_ended_joins_by_recovery_code_without_doubling() {
    for ended in [Ended::ForeignKey, Ended::Unknown, Ended::Revoked] {
        let (service, sync, code) = legacy_account();
        let rows = sync.rows.len();
        let state = synced_state(&sync);
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        let id = public(&LEGACY_KEY).id();
        match ended {
            Ended::ForeignKey => b.key = [114; 32],
            Ended::Unknown => b
                .service
                .devices
                .retain(|d| d["device_key_id"] != id.as_str()),
            Ended::Revoked => {
                // Another device is active, so the account stays.
                let other = public(&[115; 32]);
                b.service.devices.push(serde_json::json!({
                    "device_key_id": other.id(),
                    "public_key": b64(other.as_bytes()),
                    "name": "Other",
                    "platform": "macos",
                    "status": "active",
                }));
                for device in b.service.devices.iter_mut() {
                    if device["device_key_id"] == id.as_str() {
                        device["status"] = "revoked".into();
                    }
                }
            }
        }
        let key = b.key;
        let (start, asked) = b.unlocks_with(Some(key));
        assert_eq!(start, UnlockStart::Started, "{ended:?}");
        assert_eq!(
            b.statuses.last(),
            Some(&SyncStatus::NeedsJoin),
            "{ended:?} {asked:?}"
        );
        let stage = match ended {
            Ended::Revoked => SetupStage::Revoked,
            _ => SetupStage::JoinRequired,
        };
        assert_eq!(b.stage(), stage, "{ended:?}");
        let (asked, outcome) = b.joins(&code);
        assert_eq!(outcome, Join::Joined, "{ended:?} {asked:?}");
        let before: Vec<String> = requests(&asked)
            .into_iter()
            .take_while(|name| name != "GET /keys/v1/account")
            .collect();
        match ended {
            Ended::Revoked => {
                assert_eq!(
                    before,
                    [
                        "GET /keys/v1/devices",
                        "PUT /keys/v1/revoke-operations/<operation>"
                    ],
                    "{asked:?}"
                );
                // The rotation minted the key that the join registers.
                assert_ne!(b.key, LEGACY_KEY);
                assert_eq!(b.cleanup.taken.len(), 1);
                assert_eq!(b.service.revocations.len(), 1);
                assert!(
                    b.service
                        .revocations
                        .values()
                        .all(|(device, outcome)| *device == id && outcome == "revoked")
                );
            }
            _ => {
                assert!(before.is_empty(), "{ended:?} {asked:?}");
                assert!(b.service.revocations.is_empty());
                assert!(b.cleanup.taken.is_empty());
                assert_eq!(b.key, key);
            }
        }
        assert_eq!(b.service.resets, 0);
        b.registers_and_merges();
        b.syncs_cleanly();
        assert_eq!(
            account_titles(&b.sync),
            ["AtRoot", "InFolder", "InM6"],
            "{ended:?}"
        );
        assert_eq!(account_pins(&b.sync), ["ImportedPin"], "{ended:?}");
        assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"], "{ended:?}");
        assert_eq!(b.pin_family().2, ["ImportedPin"], "{ended:?}");
        assert_eq!(b.sync.rows.len(), rows, "{ended:?}");
        // A store that is paired and healthy still refuses a join.
        assert_eq!(b.joins(&code).1, Join::NotJoinable, "{ended:?}");
    }
}

impl Host {
    /// After a reset of the account: the service lost everything, the store
    /// is mounted again, sets up the new account as its first device, pairs
    /// and runs the rounds; each must end without a problem.
    fn sets_up_after_reset(&mut self) {
        self.sync.purge();
        self.remount();
        let code = self.code();
        let ticket = self.confirm_with_key(&code);
        self.serves_create();
        assert_eq!(self.recovery(ticket), Recovery::Confirmed);
        self.check_device();
        self.reviews_nothing();
        assert_eq!(self.pairs(None).1, Pairing::Paired);
        self.syncs_cleanly();
    }

    /// The live rows of `kind` that the service holds.
    fn live(&self, kind: commits::Kind) -> usize {
        self.sync
            .rows
            .values()
            .filter(|r| r.kind == kind && !r.deleted)
            .count()
    }
}

/// The Spaces of the account by name, as the service holds them.
fn account_spaces(sync: &sync_service::Service) -> Vec<(String, SpaceEntity)> {
    let mut spaces: Vec<_> = sync
        .entities(commits::Kind::Space)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::Space(s)) => {
                Some((phi_core::wire::value(&s.name).str().to_owned(), s))
            }
            _ => None,
        })
        .collect();
    spaces.sort_by(|a, b| a.0.cmp(&b.0));
    spaces
}

/// The coordinator's ruling of 2026-12-03 on the Space seed: the imported
/// synced device (its key present) is reset and set up as the first device of
/// a new account. Its Spaces' seeds are the legacy client's baselines, which
/// carry no opacity; the first publication sends each kept Space and
/// bookmark once (the new account's data key is the core's own, so the rows
/// are counted, not read; what such a Space carries is witnessed in the
/// Store, `a_space_seed_without_opacity_publishes_it_absent_and_an_override_as_set`),
/// and the next round sends nothing.
#[test]
fn an_imported_device_reset_and_set_up_again_publishes_every_space_once() {
    let (service, sync, _) = legacy_account();
    let state = synced_state(&sync);
    // The legacy client's publication of each Space carries no opacity.
    for (name, space) in account_spaces(&sync) {
        assert!(
            space.overlay_opacity_light.is_none() && space.overlay_opacity_dark.is_none(),
            "{name}"
        );
    }
    let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
    let (start, _) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        b.cleans_up(CleanupMode::ResetAccountSyncData),
        CleanupOutcome::AccountSyncDataDeleted
    );
    b.sets_up_after_reset();
    let sent = committed(&b.sync);
    assert!(sent.values().all(|n| *n == 1), "{sent:?}");
    assert_eq!(b.live(commits::Kind::Space), 2);
    assert_eq!(b.live(commits::Kind::Bookmark), 4);
    assert_eq!(b.live(commits::Kind::Pin), 1);
    b.syncs();
    assert_eq!(committed(&b.sync), sent);
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
}

impl Host {
    /// Runs a cleanup of the sync setup to its end, as `cleans_up` does,
    /// and tells what it asked for.
    fn cleans_asked(&mut self, mode: CleanupMode) -> (Vec<String>, CleanupOutcome) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::SyncCleanup {
                    store: self.store,
                    mode,
                },
            )
            .unwrap();
        let mut asked = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                Event::Completed {
                    ticket: answered,
                    completion: Completion::SyncCleanup(SyncCleanup { outcome, .. }),
                } if answered == ticket => return (asked, outcome),
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }
}

/// The imported synced device whose Keychain key is gone (the coordinator's
/// rulings P2 and B1 of 2026-12-03): its data is shown and sync waits with
/// the problem named.
fn imported_without_key(others: usize) -> (Host, String, usize) {
    let (service, sync, code) = legacy_account();
    let rows = sync.rows.len();
    let state = synced_state(&sync);
    let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
    for other in 0..others {
        let device = public(&[115 + other as u8; 32]);
        b.service.devices.push(serde_json::json!({
            "device_key_id": device.id(),
            "public_key": b64(device.as_bytes()),
            "name": "Other",
            "platform": "macos",
            "status": "active",
        }));
    }
    let (start, asked) = b.unlocks_with(None);
    assert_eq!(start, UnlockStart::Started);
    assert_eq!(
        b.statuses.last(),
        Some(&SyncStatus::DeviceKeyMissing),
        "{asked:?}"
    );
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
    b.cleanup.missing_key = true;
    (b, code, rows)
}

/// A missing key on the account's only device: the removal is refused by
/// the service with nothing sent beyond what any removal sends (the read of
/// the key, the device list that learns the old public key, the revoke);
/// the reset then completes, its linked rotation mints the new key once
/// over the absence, and the first setup of the new account publishes the
/// kept data exactly once.
#[test]
fn a_missing_key_on_the_only_device_is_reset_and_set_up_again() {
    let (mut b, _, _) = imported_without_key(0);
    let (asked, outcome) = b.cleans_asked(CleanupMode::RemoveThisDevice);
    assert_eq!(outcome, CleanupOutcome::LastActiveDevice, "{asked:?}");
    assert_eq!(asked[0], "device key");
    assert_eq!(
        requests(&asked),
        [
            "GET /keys/v1/devices",
            "PUT /keys/v1/revoke-operations/<operation>"
        ]
    );
    assert!(b.cleanup.taken.is_empty() && b.cleanup.missing_key);
    let (asked, outcome) = b.cleans_asked(CleanupMode::ResetAccountSyncData);
    assert_eq!(outcome, CleanupOutcome::AccountSyncDataDeleted, "{asked:?}");
    // The old public key was learned by the removal: the reset asks the
    // service nothing but the reset.
    assert_eq!(
        requests(&asked),
        ["PUT /keys/v1/reset-operations/<operation>"]
    );
    assert_eq!(b.cleanup.taken.len(), 1);
    assert_eq!(b.cleanup.taken, [hex_of(&b.key)]);
    assert!(!b.cleanup.missing_key);
    assert_ne!(b.key, LEGACY_KEY);
    assert_eq!(b.service.resets, 1);
    // The service deletes the account's sync data with its keys.
    b.sync.purge();
    b.remount();
    let code = b.code();
    let ticket = b.confirm_with_key(&code);
    b.serves_create();
    assert_eq!(b.recovery(ticket), Recovery::Confirmed);
    b.check_device();
    b.reviews_nothing();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    let sent = committed(&b.sync);
    assert!(sent.values().all(|n| *n == 1), "{sent:?}");
    let live = |sync: &sync_service::Service, kind: commits::Kind| {
        sync.rows
            .values()
            .filter(|r| r.kind == kind && !r.deleted)
            .count()
    };
    assert_eq!(live(&b.sync, commits::Kind::Bookmark), 4);
    assert_eq!(live(&b.sync, commits::Kind::Pin), 1);
    assert_eq!(live(&b.sync, commits::Kind::Space), 2);
    b.syncs();
    assert_eq!(committed(&b.sync), sent);
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
}

/// A missing key while another device of the account is active: the
/// removal completes with the new key minted once over the absence, and the
/// join by recovery code with that key merges the kept data without
/// doubling it.
#[test]
fn a_missing_key_beside_another_device_is_removed_and_joins_without_doubling() {
    let (mut b, code, rows) = imported_without_key(1);
    let (asked, outcome) = b.cleans_asked(CleanupMode::RemoveThisDevice);
    assert_eq!(outcome, CleanupOutcome::DeviceRemoved, "{asked:?}");
    assert_eq!(
        requests(&asked),
        [
            "GET /keys/v1/devices",
            "PUT /keys/v1/revoke-operations/<operation>"
        ]
    );
    assert_eq!(b.cleanup.taken, [hex_of(&b.key)]);
    assert_ne!(b.key, LEGACY_KEY);
    let id = public(&LEGACY_KEY).id();
    assert!(
        b.service
            .devices
            .iter()
            .any(|d| d["device_key_id"] == id.as_str() && d["status"] == "revoked")
    );
    b.joins_imported(&code);
    b.syncs_cleanly();
    assert_eq!(account_titles(&b.sync), ["AtRoot", "InFolder", "InM6"]);
    assert_eq!(account_pins(&b.sync), ["ImportedPin"]);
    assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"]);
    assert_eq!(b.pin_family().2, ["ImportedPin"]);
    assert_eq!(b.sync.rows.len(), rows);
}

impl Host {
    /// The server and reconciled baselines of the cursor of the server row
    /// `server_id`, read from the closed store; the store is mounted again.
    fn cursor_baselines(&mut self, server_id: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let row = rusqlite::Connection::open(self.account.directory.join("data.sqlite"))
            .unwrap()
            .query_row(
                "SELECT server_payload,reconciled_payload FROM entity_cursors WHERE server_id=?",
                [server_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
        row
    }
}

/// A6 of the review of Mac `3d5863f2`: builds before `pendingServer` left
/// owned cursors that landed a parked payload with `reconciled` and no
/// `server` (Mac `docs/sync.md`, "A parked item that lands gets a server
/// baseline"). Imported so, a bookmark and a URL rule each take the
/// account's bytes as their `server` baseline from the replay's arrival that
/// equals them, nothing is published, and a later duplicate of the rule
/// (reduced only when the rule is at rest, `server == reconciled`) is reduced
/// exactly as for cursors that kept their `server`. The Pin's case is
/// `an_imported_pin_without_its_server_takes_later_changes`.
#[test]
fn an_imported_cursor_without_its_server_takes_the_equal_replayed_arrival() {
    let mut outcomes = Vec::new();
    for without_server in [false, true] {
        let (service, mut sync, _) = legacy_account();
        let rule = published_rule();
        sync.seed(commits::Kind::UrlRule, &rule);
        let mut state = synced_state(&sync);
        let mut cursor = owned_cursor(&sync, &rule);
        if without_server {
            for c in [&mut cursor, &mut state.bookmarks["cursors"][B_AT_ROOT]] {
                c.as_object_mut().unwrap().remove("server");
            }
        }
        state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {RULE: cursor}}));
        let rows = sync.rows.len();
        let records = synced_records(
            &Legacy {
                rules: vec![("rule-live", RULE, "live.example", false)],
                ..Legacy::default()
            },
            &state,
        );
        let mut b = imported_in(service, sync, records);
        let carried = [published_bookmark(B_AT_ROOT), rule.clone()];
        let ids: Vec<String> = carried
            .iter()
            .map(|p| b.sync.rows[&tag(p)].id.clone())
            .collect();
        for id in &ids {
            assert_eq!(b.cursor_baselines(id).0.is_none(), without_server, "{id}");
        }
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        assert_eq!(committed(&b.sync), Default::default(), "{asked:?}");
        assert_eq!(b.sync.rows.len(), rows);
        for (id, payload) in ids.iter().zip(&carried) {
            assert_eq!(
                b.cursor_baselines(id),
                (Some(payload.clone()), Some(payload.clone())),
                "{without_server} {id}"
            );
        }
        // The reading closed the store: unlock it again.
        assert_eq!(b.unlocks_with(Some(LEGACY_KEY)).0, UnlockStart::Started);
        assert_eq!(committed(&b.sync), Default::default());
        // A peer publishes a duplicate of the rule.
        let duplicate = entity(EntityKind::UrlRule(phi_core::wire::UrlRuleEntity {
            rule_uuid: "6b1f1d2e-0000-4000-8000-000000000002".into(),
            rank: s("V"),
            created_at_ms: created(21),
            ..match PhiEntity::decode(&rule).unwrap().kind.unwrap() {
                EntityKind::UrlRule(r) => r,
                _ => unreachable!(),
            }
        }));
        b.sync.seed(commits::Kind::UrlRule, &duplicate);
        b.syncs();
        b.syncs();
        let live: Vec<String> = b
            .sync
            .rules()
            .into_iter()
            .filter_map(|e| match e.kind {
                Some(EntityKind::UrlRule(r)) => Some(r.rule_uuid),
                _ => None,
            })
            .collect();
        outcomes.push((b.rule_hosts(), live, committed(&b.sync)));
    }
    assert_eq!(outcomes[0], outcomes[1]);
    // One rule is left on the device and in the account.
    assert_eq!(outcomes[1].0, ["live.example"], "{:?}", outcomes[1]);
    assert_eq!(outcomes[1].1.len(), 1, "{:?}", outcomes[1]);
}

/// Finding 1 of the review of Mac `3d5863f2` (the coordinator's ruling of
/// 2026-12-07): a Pin imported with its baseline and no `server`, as Mac
/// builds before `pendingServer` left it, lands the replay's arrival as the
/// Mac does (Mac `4600aa30`) and takes it as `server`. An arrival equal to the
/// baseline changes nothing on the device; one that another device changed
/// before the import lands. Nothing is published, a later rename by another
/// device reaches this device, and the Pin's deletion is published once.
#[test]
fn an_imported_pin_without_its_server_takes_later_changes() {
    for (changed_before, provenance) in [(false, 1), (true, 1), (false, 2), (true, 2)] {
        let (service, mut sync, _) = legacy_account();
        let mut state = synced_state(&sync);
        state.pins["cursors"][format!("{PIN_LINEAGE}:{PROFILE}")]
            .as_object_mut()
            .unwrap()
            .remove("server");
        let published = published_entities()
            .into_iter()
            .find(|(k, _)| *k == commits::Kind::Pin)
            .unwrap()
            .1;
        let renamed = |title: &str, stamp: i64| {
            let mut p = match PhiEntity::decode(&published).unwrap().kind.unwrap() {
                EntityKind::PinTab(p) => p,
                _ => unreachable!(),
            };
            p.title = Some(SettingValue::string(title, stamp));
            entity(EntityKind::PinTab(p))
        };
        let mut account = published.clone();
        if changed_before {
            account = renamed("RenamedBefore", 1_700_000_000_000);
            sync.revise(&account);
        }
        let rows = sync.rows.len();
        let id = sync.rows[&tag(&published)].id.clone();
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        // Exercise the same reconciled-only shape from both legacy clients.
        if provenance == 2 {
            assert_eq!(close(&b.runtime, b.handle).report, CloseReport::Clean);
            let mut db =
                rusqlite::Connection::open(b.account.directory.join("data.sqlite")).unwrap();
            let tx = db.transaction().unwrap();
            assert_eq!(tx.execute("UPDATE entity_cursors SET reconciled_provenance=2 WHERE kind=4 AND server_id=?", [&id]).unwrap(), 1);
            tx.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
            drop(db);
            b.handle = b.runtime.open(b.account.config()).unwrap();
            b.store = match next(&b.runtime, b.handle) {
                Event::Mount(MountStatus::Ready { store, .. }) => store,
                other => panic!("{other:?}"),
            };
            b.revisions.clear();
        }
        assert_eq!(b.cursor_baselines(&id), (None, Some(published.clone())));
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        assert_eq!(committed(&b.sync), Default::default(), "{asked:?}");
        let expected = if changed_before {
            "RenamedBefore"
        } else {
            "ImportedPin"
        };
        assert_eq!(b.pin_family().2, [expected], "{changed_before}");
        let (server, reconciled) = b.cursor_baselines(&id);
        assert_eq!(server.as_ref(), Some(&account), "{changed_before}");
        assert!(reconciled.is_some());
        assert_eq!(b.unlocks_with(Some(LEGACY_KEY)).0, UnlockStart::Started);
        // Another device renames the Pin: the rename reaches this device.
        b.sync.revise(&renamed("PeerPin", 1_800_000_000_000));
        b.syncs();
        assert_eq!(b.pin_family().2, ["PeerPin"], "{changed_before}");
        assert_eq!(account_pins(&b.sync), ["PeerPin"]);
        assert_eq!(committed(&b.sync), Default::default(), "{changed_before}");
        assert_eq!(b.sync.rows.len(), rows);
        // Its deletion here is published once.
        let (owner, generation) = b.pin_owner();
        let pin = b.pin_id("PeerPin");
        b.next_operation += 1;
        let deleted = b.commands(
            b.next_operation,
            Command::DeletePin(pins::Delete {
                id: pin,
                owner,
                scope_generation: generation,
                only_this_pane: false,
            }),
        );
        assert!(!matches!(deleted, Outcome::Rejected { .. }), "{deleted:?}");
        b.syncs();
        b.syncs();
        assert_eq!(b.pin_family().2, Vec::<String>::new());
        assert_eq!(account_pins(&b.sync), Vec::<String>::new());
        assert_eq!(
            committed(&b.sync).into_values().collect::<Vec<_>>(),
            [1],
            "{changed_before}"
        );
    }
}

/// Finding 3 of the review of Mac `3d5863f2` on the real path: the legacy
/// device held a Pin of an account Profile that it does not map, parked for
/// its unmapped owner. The store imports; the replay delivers that Pin again
/// and the core holds it exactly as it does when the legacy cursor is absent
/// (a device that never saw it): not shown, not lost in the account, nothing
/// published.
#[test]
fn a_parked_pin_of_an_unmapped_profile_imports_and_is_held_by_the_replay() {
    const OTHER: &str = "5f0e0d1c-0000-4000-8000-0000000000ff";
    let mut outcomes = Vec::new();
    for with_cursor in [false, true] {
        let (service, mut sync, _) = legacy_account();
        let other = entity(EntityKind::PinTab(PinTabEntity {
            pin_uuid: "lineage-other".into(),
            owner: PinOwner::Profile(OTHER.into()),
            rank: s("U"),
            title: s("OtherProfilePin"),
            url: s("https://other.example/"),
            split_partner_uuid: s(""),
            created_at_ms: created(9),
            ..Default::default()
        }));
        sync.seed(commits::Kind::Pin, &other);
        let mut state = synced_state(&sync);
        if with_cursor {
            let row = &sync.rows[&tag(&other)];
            state.pins["cursors"][format!("lineage-other:{OTHER}")] = serde_json::json!({
                "entityId": row.id,
                "version": row.version,
                "pendingApply": b64(&other),
                "pendingServer": b64(&other),
                "pendingOwnerUuid": OTHER,
                "parkReason": "unmappedProfileOwner",
                "pendingTombstone": false,
                "pendingDelete": false,
                "deleteDecidedAtMs": 0,
                "deleteRejectRounds": 0,
            });
        }
        let rows = sync.rows.len();
        let mut b = imported_in(service, sync, synced_records(&Legacy::default(), &state));
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        b.syncs();
        let shown = b.pin_family().2;
        let sent = committed(&b.sync);
        let live = account_pins(&b.sync);
        assert_eq!(b.sync.rows.len(), rows);
        let closed = close(&b.runtime, b.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let held: i64 = rusqlite::Connection::open(b.account.directory.join("data.sqlite"))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition IN (0,8)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        outcomes.push((shown, sent, live, held));
    }
    assert_eq!(outcomes[0], outcomes[1]);
    let (shown, sent, live, held) = &outcomes[1];
    assert_eq!(shown, &["ImportedPin"]);
    assert_eq!(sent, &Default::default());
    assert_eq!(live, &["ImportedPin", "OtherProfilePin"]);
    assert_eq!(*held, 1);
}

/// C3 of the review of Mac `3d5863f2` (Mac `f92b0590`): a peer's edit of a
/// URL rule that is refused (an illegal rank) and whose host also normalizes
/// (`NEW.example`) lands nothing and is never answered by a publication, so
/// the local rule is not sent over the account's entity; with and without
/// the imported cursor's `server` baseline.
#[test]
fn a_refused_rule_arrival_is_never_republished_for_its_normalization() {
    for without_server in [false, true] {
        let (service, mut sync, _) = legacy_account();
        let rule = published_rule();
        sync.seed(commits::Kind::UrlRule, &rule);
        let mut state = synced_state(&sync);
        let mut cursor = owned_cursor(&sync, &rule);
        if without_server {
            cursor.as_object_mut().unwrap().remove("server");
        }
        state.rules = Some(serde_json::json!({"formatVersion": 1, "cursors": {RULE: cursor}}));
        let records = synced_records(
            &Legacy {
                rules: vec![("rule-live", RULE, "live.example", false)],
                ..Legacy::default()
            },
            &state,
        );
        let mut b = imported_in(service, sync, records);
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        let refused = entity(EntityKind::UrlRule(phi_core::wire::UrlRuleEntity {
            host: Some(SettingValue::string("NEW.example", 1_800_000_000_000)),
            rank: Some(SettingValue::string("V0", 1_800_000_000_000)),
            ..match PhiEntity::decode(&rule).unwrap().kind.unwrap() {
                EntityKind::UrlRule(r) => r,
                _ => unreachable!(),
            }
        }));
        b.sync.revise(&refused);
        for _ in 0..3 {
            b.syncs();
        }
        assert_eq!(committed(&b.sync), Default::default(), "{without_server}");
        assert_eq!(b.rule_hosts(), ["live.example"], "{without_server}");
        let account: Vec<String> = b
            .sync
            .rules()
            .into_iter()
            .filter_map(|e| match e.kind {
                Some(EntityKind::UrlRule(r)) => {
                    Some(phi_core::wire::value(&r.host).str().to_owned())
                }
                _ => None,
            })
            .collect();
        assert_eq!(account, ["NEW.example"], "{without_server}");
    }
}

/// The lowercase hexadecimal form in which the host takes a key.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[path = "import_settings_tests.rs"]
mod settings;

#[path = "import_detached_profile_tests.rs"]
mod detached_profile;

/// Agent-only Profiles, A3: a synced legacy device that keeps a Profile of its
/// agents (named as the legacy client's dedicated agents' Profile, with a
/// Space, a bookmark and a Pin of its own) is imported with that Profile
/// device-only, and its first sync sends exactly what the same device sends
/// without that Profile: nothing of it reaches the account. Its rows stay on
/// the device. The host lists it with its mark, as the Mac host does.
#[test]
fn the_first_sync_after_an_import_publishes_nothing_of_the_agents_profile() {
    use phi_core::legacy_agent_profiles::RESERVED_NAME;
    let run = |agent: bool, listed: bool| {
        let (service, sync, _) = legacy_account();
        let state = synced_state(&sync);
        let legacy = Legacy {
            agent: agent.then_some(RESERVED_NAME),
            ..Legacy::default()
        };
        let mut b = imported_in(service, sync, synced_records(&legacy, &state));
        if listed {
            b.natives.as_mut().unwrap().push(NativeProfileName {
                id: LocalProfileId::new("Profile 7".into()).unwrap(),
                name: RESERVED_NAME.into(),
                device_only: true,
            });
        }
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started);
        assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready), "{asked:?}");
        b.syncs();
        (
            committed(&b.sync),
            b.sync.rows.len(),
            account_titles(&b.sync),
            b,
        )
    };
    let (plain, plain_rows, plain_titles, _) = run(false, false);
    // Also when the host does not list it: the import's mark stands, and the
    // Profile is only absent.
    let (unlisted, unlisted_rows, unlisted_titles, mut c) = run(true, false);
    assert_eq!(unlisted, plain);
    assert_eq!(unlisted_rows, plain_rows);
    assert_eq!(unlisted_titles, plain_titles);
    assert_eq!(profile_seven(&mut c), Some((true, false)));
    let (sent, rows, titles, mut b) = run(true, true);
    assert_eq!(sent, plain);
    assert_eq!(rows, plain_rows);
    assert_eq!(titles, plain_titles);
    assert_eq!(profile_seven(&mut b), Some((true, true)));
    // On the device: the Profile, device-only, with its Space and bookmark.
    assert!(b.leaf_titles().contains(&"AgentBookmark".to_owned()));
    assert!(b.space_names().contains(&"AgentWork".to_owned()));
}

/// Whether `Profile 7` is device-only and available, as the snapshot shows it.
fn profile_seven(b: &mut Host) -> Option<(bool, bool)> {
    let ticket = b
        .runtime
        .submit(b.handle, Work::Read(Family::Profiles))
        .unwrap();
    let profiles = loop {
        match next(&b.runtime, b.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::Snapshot(snapshot),
            } if answered == ticket => break snapshot.content,
            Event::Changed { .. } | Event::Sync(_) => {}
            Event::Effect { token, effect } => {
                b.does(token, effect);
            }
            other => panic!("{other:?}"),
        }
    };
    let phi_store::data::read::Content::Profiles(rows) = profiles else {
        panic!()
    };
    rows.iter()
        .find(|p| p.id.as_str() == "Profile 7")
        .map(|p| (p.device_only, p.available))
}

/// Agent-only Profiles, A3: a Profile of the agents that the legacy client
/// had mapped (since Mac 2.23 a Profile that the user took out of the account
/// keeps its mapping until its retention, see `detached_profile`; otherwise
/// only a damaged or hand-made store has one) is imported as the legacy
/// client showed it, a Profile of this device only. Its mapping is dropped
/// and counted.
#[test]
fn an_imported_agents_profile_that_was_mapped_stays_on_the_device() {
    use phi_core::legacy_agent_profiles::RESERVED_NAME;
    let (service, sync, _) = legacy_account();
    let mut state = synced_state(&sync);
    state.profile_mappings["Profile 7"] = "agent-account-profile".into();
    let legacy = Legacy {
        agent: Some(RESERVED_NAME),
        ..Legacy::default()
    };
    let (mut b, dispositions) = imported_disposed(service, sync, synced_records(&legacy, &state));
    assert_eq!(
        profile_seven(&mut b).map(|(device_only, _)| device_only),
        Some(true)
    );
    assert_eq!(
        dispositions,
        [(
            RefusalReason::ProfileMappingLocalMissing,
            RefusedRecordKind::Default,
            Action::BookkeepingDropped
        )]
    );
}

/// Import as shown, invariant 6: bookmarks whose sync bookkeeping is lost
/// keep their identities and wait for the replay, which matches them to the
/// account's rows. Nothing is published as new, nothing doubles, no
/// tombstone is sent, and a peer's later rename is not overwritten: with the
/// whole cursor file unreadable, with one cursor missing, and with a second
/// shown row that claims an identity already claimed. (The carried creates
/// are sent once after the replay, under their own identities.)
#[test]
fn bookmarks_without_their_cursors_wait_for_the_replay_and_double_nothing() {
    type Damage = fn(&mut Vec<Record>);
    let cases: [(&str, Damage); 3] = [
        ("cursor file unreadable", |records| {
            for record in records.iter_mut() {
                if let Body::FilePart(p) = &mut record.body
                    && p.name == "bookmarks-cursors.json"
                {
                    p.content = b"{\"formatVersion\":1,\"cursors\":".to_vec();
                }
            }
        }),
        ("one cursor missing", |records| {
            for record in records.iter_mut() {
                if let Body::FilePart(p) = &mut record.body
                    && p.name == "bookmarks-cursors.json"
                {
                    let mut table: serde_json::Value = serde_json::from_slice(&p.content).unwrap();
                    table["cursors"]
                        .as_object_mut()
                        .unwrap()
                        .remove(B_IN_FOLDER);
                    p.content = serde_json::to_vec(&table).unwrap();
                }
            }
        }),
        ("duplicate claim", |records| {
            let mut copy = records
                .iter()
                .find(|r| matches!(&r.body, Body::MacTab(t) if t.guid == "in-folder"))
                .unwrap()
                .clone();
            copy.handle = b"in-folder-copy".to_vec();
            if let Body::MacTab(t) = &mut copy.body {
                t.guid = "in-folder-copy".into();
                t.index += 1;
            }
            records.push(copy);
            for record in records.iter_mut() {
                match &mut record.body {
                    Body::MacTab(t) if t.guid == "folder" => {
                        t.children.push(b"in-folder-copy".to_vec());
                    }
                    Body::MacProfile(p) if p.tabs.iter().any(|t| t == b"in-folder") => {
                        p.tabs.push(b"in-folder-copy".to_vec());
                    }
                    _ => {}
                }
            }
        }),
    ];
    for (name, damage) in cases {
        let (service, mut sync, _) = legacy_account();
        let state = synced_state(&sync);
        let mut records = synced_records(&Legacy::default(), &state);
        damage(&mut records);
        // After the legacy client's last pull a peer renamed InFolder.
        sync.revise(&peer_retitled(B_IN_FOLDER, "PeerInFolder"));
        let rows = sync.rows.len();
        let titles = account_titles(&sync);
        let mut b = imported_in(service, sync, records);
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started, "{name}");
        assert_eq!(
            b.statuses.last(),
            Some(&SyncStatus::Ready),
            "{name}: {asked:?}"
        );
        b.syncs();
        // No tombstone, and no row of the account doubled.
        assert!(
            b.sync.rows.values().all(|r| !r.deleted),
            "{name}: {asked:?}"
        );
        let sent = committed(&b.sync);
        assert!(sent.values().all(|n| *n == 1), "{name}: {sent:?}");
        if name == "duplicate claim" {
            // The second shown row is a new bookmark of its own.
            assert_eq!(b.sync.rows.len(), rows + 1, "{name}: {sent:?}");
            let mut expected = titles.clone();
            expected.push("InFolder".into());
            expected.sort();
            assert_eq!(account_titles(&b.sync), expected, "{name}");
        } else {
            assert_eq!(b.sync.rows.len(), rows, "{name}: {sent:?}");
            assert_eq!(account_titles(&b.sync), titles, "{name}");
        }
        // The peer's rename stands on both sides: the carried creates,
        // sent after the replay, did not overwrite it.
        assert!(titles.contains(&"PeerInFolder".to_owned()), "{name}");
        assert_eq!(b.leaf_titles(), account_titles(&b.sync), "{name}");
    }
}

/// The account's live rules as (host, path, ask first), sorted.
fn account_rules(sync: &sync_service::Service) -> Vec<(String, String, bool)> {
    let mut rules: Vec<_> = sync
        .entities(commits::Kind::UrlRule)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::UrlRule(r)) => Some((
                phi_core::wire::value(&r.host).str().to_owned(),
                phi_core::wire::value(&r.path_prefix).str().to_owned(),
                phi_core::wire::value(&r.ask).flag(),
            )),
            _ => None,
        })
        .collect();
    rules.sort();
    rules
}

/// A rule that the legacy client published and whose content the user then
/// changed on this device before the next round (its host, its path or its
/// "ask first"), which the import check reported from a release install as a
/// target that would not mount (`unsupported_state`, core 0.6.0): the mount
/// holds a published rule's content equal to its cursor's carrier, and the
/// import writes the change's stamps and no carrier. Since import as shown
/// the build leaves the rule cursors out for it (counted as bookkeeping
/// dropped, nothing else), the store mounts and keeps syncing, the replay
/// matches the rule to the account's by its identity, and the change is sent
/// once: the account ends with one rule that holds it. A host that differs
/// from the published one in case only is no change, and nothing is sent.
#[test]
fn a_published_rule_changed_on_the_device_is_published_with_its_change() {
    for (change, expected, sent) in [
        ("host", ("edited.example", "", false), true),
        ("path", ("live.example", "/edited", false), true),
        ("ask", ("live.example", "", true), true),
        ("case", ("live.example", "", false), false),
    ] {
        let (service, mut sync, _) = legacy_account();
        sync.seed(commits::Kind::UrlRule, &published_rule());
        let mut state = synced_state(&sync);
        state.rules = Some(serde_json::json!({
            "formatVersion": 1,
            "cursors": {RULE: owned_cursor(&sync, &published_rule())}
        }));
        let rows = sync.rows.len();
        let mut records = synced_records(
            &Legacy {
                rules: vec![("rule-live", RULE, "live.example", false)],
                ..Legacy::default()
            },
            &state,
        );
        for record in records.iter_mut() {
            if let Body::MacUrlRule(rule) = &mut record.body
                && rule.id == "rule-live"
            {
                match change {
                    "host" => rule.host = "edited.example".into(),
                    "path" => rule.path_prefix = Some("/edited".into()),
                    "ask" => rule.ask_before_routing = true,
                    _ => rule.host = "LIVE.example".into(),
                }
                rule.pending_local_edit = true;
                rule.content_updated_date =
                    Some((f64::from_bits(rule.created_date) + 600.0).to_bits());
            }
        }
        let (mut b, dispositions) = imported_disposed(service, sync, records);
        assert!(
            dispositions
                .iter()
                .all(|d| d.2 == Action::BookkeepingDropped),
            "{change}: {dispositions:?}"
        );
        let local = if change == "host" {
            "edited.example"
        } else if change == "case" {
            "LIVE.example"
        } else {
            "live.example"
        };
        assert_eq!(b.rule_hosts(), [local], "{change}");
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started, "{change}");
        assert_eq!(
            b.statuses.last(),
            Some(&SyncStatus::Ready),
            "{change}: {asked:?}"
        );
        let kinds = committed_kinds(&b.sync);
        if sent {
            assert_eq!(kinds, [commits::Kind::UrlRule], "{change}: {asked:?}");
        } else {
            assert_eq!(kinds, [], "{change}: {asked:?}");
        }
        let (host, path, ask) = expected;
        assert_eq!(
            account_rules(&b.sync),
            [(host.to_owned(), path.to_owned(), ask)],
            "{change}"
        );
        assert_eq!(b.sync.rows.len(), rows, "{change}");
        assert_eq!(b.rule_hosts(), [local], "{change}");
        // A later round sends nothing again.
        let before = committed(&b.sync);
        b.syncs();
        assert_eq!(committed(&b.sync), before, "{change}");
        assert_eq!(b.rule_hosts(), [local], "{change}");
    }
}

/// The account's Space names, sorted, the deleted rows included.
fn account_space_names(sync: &sync_service::Service) -> Vec<String> {
    let mut names: Vec<String> = sync
        .entities(commits::Kind::Space)
        .into_iter()
        .filter_map(|e| match e.kind {
            Some(EntityKind::Space(space)) => {
                Some(phi_core::wire::value(&space.name).str().to_owned())
            }
            _ => None,
        })
        .collect();
    names.sort();
    names
}

/// A mapping of a native Profile or of a Space that the device no longer
/// holds, which the import check reported from release installs as its
/// largest group of refusals (`ProfileMappingLocalMissing`,
/// `SpaceMappingLocalMissing`; core 0.6.0). The legacy client leaves this
/// state between a deletion on the device and its next round: it drops the
/// mapping of a gone Profile there, and the one of a Space when the Space's
/// tombstone is published. Since import as shown the mapping is dropped and
/// counted, the device keeps every row and goes on syncing without a new
/// setup, nothing of the account is deleted or doubled, and a later round
/// sends nothing again.
///
/// What becomes of the deleted item: a Space whose deletion the account
/// still awaited is not deleted there (the pending deletion is given up and
/// counted), and the replay brings it back to the device; a Space whose
/// deletion was final stays deleted. As built, a cursor of the gone item
/// that holds no deletion does not mount, so the build leaves the Space and
/// Profile cursors out (`SyncPartMalformed`, bookkeeping dropped) and the
/// device's Spaces are sent again over their own rows.
#[test]
fn a_mapping_of_a_gone_profile_or_space_does_not_stop_the_import() {
    use phi_core::legacy_import::{RefusalReason as R, RefusedRecordKind as K};
    const GONE_PROFILE: &str = "5f0e0d1c-0000-4000-8000-0000000000a1";
    const GONE_SPACE: &str = "7a0e0d1c-0000-4000-8000-0000000000a2";
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Cursor {
        None,
        Live,
        DeletionPending,
        Deleted,
    }
    for (profile, cursor) in [
        (true, Cursor::None),
        (true, Cursor::Live),
        (false, Cursor::None),
        (false, Cursor::Live),
        (false, Cursor::DeletionPending),
        (false, Cursor::Deleted),
    ] {
        let case = format!("profile {profile}, {cursor:?}");
        let (service, mut sync, _) = legacy_account();
        let gone = if profile {
            entity(EntityKind::Profile(ProfileEntity {
                profile_uuid: GONE_PROFILE.into(),
                name: s("Work"),
                created_at_ms: created(40),
                ..Default::default()
            }))
        } else {
            entity(EntityKind::Space(SpaceEntity {
                created_at_ms: created(50),
                space_uuid: GONE_SPACE.into(),
                name: s("GoneSpace"),
                color_hex: s("#111111"),
                icon_name: s("phi:gone"),
                rank: s("X"),
                profile_uuid: s(PROFILE),
                ..Default::default()
            }))
        };
        sync.seed(
            if profile {
                commits::Kind::Profile
            } else {
                commits::Kind::Space
            },
            &gone,
        );
        if cursor == Cursor::Deleted {
            sync.tombstone(&tag(&gone));
        }
        let mut state = synced_state(&sync);
        if profile {
            state.profile_mappings["Work"] = GONE_PROFILE.into();
        } else {
            state.space_mappings["gone-space"] = GONE_SPACE.into();
        }
        if cursor != Cursor::None {
            let mut legacy = metadata_cursor(&sync, &gone);
            match cursor {
                Cursor::DeletionPending => legacy["pendingDelete"] = true.into(),
                Cursor::Deleted => legacy["deletedAtMs"] = 1_758_400_000_000i64.into(),
                _ => {}
            }
            if profile {
                legacy["tombstoneDeferRounds"] = 0.into();
                legacy["localNameAtBaseline"] = "Work".into();
                state.spaces["profileCursors"][GONE_PROFILE] = legacy;
            } else {
                legacy["hidden"] = false.into();
                state.spaces["cursors"][GONE_SPACE] = legacy;
            }
        }
        let rows = sync.rows.len();
        let deleted = sync.rows.values().filter(|r| r.deleted).count();
        let account_spaces = account_space_names(&sync);
        let (mut b, dispositions) =
            imported_disposed(service, sync, synced_records(&Legacy::default(), &state));
        let reason = if profile {
            R::ProfileMappingLocalMissing
        } else {
            R::SpaceMappingLocalMissing
        };
        assert!(
            dispositions.contains(&(reason, K::Default, Action::BookkeepingDropped)),
            "{case}: {dispositions:?}"
        );
        // Nothing but bookkeeping, and a deletion only where one was pending.
        assert!(
            dispositions
                .iter()
                .all(|d| d.2 == Action::BookkeepingDropped
                    || (d.2 == Action::PendingDeletionGivenUp
                        && cursor == Cursor::DeletionPending)),
            "{case}: {dispositions:?}"
        );
        assert_eq!(
            dispositions.contains(&(reason, K::Default, Action::PendingDeletionGivenUp)),
            cursor == Cursor::DeletionPending,
            "{case}: {dispositions:?}"
        );
        assert_eq!(b.space_names(), ["Default", "M6Space"], "{case}");
        let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
        assert_eq!(start, UnlockStart::Started, "{case}");
        assert_eq!(
            b.statuses.last(),
            Some(&SyncStatus::Ready),
            "{case}: {asked:?}"
        );
        // Nothing but the device's own Spaces is sent, and only when the
        // cursors were left out.
        let kinds = committed_kinds(&b.sync);
        assert!(
            kinds.iter().all(|k| *k == commits::Kind::Space),
            "{case}: {kinds:?} {asked:?}"
        );
        if cursor != Cursor::Live {
            assert_eq!(kinds, [], "{case}: {asked:?}");
        }
        // The account: no row added or deleted, its Spaces as they were.
        assert_eq!(b.sync.rows.len(), rows, "{case}");
        assert_eq!(
            b.sync.rows.values().filter(|r| r.deleted).count(),
            deleted,
            "{case}"
        );
        assert_eq!(account_space_names(&b.sync), account_spaces, "{case}");
        // The device: every row stays; a Space that the account still holds
        // comes back.
        assert_eq!(b.leaf_titles(), ["AtRoot", "InFolder", "InM6"], "{case}");
        assert_eq!(b.pin_family().2, ["ImportedPin"], "{case}");
        let mut spaces = b.space_names();
        spaces.sort();
        if profile || cursor == Cursor::Deleted {
            assert_eq!(spaces, ["Default", "M6Space"], "{case}");
        } else {
            assert_eq!(spaces, ["Default", "GoneSpace", "M6Space"], "{case}");
        }
        // A later round sends nothing again.
        let sent = committed(&b.sync);
        b.syncs();
        assert_eq!(committed(&b.sync), sent, "{case}");
    }
}
