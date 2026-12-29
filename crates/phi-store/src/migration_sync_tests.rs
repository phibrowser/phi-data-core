//! M6-4: the import of a synced store builds, verifies, activates and
//! mounts with its legacy sync state (synthetic legacy parts in the shapes
//! that `phi_core::legacy_sync` reads).
use super::*;

/// Without some of its parts a synced store still imports, except where a
/// row names a sync identity that no cursor file holds (the legacy client's
/// crash window, refused as `SyncStateUnsupported`).
#[test]
fn a_synced_store_without_one_part_imports_or_is_refused_by_class() {
    // Without its bookmark cursors a synced store imports as shown: each
    // bookmark with a sync identity is carried as a create whose answer is
    // unknown (import as shown).
    for (drop, refused) in [
        ("pins-cursors.json", false),
        ("sync.phiSpaces", false),
        ("sync.profileGlobalUuids", false),
        ("bookmarks-cursors.json", false),
    ] {
        let account = Account::new();
        let codec = Codec::default();
        let mut records = synced_records(true, |_| {});
        records.retain(|r| match &r.body {
            Body::FilePart(p) => p.name != drop,
            Body::Default(d) => d.key != drop,
            _ => true,
        });
        let export = account.sealed_export(&codec, records);
        let status = account.build(export.digest, TARGET, &codec).unwrap();
        let attempt = status.attempt.unwrap();
        if refused {
            assert_eq!(attempt.stage, Stage::Blocked, "{drop}");
            assert!(
                attempt
                    .refusals
                    .iter()
                    .any(|(c, _)| *c == phi_core::legacy_import::RefusalClass::SyncStateUnsupported),
                "{drop}"
            );
        } else {
            assert_eq!(
                account
                    .verify(&export, &codec)
                    .unwrap()
                    .attempt
                    .unwrap()
                    .stage,
                Stage::Verified,
                "{drop}"
            );
        }
    }
}

use base64::Engine;
use phi_core::legacy_export::{DefaultValue, DefaultsDomain, FileKind, FilePart};
use phi_core::wire::{
    BookmarkEntity, EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, SettingValue,
    SpaceEntity,
};

pub(crate) const DEVICE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A binary property list whose one object is `data`.
pub(crate) fn plist_data(data: &[u8]) -> Vec<u8> {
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

fn account_default(key: &str, json: &str) -> Record {
    Record {
        handle: phi_core::legacy_export::default_handle(DefaultsDomain::Account, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Account,
            key: key.into(),
            value: plist_data(json.as_bytes()),
        }),
        extensions: Vec::new(),
    }
}

/// The setup of a device that was registered and never paired.
pub(crate) fn unpaired() -> Record {
    account_default(
        "sync.pairingEnrollment",
        &format!(r#"{{"version":1,"deviceKeyID":"{DEVICE}","paired":false}}"#),
    )
}

fn file(name: &str, json: &str) -> Record {
    Record {
        handle: phi_core::legacy_export::file_part_handle(FileKind::MacSync, name, 0),
        body: Body::FilePart(FilePart {
            kind: FileKind::MacSync,
            name: name.into(),
            offset: 0,
            content: json.as_bytes().to_vec(),
        }),
        extensions: Vec::new(),
    }
}

fn s(value: &str, stamp: i64) -> Option<SettingValue> {
    Some(SettingValue::string(value, stamp))
}

fn entity(kind: EntityKind) -> Vec<u8> {
    PhiEntity {
        kind: Some(kind),
        unknown: Vec::new(),
    }
    .encode()
}

fn tab_of<'r>(records: &'r [Record], guid: &str) -> &'r phi_core::legacy_export::MacTab {
    records
        .iter()
        .find_map(|r| match &r.body {
            Body::MacTab(t) if t.guid == guid => Some(&**t),
            _ => None,
        })
        .unwrap()
}

/// The cursor entry of `phi.PhiOwnedItemCursor` with a baseline `entity`.
fn owned(entity_id: &str, version: i64, bytes: &[u8]) -> String {
    format!(
        r#"{{"entityId":"{entity_id}","version":{version},"reconciled":"{b}","server":"{b}","pendingTombstone":false,"pendingDelete":false,"deleteDecidedAtMs":0,"deleteRejectRounds":0}}"#,
        b = b64(bytes)
    )
}

/// The wide fixture as a store that synced: its bookmark and folder and Pin
/// `pin-a` published with baselines equal to the record, the Space `work`
/// and the Profile `Default` mapped, the device paired. `edit` changes the
/// records after the baselines are taken (a local change the legacy client
/// had not published).
pub(crate) fn synced_records(paired: bool, edit: impl FnOnce(&mut Vec<Record>)) -> Vec<Record> {
    let mut records = wide_records();
    for record in records.iter_mut() {
        if let Body::MacUrlRule(rule) = &mut record.body {
            rule.merge_partner_sync_id = None;
        }
    }
    let bookmark = tab_of(&records, "bookmark").clone();
    let folder = tab_of(&records, "folder").clone();
    let pin = tab_of(&records, "pin-a").clone();
    let bookmark_entity = entity(EntityKind::Bookmark(BookmarkEntity {
        bookmark_uuid: "bookmark-sync-id".into(),
        space_uuid: s("space-work", 5),
        parent_uuid: s("folder-sync-id", 5),
        rank: s("U", 5),
        title: s(&bookmark.title, 5),
        url: s(&bookmark.url, 5),
        secondary_url: s(bookmark.secondary_url.as_deref().unwrap_or(""), 5),
        secondary_title: s(bookmark.secondary_title.as_deref().unwrap_or(""), 5),
        ..Default::default()
    }));
    let folder_entity = entity(EntityKind::Bookmark(BookmarkEntity {
        bookmark_uuid: "folder-sync-id".into(),
        space_uuid: s("space-work", 5),
        parent_uuid: s("", 5),
        rank: s("U", 5),
        is_folder: true,
        title: s(&folder.title, 5),
        url: s(&folder.url, 5),
        secondary_url: s(folder.secondary_url.as_deref().unwrap_or(""), 5),
        secondary_title: s(folder.secondary_title.as_deref().unwrap_or(""), 5),
        ..Default::default()
    }));
    // Both halves of the split pair `pin-a`/`pin-b` were published.
    let pin_of = |pin: &phi_core::legacy_export::MacTab, rank: &str| {
        let partner = pin
            .split_partner_guid
            .as_deref()
            .map(|g| {
                tab_of(&records, g)
                    .pin_lineage_id
                    .clone()
                    .unwrap()
                    .to_lowercase()
            })
            .unwrap_or_default();
        entity(EntityKind::PinTab(PinTabEntity {
            pin_uuid: pin.pin_lineage_id.clone().unwrap().to_lowercase(),
            owner: PinOwner::App,
            rank: s(rank, 5),
            title: s(&pin.title, 5),
            url: s(&pin.url, 5),
            split_partner_uuid: s(&partner, 5),
            ..Default::default()
        }))
    };
    let pin_entity = pin_of(&pin, "U");
    let pin_b_entity = pin_of(&tab_of(&records, "pin-b").clone(), "V");
    let space = SpaceEntity {
        space_uuid: "space-work".into(),
        name: s("work", 5),
        ..Default::default()
    }
    .encode();
    edit(&mut records);
    records.push(file(
        "bookmarks-cursors.json",
        &format!(
            r#"{{"formatVersion":1,"cursors":{{"bookmark-sync-id":{},"folder-sync-id":{}}}}}"#,
            owned("e-bookmark", 3, &bookmark_entity),
            owned("e-folder", 3, &folder_entity)
        ),
    ));
    records.push(file(
        "pins-cursors.json",
        &format!(
            r#"{{"formatVersion":1,"cursors":{{"lineage-a:app":{},"lineage-b:app":{}}}}}"#,
            owned("e-pin", 4, &pin_entity),
            owned("e-pin-b", 4, &pin_b_entity)
        ),
    ));
    records.push(file(
        "marker.json",
        r#"{"formatVersion":1,"marker":"AAEC","storeBirthday":"birthday-1"}"#,
    ));
    records.push(account_default(
        "sync.phiSpaces",
        &format!(
            r#"{{"formatVersion":2,"inboundAcceptanceVersion":1,"cursors":{{"space-work":{{"entityId":"e-space","version":2,"reconciled":"{b}","server":"{b}","pendingDelete":false,"deleteRejectRounds":0,"pendingTombstone":false,"hidden":false}}}},"drainInProgress":false,"hasDrainedFullReplay":true,"hadRecords":true,"spaceSectionEnabled":true,"markerMovedWhileGateShut":false,"didReplayForEmptyTable":false,"unreadableTagHashes":{{}},"bookmarksHadRecords":true,"pinsHadRecords":true}}"#,
            b = b64(&space)
        ),
    ));
    records.push(account_default(
        "sync.spaceGlobalUuids",
        r#"{"work":"space-work"}"#,
    ));
    records.push(account_default(
        "sync.profileGlobalUuids",
        r#"{"Default":"profile-default"}"#,
    ));
    records.push(account_default(
        "sync.pairingEnrollment",
        &format!(r#"{{"version":1,"deviceKeyID":"{DEVICE}","paired":{paired}}}"#),
    ));
    records
}

fn one<T: rusqlite::types::FromSql>(db: &Connection, sql: &str) -> T {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// A synced store verifies, activates and mounts with its sync state: the
/// cursors with their Mac baselines, the mappings, the imported enrollment
/// and `sync_state` armed for a full replay from a nil marker; an item equal
/// to its baseline carries no pending carrier.
#[test]
fn a_synced_store_imports_its_sync_state_and_mounts() {
    let account = Account::new();
    let codec = Codec::default();
    let digest = account.verified(&codec, synced_records(true, |_| {}));
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    let cursors: Vec<(i64, Option<String>, Option<i64>)> = db
        .prepare(
            "SELECT kind,local_claim,server_provenance FROM entity_cursors ORDER BY kind,identity",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        cursors.contains(&(2, Some("work".into()), Some(1))),
        "{cursors:?}"
    );
    assert!(
        cursors.contains(&(3, Some("bookmark".into()), Some(1))),
        "{cursors:?}"
    );
    assert!(
        cursors.contains(&(3, Some("folder".into()), Some(1))),
        "{cursors:?}"
    );
    assert!(
        cursors.contains(&(4, Some("pin-a".into()), Some(1))),
        "{cursors:?}"
    );
    assert_eq!(
        one::<i64>(
            &db,
            "SELECT count(*) FROM entity_cursors WHERE kind=3 AND pending_outbound IS NOT NULL"
        ),
        0
    );
    assert_eq!(
        one::<Option<Vec<u8>>>(&db, "SELECT marker FROM sync_state"),
        None
    );
    assert_eq!(
        one::<Option<String>>(&db, "SELECT birthday FROM sync_state").as_deref(),
        Some("birthday-1")
    );
    assert_eq!(one::<i64>(&db, "SELECT kind FROM lifecycle_journals"), 41);
    assert_eq!(one::<i64>(&db, "SELECT count(*) FROM kind_sync_state"), 6);
}

/// Adds `cursors` to the cursor file `name` of `records`.
fn add_cursors(records: &mut [Record], name: &str, cursors: serde_json::Value) {
    for record in records.iter_mut() {
        if let Body::FilePart(p) = &mut record.body
            && p.name == name
        {
            let mut table: serde_json::Value = serde_json::from_slice(&p.content).unwrap();
            for (key, cursor) in cursors.as_object().unwrap() {
                table["cursors"][key] = cursor.clone();
            }
            p.content = serde_json::to_vec(&table).unwrap();
        }
    }
}

/// The Mac development line (`81abea43`, reviewed at `3d5863f2`) keeps the
/// remote entity of a parked arrival as `pendingServer` beside its
/// `pendingApply`. Such a store imports: the parked arrivals are inbound work
/// that the import does not carry (R4), so no cursor holds them and the
/// replay delivers them again, and a published item's carried baseline is its
/// `server`, never a `pendingServer` (which the Mac writes only beside a
/// pending apply; a stray one is ignored as well).
#[test]
fn parked_arrivals_with_their_remote_entity_import_and_are_not_carried() {
    let account = Account::new();
    let codec = Codec::default();
    let mut records = synced_records(true, |_| {});
    let (applied, remote) = (b64(b"merged-result"), b64(b"remote-entity"));
    let parked = |entity: &str, extra: serde_json::Value| {
        let mut cursor = serde_json::json!({"entityId": entity, "version": 9,
            "pendingApply": applied, "pendingServer": remote, "pendingTombstone": false,
            "pendingDelete": false, "deleteDecidedAtMs": 0, "deleteRejectRounds": 0});
        for (key, value) in extra.as_object().unwrap() {
            cursor[key] = value.clone();
        }
        cursor
    };
    add_cursors(
        &mut records,
        "pins-cursors.json",
        serde_json::json!({
            // A dormant copy of another Pin scope.
            "lineage-dormant:app": parked("e-dormant", serde_json::json!(
                {"parkedForScope": true, "parkReason": "unknown"})),
            "lineage-held:app": parked("e-held", serde_json::json!(
                {"parkReason": "landingFailed"})),
        }),
    );
    add_cursors(
        &mut records,
        "bookmarks-cursors.json",
        serde_json::json!({
            "bookmark-parked": parked("e-parked", serde_json::json!(
                {"pendingOwnerUuid": "space-other", "parkReason": "unmappedSpaceOwner"})),
        }),
    );
    // A published bookmark's cursor with a stray `pendingServer`.
    for record in records.iter_mut() {
        if let Body::FilePart(p) = &mut record.body
            && p.name == "bookmarks-cursors.json"
        {
            let mut table: serde_json::Value = serde_json::from_slice(&p.content).unwrap();
            table["cursors"]["bookmark-sync-id"]["pendingServer"] = remote.clone().into();
            p.content = serde_json::to_vec(&table).unwrap();
        }
    }
    let digest = account.verified(&codec, records);
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    assert_eq!(
        one::<i64>(
            &db,
            "SELECT count(*) FROM entity_cursors WHERE server_id IN ('e-dormant','e-held','e-parked')"
        ),
        0
    );
    let (server, reconciled): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT server_payload,reconciled_payload FROM entity_cursors WHERE kind=3 AND local_claim='bookmark'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(server, reconciled);
    assert_ne!(server, b"remote-entity");
    assert_eq!(
        one::<i64>(&db, "SELECT count(*) FROM entity_cursors WHERE kind=4"),
        2
    );
}

/// Finding 3 of the review of Mac `3d5863f2` (the coordinator's ruling of
/// 2026-12-07): a Pin cursor of a Profile or Space of the account that this
/// device does not map, holding only inbound work (an arrival parked for
/// its unmapped owner, a tombstone seen, the harvested association), is not
/// carried and does not refuse the store; nor does a bookmark or URL-rule
/// cursor parked for an unmapped owner. A cursor of such an owner with a
/// baseline or a pending deletion, and a key that is no identity, stay
/// refused as `PinIdentityDivergent`.
#[test]
fn inbound_work_of_an_unmapped_owner_imports_and_divergence_stays_refused() {
    const PROFILE: &str = "7C9E6679-7425-40DE-944B-E07FC1F90AE7";
    const SPACE: &str = "6BA7B810-9DAD-11D1-80B4-00C04FD430C8";
    let parked = |reason: &str, owner: &str| {
        serde_json::json!({"entityId": "e-unmapped", "version": 3,
            "pendingApply": b64(b"parked"), "pendingServer": b64(b"parked"),
            "pendingOwnerUuid": owner, "parkReason": reason, "pendingTombstone": false,
            "pendingDelete": false, "deleteDecidedAtMs": 0, "deleteRejectRounds": 0})
    };
    let mut tombstone = parked("unmappedProfileOwner", PROFILE);
    for key in [
        "pendingApply",
        "pendingServer",
        "parkReason",
        "pendingOwnerUuid",
    ] {
        tombstone.as_object_mut().unwrap().remove(key);
    }
    tombstone["pendingTombstone"] = true.into();
    let mut baseline = parked("unmappedProfileOwner", PROFILE);
    baseline["reconciled"] = b64(b"landed").into();
    let mut deleting = baseline.clone();
    deleting["pendingDelete"] = true.into();
    deleting["deleteDecidedAtMs"] = 1_758_400_000_000i64.into();
    let imported = [
        (
            "pins-cursors.json",
            format!("lineage-x:{PROFILE}"),
            parked("unmappedProfileOwner", PROFILE),
        ),
        (
            "pins-cursors.json",
            format!("lineage-y:{SPACE}"),
            parked("unmappedSpaceOwner", SPACE),
        ),
        (
            "pins-cursors.json",
            format!("lineage-z:{PROFILE}"),
            tombstone,
        ),
        (
            "bookmarks-cursors.json",
            "bookmark-unmapped".into(),
            parked("unmappedSpaceOwner", SPACE),
        ),
        (
            "urlrules-cursors.json",
            "rule-unmapped".into(),
            parked("unmappedSpaceOwner", SPACE),
        ),
    ];
    let refused = [
        (
            "pins-cursors.json",
            format!("lineage-b:{PROFILE}"),
            baseline,
        ),
        (
            "pins-cursors.json",
            format!("lineage-d:{PROFILE}"),
            deleting,
        ),
        (
            "pins-cursors.json",
            "lineage-u:\u{0}unresolved-owner".into(),
            parked("unknown", ""),
        ),
    ];
    let records_with = |name: &str, key: &str, cursor: &serde_json::Value| {
        let mut records = synced_records(true, |_| {});
        if !records
            .iter()
            .any(|r| matches!(&r.body, Body::FilePart(p) if p.name == name))
        {
            records.push(file(name, r#"{"formatVersion":1,"cursors":{}}"#));
        }
        add_cursors(&mut records, name, serde_json::json!({ key: cursor }));
        records
    };
    for (name, key, cursor) in &imported {
        let account = Account::new();
        let codec = Codec::default();
        let digest = account.verified(&codec, records_with(name, key, cursor));
        account.activate(digest).unwrap();
        assert!(account.mounts(), "{key}");
        let db = Connection::open(account.data()).unwrap();
        assert_eq!(
            one::<i64>(
                &db,
                "SELECT count(*) FROM entity_cursors WHERE server_id='e-unmapped'"
            ),
            0,
            "{key}"
        );
    }
    for (name, key, cursor) in &refused {
        // The planner refuses the divergent cursor (the backstop) ...
        crate::migration_import::RAW_BUILD.with(|raw| raw.set(true));
        let account = Account::new();
        let codec = Codec::default();
        let export = account.sealed_export(&codec, records_with(name, key, cursor));
        let attempt = account
            .build(export.digest, TARGET, &codec)
            .unwrap()
            .attempt
            .unwrap();
        crate::migration_import::RAW_BUILD.with(|raw| raw.set(false));
        assert_eq!(attempt.stage, Stage::Blocked, "{key:?}");
        assert!(
            attempt
                .refusals
                .iter()
                .any(|(c, _)| *c == phi_core::legacy_import::RefusalClass::PinIdentityDivergent),
            "{key:?}"
        );
        // ... and the normalization drops it (import as shown): no Pin of
        // this device stands behind it, the replay delivers the account's.
        let account = Account::new();
        let digest = account.verified(&codec, records_with(name, key, cursor));
        account.activate(digest).unwrap();
        assert!(account.mounts(), "{key:?}");
        let db = Connection::open(account.data()).unwrap();
        assert_eq!(
            one::<i64>(
                &db,
                "SELECT count(*) FROM entity_cursors WHERE server_id='e-unmapped'"
            ),
            0,
            "{key:?}"
        );
    }
}

/// Form A: an unpaired legacy device keeps its local data and identities in
/// M5's cleanup form, with no enrollment, and the store is marked.
#[test]
fn an_unpaired_synced_store_imports_in_form_a() {
    let account = Account::new();
    let codec = Codec::default();
    let digest = account.verified(&codec, synced_records(false, |_| {}));
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    assert_eq!(one::<i64>(&db, "SELECT count(*) FROM sync_state"), 0);
    assert_eq!(
        one::<i64>(&db, "SELECT count(*) FROM lifecycle_journals"),
        0
    );
    assert_eq!(
        one::<i64>(
            &db,
            "SELECT count(*) FROM tab_rows WHERE row_kind IN (1,2) AND sync_uuid IS NOT NULL"
        ),
        0
    );
    assert_eq!(
        one::<Vec<u8>>(
            &db,
            "SELECT raw_value FROM legacy_extensions WHERE source='mac-sync' AND field='setupNotActive'"
        ),
        b"notPaired"
    );
}

/// A title that the legacy client had changed locally and not published:
/// the bookmark carries it as its pending carrier, stamped over the
/// baseline's stamp with the record's date.
#[test]
fn an_unpublished_local_edit_becomes_the_pending_carrier() {
    let account = Account::new();
    let codec = Codec::default();
    let records = synced_records(true, |records| {
        for record in records.iter_mut() {
            if let Body::MacTab(t) = &mut record.body
                && t.guid == "bookmark"
            {
                t.title = "Renamed here".into();
            }
        }
    });
    let digest = account.verified(&codec, records);
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    let pending: Vec<u8> = one(
        &db,
        "SELECT pending_outbound FROM entity_cursors WHERE kind=3 AND local_claim='bookmark'",
    );
    let Some(EntityKind::Bookmark(b)) = PhiEntity::decode(&pending).unwrap().kind else {
        panic!("a bookmark carrier");
    };
    assert_eq!(phi_core::wire::value(&b.title).str(), "Renamed here");
    assert!(phi_core::wire::value(&b.title).updated_at_ms > 5);
    assert_eq!(phi_core::wire::value(&b.url).updated_at_ms, 5);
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
fn device(key: &str, value: Vec<u8>) -> Record {
    Record {
        handle: phi_core::legacy_export::default_handle(DefaultsDomain::Device, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Device,
            key: key.into(),
            value,
        }),
        extensions: Vec::new(),
    }
}

/// The device's settings (rulings R6 and R9): with `phi.sync.cursorAccount`
/// naming the account, an established value keeps its sidecar's stamp
/// (adoption 2), a stamped unpublished edit is an intent at its own stamp,
/// and a value without its sidecar takes the declared stamp above it; with
/// another account, the values are the store's first values as derived
/// seeds (the owner's decision of 2026-12-03 on question 2) and every entry
/// is kept as evidence.
#[test]
fn the_device_settings_follow_their_proven_account_or_stay_evidence() {
    use phi_core::wire::{SettingEntity, SettingValue};
    let stamped = |v: bool| {
        SettingValue {
            value: Some(phi_core::wire::Scalar::Bool(v)),
            ..SettingValue::default()
        }
        .encode()
    };
    let mut last = SettingEntity::default();
    last.values.insert(
        "alwaysShowURLPath".into(),
        SettingValue {
            value: Some(phi_core::wire::Scalar::Bool(true)),
            updated_at_ms: 100,
            ..SettingValue::default()
        },
    );
    let entries = |account: &str| {
        vec![
            device("phi.sync.cursorAccount", plist_string(account)),
            device("phi.sync.hasAdopted", plist_bool(true)),
            device("phi.sync.entityId", plist_string("e-settings")),
            device("phi.sync.version", plist_int(7)),
            device("phi.sync.lastEntity", plist_data(&last.encode())),
            device("phi.sync.hlcMax", plist_int(4_000)),
            // Established: sidecar and baseline agree.
            device("alwaysShowURLPath", plist_bool(true)),
            device("alwaysShowURLPath.phiSyncTs", plist_int(100)),
            device("alwaysShowURLPath.phiSyncVal", plist_data(&stamped(true))),
            // A stamped edit the legacy client had not published.
            device("newTabsAtTop", plist_bool(true)),
            device("newTabsAtTop.phiSyncTs", plist_int(200)),
            device("newTabsAtTop.phiSyncVal", plist_data(&stamped(true))),
            // A value without its sidecar: restamped at the build.
            device("alwaysShowBookmarkBar", plist_bool(false)),
        ]
    };
    let account = Account::new();
    let codec = Codec::default();
    let mut records = synced_records(true, |_| {});
    records.extend(entries("account"));
    let digest = account.verified(&codec, records);
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    let rows: Vec<(String, i64, i64)> = db
        .prepare("SELECT key,stamp,adoption_state FROM setting_values ORDER BY key")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    // Every ordinary key has a register; the eight without a persistent
    // value hold their defaults as derived seeds (the coordinator's ruling
    // of 2026-12-03).
    assert_eq!(rows.len(), 11, "{rows:?}");
    let row = |key: &str| rows.iter().find(|r| r.0 == key).unwrap().clone();
    let declared = row("alwaysShowBookmarkBar");
    assert!(declared.1 > 0 && declared.2 == 3, "{rows:?}");
    assert_eq!(
        row("alwaysShowURLPath"),
        ("alwaysShowURLPath".into(), 100, 2)
    );
    assert_eq!(row("newTabsAtTop"), ("newTabsAtTop".into(), 200, 3));
    let seeds = |db: &Connection| -> i64 {
        one(
            db,
            "SELECT count(*) FROM setting_values WHERE stamp=0 AND adoption_state=0 AND pending_intent IS NULL",
        )
    };
    assert_eq!(seeds(&db), 8);
    assert_eq!(
        one::<i64>(&db, "SELECT count(*) FROM entity_cursors WHERE kind=1"),
        1
    );

    // Another account's values (the owner's decision of 2026-12-03 on
    // question 2): the device's values as first values without a stamp,
    // every entry kept as evidence, no cursor.
    let account = Account::new();
    let mut records = synced_records(true, |_| {});
    let entries = entries("someone-else");
    let count = entries.len() as i64;
    records.extend(entries);
    let digest = account.verified(&codec, records);
    account.activate(digest).unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    assert_eq!(one::<i64>(&db, "SELECT count(*) FROM setting_values"), 11);
    assert_eq!(seeds(&db), 11);
    let value = |key: &str| -> i64 {
        db.query_row(
            "SELECT bool_value FROM setting_values WHERE key=?",
            [key],
            |r| r.get(0),
        )
        .unwrap()
    };
    // The device's values, and a default where it holds none.
    assert_eq!(value("alwaysShowURLPath"), 1);
    assert_eq!(value("newTabsAtTop"), 1);
    assert_eq!(value("alwaysShowBookmarkBar"), 0);
    assert_eq!(value("openNewTabPageOnCmdT"), 1);
    assert_eq!(
        one::<i64>(&db, "SELECT count(*) FROM entity_cursors WHERE kind=1"),
        0
    );
    assert_eq!(
        one::<i64>(
            &db,
            "SELECT count(*) FROM legacy_extensions WHERE source='mac-device-defaults'"
        ),
        count
    );
}

#[path = "migration_normalize_tests.rs"]
mod normalize_tests;
