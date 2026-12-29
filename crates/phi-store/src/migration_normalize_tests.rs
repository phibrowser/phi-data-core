//! Import as shown: a malformed legacy export is normalized, built, verified,
//! activated and mounted, and the build reports what the normalization did
//! (`phi_core::legacy_normalize`, `docs/import-as-shown.md`).
use super::*;
use crate::migration_import::tests::{copy_tab, relink, tab};
use phi_core::legacy_import::RefusalReason as R;
use phi_core::legacy_normalize::{Action as A, Disposition};
use phi_core::legacy_shown::{Kind, Surface, compare};

/// Builds, verifies, activates and mounts `records`; answers the build's
/// dispositions and the activated store (with its account, which owns the
/// temporary directory).
///
/// The store shows what the legacy client showed, by the independent
/// comparison (`phi_core::legacy_shown`), unless `loose`.
fn imported(records: Vec<Record>, loose: bool) -> (Vec<Disposition>, Connection, Account) {
    let account = Account::new();
    let codec = Codec::default();
    let legacy = phi_core::legacy_shown::export::from_export(&records);
    let export = account.sealed_export(&codec, records);
    let attempt = account
        .build(export.digest, TARGET, &codec)
        .unwrap()
        .attempt
        .unwrap();
    assert_eq!(
        attempt.stage,
        Stage::Building,
        "{:?}",
        attempt.refusal_detail
    );
    let verified = account
        .verify(&export, &codec)
        .unwrap_or_else(|e| panic!("{e:?} {:?}", attempt.dispositions))
        .attempt
        .unwrap();
    assert_eq!(verified.stage, Stage::Verified);
    account
        .activate(verified.verification_digest.unwrap())
        .unwrap();
    assert!(account.mounts());
    let db = Connection::open(account.data()).unwrap();
    let store = crate::migration_shown::of_target(&db).unwrap();
    let compared = compare(&legacy, &store);
    // The verification answered the same comparison.
    assert_eq!(verified.shown.as_deref(), Some(&compared));
    let mut differences = compared.nonzero();
    // A live rule without its Space is the one thing dropped although shown.
    let rules: u64 = attempt
        .dispositions
        .iter()
        .filter(|d| d.reason == R::RuleSpaceMissing && d.action == A::DroppedAlthoughShown)
        .map(|d| d.count)
        .sum();
    differences.retain(|d| !(rules > 0 && *d == (Surface::Rule, Kind::Missing, rules)));
    assert!(
        loose || differences.is_empty(),
        "{:#?}\n{:?}",
        compare::explain(&legacy, &store, 8),
        attempt.dispositions
    );
    (attempt.dispositions, db, account)
}

fn rule_mut<'r>(
    records: &'r mut [Record],
    id: &str,
) -> &'r mut phi_core::legacy_export::MacUrlRule {
    records
        .iter_mut()
        .find_map(|r| match &mut r.body {
            Body::MacUrlRule(u) if u.id == id => Some(u),
            _ => None,
        })
        .unwrap()
}

fn scope(records: &mut [Record], value: &str) {
    for record in records.iter_mut() {
        if let Body::MacDataSettings(s) = &mut record.body {
            s.pinned_tab_scope = value.into();
        }
    }
}

fn part(records: &mut [Record], name: &str, edit: impl FnOnce(&mut serde_json::Value)) {
    for record in records.iter_mut() {
        if let Body::FilePart(p) = &mut record.body
            && p.name == name
        {
            let mut table: serde_json::Value = serde_json::from_slice(&p.content).unwrap();
            edit(&mut table);
            p.content = serde_json::to_vec(&table).unwrap();
            return;
        }
    }
    panic!("no part {name}");
}

type Change = fn(&mut Vec<Record>);

/// One witness per group of the handling table: the refusal that the
/// sealed export met becomes the disposition of the table, the store
/// mounts, and the read-back shows what the legacy client showed.
#[test]
fn each_group_imports_as_the_legacy_client_showed_it() {
    let cases: Vec<(&str, bool, Change, R, A, &str, i64)> = vec![
        // Inverse and denormalized fields.
        (
            "profile tabs",
            false,
            |r| {
                for record in r.iter_mut() {
                    if let Body::MacProfile(p) = &mut record.body {
                        p.tabs.clear();
                    }
                }
            },
            R::ProfileTabsMismatch,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='bookmark'",
            1,
        ),
        // A second root: shown as a top-level folder of the list.
        (
            "second root",
            false,
            |r| {
                let copy = copy_tab(r, "root", "second-root");
                copy.created_date = 1.0e9_f64.to_bits();
                tab(r, "bookmark").parent = Some(b"second-root".to_vec());
                relink(r);
            },
            R::BookmarkUnrooted,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='second-root' AND parent_id='root'",
            1,
        ),
        // A parent outside the list: the top level.
        (
            "dangling parent",
            false,
            |r| {
                tab(r, "bookmark").parent = Some(b"nothing".to_vec());
                relink(r);
            },
            R::TabParentDangling,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='bookmark' AND parent_id='root'",
            1,
        ),
        // A parent that is a bookmark of the same list: hidden with its subtree.
        (
            "parent not a folder",
            false,
            |r| {
                tab(r, "folder").parent = Some(b"empty-bookmark".to_vec());
                relink(r);
            },
            R::BookmarkParentNotFolder,
            A::DroppedNotShown,
            "SELECT count(*) FROM tab_rows WHERE local_id IN ('folder','bookmark')",
            0,
        ),
        // A cycle: hidden.
        (
            "cycle",
            false,
            |r| {
                let copy = copy_tab(r, "folder", "inner");
                copy.parent = Some(b"folder".to_vec());
                tab(r, "folder").parent = Some(b"inner".to_vec());
                relink(r);
            },
            R::ParentCycle,
            A::DroppedNotShown,
            "SELECT count(*) FROM tab_rows WHERE local_id IN ('folder','inner','bookmark')",
            0,
        ),
        // Folders of two Spaces that name each other: each list sees a parent
        // outside it and shows its folder, with what is in it, at the top.
        (
            "cycle across two lists",
            false,
            |r| {
                let other = copy_tab(r, "folder", "other-folder");
                other.space_id = Some("default-space".into());
                other.parent = Some(b"folder".to_vec());
                let inside = copy_tab(r, "bookmark", "other-bookmark");
                inside.space_id = Some("default-space".into());
                inside.parent = Some(b"other-folder".to_vec());
                tab(r, "folder").parent = Some(b"other-folder".to_vec());
                relink(r);
            },
            R::ParentCycle,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id IN ('folder','bookmark','other-folder','other-bookmark')",
            4,
        ),
        // Settings rows that the legacy client never reads.
        (
            "stray settings",
            false,
            |r| {
                let mut stray = r
                    .iter()
                    .find(|x| matches!(x.body, Body::MacDataSettings(_)))
                    .unwrap()
                    .clone();
                stray.handle = b"a-stray-setting".to_vec();
                if let Body::MacDataSettings(s) = &mut stray.body {
                    s.id = "a-stray-setting".into();
                    s.pinned_tab_scope = "space".into();
                }
                r.insert(0, stray);
                scope(r, "app");
                if let Body::MacDataSettings(s) = &mut r[0].body {
                    s.pinned_tab_scope = "space".into();
                }
            },
            R::SettingsRecordDuplicate,
            A::DroppedNotShown,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3",
            6,
        ),
        // Copies of one lineage that differ only in a layout: the legacy
        // client keeps both.
        (
            "Pin variants by layout",
            false,
            |r| {
                for guid in ["pin-a", "pin-b"] {
                    tab(r, guid).split_partner_guid = None;
                    tab(r, guid).layout = None;
                }
                let copy = copy_tab(r, "pin-a", "pin-a-variant");
                copy.layout = Some("horizontal".into());
                copy.index = 9;
            },
            R::PinLineageDuplicate,
            A::Repaired,
            "SELECT count(DISTINCT pin_lineage) FROM tab_rows WHERE local_id IN ('pin-a','pin-a-variant')",
            2,
        ),
        // Two rules whose sync identities are two spellings of one: both stay.
        (
            "rule identity spellings",
            false,
            |r| {
                let mut other = r
                    .iter()
                    .find(|x| matches!(&x.body, Body::MacUrlRule(u) if u.id == "active-rule"))
                    .unwrap()
                    .clone();
                other.handle = b"other-rule".to_vec();
                if let Body::MacUrlRule(u) = &mut other.body {
                    u.id = "other-rule".into();
                    u.host = "other.example".into();
                    u.sort_order += 1;
                    u.sync_id = Some("rule-e\u{301}".into());
                    u.merge_partner_sync_id = None;
                }
                r.push(other);
                let first = rule_mut(r, "active-rule");
                first.sync_id = Some("rule-\u{e9}".into());
                first.merge_partner_sync_id = None;
            },
            R::RuleIdentitySpellings,
            A::Repaired,
            "SELECT count(*) FROM url_rules WHERE local_id IN ('active-rule','other-rule')",
            2,
        ),
        // A merge partner that spells another rule's identity: only the sync
        // identities go.
        (
            "rule partner spelling",
            false,
            |r| {
                let mut other = r
                    .iter()
                    .find(|x| matches!(&x.body, Body::MacUrlRule(u) if u.id == "active-rule"))
                    .unwrap()
                    .clone();
                other.handle = b"other-rule".to_vec();
                if let Body::MacUrlRule(u) = &mut other.body {
                    u.id = "other-rule".into();
                    u.host = "other.example".into();
                    u.sort_order += 1;
                    u.sync_id = Some("other-rule-sync".into());
                    u.merge_partner_sync_id = Some("rule-e\u{301}".into());
                }
                r.push(other);
                let first = rule_mut(r, "active-rule");
                first.sync_id = Some("rule-\u{e9}".into());
                first.merge_partner_sync_id = None;
            },
            R::RuleIdentitySpellings,
            A::Repaired,
            "SELECT count(*) FROM url_rules WHERE local_id IN ('active-rule','other-rule')",
            2,
        ),
        // A key of a newer client in a cursor file: only the key goes, and
        // the cursors stay.
        (
            "unknown key in a cursor",
            true,
            |r| {
                part(r, "bookmarks-cursors.json", |t| {
                    t["cursors"]["bookmark-sync-id"]["laterKey"] = 1.into();
                })
            },
            R::SyncPartMalformed,
            A::BookkeepingDropped,
            "SELECT count(*) FROM entity_cursors WHERE kind=3 AND server_id IS NOT NULL",
            2,
        ),
        // A bookmark in no list.
        (
            "no place",
            false,
            |r| {
                tab(r, "empty-bookmark").profile = None;
                relink(r);
            },
            R::TabProfileIdDisagrees,
            A::DroppedNotShown,
            "SELECT count(*) FROM tab_rows WHERE local_id='empty-bookmark'",
            0,
        ),
        // A link to nothing: a single Pin.
        (
            "partner missing",
            false,
            |r| {
                tab(r, "pin-b").split_partner_guid = None;
                tab(r, "pin-a").split_partner_guid = Some("nothing".into());
            },
            R::SplitMembersInconsistent,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='pin-a' AND split_partner IS NULL",
            1,
        ),
        // Two Pins of one GUID: one is shown.
        (
            "duplicate Pin GUID",
            false,
            |r| {
                let mut copy = r.iter().find(|x| x.handle == b"pin-b").unwrap().clone();
                copy.handle = b"pin-b-copy".to_vec();
                r.push(copy);
            },
            R::TabGuidDuplicate,
            A::DroppedNotShown,
            "SELECT count(*) FROM tab_rows WHERE local_id='pin-b'",
            1,
        ),
        // Divergent live Pins of one lineage: both stay.
        (
            "Pin variants",
            false,
            |r| {
                let copy = copy_tab(r, "u1", "u1-variant");
                copy.title = "another title".into();
                copy.split_pane_guids = None;
                copy.index = 9;
            },
            R::PinLineageDuplicate,
            A::Repaired,
            "SELECT count(DISTINCT pin_lineage) FROM tab_rows WHERE local_id IN ('u1','u1-variant')",
            2,
        ),
        // A member list that one Pin of the split holds: the legacy grid
        // groups all three, and so does the import.
        (
            "list held by one member",
            false,
            |r| {
                tab(r, "u2").split_pane_guids = None;
                tab(r, "u3").split_pane_guids = None;
            },
            R::SplitMembersInconsistent,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id IN ('u1','u2','u3') AND split_anchor='u1'",
            3,
        ),
        // A list of two members: a pair.
        (
            "list of two",
            false,
            |r| {
                let list = phi_core::legacy_import::encode_pane_guids(&["u1".into(), "u2".into()]);
                for guid in ["u1", "u2", "u3"] {
                    tab(r, guid).split_pane_guids = Some(list.clone());
                }
            },
            R::SplitMembersInconsistent,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE (local_id='u1' AND split_partner='u2') OR (local_id='u2' AND split_partner='u1') OR (local_id='u3' AND split_partner IS NULL AND split_anchor IS NULL)",
            3,
        ),
        // A date that the core cannot store.
        (
            "date",
            false,
            |r| tab(r, "pin-a").created_date = f64::INFINITY.to_bits(),
            R::DateUnrepresentable,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='pin-a'",
            1,
        ),
        // No lineage: the GUID.
        (
            "empty lineage",
            false,
            |r| tab(r, "pin-b").pin_lineage_id = Some(String::new()),
            R::PinLineageEmpty,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='pin-b' AND pin_lineage IS NOT NULL AND pin_lineage<>''",
            1,
        ),
        // An unknown scope: Profile scope.
        (
            "unknown scope",
            false,
            |r| scope(r, "galaxy"),
            R::PinScopeUnknown,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3",
            6,
        ),
        // A dormant Pin under App scope: kept as a Pin of its Profile.
        (
            "dormant under App scope",
            false,
            |r| scope(r, "app"),
            R::DormantPinMisplaced,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='dormant-pin' AND pin_dormant=0",
            1,
        ),
        // A live rule whose Space is gone: shown, never routed, not held.
        (
            "rule of a missing Space",
            false,
            |r| rule_mut(r, "active-rule").space_id = "gone".into(),
            R::RuleSpaceMissing,
            A::DroppedAlthoughShown,
            "SELECT count(*) FROM url_rules WHERE local_id='active-rule'",
            0,
        ),
        // A deleted rule that never got a sync identity (a guest's rule that
        // the account's store took over): not listed, nothing owed, and its
        // row would not mount.
        (
            "deleted rule without an identity",
            false,
            |r| {
                let rule = rule_mut(r, "deleted-rule");
                rule.deleted_date = Some(rule.created_date);
                rule.sync_id = None;
                rule.merge_partner_sync_id = None;
            },
            R::RuleDeletedWithoutIdentity,
            A::DroppedNotShown,
            "SELECT count(*) FROM url_rules WHERE local_id='deleted-rule'",
            0,
        ),
        // The same once a repair has taken the rule's unusable identity.
        (
            "deleted rule that loses its identity",
            false,
            |r| {
                let rule = rule_mut(r, "deleted-rule");
                rule.deleted_date = Some(rule.created_date);
                rule.sync_id = Some("Upper".into());
                rule.merge_partner_sync_id = None;
            },
            R::RuleDeletedWithoutIdentity,
            A::DroppedNotShown,
            "SELECT count(*) FROM url_rules WHERE local_id='deleted-rule'",
            0,
        ),
        // Beside carried sync state: the rule goes and the sync state stays.
        (
            "deleted rule without an identity in a synced store",
            true,
            |r| {
                let mut guest = r
                    .iter()
                    .find(|x| matches!(&x.body, Body::MacUrlRule(u) if u.id == "active-rule"))
                    .unwrap()
                    .clone();
                guest.handle = b"guest-rule".to_vec();
                if let Body::MacUrlRule(u) = &mut guest.body {
                    u.id = "guest-rule".into();
                    u.host = "guest.example".into();
                    u.sort_order += 1;
                    u.sync_id = None;
                    u.merge_partner_sync_id = None;
                    u.pending_local_edit = false;
                    u.deleted_date = Some(u.created_date);
                }
                r.push(guest);
            },
            R::RuleDeletedWithoutIdentity,
            A::DroppedNotShown,
            "SELECT (SELECT count(*) FROM url_rules WHERE local_id='guest-rule') + 10*(SELECT count(*) FROM sync_state WHERE enrollment_token IS NOT NULL) + 100*(SELECT count(*) FROM entity_cursors)",
            610,
        ),
        // Equal sibling indices in another order than the core's.
        (
            "sibling tie",
            false,
            |r| {
                tab(r, "empty-bookmark").created_date = 2.0e9_f64.to_bits();
                tab(r, "folder").created_date = 1.0e9_f64.to_bits();
            },
            R::SiblingIndexTie,
            A::Repaired,
            "SELECT count(*) FROM tab_rows a JOIN tab_rows b ON a.parent_id=b.parent_id WHERE a.local_id='folder' AND b.local_id='empty-bookmark' AND a.local_index<b.local_index",
            1,
        ),
        // The same tie with a published row: the new order is local, and the
        // published row's rank stays its baseline, so nothing goes out.
        (
            "sibling tie of a published row",
            true,
            |r| {
                tab(r, "empty-bookmark").created_date = 2.0e9_f64.to_bits();
                tab(r, "folder").created_date = 1.0e9_f64.to_bits();
            },
            R::SiblingIndexTie,
            A::Repaired,
            "SELECT count(*) FROM entity_cursors c JOIN tab_rows a ON a.local_id=c.local_claim JOIN tab_rows b ON b.parent_id=a.parent_id WHERE c.kind=3 AND a.local_id='folder' AND b.local_id='empty-bookmark' AND a.local_index<b.local_index AND c.pending_outbound IS NULL",
            1,
        ),
        // An extra pane with an empty title: kept without a title.
        (
            "pane title",
            false,
            |r| {
                let b = tab(r, "bookmark");
                b.secondary_url = Some("https://second.test/".into());
                b.split_extra_panes =
                    Some(r#"[{"url":"https:\/\/third.test\/","title":""}]"#.into());
            },
            R::SplitPaneTitleEmpty,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='bookmark' AND pane3_url='https://third.test/' AND pane3_title IS NULL",
            1,
        ),
        // A malformed bookmark cursor file: dropped, the bookmarks keep their
        // identities with carried creates.
        (
            "bookmark cursors unreadable",
            true,
            |r| {
                for record in r.iter_mut() {
                    if let Body::FilePart(p) = &mut record.body
                        && p.name == "bookmarks-cursors.json"
                    {
                        p.content = b"{".to_vec();
                    }
                }
            },
            R::SyncPartMalformed,
            A::BookkeepingDropped,
            "SELECT count(*) FROM entity_cursors WHERE kind=3 AND server_id IS NULL AND pending_outbound IS NOT NULL",
            2,
        ),
        // A mapping that names nothing.
        (
            "empty mapping",
            true,
            |r| {
                for record in r.iter_mut() {
                    if let Body::Default(d) = &mut record.body
                        && d.key == "sync.spaceGlobalUuids"
                    {
                        let json = br#"{"work":"space-work","without-root":""}"#;
                        d.value = super::plist_data(json);
                    }
                }
            },
            R::SpaceMappingGlobalEmpty,
            A::BookkeepingDropped,
            "SELECT count(*) FROM space_mappings",
            1,
        ),
        // A pending deletion of a row that is shown: the row wins.
        (
            "deletion of a live row",
            true,
            |r| {
                part(r, "bookmarks-cursors.json", |t| {
                    t["cursors"]["bookmark-sync-id"]["pendingDelete"] = true.into();
                    t["cursors"]["bookmark-sync-id"]["deleteDecidedAtMs"] = 5.into();
                })
            },
            R::BookmarkCursorDeleteInconsistent,
            A::PendingDeletionGivenUp,
            "SELECT count(*) FROM entity_cursors WHERE kind=3 AND pending_delete=0 AND local_claim='bookmark'",
            1,
        ),
        // An identity in a store whose sync state is gone: no target with it
        // mounts, and the row is one that never synced.
        (
            "identity without any sync state",
            false,
            |r| {
                tab(r, "bookmark").sync_id = Some("bookmark-sync-id".into());
                tab(r, "folder").sync_id = Some("folder-sync-id".into());
            },
            R::BookmarkCursorMissing,
            A::BookkeepingDropped,
            "SELECT count(*) FROM tab_rows WHERE local_id IN ('bookmark','folder') AND sync_uuid IS NULL",
            2,
        ),
        (
            "all sync state lost",
            true,
            without_sync_state,
            R::BookmarkCursorMissing,
            A::BookkeepingDropped,
            "SELECT count(*) FROM tab_rows WHERE row_kind IN (1,2) AND sync_uuid IS NOT NULL",
            0,
        ),
        // A backup of another scope shares the GUID of a member of the split
        // that the grid shows: the member keeps it, and its split.
        (
            "GUID of a backup",
            false,
            |r| {
                scope(r, "app");
                tab(r, "dormant-pin").guid = "u3".into();
            },
            // The backup's first disposition stands for both.
            R::DormantPinMisplaced,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='u3' AND split_anchor IS NOT NULL",
            1,
        ),
        // Two shown splits share a member's GUID: both stay whole.
        (
            "GUID shared by two splits",
            false,
            |r| {
                scope(r, "profile");
                for (from, to) in [("u1", "w1"), ("u2", "w2")] {
                    let pin = copy_tab(r, from, to);
                    pin.split_pane_guids = None;
                    pin.pin_lineage_id = Some(format!("lineage-{to}"));
                }
                tab(r, "w1").split_partner_guid = Some("u1".into());
                tab(r, "w2").split_partner_guid = Some("w1".into());
                tab(r, "w2").guid = "u1".into();
                let profiles: Vec<(Vec<u8>, String)> = r
                    .iter()
                    .filter_map(|r| match &r.body {
                        Body::MacProfile(p) => Some((r.handle.clone(), p.profile_id.clone())),
                        _ => None,
                    })
                    .collect();
                for record in r.iter_mut() {
                    let Body::MacTab(t) = &mut record.body else {
                        continue;
                    };
                    let owner = match record.handle.as_slice() {
                        b"u1" | b"u2" | b"u3" => &profiles[0],
                        b"w1" | b"w2" => &profiles[1],
                        _ => continue,
                    };
                    t.profile = Some(owner.0.clone());
                    t.profile_id = Some(owner.1.clone());
                    t.space_id = None;
                }
                relink(r);
            },
            R::TabGuidDuplicate,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE split_anchor='u1' OR split_partner IN ('w1',(SELECT local_id FROM tab_rows WHERE split_partner='w1'))",
            5,
        ),
        // A Pin cursor key that is no identity.
        (
            "Pin cursor key",
            true,
            |r| {
                part(r, "pins-cursors.json", |t| {
                    let cursor = t["cursors"]["lineage-a:app"].clone();
                    t["cursors"]["no-owner-key"] = cursor;
                })
            },
            R::PinCursorKeyNotIdentity,
            A::BookkeepingDropped,
            "SELECT count(*) FROM entity_cursors WHERE kind=4",
            2,
        ),
        // A bookmark whose row names another Space than its folder's: shown
        // in the list of its own Space, at the top level.
        (
            "bookmark in another Space than its folder",
            false,
            |r| {
                tab(r, "bookmark").space_id = Some("without-root".into());
                relink(r);
            },
            R::BookmarkParentOtherPlace,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id='bookmark' AND parent_id NOT IN ('folder','root')",
            1,
        ),
        // The same in a store that synced: its sync state stays.
        (
            "bookmark in another Space than its folder, synced",
            true,
            |r| {
                tab(r, "bookmark").space_id = Some("without-root".into());
                relink(r);
            },
            R::BookmarkParentOtherPlace,
            A::Repaired,
            "SELECT (SELECT count(*) FROM tab_rows WHERE local_id='bookmark' AND parent_id NOT IN ('folder','root')) + 10*(SELECT count(*) FROM sync_state WHERE enrollment_token IS NOT NULL) + 100*(SELECT count(*) FROM entity_cursors WHERE kind=3)",
            211,
        ),
        // A folder whose row names another Space than its root's: shown with
        // its content in the list of its own Space.
        (
            "folder in another Space than its root",
            false,
            |r| {
                tab(r, "folder").space_id = Some("without-root".into());
                relink(r);
            },
            R::BookmarkParentOtherPlace,
            A::Repaired,
            "SELECT count(*) FROM tab_rows WHERE local_id IN ('folder','bookmark') AND parent_id IS NOT NULL",
            2,
        ),
        // A mapping of a Space that the store no longer holds (the legacy
        // client drops it at its next round): the other mapping, the cursors
        // and the enrollment stay.
        (
            "mapping of a gone Space",
            true,
            |r| {
                entry(r, "sync.spaceGlobalUuids", |v| {
                    v["gone"] = "space-gone".into()
                })
            },
            R::SpaceMappingLocalMissing,
            A::BookkeepingDropped,
            "SELECT (SELECT count(*) FROM space_mappings) + 10*(SELECT count(*) FROM sync_state WHERE enrollment_token IS NOT NULL) + 100*(SELECT count(*) FROM entity_cursors)",
            611,
        ),
        // A mapping of a native Profile that is gone, with no deletion intent.
        (
            "mapping of a gone Profile",
            true,
            |r| {
                entry(r, "sync.profileGlobalUuids", |v| {
                    v["Gone"] = "profile-gone".into()
                })
            },
            R::ProfileMappingLocalMissing,
            A::BookkeepingDropped,
            "SELECT (SELECT count(*) FROM profile_mappings) + 10*(SELECT count(*) FROM sync_state WHERE enrollment_token IS NOT NULL) + 100*(SELECT count(*) FROM entity_cursors)",
            611,
        ),
    ];
    for (name, synced, change, reason, action, sql, expected) in cases {
        let mut records = if synced {
            synced_records(true, |_| {})
        } else {
            crate::migration_activate::tests::mountable()
        };
        change(&mut records);
        let (dispositions, db, _account) = imported(records, false);
        assert!(
            dispositions
                .iter()
                .any(|d| d.reason == reason && d.action == action),
            "{name}: {dispositions:?}"
        );
        assert_eq!(one::<i64>(&db, sql), expected, "{name}: {dispositions:?}");
    }
    // A healthy store reports nothing.
    let (dispositions, _, _) = imported(synced_records(true, |_| {}), false);
    assert_eq!(dispositions, Vec::new());
}

/// The content of `marker.json`, replaced.
fn marker(records: &mut [Record], content: &[u8]) {
    for record in records.iter_mut() {
        if let Body::FilePart(p) = &mut record.body
            && p.name == "marker.json"
        {
            p.content = content.to_vec();
            return;
        }
    }
    panic!("no marker");
}

/// The JSON of the account defaults entry `key`, edited.
fn entry(records: &mut [Record], key: &str, edit: impl FnOnce(&mut serde_json::Value)) {
    for record in records.iter_mut() {
        if let Body::Default(d) = &mut record.body
            && d.key == key
        {
            let Ok(phi_core::legacy_import::plist::Value::Data(bytes)) =
                phi_core::legacy_import::plist::decode(&d.value)
            else {
                panic!("{key} is data");
            };
            let mut value = serde_json::from_slice(&bytes).unwrap();
            edit(&mut value);
            d.value = super::plist_data(&serde_json::to_vec(&value).unwrap());
            return;
        }
    }
    panic!("no entry {key}");
}

/// Whether the store takes part in sync after the import without a new setup.
fn syncs(db: &Connection) -> bool {
    one::<i64>(
        db,
        "SELECT count(*) FROM sync_state WHERE enrollment_token IS NOT NULL",
    ) == 1
}

/// A device that has to set up sync again does not sync after the import, also
/// when its marker holds a key that this version does not know; and an
/// enrollment that names no device key is a device that is not set up, not a
/// reason to refuse the account's data.
#[test]
fn a_setup_that_has_to_be_done_again_is_never_skipped() {
    let (_, db, _account) = imported(synced_records(true, |_| {}), false);
    assert!(syncs(&db));
    for flag in ["requiresReconfiguration", "removalPending"] {
        let mut records = synced_records(true, |_| {});
        part(&mut records, "marker.json", |t| {
            t[flag] = true.into();
            t["laterKey"] = "later".into();
        });
        let (dispositions, db, _account) = imported(records, false);
        assert!(!syncs(&db), "{flag}");
        assert!(
            dispositions
                .iter()
                .any(|d| d.reason == R::SyncPartMalformed && d.action == A::BookkeepingDropped),
            "{dispositions:?}"
        );
    }
    // However the marker is damaged: whenever the legacy client's decoder
    // reads the required setup in these bytes (checked with Foundation's
    // `JSONDecoder`), and also where it reads nothing, the device is set up
    // again and does not sync.
    for flag in [
        r#""requiresReconfiguration":true"#,
        r#""resetOperationId":"0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a""#,
        r#""removalPending":true"#,
    ] {
        let name = flag.split('"').nth(1).unwrap();
        let texts = [
            format!(r#"{{"formatVersion":2,"storeBirthday":"b",{flag}}}"#),
            format!(r#"{{"formatVersion":2.0,"storeBirthday":"b","later":1,{flag}}}"#),
            format!(r#"{{"formatVersion":0,"storeBirthday":"b",{flag}}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b","marker":"AB==",{flag}}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b","storeBirthday":"c",{flag}}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b",{flag},"{name}":null}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b",{flag},"{name}":null,"later":1}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b",{flag},}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b","x":1e999,{flag}}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b","x":"\ud800",{flag}}}"#),
            format!(r#"{{"formatVersion":1,{flag}}}"#),
            format!(r#"{{"formatVersion":1,"storeBirthday":"b",{flag}"#),
            format!("\u{feff}{{\"formatVersion\":1,\"storeBirthday\":\"b\",{flag}}}"),
        ];
        let utf16 = texts[0].replace(":2,", ":1,");
        // Each of them also with a letter of the member's name escaped.
        let escaped = format!("{}\\u{:04x}{}", &name[..4], name.as_bytes()[4], &name[5..]);
        let spelled: Vec<String> = texts
            .iter()
            .chain([&utf16])
            .map(|text| text.replace(name, &escaped))
            .collect();
        let mut contents: Vec<Vec<u8>> = texts.into_iter().map(String::into_bytes).collect();
        contents.extend(
            spelled
                .iter()
                .map(|text| text.encode_utf16().flat_map(u16::to_be_bytes).collect()),
        );
        contents.extend(spelled.into_iter().map(String::into_bytes));
        contents.push(utf16.encode_utf16().flat_map(u16::to_le_bytes).collect());
        let mut odd = utf16.into_bytes();
        odd.splice(1..1, b"\"x\":\"\xff\",".iter().copied());
        contents.push(odd);
        for content in contents {
            let mut records = synced_records(true, |_| {});
            marker(&mut records, &content);
            let (_, db, _account) = imported(records, false);
            assert!(!syncs(&db), "{}", String::from_utf8_lossy(&content));
        }
    }
    // A marker without a required setup costs only itself: the replay starts
    // from the beginning, as in the legacy client.
    for content in [
        &br#"{"formatVersion":2,"storeBirthday":"b"}"#[..],
        br#"{"formatVersion":1}"#,
        br#"{"formatVersion":1,"storeBirthday":"b","requiresReconfiguration":false,"later":1}"#,
        b"not a marker",
        b"",
    ] {
        let mut records = synced_records(true, |_| {});
        marker(&mut records, content);
        let (_, db, _account) = imported(records, false);
        assert!(syncs(&db), "{}", String::from_utf8_lossy(content));
    }
    // It reads the tables of a newer format like its own as well: nothing of
    // them is lost.
    let cursors = "SELECT count(*) FROM entity_cursors WHERE local_claim IS NOT NULL";
    let (_, healthy, _account) = imported(synced_records(true, |_| {}), false);
    let mut records = synced_records(true, |_| {});
    for name in ["bookmarks-cursors.json", "pins-cursors.json"] {
        part(&mut records, name, |t| t["formatVersion"] = 2.into());
    }
    entry(&mut records, "sync.phiSpaces", |t| {
        t["formatVersion"] = 3.into()
    });
    let (_, db, _account) = imported(records, false);
    assert!(syncs(&db));
    assert_eq!(one::<i64>(&db, cursors), one::<i64>(&healthy, cursors));
    // The legacy client reads the first of two equal keys.
    for (first, second) in [(false, true), (true, false)] {
        let mut records = synced_records(true, |_| {});
        let mut id = String::new();
        entry(&mut records, "sync.pairingEnrollment", |t| {
            id = t["deviceKeyID"].as_str().unwrap().to_owned();
        });
        let text = format!(
            r#"{{"version":1,"deviceKeyID":"{id}","paired":{first},"paired":{second},"later":1}}"#
        );
        for record in records.iter_mut() {
            if let Body::Default(d) = &mut record.body
                && d.key == "sync.pairingEnrollment"
            {
                d.value = phi_core::legacy_normalize::plist_data(text.as_bytes());
            }
        }
        let (_, db, _account) = imported(records, false);
        assert!(!syncs(&db), "{text}");
    }
    // The enrollment's own unknown key does not cost the setup.
    let mut records = synced_records(true, |_| {});
    entry(&mut records, "sync.pairingEnrollment", |t| {
        t["laterKey"] = 1.into();
    });
    let (_, db, _account) = imported(records, false);
    assert!(syncs(&db));
    for id in ["AAAAAAAAAAAA", "", "not a key", "AAAAAAAAAAAAAAAAAAAAAB"] {
        for confirmation in [false, true] {
            let mut records = synced_records(true, |_| {});
            entry(&mut records, "sync.pairingEnrollment", |t| {
                t["deviceKeyID"] = id.into();
                if confirmation {
                    t["paired"] = false.into();
                    t["recoveryConfirmationRequired"] = true.into();
                }
            });
            let (_, db, _account) = imported(records, false);
            assert!(!syncs(&db), "{id}");
        }
    }
}

/// Of a key that a sync part names twice the first counts, as in the legacy
/// client, whatever the second holds: the store is the one of the part without
/// the second, and the part is counted.
#[test]
fn the_first_of_a_repeated_key_counts() {
    let (_, healthy, _account) = imported(synced_records(true, |_| {}), false);
    let sync = |db: &Connection| -> Vec<String> {
        [
            "SELECT group_concat(kind||hex(identity)||coalesce(local_claim,'-')||pending_delete||server_version,';') FROM (SELECT * FROM entity_cursors ORDER BY kind,identity)",
            "SELECT group_concat(local_ref_id||hex(global_uuid),';') FROM (SELECT * FROM space_mappings ORDER BY local_ref_id)",
        ]
        .iter()
        .map(|q| one::<Option<String>>(db, q).unwrap_or_default())
        .collect()
    };
    // The bytes of a part with each entry of `map` (the part itself when it is
    // empty) named again, with another value.
    let twice = |value: &serde_json::Value, map: &str, second: &str| -> Vec<u8> {
        let entries = if map.is_empty() { value } else { &value[map] };
        let entries = entries.as_object().unwrap();
        assert!(!entries.is_empty());
        let mut text: Vec<String> = entries.iter().map(|(k, v)| format!("{k:?}:{v}")).collect();
        text.extend(entries.iter().map(|(k, v)| {
            let mut other = v.clone();
            if let Some(cursor) = other.as_object_mut() {
                cursor.insert("pendingDelete".into(), true.into());
                cursor.insert("deleteDecidedAtMs".into(), 5.into());
                cursor.insert("version".into(), 999.into());
            }
            let other = if v.is_object() {
                other.to_string()
            } else {
                second.to_owned()
            };
            format!("{k:?}:{other}")
        }));
        let object = format!("{{{}}}", text.join(","));
        if map.is_empty() {
            return object.into_bytes();
        }
        let mut whole = value.clone();
        whole[map] = "@".into();
        whole.to_string().replace("\"@\"", &object).into_bytes()
    };
    for (name, map) in [
        ("bookmarks-cursors.json", "cursors"),
        ("pins-cursors.json", "cursors"),
        ("sync.phiSpaces", "cursors"),
        ("sync.spaceGlobalUuids", ""),
        ("sync.profileGlobalUuids", ""),
    ] {
        let mut records = synced_records(true, |_| {});
        for record in records.iter_mut() {
            match &mut record.body {
                Body::FilePart(p) if p.name == name => {
                    let value = serde_json::from_slice(&p.content).unwrap();
                    p.content = twice(&value, map, "null");
                }
                Body::Default(d) if d.key == name => {
                    let Ok(phi_core::legacy_import::plist::Value::Data(bytes)) =
                        phi_core::legacy_import::plist::decode(&d.value)
                    else {
                        panic!("{name} is data");
                    };
                    let value = serde_json::from_slice(&bytes).unwrap();
                    d.value = super::plist_data(&twice(&value, map, "\"another\""));
                }
                _ => {}
            }
        }
        let (dispositions, db, _account) = imported(records, false);
        assert!(
            dispositions
                .iter()
                .any(|d| d.reason == R::SyncPartMalformed && d.action == A::BookkeepingDropped),
            "{name}: {dispositions:?}"
        );
        assert!(syncs(&db), "{name}");
        assert_eq!(sync(&db), sync(&healthy), "{name}");
        assert_eq!(dump(&db), dump(&healthy), "{name}");
    }
}

/// Sync state that the store's mount refuses costs only itself: the step that
/// mounts is the one that leaves out least, every row stays, and a build that
/// a crash stopped after the first target ends in the same store.
#[test]
fn sync_state_that_does_not_mount_is_left_out_step_by_step() {
    type Damage = fn(&mut Vec<Record>);
    let cases: [(&str, bool, i64, Damage); 3] = [
        // One bookmark cursor: the bookmark cursors go, the Pins' stay.
        ("bookmark cursor", true, 2, |r| {
            part(r, "bookmarks-cursors.json", |t| {
                t["cursors"]["bookmark-sync-id"]["server"] = "AAAA".into();
            })
        }),
        ("Space cursor", true, 2, |r| {
            entry(r, "sync.phiSpaces", |t| {
                t["cursors"]["space-work"]["server"] = "AAAA".into();
            })
        }),
        // Bookmarks and Pins each: all the cursors go, the setup stays.
        ("two tables", true, 0, |r| {
            for (name, key) in [
                ("bookmarks-cursors.json", "bookmark-sync-id"),
                ("pins-cursors.json", "lineage-a:app"),
            ] {
                part(r, name, |t| t["cursors"][key]["server"] = "AAAA".into());
            }
        }),
    ];
    for (name, active, pins, damage) in cases {
        let mut records = synced_records(true, |_| {});
        damage(&mut records);
        let (dispositions, db, _account) = imported(records.clone(), false);
        assert!(
            dispositions
                .iter()
                .any(|d| d.action == A::BookkeepingDropped),
            "{name}: {dispositions:?}"
        );
        assert_eq!(syncs(&db), active, "{name}");
        assert_eq!(
            one::<i64>(&db, "SELECT count(*) FROM entity_cursors WHERE kind=4"),
            pins,
            "{name}"
        );
        let account = Account::new();
        let codec = Codec::default();
        let export = account.sealed_export(&codec, records);
        account.halted_build(export.digest, &codec, crate::migration::Step::TargetRows);
        // A host verifies a build that the status calls complete, and a
        // target that does not mount ends its import: the first one, which
        // a crash left, is not complete.
        assert!(!account.status().build.unwrap().complete, "{name}");
        assert_eq!(
            account.verify(&export, &codec).unwrap_err(),
            Error::Refused(Refusal::BuildIncomplete),
            "{name}"
        );
        account.build(export.digest, TARGET, &codec).unwrap();
        let verified = account.verify(&export, &codec).unwrap().attempt.unwrap();
        account
            .activate(verified.verification_digest.unwrap())
            .unwrap();
        assert_eq!(dump(&Connection::open(account.data()).unwrap()), dump(&db));
    }
}

/// The export of a store whose whole legacy sync state is gone while its rows
/// kept their identities.
fn without_sync_state(records: &mut Vec<Record>) {
    records.retain(|r| match &r.body {
        Body::FilePart(p) => p.kind != phi_core::legacy_export::FileKind::MacSync,
        Body::Default(d) => !d.key.starts_with("sync."),
        _ => true,
    });
}

/// The rows that the user sees, in a comparable form.
fn dump(db: &Connection) -> Vec<String> {
    let mut statement = db
        .prepare(
            "SELECT local_id||'|'||row_kind||'|'||ifnull(parent_id,'')||'|'||local_index||'|'||ifnull(pin_lineage,'')||'|'||title FROM tab_rows ORDER BY local_id",
        )
        .unwrap();
    statement
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A small deterministic generator (xorshift), so that a failing seed can be
/// run again.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Damages one value of one sync part: a key that nobody knows, a lost key, or
/// a value of another type or form.
fn damage_sync(records: &mut [Record], rng: &mut Rng) -> String {
    fn walk(value: &mut serde_json::Value, rng: &mut Rng) -> String {
        let inner = value
            .as_object()
            .map(|m| m.iter().filter(|(_, v)| v.is_object()).count())
            .unwrap_or(0);
        if inner > 0 && rng.below(3) != 0 {
            let at = rng.below(inner);
            let map = value.as_object_mut().unwrap();
            let child = map.values_mut().filter(|v| v.is_object()).nth(at).unwrap();
            return walk(child, rng);
        }
        let Some(map) = value.as_object_mut() else {
            return String::new();
        };
        let keys: Vec<String> = map.keys().cloned().collect();
        if keys.is_empty() || rng.below(4) == 0 {
            map.insert("laterKey".into(), 1.into());
            return String::new();
        }
        let key = &keys[rng.below(keys.len())];
        println!("sync damage at {key}");
        let damaged: serde_json::Value = match rng.below(6) {
            0 => {
                map.remove(key);
                return key.clone();
            }
            1 => "AAAA".into(),
            2 => "".into(),
            3 => (-1).into(),
            4 => true.into(),
            _ => serde_json::Value::Null,
        };
        map.insert(key.clone(), damaged);
        key.clone()
    }
    let names: Vec<(bool, String)> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::FilePart(p) if p.kind == FileKind::MacSync => Some((true, p.name.clone())),
            Body::Default(d) if d.key.starts_with("sync.") => Some((false, d.key.clone())),
            _ => None,
        })
        .collect();
    if names.is_empty() {
        return String::new();
    }
    let (file, name) = &names[rng.below(names.len())];
    println!("sync damage in {name}");
    let mut damaged = String::new();
    if *file {
        part(records, name, |t| damaged = walk(t, rng));
    } else {
        entry(records, name, |t| damaged = walk(t, rng));
    }
    damaged
}

/// Random structural damage across relations, values, mappings and cursors:
/// the export is never refused, the target verifies and mounts, every source
/// record has at most one outcome, and the normalization is deterministic.
#[test]
fn random_damage_never_refuses_and_always_mounts() {
    let seeds: u64 = std::env::var("PHI_NORMALIZE_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(24);
    let mut failed = Vec::new();
    // `PHI_NORMALIZE_SEED` runs one seed.
    let only: Option<u64> = std::env::var("PHI_NORMALIZE_SEED")
        .ok()
        .and_then(|s| s.parse().ok());
    for seed in only.map_or(1..=seeds, |s| s..=s) {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut synced = rng.below(2) == 0;
        let mut records = if synced {
            synced_records(true, |_| {})
        } else {
            crate::migration_activate::tests::mountable()
        };
        let handles: Vec<Vec<u8>> = records
            .iter()
            .filter(|r| matches!(r.body, Body::MacTab(_)))
            .map(|r| r.handle.clone())
            .collect();
        let profiles: Vec<Vec<u8>> = records
            .iter()
            .filter(|r| matches!(r.body, Body::MacProfile(_)))
            .map(|r| r.handle.clone())
            .collect();
        // Two shapes that the import does not repeat as drawn: rows that share
        // a GUID (the legacy sidebar draws the later row's content at both
        // places; each keeps its own here) and a Pin whose `profileId` and
        // Profile relationship name two Profiles (shown in both; here once).
        let mut loose = false;
        for _ in 0..1 + rng.below(4) {
            let target = handles[rng.below(handles.len())].clone();
            let other = handles[rng.below(handles.len())].clone();
            let Some(t) = records.iter_mut().find_map(|r| match &mut r.body {
                Body::MacTab(t) if r.handle == target => Some(t),
                _ => None,
            }) else {
                continue;
            };
            let op = rng.below(22);
            println!(
                "seed {seed}: op {op} on {}",
                String::from_utf8_lossy(&target)
            );
            loose |= op == 10 && t.kind != 1 || op == 4 && t.kind == 1 && t.profile_id.is_some();
            match op {
                0 => t.parent = Some(other.clone()),
                1 => t.parent = None,
                2 => t.parent = Some(b"nothing".to_vec()),
                3 => t.profile = None,
                4 => t.profile = Some(profiles[rng.below(profiles.len())].clone()),
                5 => t.profile_id = Some("missing".into()),
                6 => t.space_id = Some("missing".into()),
                7 => t.split_partner_guid = Some(String::from_utf8_lossy(&other).into_owned()),
                8 => t.created_date = f64::NAN.to_bits(),
                9 => t.pin_lineage_id = Some(String::new()),
                10 => t.guid = String::from_utf8_lossy(&other).into_owned(),
                11 => t.index = 0,
                12 => t.sync_id = Some(String::new()),
                13 => t.is_pinned_tab_dormant = !t.is_pinned_tab_dormant,
                14 => {
                    let list: Vec<String> = (0..2 + rng.below(4))
                        .map(|_| {
                            String::from_utf8_lossy(&handles[rng.below(handles.len())]).into_owned()
                        })
                        .collect();
                    t.split_pane_guids = Some(phi_core::legacy_import::encode_pane_guids(&list));
                }
                15 => t.index = rng.below(4) as i64,
                16 => t.created_date = (1.0e9 + rng.below(4) as f64).to_bits(),
                17 => t.space_id = None,
                18 => t.space_id = Some("default-space".into()),
                19 => t.sync_id = Some(format!("sync-{}", rng.below(3))),
                20 => {
                    // Two rows that name each other, in one list or in two.
                    t.parent = Some(other.clone());
                    if let Some(Body::MacTab(o)) = records
                        .iter_mut()
                        .find(|r| r.handle == other)
                        .map(|r| &mut r.body)
                    {
                        o.parent = Some(target.clone());
                        if rng.below(2) == 0 {
                            o.space_id = Some("default-space".into());
                        }
                    }
                }
                _ => t.pin_lineage_id = Some("lineage-a".into()),
            }
            if synced && rng.below(3) == 0 {
                // A hidden Space is shown until the first sync hides it.
                loose |= damage_sync(&mut records, &mut rng) == "hidden";
            }
            match rng.below(7) {
                0 => relink(&mut records),
                1 if synced => part(&mut records, "bookmarks-cursors.json", |t| {
                    if let Some(map) = t["cursors"].as_object_mut() {
                        map.remove("folder-sync-id");
                    }
                }),
                2 if synced => part(&mut records, "pins-cursors.json", |t| {
                    // An earlier damage may have left no table or no cursor.
                    if let Some(c) = t
                        .pointer_mut("/cursors/lineage-a:app")
                        .and_then(serde_json::Value::as_object_mut)
                    {
                        c.insert("pendingDelete".into(), true.into());
                    }
                }),
                3 => scope(&mut records, ["app", "profile", "space", "?"][rng.below(4)]),
                4 if synced => {
                    without_sync_state(&mut records);
                    synced = false;
                }
                _ => {}
            }
        }
        println!("seed {seed}");
        // A Pin that its own member list leaves out is not drawn by the legacy
        // grid; the import keeps it as a single Pin rather than lose it.
        loose |= records.iter().any(|r| {
            matches!(&r.body, Body::MacTab(t) if t.kind == 1
                && t.split_pane_guids
                    .as_deref()
                    .and_then(phi_core::legacy_import::decode_pane_guids)
                    .is_some_and(|list| !list.is_empty() && !list.contains(&t.guid)))
        });
        // Every seed runs, so that one run names every failing one.
        let outcome = std::panic::catch_unwind(|| {
            let (dispositions, db, _a) = imported(records.clone(), loose);
            let (again, other, _b) = imported(records, loose);
            assert_eq!(dispositions, again);
            assert_eq!(dump(&db), dump(&other));
            assert!(
                dispositions
                    .iter()
                    .all(|d| d.action != A::DroppedAlthoughShown
                        || d.reason == R::RuleSpaceMissing),
                "{dispositions:?}"
            );
        });
        if outcome.is_err() {
            failed.push(seed);
        }
    }
    assert_eq!(failed, Vec::<u64>::new());
}

/// Every value of every sync part, damaged in each way on its own.
#[test]
#[ignore = "about ten minutes; run it after a change of the sync part's normalization"]
fn no_single_damage_of_the_sync_state_stops_the_import() {
    fn paths(value: &serde_json::Value, at: String, out: &mut Vec<String>) {
        if let Some(map) = value.as_object() {
            for (key, child) in map {
                let path = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
                out.push(path.clone());
                paths(child, path, out);
            }
        }
    }
    let healthy = synced_records(true, |_| {});
    let mut failed = Vec::new();
    let names: Vec<(bool, String)> = healthy
        .iter()
        .filter_map(|r| match &r.body {
            Body::FilePart(p) => Some((true, p.name.clone())),
            Body::Default(d) if d.key.starts_with("sync.") => Some((false, d.key.clone())),
            _ => None,
        })
        .collect();
    for (file, name) in names {
        let edit = |records: &mut Vec<Record>, f: &mut dyn FnMut(&mut serde_json::Value)| {
            if file {
                part(records, &name, |t| f(t));
            } else {
                entry(records, &name, |t| f(t));
            }
        };
        let mut all = Vec::new();
        edit(&mut healthy.clone(), &mut |t| {
            paths(t, String::new(), &mut all)
        });
        let values = [
            None,
            Some(serde_json::json!("AAAA")),
            Some(serde_json::json!("")),
            Some(serde_json::json!("other-value")),
            Some(serde_json::json!(-1)),
            Some(serde_json::json!(7)),
            Some(serde_json::json!(true)),
            Some(serde_json::json!(null)),
        ];
        for path in &all {
            for value in &values {
                let mut records = healthy.clone();
                edit(&mut records, &mut |t| match value {
                    Some(v) => *t.pointer_mut(path).unwrap() = v.clone(),
                    None => {
                        let (parent, key) = path.rsplit_once('/').unwrap();
                        let key = key.replace("~1", "/").replace("~0", "~");
                        let parent = t.pointer_mut(parent).unwrap();
                        parent.as_object_mut().unwrap().remove(&key);
                    }
                });
                // A hidden Space is shown until the first sync hides it.
                let loose = path.ends_with("/hidden");
                if std::panic::catch_unwind(|| drop(imported(records, loose))).is_err() {
                    failed.push(format!("{name}{path} = {value:?}"));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Random URL rule tables beside the reference store's own rules, without
/// sync state and with it: live and deleted rules, with and without a sync
/// identity, of a held Space, the reserved targets and a missing Space. Each
/// store imports, mounts and lists the legacy client's rules; the deleted
/// rules without an identity whose target is held are the ones counted as
/// dropped, and a deleted rule of a missing Space is not imported either.
#[test]
fn random_rule_tables_import_without_their_deleted_rules_that_have_no_identity() {
    for seed in 1..=12_u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut records = if seed % 2 == 0 {
            synced_records(true, |_| {})
        } else {
            crate::migration_activate::tests::mountable()
        };
        let like = records
            .iter()
            .find(|r| matches!(&r.body, Body::MacUrlRule(u) if u.id == "active-rule"))
            .unwrap()
            .clone();
        for n in 0..1 + rng.below(20) {
            let mut record = like.clone();
            record.handle = format!("random-rule-{n:02}").into_bytes();
            if let Body::MacUrlRule(u) = &mut record.body {
                u.id = format!("random-rule-{n:02}");
                u.host = format!("h{}.example", rng.below(6));
                // Distinct, so the list's order does not hang on a tie.
                u.sort_order = 100 + n as i64;
                u.pending_local_edit = rng.below(2) == 0;
                u.merge_partner_sync_id = None;
                u.sync_id = (rng.below(3) != 0).then(|| format!("random-sync-{n:02}"));
                u.space_id = [
                    u.space_id.as_str(),
                    "default-space",
                    "__phi_kiosk__",
                    "space.incognito",
                ][rng.below(4)]
                .into();
                if rng.below(3) == 0 {
                    u.deleted_date = Some(u.created_date);
                    if rng.below(4) == 0 {
                        u.space_id = "gone".into();
                    }
                }
            }
            records.push(record);
        }
        let rules = |keep: fn(&phi_core::legacy_export::MacUrlRule) -> bool| {
            records
                .iter()
                .filter(|r| matches!(&r.body, Body::MacUrlRule(u) if keep(u)))
                .count() as u64
        };
        let unowned =
            rules(|u| u.deleted_date.is_some() && u.sync_id.is_none() && u.space_id != "gone");
        let orphans = rules(|u| u.deleted_date.is_some() && u.space_id == "gone");
        let all = rules(|_| true);
        let (dispositions, db, _account) = imported(records, false);
        let dropped: Vec<&Disposition> = dispositions
            .iter()
            .filter(|d| {
                matches!(
                    d.record,
                    phi_core::legacy_import::RefusedRecordKind::UrlRule
                )
            })
            .collect();
        if unowned == 0 {
            assert!(dropped.is_empty(), "{seed}: {dispositions:?}");
        } else {
            assert_eq!(dropped.len(), 1, "{seed}: {dispositions:?}");
            assert_eq!(
                (dropped[0].reason, dropped[0].action, dropped[0].count),
                (R::RuleDeletedWithoutIdentity, A::DroppedNotShown, unowned),
                "{seed}"
            );
        }
        assert_eq!(
            one::<i64>(&db, "SELECT count(*) FROM url_rules") as u64,
            all - unowned - orphans,
            "{seed}"
        );
        assert_eq!(
            one::<i64>(
                &db,
                "SELECT count(*) FROM url_rules WHERE (deleted_at IS NULL)<>(delete_decided_at IS NULL)"
            ),
            0,
            "{seed}"
        );
    }
}
