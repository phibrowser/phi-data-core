//! A legacy Profile that the user took out of the account and kept on the
//! device as an agents' Profile, on the real import path.
//!
//! Since Mac 2.23 (`ea473d12`) the legacy client turns a synced Profile into
//! an agents' Profile (`ProfileManager.setProfileAgentOnly`,
//! `Sources/States/ProfileManager.swift:301-372`): it writes the deletion
//! journal entry `detached:<local ID>`
//! (`Sources/Sync/Phi/PhiProfileDeletionIntents.swift:45-48`,
//! `Sources/Sync/Phi/PhiSpaceSyncState.swift:696-708`), keeps the Profile's
//! mapping, then marks the Profile in the device's `PhiAgentOnlyProfileIds`
//! (`ProfileManager.swift:337`). Its sync engine publishes the plain Profile
//! tombstone and the tombstones of the Profile's Pins, and removes the
//! journal entry once the Profile's tombstone committed
//! (`Sources/Sync/Phi/PhiSyncEngine.swift:5008-5012`); the mapping stays
//! until its retention. The Profile, its browser data and its Pin rows stay
//! on the device, hidden as an agents' Profile.
use super::*;
use phi_core::legacy_agent_profiles::AGENT_ONLY_IDS_KEY;

/// The account Profile of the legacy Profile `Profile 7`.
const DETACHED: &str = "5f0e0d1c-0000-4000-8000-00000000000f";
/// The display name of `Profile 7`.
const NAME: &str = "Work";

/// The legacy journal value of a Profile that left the account and stays on
/// the device (`PhiProfileDeletionIntent.detachedValue`,
/// `PhiProfileDeletionIntents.swift:45-48` at Mac `ea473d12`).
fn detached(local: &str) -> String {
    format!("detached:{local}")
}

/// A binary property list whose one top object is an array of the strings
/// `ids`, as `UserDefaults` keeps `PhiAgentOnlyProfileIds`.
fn plist_ids(ids: &[&str]) -> Vec<u8> {
    assert!(ids.len() < 15);
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let mut array = vec![0xA0 | ids.len() as u8];
    array.extend((1..=ids.len()).map(|n| n as u8));
    objects.push(array);
    for id in ids {
        assert!(id.len() < 15 && id.is_ascii());
        let mut string = vec![0x50 | id.len() as u8];
        string.extend_from_slice(id.as_bytes());
        objects.push(string);
    }
    let mut out = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in &objects {
        offsets.push(u8::try_from(out.len()).unwrap());
        out.extend_from_slice(object);
    }
    let offset_table = out.len() as u64;
    out.extend_from_slice(&offsets);
    let mut trailer = vec![0u8; 6];
    trailer.extend_from_slice(&[1, 1]);
    trailer.extend_from_slice(&(objects.len() as u64).to_be_bytes());
    trailer.extend_from_slice(&0u64.to_be_bytes());
    trailer.extend_from_slice(&offset_table.to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

/// Where the legacy client stood with the Profile's tombstone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tombstone {
    /// Not committed: the account Profile and its Pin are live, the cursor
    /// holds the pending deletion and the journal entry is there.
    Owed,
    /// Committed, and the journal entry not removed yet (the table was
    /// written, the entry's removal had not run).
    CommittedWithEntry,
    /// Committed and the entry removed: the mapping and the mark remain.
    Committed,
}

/// One legacy state of `Profile 7` (or of `Default`, for `local`).
#[derive(Clone, Copy, Debug)]
struct Case {
    tombstone: Tombstone,
    /// The journal entry names the local Profile with the `detached:` form.
    entry: bool,
    /// The device's `PhiAgentOnlyProfileIds` holds the local Profile.
    mark: bool,
    /// The local Profile that the mapping and the entry name.
    local: &'static str,
}

/// The account's Pin of `Profile 7`, as the legacy client published it
/// before the Profile left the account.
fn agent_pin() -> Vec<u8> {
    entity(EntityKind::PinTab(PinTabEntity {
        pin_uuid: "lineage-agent-pin".into(),
        created_at_ms: created(22),
        owner: PinOwner::Profile(DETACHED.into()),
        rank: s("U"),
        title: s("AgentPin"),
        url: s("https://agent-pin.example/"),
        split_partner_uuid: s(""),
        ..Default::default()
    }))
}

fn account_profile() -> Vec<u8> {
    entity(EntityKind::Profile(ProfileEntity {
        profile_uuid: DETACHED.into(),
        name: s(NAME),
        created_at_ms: created(20),
        ..Default::default()
    }))
}

/// The legacy device in `case`, imported into its account and mounted, with
/// the dispositions of the build.
///
/// For `Profile 7` (named `Work`, with a Pin and no Space, as the legacy
/// client requires of a Profile that leaves the account), its account
/// Profile and its Pin were published; the host lists `Profile 7` with the
/// mark when `case.mark`, as the Mac host lists an agents' Profile. For
/// `Default`, the entry and the mark name the default Profile and its
/// account Profile (a store that the legacy client never writes).
fn imported(case: Case) -> (Host, Vec<(RefusalReason, RefusedRecordKind, Action)>) {
    let (mut service, mut sync, _) = legacy_account();
    let seven = case.local == "Profile 7";
    let uuid = if seven { DETACHED } else { PROFILE };
    let profile = if seven {
        let standard = base64::engine::general_purpose::STANDARD;
        service.profiles.push((
            DETACHED.into(),
            standard.encode(
                profiles::seal(
                    &SymmetricKey::from_bytes(&[41; 32]).unwrap(),
                    NAME,
                    Some(false),
                    &SymmetricKey::from_bytes(&ARK).unwrap(),
                )
                .unwrap(),
            ),
        ));
        sync.seed(commits::Kind::Profile, &account_profile());
        sync.seed(commits::Kind::Pin, &agent_pin());
        account_profile()
    } else {
        published_entities()[1].1.clone()
    };
    let committed = case.tombstone != Tombstone::Owed;
    let mut profile_cursor = metadata_cursor(&sync, &profile);
    let mut pin_cursor = seven.then(|| {
        let mut cursor = owned_cursor(&sync, &agent_pin());
        cursor["ownerUuid"] = DETACHED.into();
        cursor
    });
    if committed {
        if let Some(cursor) = &mut pin_cursor {
            sync.tombstone(&tag(&agent_pin()));
            cursor["version"] = sync.rows[&tag(&agent_pin())].version.into();
            cursor["deletedAtMs"] = 1_766_000_000_000i64.into();
        }
        sync.tombstone(&tag(&profile));
        profile_cursor["version"] = sync.rows[&tag(&profile)].version.into();
        profile_cursor["deletedAtMs"] = 1_766_000_000_000i64.into();
    } else if case.entry {
        // The legacy reconciliation marks a published Profile's pending
        // tombstone (`PhiSyncEngine.swift:4715-4721`).
        profile_cursor["pendingDelete"] = true.into();
    }
    profile_cursor["tombstoneDeferRounds"] = 0.into();
    profile_cursor["localNameAtBaseline"] = if seven { NAME } else { "Me" }.into();
    let mut state = synced_state(&sync);
    state.spaces["profileCursors"][uuid] = profile_cursor;
    if let Some(cursor) = pin_cursor {
        state.pins["cursors"][format!("lineage-agent-pin:{DETACHED}")] = cursor;
    }
    state.profile_mappings[case.local] = uuid.into();
    if case.entry && case.tombstone != Tombstone::Committed {
        state.defaults.push((
            "sync.profileDeletionIntents",
            serde_json::json!({uuid: detached(case.local)}),
        ));
    }
    let legacy = Legacy {
        agent: seven.then_some(NAME),
        agent_without_space: true,
        ..Legacy::default()
    };
    let mut records = synced_records(&legacy, &state);
    if case.mark {
        records.push(device_default(AGENT_ONLY_IDS_KEY, plist_ids(&[case.local])));
    }
    let (mut b, dispositions) = imported_disposed(service, sync, records);
    if seven {
        b.natives.as_mut().unwrap().push(NativeProfileName {
            id: LocalProfileId::new("Profile 7".into()).unwrap(),
            name: NAME.into(),
            device_only: case.mark,
        });
    }
    (b, dispositions)
}

/// Every Profile row as the snapshot shows it: ID, name, device-only,
/// available.
fn profile_rows(b: &mut Host) -> Vec<(String, Option<String>, bool, bool)> {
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
        .map(|p| {
            (
                p.id.as_str().to_owned(),
                p.display_name.clone(),
                p.device_only,
                p.available,
            )
        })
        .collect()
}

/// What one case ended with after the unlock and one more round.
#[derive(Debug)]
struct Outcome {
    dispositions: Vec<(RefusalReason, RefusedRecordKind, Action)>,
    /// The native Profiles that the host was asked to delete.
    deletions: Vec<LocalProfileId>,
    /// The native Profiles that the host made.
    made: Vec<LocalProfileId>,
    profiles: Vec<(String, Option<String>, bool, bool)>,
    /// Every Pin title of the store.
    pins: Vec<String>,
    /// The kinds of every entry that the device sent.
    sent: Vec<commits::Kind>,
    /// The account still holds the Profile that `case.local` was mapped to.
    account_profile_live: bool,
    status: Option<SyncStatus>,
}

fn run(case: Case) -> Outcome {
    let (mut b, dispositions) = imported(case);
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started, "{case:?} {asked:?}");
    b.syncs();
    let profile = if case.local == "Profile 7" {
        account_profile()
    } else {
        published_entities()[1].1.clone()
    };
    Outcome {
        dispositions,
        deletions: b.deletions.iter().map(|(_, p, _)| p.clone()).collect(),
        made: b.made.values().map(|(p, _)| p.clone()).collect(),
        profiles: profile_rows(&mut b),
        pins: b.pin_family().2,
        sent: committed_kinds(&b.sync),
        account_profile_live: !b.sync.rows[&tag(&profile)].deleted,
        status: b.statuses.last().cloned(),
    }
}

/// `Default` (`Me`) and `Profile 7` (`Work`) as the snapshot shows them,
/// `Profile 7` device-only or not; both available.
fn both(device_only: bool) -> Vec<(String, Option<String>, bool, bool)> {
    vec![
        ("Default".into(), Some("Me".into()), false, true),
        ("Profile 7".into(), Some(NAME.into()), device_only, true),
    ]
}

const DROPPED: (RefusalReason, RefusedRecordKind, Action) = (
    RefusalReason::ProfileMappingLocalMissing,
    RefusedRecordKind::Default,
    Action::BookkeepingDropped,
);

/// The defect, the tombstone committed: the legacy client had taken
/// `Profile 7` out of the account and kept it for its agents, and the
/// account holds the tombstones of the Profile and of its Pin. The import
/// shows it as the legacy client did, a Profile of this device only, and
/// carries no mapping for it (dropped and counted), so the replay's
/// tombstone of the account Profile never reaches it: the host is asked to
/// delete nothing, the Profile stays with its Pin, and nothing is sent. With
/// the journal entry and after the legacy client removed it, which leaves the
/// mapping and the mark only. (Before the correction the replay deleted the
/// native Profile with its data.)
#[test]
fn a_profile_kept_for_the_agents_survives_the_tombstone_of_its_account_profile() {
    for tombstone in [Tombstone::CommittedWithEntry, Tombstone::Committed] {
        let outcome = run(Case {
            tombstone,
            entry: true,
            mark: true,
            local: "Profile 7",
        });
        assert_eq!(outcome.deletions, [], "{tombstone:?} {outcome:?}");
        assert_eq!(outcome.profiles, both(true), "{tombstone:?}");
        assert_eq!(outcome.pins, ["AgentPin", "ImportedPin"], "{tombstone:?}");
        assert_eq!(outcome.sent, [], "{tombstone:?}");
        assert_eq!(outcome.dispositions, [DROPPED], "{tombstone:?}");
        assert!(!outcome.account_profile_live);
        assert_eq!(outcome.status, Some(SyncStatus::Ready));
    }
}

/// The tombstone owed: the legacy client had taken `Profile 7` out of the
/// account and kept it for its agents, but had not sent the tombstone yet.
/// The import shows it as a Profile of this device only and carries the
/// removal as the core's command (ABI 1.71) leaves it, so the first round
/// sends the tombstone and the account Profile is deleted; the dropped
/// mapping is counted as bookkeeping, the Pin cursor of the unmapped owner
/// as well. Nothing is deleted or made natively, then or at the next start.
/// (Before ABI 1.71 the import gave the owed tombstone up and the next start
/// made the account Profile again as a second user Profile.)
/// The same holds for a mapped agents' Profile whose
/// cursor holds no deletion and no intent (a damaged store): its live Profile
/// cursor without the mapping does not mount, so the Space table is left out
/// and the Spaces are sent again over their own rows, as for any table that
/// does not mount.
#[test]
fn a_profile_kept_for_the_agents_whose_tombstone_was_owed_stays_on_the_device() {
    // The legacy client had taken `Profile 7` out of the account and its
    // tombstone was owed. The import carries the removal as the core's own
    // command leaves it (ABI 1.71): the mapping becomes the removal's record
    // (the dropped entry is bookkeeping) and the cursor owes the tombstone.
    // The Pin cursor of the Profile is still dropped (89): the legacy client
    // would send the Pin's tombstone as well
    // (`SyncableOwnedItems.deadOwnerDeletions`, `PhiSyncEngine.swift:8572`),
    // but the replay's copy of that Pin, whose owner this device no longer
    // maps, is held by the Pin landing and would hold the tombstone. The
    // first round sends the Profile's tombstone; the host is asked to delete
    // nothing and makes nothing.
    let owed = run(Case {
        tombstone: Tombstone::Owed,
        entry: true,
        mark: true,
        local: "Profile 7",
    });
    assert_eq!(owed.deletions, [], "{owed:?}");
    assert_eq!(owed.made, []);
    assert_eq!(owed.profiles, both(true));
    assert_eq!(owed.pins, ["AgentPin", "ImportedPin"]);
    assert_eq!(owed.sent, [commits::Kind::Profile]);
    assert!(!owed.account_profile_live);
    assert_eq!(
        owed.dispositions,
        [
            DROPPED,
            (
                RefusalReason::PinCursorOwnerUnmapped,
                RefusedRecordKind::FilePart,
                Action::BookkeepingDropped
            ),
        ]
    );
    assert_eq!(owed.status, Some(SyncStatus::Ready));

    // Later rounds send nothing more: the account keeps the Pin of the
    // deleted Profile. At the next start nothing makes the account Profile
    // again (it is deleted), the agents' Profile keeps its Pin row, and
    // nothing is deleted or sent.
    let (mut b, _) = imported(Case {
        tombstone: Tombstone::Owed,
        entry: true,
        mark: true,
        local: "Profile 7",
    });
    assert_eq!(b.unlocks_with(Some(LEGACY_KEY)).0, UnlockStart::Started);
    b.syncs();
    b.syncs();
    assert_eq!(committed_kinds(&b.sync), [commits::Kind::Profile]);
    assert!(b.sync.rows[&tag(&account_profile())].deleted);
    assert!(!b.sync.rows[&tag(&agent_pin())].deleted);
    let _ = b.remount();
    b.statuses.clear();
    let (start, asked) = b.unlocks_with(Some(LEGACY_KEY));
    assert_eq!(start, UnlockStart::Started);
    settled(&mut b);
    assert_eq!(
        b.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ],
        "{asked:?}"
    );
    // No account Profile is left for the Profile discovery to compare.
    assert_eq!(b.compared, Vec::<(String, Vec<String>)>::new());
    let profile = |id: &str| {
        format!(
            "{:?}",
            phi_core::pins::Owner::Profile(LocalProfileId::new(id.into()).unwrap())
        )
    };
    assert_eq!(profile_rows(&mut b), both(true), "{asked:?}");
    assert_eq!(
        owned_pins(&mut b),
        [
            ("AgentPin".to_owned(), profile("Profile 7")),
            ("ImportedPin".to_owned(), profile("Default")),
        ]
    );
    let round = b.syncs();
    assert!(round.contains(&"pull".to_owned()), "{round:?}");
    assert!(b.deletions.is_empty());
    assert!(b.made.is_empty());
    assert_eq!(committed_kinds(&b.sync), [commits::Kind::Profile]);
    assert_eq!(b.statuses.last(), Some(&SyncStatus::Ready));

    let damaged = run(Case {
        tombstone: Tombstone::Owed,
        entry: false,
        mark: true,
        local: "Profile 7",
    });
    assert_eq!(damaged.deletions, [], "{damaged:?}");
    assert_eq!(damaged.made, []);
    assert_eq!(damaged.profiles, both(true));
    assert_eq!(damaged.pins, ["AgentPin", "ImportedPin"]);
    assert_eq!(damaged.sent, [commits::Kind::Space, commits::Kind::Space]);
    assert!(damaged.account_profile_live);
    assert_eq!(
        damaged.dispositions,
        [
            DROPPED,
            (
                RefusalReason::PinCursorOwnerUnmapped,
                RefusedRecordKind::FilePart,
                Action::BookkeepingDropped
            ),
            (
                RefusalReason::SyncPartMalformed,
                RefusedRecordKind::Default,
                Action::BookkeepingDropped
            ),
        ]
    );
}

/// The journal entry without the mark (the legacy client writes the entry
/// first and the mark second): the legacy client shows a user Profile, and
/// the import does. While the tombstone is owed the intent stays evidence,
/// as for any present Profile (C7): the mapping is carried, nothing is sent
/// and the account keeps the Profile. Once the account holds the tombstone,
/// which would delete the Profile, the mapping is dropped and counted: the
/// Profile is not deleted, and it enters the account again as a new account
/// Profile with its Pin, as the legacy client's own return of an agents'
/// Profile whose account Profile is deleted does.
#[test]
fn a_detached_intent_without_the_mark_leaves_a_user_profile() {
    let owed = run(Case {
        tombstone: Tombstone::Owed,
        entry: true,
        mark: false,
        local: "Profile 7",
    });
    assert_eq!(owed.deletions, [], "{owed:?}");
    assert_eq!(owed.made, []);
    assert_eq!(owed.profiles, both(false));
    assert_eq!(owed.sent, []);
    assert!(owed.account_profile_live);
    assert_eq!(owed.dispositions, []);
    let committed = run(Case {
        tombstone: Tombstone::CommittedWithEntry,
        entry: true,
        mark: false,
        local: "Profile 7",
    });
    assert_eq!(committed.deletions, [], "{committed:?}");
    assert_eq!(committed.made, []);
    assert_eq!(committed.profiles, both(false));
    assert_eq!(committed.pins, ["AgentPin", "ImportedPin"]);
    assert_eq!(committed.sent, [commits::Kind::Profile, commits::Kind::Pin]);
    assert!(!committed.account_profile_live);
    assert_eq!(committed.dispositions, [DROPPED]);
    assert_eq!(committed.status, Some(SyncStatus::Ready));
}

/// A `detached:` entry and the mark on `Default`, which the legacy client
/// refuses to write: `Default` is never kept on the device and keeps its
/// mapping. Owed, nothing is sent; committed, the account's tombstone meets
/// the core's protection of `Default`, which sends the Profile again over
/// the tombstone. Nothing is deleted.
#[test]
fn a_detached_intent_of_default_changes_nothing() {
    for tombstone in [Tombstone::Owed, Tombstone::CommittedWithEntry] {
        let outcome = run(Case {
            tombstone,
            entry: true,
            mark: true,
            local: "Default",
        });
        assert_eq!(outcome.deletions, [], "{tombstone:?} {outcome:?}");
        assert_eq!(
            outcome.profiles,
            [("Default".into(), Some("Me".into()), false, true)]
        );
        assert_eq!(outcome.pins, ["ImportedPin"]);
        assert_eq!(outcome.dispositions, []);
        assert!(outcome.account_profile_live, "{tombstone:?}");
        let resent: &[commits::Kind] = match tombstone {
            Tombstone::Owed => &[],
            _ => &[commits::Kind::Profile],
        };
        assert_eq!(outcome.sent, resent, "{tombstone:?}");
    }
}

/// Does everything that the mount asks for by itself until nothing more
/// comes for a while; returns what the host was asked for.
fn settled(b: &mut Host) -> Vec<String> {
    let mut asked = Vec::new();
    loop {
        match polled(&b.runtime, b.handle, Duration::from_millis(400)) {
            None => return asked,
            Some(Event::Completed { completion, .. }) => asked.push(format!("{completion:?}")),
            Some(Event::Changed { .. }) => {}
            Some(Event::Sync(status)) => b.statuses.push(status),
            Some(Event::Effect { token, effect }) => asked.extend(b.does(token, effect)),
            Some(other) => panic!("{other:?}"),
        }
    }
}

/// Every Pin of the store, title and owner, sorted.
fn owned_pins(b: &mut Host) -> Vec<(String, String)> {
    let ticket = b
        .runtime
        .submit(b.handle, Work::Read(Family::Pins))
        .unwrap();
    loop {
        match next(&b.runtime, b.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::Snapshot(snapshot),
            } if answered == ticket => {
                let phi_store::data::read::Content::Pins { pins, .. } = snapshot.content else {
                    panic!()
                };
                let mut out: Vec<_> = pins
                    .into_iter()
                    .map(|pin| (pin.title, format!("{:?}", pin.owner)))
                    .collect();
                out.sort();
                return out;
            }
            Event::Changed { .. } | Event::Sync(_) => {}
            Event::Effect { token, effect } => {
                b.does(token, effect);
            }
            other => panic!("{other:?}"),
        }
    }
}
