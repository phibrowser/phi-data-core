//! Finding of the device run of 2026-12-02 (M6-7): a store that the legacy
//! import made, from a store that never synced, joins an account that holds
//! data by merge, with its second Space added as new, and its rounds sync.
//! The whole path is the real one: the export of legacy records, the import
//! session (build, verification, activation), the mount, the join with the
//! recovery code, the pairing, the rounds.
use super::*;
use crate::host::export::tests::{encode_chunk, encode_manifest, mac_record};
use phi_core::legacy_export::{
    Chunk, ChunkEntry, Manifest, Record, RecordKind, SourceKind, sha256,
};
use phi_store::migration::{Source, SourceKind as JournalSource};
use serde_json::{Value, json};

const IMPORT: [u8; 16] = [9; 16];

/// A date of the legacy store, as its reference seconds' bits.
fn date(seconds: f64) -> Value {
    json!({ "reference_seconds_f64_bits": format!("{:016x}", (780_000_000.0 + seconds).to_bits()) })
}

/// What a synthetic never-synced legacy account holds beside its fixed rows.
pub(crate) struct Legacy {
    /// The default Space's name, colour, icon and `updatedDate` (seconds
    /// after the base date).
    default_space: (&'static str, &'static str, &'static str, f64),
    /// Extra bookmarks at the default Space's root: title, address, and
    /// the creation date (seconds after the base date) when it is not the
    /// row's order.
    bookmarks: Vec<(&'static str, &'static str, Option<f64>)>,
    /// URL rules: id, sync identity, host, whether deleted.
    rules: Vec<(&'static str, &'static str, &'static str, bool)>,
    /// The Pin's lineage.
    pin_lineage: &'static str,
    /// A Profile of the agents (`Profile 7`) with this display name: a Space
    /// with a bookmark, and a Pin of its own (Mac PHI-2264).
    pub(crate) agent: Option<&'static str>,
    /// The Profile of the agents has its Pin only: no Space and no bookmark.
    pub(crate) agent_without_space: bool,
}
impl Default for Legacy {
    /// As the legacy client seeds a fresh install's default Space
    /// (Mac `52a6f6e2`, `LocalStore+Space.swift:16-20`).
    fn default() -> Self {
        Self {
            default_space: ("Default", "#3A6FF8", "phi:phi-icon-view-grid-add", 0.0),
            bookmarks: Vec::new(),
            rules: Vec::new(),
            pin_lineage: "lineage-pin",
            agent: None,
            agent_without_space: false,
        }
    }
}

/// A never-synced legacy account: the default Profile, its default Space and
/// one more (`m6space`), a folder with a bookmark and two more bookmarks, a
/// Pin under the Profile scope, and `legacy`'s extra rows; no sync identity
/// but a rule's (the legacy client mints one at each insertion), no merge
/// partner, no `sync/` file.
pub(crate) fn records_of(legacy: &Legacy) -> Vec<Record> {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../compatibility/store/mac-v14.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let template = |entity: &str| fixture["entities"][entity][0].as_object().unwrap().clone();
    let mut tabs = Vec::new();
    let mut tab = |guid: &str,
                   kind: i64,
                   title: &str,
                   url: &str,
                   space: Option<&str>,
                   parent: Option<&str>,
                   index: i64| {
        let mut row = template("TabDataModel");
        for (key, value) in [
            ("guid", json!(guid)),
            ("title", json!(title)),
            ("index", json!(index)),
            ("url", json!(url)),
            ("favicon", Value::Null),
            ("createdDate", date(index as f64)),
            ("updatedDate", date(index as f64 + 0.5)),
            ("type", json!(kind)),
            ("overrideTitle", Value::Null),
            ("isOpenned", json!(false)),
            ("isCreatedByChromium", json!(false)),
            ("needUpdateMetaData", json!(false)),
            ("spaceId", space.map_or(Value::Null, |s| json!(s))),
            ("profileId", json!("Default")),
            ("source", json!(0)),
            ("secondaryUrl", Value::Null),
            ("secondaryTitle", Value::Null),
            ("splitPartnerGuid", Value::Null),
            ("splitPaneGuids", Value::Null),
            ("splitExtraPanes", Value::Null),
            ("layout", Value::Null),
            ("lastSeen", Value::Null),
            ("icon", json!("")),
            (
                "pinLineageId",
                if kind == 1 {
                    json!(legacy.pin_lineage)
                } else {
                    Value::Null
                },
            ),
            ("isPinnedTabDormant", json!(false)),
            ("syncId", Value::Null),
            ("contentUpdatedDate", Value::Null),
            ("locationUpdatedDate", Value::Null),
            ("parent", parent.map_or(Value::Null, |p| json!(p))),
            ("children", json!([])),
            ("profile", json!("profile-guid")),
        ] {
            row.insert(key.into(), value);
        }
        tabs.push(row);
    };
    tab(
        "root-default",
        3,
        "Bookmarks",
        "https://example.com/",
        Some("default-space"),
        None,
        0,
    );
    tab(
        "root-m6",
        3,
        "Bookmarks",
        "https://example.com/",
        Some("m6space"),
        None,
        1,
    );
    tab(
        "folder",
        3,
        "Folder",
        "https://example.com/",
        Some("default-space"),
        Some("root-default"),
        2,
    );
    tab(
        "in-folder",
        2,
        "InFolder",
        "https://in-folder.example/",
        Some("default-space"),
        Some("folder"),
        3,
    );
    tab(
        "at-root",
        2,
        "AtRoot",
        "https://at-root.example/",
        Some("default-space"),
        Some("root-default"),
        4,
    );
    tab(
        "in-m6",
        2,
        "InM6",
        "https://in-m6.example/",
        Some("m6space"),
        Some("root-m6"),
        5,
    );
    tab(
        "pin",
        1,
        "ImportedPin",
        "https://imported-pin.example/",
        None,
        None,
        6,
    );
    for (n, (title, url, _)) in legacy.bookmarks.iter().enumerate() {
        let guid = format!("extra-{n}");
        tab(
            &guid,
            2,
            title,
            url,
            Some("default-space"),
            Some("root-default"),
            10 + n as i64,
        );
    }
    if legacy.agent.is_some() && !legacy.agent_without_space {
        tab(
            "root-agent",
            3,
            "Bookmarks",
            "https://example.com/",
            Some("agent-space"),
            None,
            20,
        );
        tab(
            "agent-bookmark",
            2,
            "AgentBookmark",
            "https://agent-bookmark.example/",
            Some("agent-space"),
            Some("root-agent"),
            21,
        );
    }
    if legacy.agent.is_some() {
        tab(
            "agent-pin",
            1,
            "AgentPin",
            "https://agent-pin.example/",
            None,
            None,
            22,
        );
        for row in tabs.iter_mut() {
            if ["root-agent", "agent-bookmark", "agent-pin"]
                .contains(&row["guid"].as_str().unwrap())
            {
                row.insert("profileId".into(), json!("Profile 7"));
                row.insert("profile".into(), json!("agent-profile-guid"));
                if row["guid"] == "agent-pin" {
                    row.insert("pinLineageId".into(), json!("lineage-agent-pin"));
                }
            }
        }
    }
    for (n, (_, _, created)) in legacy.bookmarks.iter().enumerate() {
        if let Some(seconds) = created {
            let row = tabs
                .iter_mut()
                .find(|t| t["guid"] == format!("extra-{n}").as_str())
                .unwrap();
            row.insert("createdDate".into(), date(*seconds));
            row.insert("updatedDate".into(), date(*seconds));
        }
    }
    // Children lists, sorted as the store returns them.
    let parents: Vec<(String, String)> = tabs
        .iter()
        .filter_map(|t| {
            Some((
                t["parent"].as_str()?.to_owned(),
                t["guid"].as_str()?.to_owned(),
            ))
        })
        .collect();
    for row in tabs.iter_mut() {
        let guid = row["guid"].as_str().unwrap().to_owned();
        let mut children: Vec<String> = parents
            .iter()
            .filter(|(p, _)| *p == guid)
            .map(|(_, c)| c.clone())
            .collect();
        children.sort();
        row.insert("children".into(), json!(children));
    }
    let guids_of = |profile: &str| {
        let mut guids: Vec<String> = tabs
            .iter()
            .filter(|t| t["profileId"] == profile)
            .map(|t| t["guid"].as_str().unwrap().to_owned())
            .collect();
        guids.sort();
        guids
    };
    let guids = guids_of("Default");
    let mut profile = template("ProfileModel");
    for (key, value) in [
        ("guid", json!("profile-guid")),
        ("profileId", json!("Default")),
        ("displayName", json!("Me")),
        ("syncId", Value::Null),
        ("createdDate", date(0.0)),
        ("tabs", json!(guids)),
        ("bookmarkRoot", json!("root-default")),
    ] {
        profile.insert(key.into(), value);
    }
    let space = |id: &str,
                 (name, color, icon, updated): (&str, &str, &str, f64),
                 order: i64,
                 root: Option<&str>| {
        let mut row = template("SpaceModel");
        for (key, value) in [
            ("spaceId", json!(id)),
            ("profileId", json!("Default")),
            ("name", json!(name)),
            ("colorHex", json!(color)),
            ("iconName", json!(icon)),
            ("sortOrder", json!(order)),
            ("createdDate", date(order as f64)),
            ("updatedDate", date(updated)),
            ("bookmarkRoot", root.map_or(Value::Null, |r| json!(r))),
        ] {
            row.insert(key.into(), value);
        }
        row
    };
    let mut settings = template("BrowserDataSettingsModel");
    settings.insert("pinnedTabScopeRawValue".into(), json!("profile"));
    let mut records = vec![
        mac_record("ProfileModel", &profile),
        mac_record(
            "SpaceModel",
            &space("default-space", legacy.default_space, 0, None),
        ),
        mac_record(
            "SpaceModel",
            &space(
                "m6space",
                ("M6Space", "#808080", "default", 1.0),
                1,
                Some("root-m6"),
            ),
        ),
        mac_record("BrowserDataSettingsModel", &settings),
    ];
    if let Some(name) = legacy.agent {
        let mut agent = template("ProfileModel");
        for (key, value) in [
            ("guid", json!("agent-profile-guid")),
            ("profileId", json!("Profile 7")),
            ("displayName", json!(name)),
            ("syncId", Value::Null),
            ("createdDate", date(20.0)),
            ("tabs", json!(guids_of("Profile 7"))),
            ("bookmarkRoot", Value::Null),
        ] {
            agent.insert(key.into(), value);
        }
        records.push(mac_record("ProfileModel", &agent));
    }
    if legacy.agent.is_some() && !legacy.agent_without_space {
        let mut agent_space = space(
            "agent-space",
            ("AgentWork", "#123456", "default", 20.0),
            2,
            Some("root-agent"),
        );
        agent_space.insert("profileId".into(), json!("Profile 7"));
        records.push(mac_record("SpaceModel", &agent_space));
    }
    for (order, (id, identity, host, deleted)) in legacy.rules.iter().enumerate() {
        let mut row = template("SpaceURLRule");
        for (key, value) in [
            ("id", json!(id)),
            ("spaceId", json!("default-space")),
            ("host", json!(host)),
            ("pathPrefix", Value::Null),
            ("askBeforeRouting", json!(false)),
            ("sortOrder", json!(order)),
            ("createdDate", date(20.0)),
            ("syncId", json!(identity)),
            ("contentUpdatedDate", Value::Null),
            ("targetUpdatedDate", Value::Null),
            (
                "deletedDate",
                if *deleted { date(21.0) } else { Value::Null },
            ),
            ("pendingLocalEdit", json!(true)),
            ("mergePartnerSyncId", Value::Null),
        ] {
            row.insert(key.into(), value);
        }
        records.push(mac_record("SpaceURLRule", &row));
    }
    records.extend(tabs.iter().map(|t| mac_record("TabDataModel", t)));
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
    records
}

struct Export {
    manifest: Vec<u8>,
    digest: [u8; 32],
    chunks: Vec<Vec<u8>>,
}

fn export(mut records: Vec<Record>) -> Export {
    use phi_core::legacy_export::{Body, DefaultEntry, FileEntry};
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
    let mut counts: std::collections::BTreeMap<RecordKind, u64> = Default::default();
    // The `sync/` files (M6-4): each file whole from its parts in offset
    // order; and the defaults entries, each with its value's digest.
    let mut parts: std::collections::BTreeMap<_, Vec<(u64, Vec<u8>)>> = Default::default();
    let mut defaults = Vec::new();
    for record in &records {
        *counts.entry(record.body.kind()).or_default() += 1;
        match &record.body {
            Body::FilePart(p) => parts
                .entry((p.kind, p.name.clone()))
                .or_default()
                .push((p.offset, p.content.clone())),
            Body::Default(d) => defaults.push(DefaultEntry {
                domain: d.domain,
                key: d.key.clone(),
                digest: sha256(&d.value),
            }),
            _ => {}
        }
    }
    defaults.sort_by(|a, b| (a.domain, &a.key).cmp(&(b.domain, &b.key)));
    let files: Vec<FileEntry> = parts
        .into_iter()
        .map(|((kind, name), mut parts)| {
            parts.sort();
            let whole: Vec<u8> = parts.into_iter().flat_map(|(_, c)| c).collect();
            FileEntry {
                kind,
                name,
                size: whole.len() as u64,
                digest: sha256(&whole),
            }
        })
        .collect();
    let chunk = Chunk {
        migration: IMPORT,
        index: 0,
        records,
    };
    let bytes = encode_chunk(&chunk);
    let manifest = Manifest {
        format: phi_core::legacy_export::FORMAT,
        migration: IMPORT,
        source_kind: SourceKind::Mac,
        source_schema: 15,
        source_digest: [5; 32],
        chunks: vec![ChunkEntry {
            digest: sha256(&bytes),
            records: chunk.records.len() as u32,
            size: bytes.len() as u64,
        }],
        counts: counts.into_iter().collect(),
        files,
        defaults,
    };
    let manifest = encode_manifest(&manifest);
    Export {
        digest: sha256(&manifest),
        manifest,
        chunks: vec![bytes],
    }
}

fn migration_step(runtime: &Runtime, handle: Handle, work: MigrationWork) -> MigrationAnswer {
    let ticket = runtime.submit(handle, Work::Migration(work)).unwrap();
    match next(runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Migration(answer),
        } if answered == ticket => answer,
        other => panic!("{other:?}"),
    }
}

impl Host {
    /// A device whose store the legacy import made from `records`, mounted,
    /// with the native Profile `Default`.
    fn imported(records: Vec<Record>) -> Self {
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
            assert_eq!(answer.outcome, MigrationOutcome::Done, "{answer:?}");
            verification = answer
                .status
                .and_then(|s| s.attempt)
                .and_then(|a| a.verification_digest);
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
        Self::mounted(account, runtime, handle, store, natives)
    }
}

impl Host {
    /// The name of the Space `id` on this device.
    fn space_name(&mut self, id: &str) -> Option<String> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Spaces))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => {
                    return match snapshot.content {
                        Content::Spaces { strip, .. } => strip
                            .into_iter()
                            .find(|space| space.id.as_str() == id)
                            .map(|space| space.name),
                        other => panic!("{other:?}"),
                    };
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Renames the default Space of this device.
    fn renames_default_space(&mut self, name: &str) {
        self.next_operation += 1;
        let changed = self.commands(
            self.next_operation,
            Command::EditSpace(phi_core::commands::EditSpace {
                id: LocalSpaceId::new("default-space".into()).unwrap(),
                name: Some(name.into()),
                color_hex: None,
                icon_name: None,
            }),
        );
        assert!(matches!(changed, Outcome::Changed(_)), "{changed:?}");
    }

    /// Joins the account with the recovery code and pairs by merge: each
    /// Space that the account has by name stands for the account's, the
    /// default Space for the account's default, every other is added as new.
    fn joins_imported(&mut self, code: &str) {
        assert_eq!(self.joins(code).1, Join::Joined);
        self.registers_and_merges();
    }

    /// Registers the device that joined and pairs by merge, as
    /// `joins_imported` does.
    fn registers_and_merges(&mut self) {
        assert_eq!(self.registers_device().1, DeviceRegistration::Registered);
        let view = self.views();
        let spaces = view
            .spaces
            .iter()
            .map(|space| {
                let account = view
                    .account_spaces
                    .iter()
                    .find(|other| other.name == space.name)
                    .or_else(|| {
                        (space.id.as_str() == "default-space")
                            .then(|| {
                                view.account_spaces
                                    .iter()
                                    .find(|s| s.id.as_str() == "default-space")
                            })
                            .flatten()
                    });
                let choice = match account {
                    Some(account) => SpaceChoice::Existing(account.id.clone()),
                    None => SpaceChoice::AddAsNew,
                };
                (space.id.clone(), choice)
            })
            .collect();
        let choices = PairingChoices {
            spaces,
            ..PairingChoices::default()
        };
        assert_eq!(self.pairs(Some(choices)).1, Pairing::Paired);
    }

    /// Unlocks and runs the rounds; each must end without a problem.
    fn syncs_cleanly(&mut self) {
        reports();
        let commands = self.unlocks_any();
        let report = last_report().unwrap();
        assert_eq!(
            (report.problem, report.failed_rounds),
            (None, 0),
            "{commands:?} {report:?}"
        );
    }
}

/// An account of a first device with a bookmark One in its default Space, a
/// Space Work with a bookmark and a Pin, its default Space renamed Home;
/// returns it with the recovery code.
fn customized_account() -> (Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_bookmark(SpaceRef::Default, "One");
    let work = a.makes_space("Work");
    a.makes_bookmark(SpaceRef::Space(work), "InWork");
    a.makes_pin("AccountPin");
    a.renames_default_space("Home");
    a.unlocks();
    (a, code)
}

fn count(items: &[String], item: &str) -> usize {
    items.iter().filter(|i| *i == item).count()
}

/// The run of the device, extended (the coordinator's rulings of
/// 2026-12-02): a fresh legacy install (its default Space as that client
/// seeds it) that never synced joins a customized account by merge, its
/// second Space added as new. Every imported item reaches the account once:
/// a bookmark with the account's address in the same parent is paired with
/// the account's copy (M4's adoption, `bookmark_adoption.rs`); a second local
/// row with an address that is already paired is published as its own
/// bookmark; the folder, the Pin, the new Space and the live rule are
/// published, the deleted rule is not; and the account's customized default
/// Space stays, because the untouched default Space keeps its stamp-zero
/// provenance.
#[test]
fn an_imported_never_synced_store_joins_by_merge_and_syncs() {
    let (mut a, code) = customized_account();
    let mut b = Host::imported(records_of(&Legacy {
        bookmarks: vec![
            ("One", "https://one.example/", None),
            ("SecondRowSameAddress", "https://one.example/", None),
        ],
        rules: vec![
            (
                "rule-live",
                "6b1f1d2e-0000-4000-8000-000000000001",
                "live.example",
                false,
            ),
            (
                "rule-gone",
                "6b1f1d2e-0000-4000-8000-000000000002",
                "gone.example",
                true,
            ),
        ],
        ..Legacy::default()
    }));
    assert_eq!(
        b.leaf_titles(),
        ["AtRoot", "InFolder", "InM6", "One", "SecondRowSameAddress"]
    );
    a.hands_over(&mut b);
    b.joins_imported(&code);
    b.syncs_cleanly();
    let expected = [
        "AtRoot",
        "InFolder",
        "InM6",
        "InWork",
        "One",
        "SecondRowSameAddress",
    ];
    assert_eq!(b.leaf_titles(), expected);
    b.hands_over(&mut a);
    a.syncs();
    assert_eq!(a.leaf_titles(), expected);
    let mut pins = a.pin_family().2;
    pins.sort();
    assert_eq!(pins, ["AccountPin", "ImportedPin"]);
    assert_eq!(count(&a.space_names(), "M6Space"), 1);
    assert_eq!(a.rule_hosts(), ["live.example"]);
    // The account's customized default Space wins over the untouched one.
    assert_eq!(a.space_name("default-space").as_deref(), Some("Home"));
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.space_name("default-space").as_deref(), Some("Home"));
}

/// M4's adoption, which is the legacy client's own (`SyncableOwnedItems.swift`
/// `adopt`): an imported bookmark with the address of an account bookmark in
/// the same parent is paired with it, whatever its title, and each field takes
/// the later stamp. With the import's creation later than the account's
/// edit, the import's title wins; with the account's edit later, the
/// account's. One bookmark in the end, on both devices and in the account
/// (the device run of 2026-12-02 showed the first order: the account's
/// "Renamed by core" took the imported title "Example Domain").
#[test]
fn a_bookmark_with_the_same_address_in_the_same_parent_takes_the_later_title() {
    // Far after the account's edit (2056), and far before it (2006).
    for (created, winner, loser) in [
        (1_000_000_000.0, "ImportedTitle", "One"),
        (-600_000_000.0, "One", "ImportedTitle"),
    ] {
        let (mut a, code) = customized_account();
        let mut b = Host::imported(records_of(&Legacy {
            bookmarks: vec![("ImportedTitle", "https://one.example/", Some(created))],
            ..Legacy::default()
        }));
        a.hands_over(&mut b);
        b.joins_imported(&code);
        b.syncs_cleanly();
        b.hands_over(&mut a);
        a.syncs();
        a.hands_over(&mut b);
        b.syncs();
        for titles in [a.leaf_titles(), b.leaf_titles()] {
            assert_eq!(count(&titles, winner), 1, "{titles:?}");
            assert_eq!(count(&titles, loser), 0, "{titles:?}");
            assert_eq!(titles.len(), 5, "{titles:?}");
        }
    }
}

/// A default Space that the user changed after the account's edit keeps the
/// user's later edit: it is published at its own `updatedDate`.
#[test]
fn a_changed_default_space_keeps_its_later_edit() {
    let (mut a, code) = customized_account();
    // Far after the account's edit (the base date is 2025; this is 2056).
    let mut b = Host::imported(records_of(&Legacy {
        default_space: ("Mine", "#123456", "phi:phi-icon-22", 1_000_000_000.0),
        ..Legacy::default()
    }));
    a.hands_over(&mut b);
    b.joins_imported(&code);
    b.syncs_cleanly();
    b.hands_over(&mut a);
    a.syncs();
    assert_eq!(a.space_name("default-space").as_deref(), Some("Mine"));
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.space_name("default-space").as_deref(), Some("Mine"));
}

/// Two devices of one person that never synced, with the same items (their
/// legacy clients minted their own rule identities): the first joins, then
/// the second; the account holds each bookmark, folder, Space and rule once.
/// A Pin is one Pin when the two copies have one lineage, and two when the
/// legacy clients gave them different lineages: those are different Pins, as
/// for the legacy client, whose Pin identity is its lineage.
#[test]
fn two_imported_devices_with_the_same_items_end_with_each_item_once() {
    assert_eq!(two_devices("lineage-b"), ["AccountPin", "ImportedPin"]);
    assert_eq!(
        two_devices("lineage-c"),
        ["AccountPin", "ImportedPin", "ImportedPin"]
    );
}

/// The Pins of the account after two imported devices joined it, the second
/// with its Pin of lineage `lineage`.
fn two_devices(lineage: &'static str) -> Vec<String> {
    let (mut a, code) = customized_account();
    let device = |identity: &'static str, lineage: &'static str| Legacy {
        rules: vec![("rule-live", identity, "live.example", false)],
        pin_lineage: lineage,
        ..Legacy::default()
    };
    let mut b = Host::imported(records_of(&device(
        "6b1f1d2e-0000-4000-8000-00000000000b",
        "lineage-b",
    )));
    a.hands_over(&mut b);
    b.joins_imported(&code);
    b.syncs_cleanly();
    let mut c = Host::imported(records_of(&device(
        "6b1f1d2e-0000-4000-8000-00000000000c",
        lineage,
    )));
    b.hands_over(&mut c);
    c.joins_imported(&code);
    c.syncs_cleanly();
    c.hands_over(&mut a);
    a.syncs();
    let titles = a.leaf_titles();
    for title in ["AtRoot", "InFolder", "InM6", "InWork", "One"] {
        assert_eq!(count(&titles, title), 1, "{title}: {titles:?}");
    }
    assert_eq!(count(&a.space_names(), "M6Space"), 1);
    assert_eq!(a.rule_hosts(), ["live.example"]);
    let mut pins = a.pin_family().2;
    pins.sort();
    pins
}

#[path = "import_sync_tests.rs"]
mod synced;

/// A request to start sync over after an import (B3 S4): the import
/// does not carry the legacy client's record of its request to start over
/// (`sync.resetRequest` is not exported), yet a store that the import made
/// finds that request: the pending read shows it with the device key that
/// the host keeps for this device, which the legacy client used, and the
/// store takes it in and follows it by its operation; nothing is sent again.
#[test]
fn an_imported_store_finds_its_own_request_to_start_over() {
    use crate::StartOverState;
    let (mut a, _) = Host::paired_with(&[("Default", "Me")]);
    let mut b = Host::imported(records_of(&Legacy::default()));
    a.hands_over(&mut b);
    b.key = [91; 32];
    let key = DevicePrivateKey::from_bytes(&b.key)
        .unwrap()
        .public_key()
        .unwrap();
    let joins = &mut b.service.joins;
    joins.now_ms = crate::wall_ms();
    joins.main = true;
    joins.reset_routes = true;
    let (operation, _) = joins.start_over(&key.id(), key.as_bytes().to_vec(), "Old Mac");
    let after = joins.resets[0].execute_after_ms;
    // The host offers the feature.
    let closed = close(&b.runtime, b.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    let mut config = b.account.config();
    config.policy.start_over_requests = true;
    b.handle = b.runtime.open(config).unwrap();
    b.store = match next(&b.runtime, b.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    b.revisions.clear();
    let over = |b: &mut Host, work: Work| {
        let ticket = b.runtime.submit(b.handle, work).unwrap();
        match b.runs(ticket) {
            (asked, Completion::StartOver(answer)) => (asked, answer),
            (_, other) => panic!("{other:?}"),
        }
    };
    let store = b.store;
    let (asked, answer) = over(&mut b, Work::ReadStartOver { store });
    assert_eq!(asked, ["device key", "GET /keys/v1/reset-requests/pending"]);
    assert_eq!(
        answer,
        StartOverState::Pending {
            execute_after_ms: after,
            code: key.verification_code(),
        }
    );
    let (asked, answer) = over(&mut b, Work::ReadStartOver { store });
    assert_eq!(asked, [format!("GET /keys/v1/reset-requests/{operation}")]);
    assert!(
        matches!(answer, StartOverState::Pending { .. }),
        "{answer:?}"
    );
    assert_eq!(b.service.joins.resets.len(), 1);
    assert!(
        b.service
            .requests
            .iter()
            .all(|name| !name.starts_with("PUT /keys/v1/reset-requests/"))
    );
    let (_, answer) = over(&mut b, Work::CancelStartOver { store });
    assert_eq!(answer, StartOverState::None);
    assert_eq!(b.service.joins.resets[0].status, "cancelled");
}
