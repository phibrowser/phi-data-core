//! Six-kind integration through independent stores and encrypted service traffic.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use phi_core::{
    pins,
    wire::{EntityKind, PhiEntity, commits, value},
};

fn command(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    command: Command,
    wall: i64,
) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(wall),
        )
        .unwrap()
}
#[path = "data_sync_quiet_round_tests.rs"]
mod quiet_round_tests;
fn pin_rows(store: &Store<'_, '_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    store.db.prepare("SELECT identity,server_payload FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL ORDER BY identity").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().map(Result::unwrap).collect()
}
#[test]
fn m4_six_kind_replicas_preserve_offline_pin_fields_through_conflict_lost_reply_and_restart() {
    for limit in [1, 25] {
        let fa = Fixture::new_replica("account", [91; 16]);
        let fb = Fixture::new_replica("account", [92; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 121);
        let kb = replica::initialize(&mut b, 122);
        assert_ne!(ka.public_key().unwrap().id(), kb.public_key().unwrap().id());
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        bookmark_replica_tests::tree(&mut a, &mut ops);
        assert!(matches!(
            command(
                &mut a,
                &mut ops,
                Command::EditRules(phi_core::rules::Request {
                    creates: vec![phi_core::rules::Create {
                        content: phi_core::rules::Content {
                            host: "six-kind.test".into(),
                            path: None,
                            ask: false
                        },
                        target: phi_core::rules::Target::Incognito,
                        index: None
                    }],
                    ..Default::default()
                }),
                1_000_010
            ),
            Outcome::RulesCreated { .. }
        ));
        let Outcome::Created { ids, .. } = command(
            &mut a,
            &mut ops,
            Command::CreatePins(pins::Create {
                owner: pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                entries: (0..2)
                    .map(|n| pins::NewPin {
                        panes: Vec::new(),
                        title: format!("replica pin {n}"),
                        url: phi_core::bookmarks::creation::UrlInput::Serialized(format!(
                            "https://six-kind.test/{n}"
                        )),
                        partner: Some(1 - n),
                        layout: Some("horizontal".into()),
                    })
                    .collect(),
                index: Some(0),
            }),
            1_000_020,
        ) else {
            panic!()
        };
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let kinds: std::collections::BTreeSet<_> =
            server.rows.values().map(|r| r.kind as u8).collect();
        assert_eq!(
            kinds.len(),
            6,
            "all six payload kinds must cross the service"
        );
        assert_eq!(pin_rows(&a), pin_rows(&b));
        let identity: Vec<u8> =
            a.db.query_row(
                "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [ids[0].as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let other: String =
            b.db.query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=4 AND identity=?",
                [&identity],
                |r| r.get(0),
            )
            .unwrap();
        assert!(matches!(
            command(
                &mut a,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: ids[0].clone(),
                    owner: pins::Owner::App,
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                    title: Some("offline title".into()),
                    url: None
                }),
                2_000_000
            ),
            Outcome::Changed(_)
        ));
        assert!(matches!(
            command(
                &mut b,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: LocalTabId::new(other).unwrap(),
                    owner: pins::Owner::App,
                    scope_generation: phi_core::ids::Generation::new(0).unwrap(),
                    title: None,
                    url: Some(phi_core::bookmarks::creation::UrlInput::Serialized(
                        "https://six-kind.test/offline".into()
                    ))
                }),
                2_000_001
            ),
            Outcome::Changed(_)
        ));
        let ha = replica::pull(&mut a, &ka, &server, limit);
        let hb = replica::pull(&mut b, &kb, &server, limit);
        let aa = replica::next(&mut a, &ha, &ka, &mut ops).unwrap();
        let ab = replica::next(&mut b, &hb, &kb, &mut ops).unwrap();
        let exact = aa.body().to_vec();
        assert!(
            commits::Request::restore(&exact)
                .unwrap()
                .entries()
                .iter()
                .all(|e| e.kind == commits::Kind::Pin)
        );
        server.commit(aa.device_id(), aa.body());
        let response = server.commit(ab.device_id(), ab.body());
        assert_eq!(
            replica::accept(&mut b, ab, &response),
            sync::publish::Progress::PullRequired
        );
        replica::pull_remaining(&mut b, &hb, &kb, &server, limit);
        let retry = replica::next(&mut b, &hb, &kb, &mut ops).unwrap();
        let response = server.commit(retry.device_id(), retry.body());
        assert_eq!(
            replica::accept(&mut b, retry, &response),
            sync::publish::Progress::Accepted
        );
        drop(aa);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let deliveries = server.deliveries.len();
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        assert!(
            server.deliveries[deliveries..]
                .iter()
                .any(|d| d.body == exact),
            "restart must retry the original request bytes"
        );
        let actual = pin_rows(&a);
        assert_eq!(actual, pin_rows(&b));
        let Some(EntityKind::PinTab(p)) =
            PhiEntity::decode(&actual.iter().find(|(k, _)| *k == identity).unwrap().1)
                .unwrap()
                .kind
        else {
            panic!()
        };
        assert_eq!(value(&p.title).str(), "offline title");
        assert_eq!(value(&p.url).str(), "https://six-kind.test/offline");
        for db in [&a.db, &b.db] {
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM prepared_batches WHERE status IN(0,1,3)",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                0
            );
            assert_eq!(db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=4 AND pending_outbound IS NOT NULL",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        }
        drop(a);
        drop(b);
        let a = Store::open(&mut ca, &fa.path).unwrap();
        let b = Store::open(&mut cb, &fb.path).unwrap();
        assert_eq!(pin_rows(&a), pin_rows(&b));
    }
}

/// G3-F4 six-kind witness helpers. Entities are named X (sequential create,
/// edit, delete on three different replicas), Y (concurrent: edit newer than
/// delete) and Z (concurrent: delete newer than edit).
mod every_kind {
    use super::*;
    use phi_core::{
        bookmarks::creation::CreateFolder,
        bookmarks::{
            creation::{CreateBookmark, UrlInput},
            deletion::DeleteRequest,
            movement::{Destination, Owner, Parent, Selection},
        },
        commands::{EditSpace, EmptyTitle, RenameBookmark, SpaceRef},
        ids::{LocalProfileId, LocalRuleId, LocalSpaceId},
        rules,
        settings::Key,
        wire::Scalar,
    };

    pub(super) const NAMES: [&str; 3] = ["x", "y", "z"];
    fn owner() -> Owner {
        Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        }
    }
    fn gen0() -> phi_core::ids::Generation {
        phi_core::ids::Generation::new(0).unwrap()
    }
    fn changed(outcome: Outcome, what: &str) {
        assert!(
            matches!(outcome, Outcome::Changed(_)),
            "{what}: {outcome:?}"
        );
    }
    /// Identities of the X/Y/Z entities of each removable kind.
    pub(super) struct Ids {
        pub bookmarks: Vec<Vec<u8>>,
        pub pins: Vec<Vec<u8>>,
        pub rules: Vec<Vec<u8>>,
    }
    /// The creator's local IDs; synced identities exist after publication.
    pub(super) struct Locals {
        bookmarks: Vec<String>,
        pins: Vec<String>,
        rules: Vec<String>,
    }
    /// Synced identities of the creator's entities after a settle.
    pub(super) fn resolve(store: &Store<'_, '_>, locals: &Locals) -> Ids {
        Ids {
            bookmarks: locals
                .bookmarks
                .iter()
                .map(|id| identity(store, 3, id))
                .collect(),
            pins: locals
                .pins
                .iter()
                .map(|id| identity(store, 4, id))
                .collect(),
            rules: locals
                .rules
                .iter()
                .map(|id| {
                    store
                        .db
                        .query_row(
                            "SELECT sync_uuid FROM url_rules WHERE local_id=?",
                            [id],
                            |r| r.get(0),
                        )
                        .unwrap()
                })
                .collect(),
        }
    }
    /// Creates a folder with three Bookmarks, three unpaired Pins and three
    /// Rules on one replica, and edits the Setting and the Space there.
    pub(super) fn create(store: &mut Store<'_, '_>, ops: &mut Operations, seeded: &[u8]) -> Locals {
        let Outcome::Created { ids, .. } = command(
            store,
            ops,
            Command::CreateFolder(CreateFolder {
                title: "six-kind folder".into(),
                destination: Destination {
                    owner: owner(),
                    parent: Parent::UseRoot,
                },
                index: Some(0),
            }),
            1_000_000,
        ) else {
            panic!("folder")
        };
        let folder = ids[0].clone();
        let mut bookmarks = vec![];
        for (n, name) in NAMES.iter().enumerate() {
            let Outcome::Created { ids, .. } = command(
                store,
                ops,
                Command::CreateBookmark(CreateBookmark {
                    extra_panes: Vec::new(),
                    title: Some(format!("bookmark {name}")),
                    url: UrlInput::Serialized(format!("https://{name}.six.test/bookmark")),
                    destination: Destination {
                        owner: owner(),
                        parent: Parent::Explicit(folder.clone()),
                    },
                    index: Some(n as i64),
                    empty_title: EmptyTitle::UseUrl,
                    secondary: None,
                    assets: [None, None],
                }),
                1_000_010 + n as i64,
            ) else {
                panic!("bookmark")
            };
            bookmarks.push(ids[0].as_str().to_string());
        }
        let Outcome::Created { ids, .. } = command(
            store,
            ops,
            Command::CreatePins(pins::Create {
                owner: pins::Owner::App,
                scope_generation: gen0(),
                entries: NAMES
                    .iter()
                    .map(|name| pins::NewPin {
                        panes: Vec::new(),
                        title: format!("pin {name}"),
                        url: UrlInput::Serialized(format!("https://{name}.six.test/pin")),
                        partner: None,
                        layout: None,
                    })
                    .collect(),
                index: Some(0),
            }),
            1_000_020,
        ) else {
            panic!("pins")
        };
        let pins = ids.iter().map(|id| id.as_str().to_string()).collect();
        let created = command(
            store,
            ops,
            Command::EditRules(rules::Request {
                creates: NAMES
                    .iter()
                    .map(|name| rules::Create {
                        content: rules::Content {
                            host: format!("{name}.six.test"),
                            path: None,
                            ask: false,
                        },
                        target: rules::Target::Incognito,
                        index: None,
                    })
                    .collect(),
                ..Default::default()
            }),
            1_000_030,
        );
        let Outcome::RulesCreated { ids, .. } = created else {
            panic!("rules {created:?}")
        };
        let rules = ids.iter().map(|id| id.as_str().to_string()).collect();
        setting(store, ops, true, 1_000_040);
        space(store, ops, seeded, "space by creator", 1_000_050);
        Locals {
            bookmarks,
            pins,
            rules,
        }
    }
    fn identity(store: &Store<'_, '_>, kind: i64, local: &str) -> Vec<u8> {
        store
            .db
            .query_row(
                "SELECT identity FROM entity_cursors WHERE kind=? AND local_claim=?",
                rusqlite::params![kind, local],
                |r| r.get(0),
            )
            .unwrap()
    }
    fn claim(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> String {
        store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=? AND identity=?",
                rusqlite::params![kind, identity],
                |r| r.get(0),
            )
            .unwrap()
    }
    fn rule(store: &Store<'_, '_>, identity: &[u8]) -> String {
        store
            .db
            .query_row(
                "SELECT local_id FROM url_rules WHERE sync_uuid=? AND deleted_at IS NULL",
                [identity],
                |r| r.get(0),
            )
            .unwrap()
    }
    pub(super) fn setting(store: &mut Store<'_, '_>, ops: &mut Operations, on: bool, wall: i64) {
        let outcome = command(
            store,
            ops,
            Command::EditSetting {
                key: Key::SelectionTint,
                value: Scalar::Bool(on),
            },
            wall,
        );
        changed(outcome, "setting edit");
    }
    /// Edits the name of the Space with this global identity.
    pub(super) fn space(
        store: &mut Store<'_, '_>,
        ops: &mut Operations,
        identity: &[u8],
        name: &str,
        wall: i64,
    ) {
        let local: String = store
            .db
            .query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=?",
                [identity],
                |r| r.get(0),
            )
            .unwrap();
        let outcome = command(
            store,
            ops,
            Command::EditSpace(EditSpace {
                id: LocalSpaceId::new(local).unwrap(),
                name: Some(name.into()),
                color_hex: None,
                icon_name: None,
            }),
            wall,
        );
        changed(outcome, "space edit");
    }
    /// Local ID of the Profile seeded on every replica for the lifecycle cells.
    pub(super) const ORDINARY: &str = "Ordinary";
    pub(super) const ORDINARY_UUID: &str = "ordinary";
    /// Seeds a second, mapped Profile at rest (as the fixture maps Default);
    /// the service carries its account entity.
    pub(super) fn seed_ordinary(store: &mut Store<'_, '_>) {
        store
            .commit_lifecycle(|db| {
                let rev = header(db)?.0 + 1;
                db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES(?1,'ordinary-guid','Work',0,?2,0)", rusqlite::params![ORDINARY, rev])?;
                db.execute(
                    "INSERT INTO profile_mappings VALUES(?1,CAST(?2 AS BLOB),?3,0)",
                    rusqlite::params![ORDINARY, ORDINARY_UUID, rev],
                )?;
                Ok(())
            })
            .unwrap();
    }
    /// Creates a user Space in the Default Profile (CreateSpace command).
    pub(super) fn create_space(store: &mut Store<'_, '_>, ops: &mut Operations) -> String {
        let outcome = command(
            store,
            ops,
            Command::CreateSpace(phi_core::commands::CreateSpace {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                name: "six-kind space".into(),
                color_hex: "#123".into(),
                icon_name: "work".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
            1_000_060,
        );
        let Outcome::SpaceCreated { id, .. } = outcome else {
            panic!("space create {outcome:?}")
        };
        id.as_str().to_string()
    }
    /// Global identity of a mapped local Space.
    pub(super) fn space_identity(store: &Store<'_, '_>, local: &str) -> Vec<u8> {
        store
            .db
            .query_row(
                "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
                [local],
                |r| r.get(0),
            )
            .unwrap()
    }
    /// Local name and visibility of the Space with this global identity.
    pub(super) fn space_state(store: &Store<'_, '_>, identity: &[u8]) -> Option<(String, i64)> {
        store
            .db
            .query_row(
                "SELECT s.name,s.visibility FROM spaces s WHERE s.local_id IN(SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=?1 UNION SELECT local_ref_id FROM space_mappings WHERE global_uuid=?1)",
                [identity],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap()
    }
    /// Local deletion of a mapped user Space: review with the window
    /// observation, dispatch, exact `Hidden` receipt (the host's Store calls).
    pub(super) fn delete_space(store: &mut Store<'_, '_>, ops: &mut Operations, identity: &[u8]) {
        use crate::data::space_deletion::{
            Observation, Outcome as Hide,
            local::{Decision, Start},
        };
        let local: String = store
            .db
            .query_row(
                "SELECT local_ref_id FROM space_mappings WHERE local_ref_kind=1 AND global_uuid=?",
                [identity],
                |r| r.get(0),
            )
            .unwrap();
        let local = LocalSpaceId::new(local).unwrap();
        let Start::Review(review) = store
            .request_local_space_deletion(store.token(), ops.next(), local.clone(), 0)
            .unwrap()
        else {
            panic!("space delete review")
        };
        let decision = store
            .finish_local_space_deletion_review(
                review,
                Observation::Present {
                    local,
                    importing: false,
                },
                0,
            )
            .unwrap();
        let Decision::Dispatch(a) = decision else {
            panic!("space delete {decision:?}")
        };
        store
            .finish_local_space_deletion(a, Hide::Hidden, 0, date())
            .unwrap();
    }
    fn native_profiles(store: &Store<'_, '_>) -> Vec<pairing_review::NativeProfile> {
        store
            .db
            .prepare("SELECT local_id,coalesce(display_name,'Local') FROM profiles WHERE availability=0 ORDER BY local_id")
            .unwrap()
            .query_map([], |r| {
                Ok(pairing_review::NativeProfile {
                    id: LocalProfileId::new(r.get(0)?).unwrap(),
                    name: r.get(1)?, device_only: false
                })
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
    /// Local native rename of the seeded Profile: check with a fresh native
    /// observation, issue, `Applied` native receipt.
    pub(super) fn rename_profile(store: &mut Store<'_, '_>, ops: &mut Operations, name: &str) {
        use crate::data::profile_rename::{Observation, Outcome as Renamed, Start};
        let operation = ops.next();
        let local = LocalProfileId::new(ORDINARY.into()).unwrap();
        let Start::Check(check) = store
            .begin_profile_rename(store.token(), operation, local.clone(), name.into())
            .unwrap()
        else {
            panic!("rename check")
        };
        let observed = Observation {
            local: local.clone(),
            guid: check.guid().into(),
            incarnation: replica::NATIVE_INCARNATION,
            native: native_profiles(store),
            unavailable: false,
        };
        store
            .finish_profile_rename_check_at(check, Some(observed), 2_000_030)
            .unwrap()
            .unwrap();
        let a = store
            .issue_profile_rename(store.token(), operation)
            .unwrap();
        let r = a.request().clone();
        store
            .finish_profile_rename(
                a,
                Renamed::Applied {
                    local: r.local,
                    guid: r.guid,
                    incarnation: r.incarnation,
                    name: name.into(),
                },
            )
            .unwrap();
    }
    /// Local deletion of the seeded Profile: review, native check, dispatch,
    /// `Deleted` native receipt.
    pub(super) fn delete_profile(store: &mut Store<'_, '_>, ops: &mut Operations) {
        use crate::data::profile_deletion::{NativeBlockers, Observation, Start, Work};
        let operation = ops.next();
        let local = LocalProfileId::new(ORDINARY.into()).unwrap();
        let observed = || Observation::Present {
            local: LocalProfileId::new(ORDINARY.into()).unwrap(),
            incarnation: replica::NATIVE_INCARNATION,
            blockers: NativeBlockers::default(),
        };
        let Start::Review(review) = store
            .request_local_profile_deletion(store.token(), operation, &local, 0)
            .unwrap()
        else {
            panic!("profile delete review")
        };
        store
            .finish_profile_deletion_review(review, observed(), 0)
            .unwrap();
        let Work::Observe(check) = store
            .issue_profile_deletion(store.token(), operation, 0)
            .unwrap()
        else {
            panic!("profile delete check")
        };
        let a = store
            .finish_profile_deletion_check(check, observed(), 0)
            .unwrap();
        store
            .finish_profile_deletion_at(
                a,
                phi_core::sync::profile_deletion::NativeResult::Deleted,
                0,
                3_000_100,
            )
            .unwrap();
    }
    /// Display name and availability of the seeded Profile, if its row exists.
    pub(super) fn profile_state(store: &Store<'_, '_>) -> Option<(Option<String>, i64)> {
        store
            .db
            .query_row(
                "SELECT display_name,availability FROM profiles WHERE local_id=?",
                [ORDINARY],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap()
    }
    /// Current SelectionTint value.
    pub(super) fn tint(store: &Store<'_, '_>) -> i64 {
        store
            .db
            .query_row(
                "SELECT bool_value FROM setting_values WHERE key='PhiSelectionTintEnabled'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
    /// Edits entity `n` of every removable kind with `tag` as its new text.
    pub(super) fn edit(
        store: &mut Store<'_, '_>,
        ops: &mut Operations,
        ids: &Ids,
        n: usize,
        tag: &str,
        wall: i64,
    ) {
        let id = claim(store, 3, &ids.bookmarks[n]);
        let outcome = command(
            store,
            ops,
            Command::RenameBookmark(RenameBookmark {
                id: LocalTabId::new(id).unwrap(),
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
                title: format!("bookmark {tag}"),
                empty_title: EmptyTitle::UseUrl,
            }),
            wall,
        );
        changed(outcome, "bookmark rename");
        let id = claim(store, 4, &ids.pins[n]);
        let outcome = command(
            store,
            ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(id).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
                title: Some(format!("pin {tag}")),
                url: None,
            }),
            wall + 1,
        );
        changed(outcome, "pin edit");
        let id = rule(store, &ids.rules[n]);
        let outcome = command(
            store,
            ops,
            Command::EditRules(rules::Request {
                edits: vec![rules::Edit {
                    id: LocalRuleId::new(id).unwrap(),
                    content: Some(rules::Content {
                        host: format!("{tag}.six.test"),
                        path: None,
                        ask: false,
                    }),
                    target: None,
                    index: None,
                }],
                ..Default::default()
            }),
            wall + 2,
        );
        changed(outcome, "rule edit");
    }
    /// Deletes entity `n` of every removable kind.
    pub(super) fn delete(
        store: &mut Store<'_, '_>,
        ops: &mut Operations,
        ids: &Ids,
        n: usize,
        wall: i64,
    ) {
        let id = claim(store, 3, &ids.bookmarks[n]);
        let outcome = command(
            store,
            ops,
            Command::DeleteBookmarks(DeleteRequest {
                selection: Selection::new(vec![LocalTabId::new(id).unwrap()]).unwrap(),
                owner: owner(),
            }),
            wall,
        );
        changed(outcome, "bookmark delete");
        let id = claim(store, 4, &ids.pins[n]);
        let outcome = command(
            store,
            ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: LocalTabId::new(id).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
            }),
            wall + 1,
        );
        changed(outcome, "pin delete");
        let id = rule(store, &ids.rules[n]);
        let outcome = command(
            store,
            ops,
            Command::EditRules(rules::Request {
                deletes: vec![LocalRuleId::new(id).unwrap()],
                ..Default::default()
            }),
            wall + 2,
        );
        changed(outcome, "rule delete");
    }
    /// Local and service state of entity `n` of every removable kind on one
    /// replica: `Some(text)` when live (the edited text), `None` when deleted.
    pub(super) fn local(store: &Store<'_, '_>, ids: &Ids, n: usize) -> [Option<String>; 3] {
        let tab = |kind: i64, identity: &[u8]| -> Option<String> {
            store
                .db
                .query_row(
                    "SELECT t.title FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE c.kind=? AND c.identity=?",
                    rusqlite::params![kind, identity],
                    |r| r.get(0),
                )
                .optional()
                .unwrap()
        };
        let rule = store
            .db
            .query_row(
                "SELECT host FROM url_rules WHERE sync_uuid=? AND deleted_at IS NULL",
                [&ids.rules[n]],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        [tab(3, &ids.bookmarks[n]), tab(4, &ids.pins[n]), rule]
    }
    /// Server ID, version, local claim and server payload of one cursor.
    type DeadCursor = (Option<String>, i64, Option<String>, Option<Vec<u8>>);
    /// Deletion semantics of a dead entity on one replica, per kind: the
    /// retained cursor keeps the tombstone's server association and version
    /// with no local claim and no payload; the local row is gone (Bookmark,
    /// Pin) or soft-deleted (Rule).
    pub(super) fn assert_dead(
        store: &Store<'_, '_>,
        server: &Service,
        ids: &Ids,
        n: usize,
        ctx: &str,
    ) {
        for (kind, identity) in [
            (3, &ids.bookmarks[n]),
            (4, &ids.pins[n]),
            (5, &ids.rules[n]),
        ] {
            let cursor: Option<DeadCursor> = store
                .db
                .query_row(
                    "SELECT server_id,server_version,local_claim,server_payload FROM entity_cursors WHERE kind=? AND identity=?",
                    rusqlite::params![kind, identity],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .unwrap();
            let row = server
                .rows
                .values()
                .find(|r| cursor.as_ref().and_then(|c| c.0.as_ref()) == Some(&r.id));
            let (server_id, version, claim, payload) =
                cursor.unwrap_or_else(|| panic!("{ctx}: kind {kind} cursor retained"));
            let row = row.unwrap_or_else(|| panic!("{ctx}: kind {kind} service row {server_id:?}"));
            assert!(row.deleted, "{ctx}: kind {kind} service tombstone");
            assert_eq!(
                version, row.version as i64,
                "{ctx}: kind {kind} tombstone version"
            );
            assert_eq!(claim, None, "{ctx}: kind {kind} no local claim");
            assert!(
                payload.is_none_or(|p| p.is_empty()),
                "{ctx}: kind {kind} no live payload"
            );
        }
        let rule_rows: (i64, i64) = store
            .db
            .query_row(
                "SELECT count(*),count(deleted_at) FROM url_rules WHERE sync_uuid=?",
                [&ids.rules[n]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(rule_rows.0, rule_rows.1, "{ctx}: no live Rule row");
        assert_eq!(
            local(store, ids, n),
            [None, None, None],
            "{ctx}: no live local row"
        );
    }
}

/// G3-F4: three replicas create, edit and delete every synced kind. Bookmarks,
/// Pins and Rules are created by command; a user Space is created by command;
/// the second Profile is seeded mapped at rest (Profile creation and remote
/// Profile discovery are not driven). The Setting and the seeded Space are
/// edited; the Settings entity has no delete. Three role assignments (create,
/// edit and delete on different replicas) and three round orders each run at
/// least once, at page limits 1 and 25, followed by a concurrent
/// edit-vs-delete in both stamp orders. Every settle is the strict shared fixed
/// point, the harness drives the host's Store calls for Space materialization,
/// remote Space hide and remote Profile name/deletion effects, and Pin scope
/// stays stable throughout.
#[test]
fn m4_three_replicas_edit_and_delete_every_synced_kind() {
    use every_kind::*;
    // (limit, rotation, round order): rotations 0, 1, 2 and orders [0,1,2],
    // [2,1,0], [1,2,0] each appear; the last case publishes the deleter
    // before the editor.
    for (limit, rotation, order) in [
        (25, 0usize, [0usize, 1, 2]),
        (25, 1, [2, 1, 0]),
        (1, 2, [1, 2, 0]),
    ] {
        let (creator, editor, deleter) = (rotation, (rotation + 1) % 3, (rotation + 2) % 3);
        let ctx = format!(
            "limit={limit} create={creator} edit={editor} delete={deleter} order={order:?}"
        );
        let fs: Vec<_> = (0..3u8)
            .map(|i| Fixture::new_replica("account", [181 + i; 16]))
            .collect();
        for f in &fs {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            // The SelectionTint key exists at rest before EditSetting, as
            // in data_sync_publish_tests::seed.
            let v = phi_core::wire::SettingValue {
                value: Some(phi_core::wire::Scalar::Bool(false)),
                ..Default::default()
            };
            db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fs[0].dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fs[1].dir).unwrap();
        let mut lc = locking::AccountLock::acquire(&fs[2].dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fs[0].identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fs[1].identity).unwrap();
        let mut cc = ControlStore::open(&mut lc, &fs[2].identity).unwrap();
        let mut a = Store::open(&mut ca, &fs[0].path).unwrap();
        let mut b = Store::open(&mut cb, &fs[1].path).unwrap();
        let mut c = Store::open(&mut cc, &fs[2].path).unwrap();
        let ka = replica::initialize(&mut a, 191);
        let kb = replica::initialize(&mut b, 192);
        let kc = replica::initialize(&mut c, 193);
        // After pairing, which inventories the native Profiles.
        for st in [&mut a, &mut b, &mut c] {
            seed_ordinary(st);
        }
        let keys = [&ka, &kb, &kc];
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(
            commits::Kind::Profile,
            &metadata_tests::profile(ORDINARY_UUID, "Work", 100),
        );
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let mut s = [&mut a, &mut b, &mut c];
        let settle =
            |s: &mut [&mut Store<'_, '_>; 3], server: &mut Service, ops: &mut Operations| {
                let [a, b, c] = s;
                replica::settle_all(
                    &mut [&mut **a, &mut **b, &mut **c],
                    &keys,
                    &order,
                    server,
                    ops,
                    limit,
                );
            };
        // The seeded Space and Profiles reach every replica first.
        settle(&mut s, &mut server, &mut ops);
        let seeded: Vec<u8> = s[0]
            .db
            .query_row(
                "SELECT identity FROM entity_cursors WHERE kind=2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for st in s.iter() {
            assert_eq!(profile_state(st), Some((Some("Work".into()), 0)), "{ctx}");
        }

        // 1. Create on the creator, including a user Space.
        let locals = create(s[creator], &mut ops, &seeded);
        let created_space = create_space(s[creator], &mut ops);
        settle(&mut s, &mut server, &mut ops);
        let ids = resolve(s[creator], &locals);
        let space_id = space_identity(s[creator], &created_space);
        let kinds: std::collections::BTreeSet<_> =
            server.rows.values().map(|r| r.kind as u8).collect();
        assert_eq!(kinds.len(), 6, "{ctx}: all six kinds cross the service");
        for st in s.iter() {
            for (n, name) in NAMES.iter().enumerate() {
                assert_eq!(
                    local(st, &ids, n),
                    [
                        Some(format!("bookmark {name}")),
                        Some(format!("pin {name}")),
                        Some(format!("{name}.six.test"))
                    ],
                    "{ctx}: created"
                );
                // The accepted target Space owns every Rule cursor, on the
                // originator as on its peers.
                let owner: Option<Vec<u8>> = st
                    .db
                    .query_row(
                        "SELECT owner_uuid FROM entity_cursors WHERE kind=5 AND identity=?",
                        [&ids.rules[n]],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    owner.as_deref(),
                    Some(&b"incognito-space"[..]),
                    "{ctx}: Rule owner"
                );
            }
            assert_eq!(
                space_state(st, &space_id),
                Some(("six-kind space".into(), 0)),
                "{ctx}: created Space"
            );
        }

        // 2. Edit X, the Setting, both Spaces and the Profile on the editor.
        edit(s[editor], &mut ops, &ids, 0, "edited", 2_000_000);
        setting(s[editor], &mut ops, false, 2_000_010);
        space(s[editor], &mut ops, &seeded, "space by editor", 2_000_020);
        space(
            s[editor],
            &mut ops,
            &space_id,
            "created space by editor",
            2_000_025,
        );
        rename_profile(s[editor], &mut ops, "Renamed by editor");
        settle(&mut s, &mut server, &mut ops);
        for st in s.iter() {
            assert_eq!(
                local(st, &ids, 0),
                [
                    Some("bookmark edited".into()),
                    Some("pin edited".into()),
                    Some("edited.six.test".into())
                ],
                "{ctx}: edited"
            );
            assert_eq!(tint(st), 0, "{ctx}: editor's Setting");
            assert_eq!(
                space_state(st, &seeded).unwrap().0,
                "space by editor",
                "{ctx}: editor's Space"
            );
            assert_eq!(
                space_state(st, &space_id),
                Some(("created space by editor".into(), 0)),
                "{ctx}: editor's created Space"
            );
            assert_eq!(
                profile_state(st),
                Some((Some("Renamed by editor".into()), 0)),
                "{ctx}: editor's Profile name"
            );
        }

        // 3. Delete X, the created Space and the Profile on the deleter.
        delete(s[deleter], &mut ops, &ids, 0, 3_000_000);
        delete_space(s[deleter], &mut ops, &space_id);
        delete_profile(s[deleter], &mut ops);
        settle(&mut s, &mut server, &mut ops);
        let dead = |st: &Store<'_, '_>, kind: i64, identity: &[u8]| -> bool {
            let id: Option<String> = st
                .db
                .query_row(
                    "SELECT server_id FROM entity_cursors WHERE kind=? AND identity=?",
                    rusqlite::params![kind, identity],
                    |r| r.get(0),
                )
                .unwrap();
            server
                .rows
                .values()
                .any(|r| Some(&r.id) == id.as_ref() && r.deleted)
        };
        for (i, st) in s.iter().enumerate() {
            assert!(dead(st, 2, &space_id), "{ctx} replica {i}: Space tombstone");
            assert!(
                dead(st, 6, ORDINARY_UUID.as_bytes()),
                "{ctx} replica {i}: Profile tombstone"
            );
        }
        for (i, st) in s.iter().enumerate() {
            assert_dead(st, &server, &ids, 0, &format!("{ctx} replica {i}: X"));
            let (claim, version): (Option<String>, i64) = st
                .db
                .query_row(
                    "SELECT local_claim,server_version FROM entity_cursors WHERE kind=2 AND identity=?",
                    [&space_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert!(version > 0, "{ctx} replica {i}: Space tombstone version");
            assert!(
                space_state(st, &space_id).is_none_or(|(_, visibility)| visibility != 0),
                "{ctx} replica {i}: Space hidden or gone (claim {claim:?})"
            );
            assert!(
                profile_state(st).is_none_or(|(_, availability)| availability != 0),
                "{ctx} replica {i}: Profile deleted locally"
            );
        }

        // 4. Concurrent, offline: the editor edits Y after the deleter
        // deletes it, and Z before the deleter deletes it; both also edit
        // the Setting and the Space. Per-kind policy (sync-design.md
        // "Per-kind deletion policy"): an incoming tombstone yields to an
        // unpublished content edit (edit-beats-delete), while a pending
        // local delete is cancelled only by a newer content stamp. So Y
        // (edit newer) survives in every order, and Z (delete newer) is
        // deleted when the editor publishes first but revived with the
        // edit when the deleter publishes first.
        let position = |r: usize| order.iter().position(|&i| i == r).unwrap();
        let deleter_first = position(deleter) < position(editor);
        delete(s[deleter], &mut ops, &ids, 1, 4_000_000);
        edit(s[editor], &mut ops, &ids, 1, "later edit", 4_000_100);
        edit(s[editor], &mut ops, &ids, 2, "earlier edit", 4_000_200);
        delete(s[deleter], &mut ops, &ids, 2, 4_000_300);
        setting(s[deleter], &mut ops, true, 4_000_400);
        // The editor already holds `false`: toggle so its latest stamp is
        // an actual edit back to `false`.
        setting(s[editor], &mut ops, true, 4_000_450);
        setting(s[editor], &mut ops, false, 4_000_500);
        space(
            s[editor],
            &mut ops,
            &seeded,
            "space by editor again",
            4_000_600,
        );
        space(s[deleter], &mut ops, &seeded, "space by deleter", 4_000_700);
        settle(&mut s, &mut server, &mut ops);
        for (i, st) in s.iter().enumerate() {
            assert_eq!(
                local(st, &ids, 1),
                [
                    Some("bookmark later edit".into()),
                    Some("pin later edit".into()),
                    Some("later edit.six.test".into())
                ],
                "{ctx} replica {i}: Y edit newer than its delete survives"
            );
            if deleter_first {
                assert_eq!(
                    local(st, &ids, 2),
                    [
                        Some("bookmark earlier edit".into()),
                        Some("pin earlier edit".into()),
                        Some("earlier edit.six.test".into())
                    ],
                    "{ctx} replica {i}: Z unpublished edit beats the incoming tombstone"
                );
            } else {
                assert_dead(st, &server, &ids, 2, &format!("{ctx} replica {i}: Z"));
            }
            assert_dead(
                st,
                &server,
                &ids,
                0,
                &format!("{ctx} replica {i}: X stays dead"),
            );
            assert_eq!(tint(st), 0, "{ctx}: latest Setting edit wins");
            assert_eq!(
                space_state(st, &seeded).unwrap().0,
                "space by deleter",
                "{ctx}: latest Space edit wins"
            );
            let scope = st.inspect_pin_scope(st.token()).unwrap().unwrap();
            assert!(scope.pending.is_none(), "{ctx}: Pin scope stays stable");
            assert_eq!(scope.actual, scope.desired, "{ctx}: Pin scope stays stable");
        }
        drop(a);
        drop(b);
        drop(c);
        // Durable: the converged, quiescent state survives a reopen.
        let a = Store::open(&mut ca, &fs[0].path).unwrap();
        let b = Store::open(&mut cb, &fs[1].path).unwrap();
        let c = Store::open(&mut cc, &fs[2].path).unwrap();
        for st in [&a, &b, &c] {
            replica::assert_durably_quiescent(st, &format!("{ctx} reopened"), &[]);
        }
        replica::assert_converged(&[&a, &b, &c], &format!("{ctx} reopened"));
    }
}
