//! The user's deletion of a Profile in the Store (M5 slice K4): the typed
//! refusals, each with nothing changed; the preflight against what the
//! accepted flows then remove; the derived operations of the Space phase;
//! and the listing of open deletions at each durable step.
use super::*;
use crate::data::profile_deletion::user::{OpenStage, Refusal, Start as UserStart, Step};
use crate::data::space_deletion::{
    Observation as SpaceObservation, Outcome as SpaceOutcome, Stage as SpaceStage,
    local::{Decision as LocalDecision, Start as LocalStart},
};
use phi_core::{
    bookmarks::creation::{CreateBookmark, UrlInput},
    bookmarks::movement::{Destination, Owner as TreeOwner, Parent},
    commands::{CreateSpace, EmptyTitle},
    ids::Generation,
    pins,
};

fn command(store: &mut Store<'_, '_>, byte: u8, command: Command) -> Outcome {
    let mut request = request(byte, "unused");
    request.expected_revision = None;
    request.command = command;
    store.execute_at(store.token(), &request, date()).unwrap()
}

fn space(store: &mut Store<'_, '_>, byte: u8, profile: &str, name: &str) -> LocalSpaceId {
    match command(
        store,
        byte,
        Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new(profile.into()).unwrap(),
            name: name.into(),
            color_hex: "#3A6FF8".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) {
        Outcome::SpaceCreated { id, .. } => id,
        other => panic!("{other:?}"),
    }
}

/// A bookmark, a Pin and a rule in the Space `id` of `Ordinary`.
fn fill(store: &mut Store<'_, '_>, byte: u8, id: &LocalSpaceId) {
    let owner = TreeOwner {
        profile: local(),
        space: SpaceRef::Space(id.clone()),
    };
    command(
        store,
        byte,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://kept.test/".into()),
            title: Some("Kept".into()),
            empty_title: EmptyTitle::Preserve,
            secondary: None,
            assets: [None, None],
            destination: Destination {
                owner,
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    let (scope, generation): (i64, i64) = store
        .db
        .query_row(
            "SELECT actual_pin_scope,scope_generation FROM data_settings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let owner = match scope {
        0 => pins::Owner::App,
        1 => pins::Owner::Profile(local()),
        _ => pins::Owner::Space {
            profile: local(),
            space: SpaceRef::Space(id.clone()),
        },
    };
    command(
        store,
        byte + 1,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: Generation::new(generation).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "Pinned".into(),
                url: UrlInput::UserText("pinned.test".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    );
    command(
        store,
        byte + 2,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: phi_core::rules::Content {
                    host: format!("{}.test", id.as_str()),
                    path: Some("/".into()),
                    ask: true,
                },
                target: phi_core::rules::Target::Space(id.clone()),
                index: None,
            }],
            ..Default::default()
        }),
    );
}

/// The Pin scope of Spaces, so that each Space holds its Pins.
fn space_scope(store: &mut Store<'_, '_>) {
    store
        .commit_lifecycle(|db| {
            db.execute("INSERT INTO data_settings VALUES(1,2,2,1,0,NULL,NULL)", [])?;
            Ok(())
        })
        .unwrap();
}

/// Every table's rows, for "nothing changed".
fn dump(db: &Connection) -> Vec<String> {
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let mut q = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = q.column_count();
        let mut rows = q.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let mut line = table.clone();
            for c in 0..columns {
                line.push_str(&format!("|{:?}", row.get_ref(c).unwrap()));
            }
            out.push(line);
        }
    }
    out
}

fn refusal(store: &Store<'_, '_>, profile: &str, confirmed: &[LocalSpaceId]) -> Option<Refusal> {
    let profile = LocalProfileId::new(profile.into()).unwrap();
    let before = dump(&store.db);
    let preflight = store
        .user_profile_deletion_preflight(store.token(), &profile)
        .unwrap();
    let started = store
        .user_profile_deletion_start(
            store.token(),
            OperationId::from_bytes([77; 16]),
            &profile,
            confirmed,
        )
        .unwrap();
    assert_eq!(
        dump(&store.db),
        before,
        "a preflight and a start write nothing"
    );
    match started {
        UserStart::Refused(refusal) => {
            if refusal != Refusal::SpacesChanged {
                assert_eq!(preflight.refusal.as_ref(), Some(&refusal));
            }
            Some(refusal)
        }
        UserStart::Begin => {
            assert_eq!(preflight.refusal, None);
            None
        }
        UserStart::Existing(known) => panic!("{known:?}"),
    }
}

/// Runs a synthetic statement, asks for the refusal, and undoes it.
fn with(store: &mut Store<'_, '_>, apply: &str, undo: &str) -> Option<Refusal> {
    store.db.execute_batch(apply).unwrap();
    let found = refusal(store, "Ordinary", &confirmed(store));
    store.db.execute_batch(undo).unwrap();
    found
}

fn confirmed(store: &Store<'_, '_>) -> Vec<LocalSpaceId> {
    store
        .user_profile_deletion_preflight(store.token(), &local())
        .unwrap()
        .spaces
        .into_iter()
        .map(|s| s.space)
        .collect()
}

#[test]
fn user_profile_deletion_names_each_refusal_of_the_accepted_checks_and_changes_nothing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    space_scope(&mut store);
    assert_eq!(refusal(&store, "Nobody", &[]), Some(Refusal::NotFound));
    assert_eq!(
        refusal(&store, "Default", &[]),
        Some(Refusal::DefaultProfile)
    );
    // Q9: no user Space of another available Profile.
    assert_eq!(
        refusal(&store, "Ordinary", &[]),
        Some(Refusal::NoOtherSpace)
    );
    let home = space(&mut store, 60, "Default", "Home");
    let desk = space(&mut store, 61, "Ordinary", "Desk");
    fill(&mut store, 62, &desk);
    // A Space that the user did not confirm.
    assert_eq!(
        refusal(&store, "Ordinary", &[]),
        Some(Refusal::SpacesChanged)
    );
    assert_eq!(
        refusal(&store, "Ordinary", std::slice::from_ref(&desk)),
        None
    );
    // The Space of another Profile is no confirmation.
    assert_eq!(
        refusal(&store, "Ordinary", std::slice::from_ref(&home)),
        Some(Refusal::SpacesChanged)
    );
    // The other user Space belongs to a Profile that is not available.
    assert_eq!(
        with(
            &mut store,
            "UPDATE profiles SET availability=2 WHERE local_id='Default'",
            "UPDATE profiles SET availability=0 WHERE local_id='Default'"
        ),
        Some(Refusal::LastProfile)
    );
    assert_eq!(
        with(
            &mut store,
            "INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Third','third-guid','Third',0,1,0)",
            "DELETE FROM profiles WHERE local_id='Third'"
        ),
        None
    );
    assert_eq!(
        with(
            &mut store,
            "UPDATE spaces SET profile_id='Ordinary' WHERE local_id='HOME'"
                .replace("HOME", home.as_str())
                .as_str(),
            "UPDATE spaces SET profile_id='Default' WHERE local_id='HOME'"
                .replace("HOME", home.as_str())
                .as_str(),
        ),
        Some(Refusal::NoOtherSpace)
    );
    assert_eq!(
        with(
            &mut store,
            "UPDATE profiles SET availability=2 WHERE local_id='Ordinary'",
            "UPDATE profiles SET availability=0 WHERE local_id='Ordinary'"
        ),
        Some(Refusal::Absent)
    );
    assert_eq!(
        with(
            &mut store,
            "UPDATE profiles SET availability=1 WHERE local_id='Ordinary'",
            "UPDATE profiles SET availability=0 WHERE local_id='Ordinary'"
        ),
        Some(Refusal::DeletionOpen)
    );
    // Synthetic rows that the accepted checks read: a pending cleanup, an
    // open pairing, a rename without an answer, a mapping without an
    // enrollment, a sync request without an answer, an incognito row.
    let journal = |kind: i64, stage: i64, outcome: &str| {
        format!(
            "INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(x'99999999999999999999999999999999',{kind},1,{stage},0,0,x'00',0,x'00',NULL,0,{outcome})"
        )
    };
    let undo_journal =
        "DELETE FROM lifecycle_journals WHERE operation_uuid=x'99999999999999999999999999999999'";
    assert_eq!(
        with(&mut store, &journal(10, 1, "NULL"), undo_journal),
        Some(Refusal::CleanupPending)
    );
    assert_eq!(
        with(&mut store, &journal(7, 1, "NULL"), undo_journal),
        Some(Refusal::SetupOpen)
    );
    assert_eq!(
        with(
            &mut store,
            "INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,reconciliation_policy,attempt_count) VALUES(x'98989898989898989898989898989898',x'98989898989898989898989898989898',7,1,CAST('Ordinary' AS BLOB),0,0,0,2,x'00',1,1)",
            "DELETE FROM host_effects WHERE effect_uuid=x'98989898989898989898989898989898'"
        ),
        Some(Refusal::RenameOpen)
    );
    assert_eq!(
        with(
            &mut store,
            "INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES('Ordinary',CAST('account-work' AS BLOB),1,0)",
            "DELETE FROM profile_mappings WHERE local_id='Ordinary'"
        ),
        Some(Refusal::NotEnrolled)
    );
    assert_eq!(
        with(
            &mut store,
            "INSERT INTO prepared_batches(batch_uuid,request_uuid,birthday,exact_request,request_digest,status,attempt_number,security_generation,enrollment_epoch) VALUES(x'97979797979797979797979797979797',x'96969696969696969696969696969696','b',x'00',zeroblob(32),1,1,0,0); INSERT INTO prepared_commits(batch_uuid,kind,identity,ordinal,comparison_fields,local_revision,base_server_version,is_deleted,intent_digest,status) VALUES(x'97979797979797979797979797979797',3,x'01',0,x'00',0,0,0,zeroblob(32),0)",
            "DELETE FROM prepared_commits WHERE batch_uuid=x'97979797979797979797979797979797'; DELETE FROM prepared_batches WHERE batch_uuid=x'97979797979797979797979797979797'"
        ),
        Some(Refusal::SyncPending)
    );
    store
        .db
        .execute(
            "INSERT INTO spaces VALUES('space.incognito.1','Ordinary','Private','#fff','x',0,0,?,?,0,1)",
            params![TimestampValue(super::date()), TimestampValue(super::date())],
        )
        .unwrap();
    assert_eq!(
        refusal(&store, "Ordinary", &confirmed(&store)),
        Some(Refusal::SpaceNotDeletable(
            LocalSpaceId::new("space.incognito.1".into()).unwrap()
        ))
    );
    store
        .db
        .execute("DELETE FROM spaces WHERE local_id='space.incognito.1'", [])
        .unwrap();
    assert_eq!(refusal(&store, "Ordinary", &[desk]), None);
    drop(store);
    // The store is as valid as before.
    Store::open(&mut control, &f.path).unwrap();
}

/// Deletes the Space of `step` through the accepted flow, as the runtime
/// does, with the host's `outcome`.
fn delete_space(store: &mut Store<'_, '_>, step: Step, outcome: SpaceOutcome) -> SpaceStage {
    let Step::Space {
        space,
        operation,
        open: false,
    } = step
    else {
        panic!("{step:?}")
    };
    let LocalStart::Review(review) = store
        .request_local_space_deletion(store.token(), operation, space.clone(), 0)
        .unwrap()
    else {
        panic!()
    };
    let LocalDecision::Dispatch(attempt) = store
        .finish_local_space_deletion_review(
            review,
            SpaceObservation::Present {
                local: space,
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(attempt, outcome, 0, date())
        .unwrap()
        .stage
}

fn removed_rows(db: &Connection) -> (i64, i64) {
    db.query_row(
        "SELECT (SELECT count(*) FROM tab_rows),(SELECT count(*) FROM url_rules WHERE deleted_at IS NULL)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

#[test]
fn user_profile_deletion_steps_are_derived_listed_and_remove_what_the_preflight_said() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    space_scope(&mut store);
    space(&mut store, 60, "Default", "Home");
    let desk = space(&mut store, 61, "Ordinary", "Desk");
    let attic = space(&mut store, 64, "Ordinary", "Attic");
    fill(&mut store, 65, &desk);
    fill(&mut store, 68, &attic);
    let preflight = store
        .user_profile_deletion_preflight(store.token(), &local())
        .unwrap();
    assert_eq!(preflight.refusal, None);
    assert_eq!(preflight.open, None);
    let mut ids: Vec<_> = vec![desk.clone(), attic.clone()];
    ids.sort();
    assert_eq!(
        preflight
            .spaces
            .iter()
            .map(|s| s.space.clone())
            .collect::<Vec<_>>(),
        ids
    );
    let rows: u32 = preflight
        .spaces
        .iter()
        .map(|s| s.bookmarks + s.folders + s.pins + s.other)
        .sum::<u32>()
        + preflight.profile_pins;
    let rules: u32 = preflight.spaces.iter().map(|s| s.rules).sum();
    assert!(
        preflight
            .spaces
            .iter()
            .all(|s| s.bookmarks == 1 && s.rules == 1)
    );
    let before = removed_rows(&store.db);
    assert!(
        store
            .pending_user_profile_deletions(store.token())
            .unwrap()
            .is_empty()
    );

    // The first Space, under its derived operation; the host declines once,
    // and the next step names another operation for the same Space.
    let first = store
        .user_profile_deletion_step(store.token(), &local())
        .unwrap();
    assert_eq!(
        first,
        store
            .user_profile_deletion_step(store.token(), &local())
            .unwrap(),
        "a step is a pure read"
    );
    assert_eq!(
        delete_space(&mut store, first.clone(), SpaceOutcome::NotHidden),
        SpaceStage::Refused
    );
    assert!(
        store
            .pending_user_profile_deletions(store.token())
            .unwrap()
            .is_empty()
    );
    let again = store
        .user_profile_deletion_step(store.token(), &local())
        .unwrap();
    match (&first, &again) {
        (
            Step::Space {
                space: a,
                operation: x,
                ..
            },
            Step::Space {
                space: b,
                operation: y,
                ..
            },
        ) => {
            assert_eq!(a, b);
            assert_ne!(x, y);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        delete_space(&mut store, again, SpaceOutcome::Hidden),
        SpaceStage::Applied
    );
    let open = store.pending_user_profile_deletions(store.token()).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].profile, local());
    assert_eq!(open[0].operation, None);
    assert_eq!(open[0].stage, OpenStage::Spaces);
    assert_eq!((open[0].spaces_left, open[0].spaces_deleted), (1, 1));
    // The listing survives a remount.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.pending_user_profile_deletions(store.token()).unwrap(),
        open
    );
    let second = store
        .user_profile_deletion_step(store.token(), &local())
        .unwrap();
    assert_eq!(
        delete_space(&mut store, second, SpaceOutcome::Hidden),
        SpaceStage::Applied
    );
    assert_eq!(
        store
            .user_profile_deletion_step(store.token(), &local())
            .unwrap(),
        Step::Profile
    );
    assert_eq!(
        store.pending_user_profile_deletions(store.token()).unwrap()[0].spaces_deleted,
        2
    );
    // The Profile's own deletion: prepared, then dispatched, then done.
    reserve(&mut store);
    let open = store.pending_user_profile_deletions(store.token()).unwrap();
    assert_eq!(open[0].stage, OpenStage::Prepared);
    assert_eq!(open[0].operation, Some(operation()));
    let Work::Observe(check) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    let attempt = store
        .finish_profile_deletion_check(check, observation(7), 0)
        .unwrap();
    assert_eq!(
        store.pending_user_profile_deletions(store.token()).unwrap()[0].stage,
        OpenStage::Dispatched
    );
    store
        .finish_profile_deletion(attempt, NativeResult::Deleted, 0)
        .unwrap();
    assert!(
        store
            .pending_user_profile_deletions(store.token())
            .unwrap()
            .is_empty()
    );
    let after = removed_rows(&store.db);
    assert_eq!(before.0 - after.0, i64::from(rows));
    assert_eq!(before.1 - after.1, i64::from(rules));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
