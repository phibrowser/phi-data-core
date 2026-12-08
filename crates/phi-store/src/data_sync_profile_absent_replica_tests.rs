//! Witnesses of slice K3 of open point 21 (2026-11-19) on two enrolled
//! replicas of one account: the rules of a Profile that is absent on one
//! device. An account tombstone of it completes the deletion there without a
//! host effect (the coordinator's decision Q5); its Pins publish nothing
//! until it returns, as its bookmarks and rules; and a Pin scope conversion
//! runs while it is absent. The harness of the parent module drives the
//! rounds.
use super::*;
use crate::data::profile_deletion::{NativeBlockers, Observation, remote};
use phi_core::{
    bookmarks::creation::UrlInput,
    ids::{Generation, ProfileUuid},
    pins::{self, Owner},
};

fn ordinary_uuid() -> ProfileUuid {
    ProfileUuid::new(ORDINARY_UUID.into()).unwrap()
}
fn ordinary() -> LocalProfileId {
    LocalProfileId::new(ORDINARY.into()).unwrap()
}
fn run(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    store
        .execute_at(
            store.token(),
            &Request {
                store: store.token.store,
                operation: ops.next(),
                expected_revision: None,
                command,
            },
            date(),
        )
        .unwrap()
}
fn generation(store: &Store<'_, '_>) -> Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
/// Creates one Pin of `owner` titled `title`; answers its ID.
fn pin(store: &mut Store<'_, '_>, ops: &mut Operations, owner: Owner, title: &str) -> LocalTabId {
    let generation = generation(store);
    let Outcome::Created { ids, .. } = run(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: generation,
            entries: vec![pins::NewPin {
                title: title.into(),
                url: UrlInput::Serialized(format!("https://{title}.test/")),
                partner: None,
                layout: None,
                panes: Vec::new(),
            }],
            index: None,
        }),
    ) else {
        panic!("the Pin {title} was not created")
    };
    ids[0].clone()
}
/// The titles of the live Pins of the actual scope that `owner_kind` names
/// (0 App, 1 Profile, 2 Space), with their owner, sorted.
fn titles(store: &Store<'_, '_>, owner_kind: i64) -> Vec<(String, String)> {
    store
        .db
        .prepare("SELECT title,pin_owner_id FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=? ORDER BY title,pin_owner_id")
        .unwrap()
        .query_map([owner_kind], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn ordinary_pin_titles(store: &Store<'_, '_>) -> Vec<String> {
    titles(store, 1)
        .into_iter()
        .filter(|(_, owner)| owner == ORDINARY)
        .map(|(title, _)| title)
        .collect()
}
/// The service's Pin rows: (deleted, specifics), for an exact comparison.
fn served_pins(server: &Service) -> Vec<(bool, Vec<u8>)> {
    let mut rows: Vec<_> = server
        .rows
        .values()
        .filter(|r| format!("{:?}", r.kind) == "Pin")
        .map(|r| (r.deleted, r.specifics.clone()))
        .collect();
    rows.sort();
    rows
}

const SPARE: &str = "Spare";
const SPARE_UUID: &str = "spare";
fn spare_uuid() -> ProfileUuid {
    ProfileUuid::new(SPARE_UUID.into()).unwrap()
}
/// A third mapped Profile, `Spare`, on both replicas, with no Space.
fn seed_spare(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
) {
    fn row(store: &mut Store<'_, '_>) {
        store
            .commit_lifecycle(|db| {
                let rev = header(db)?.0 + 1;
                db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES(?1,'spare-guid','Spare',0,?2,0)", rusqlite::params![SPARE, rev])?;
                db.execute(
                    "INSERT INTO profile_mappings VALUES(?1,CAST(?2 AS BLOB),?3,0)",
                    rusqlite::params![SPARE, SPARE_UUID, rev],
                )?;
                Ok(())
            })
            .unwrap();
    }
    row(a);
    row(b);
    server.seed(
        phi_core::wire::commits::Kind::Profile,
        &metadata_tests::profile(SPARE_UUID, "Spare", 100),
    );
    replica::settle(a, ka, b, kb, server, ops, 25);
}

/// Q5 (coordinator's decision, 2026-11-19), slice K3, D(3). Old rule: the
/// review of an account tombstone needed the Profile available
/// (`begin_sync_profile_deletion` answered `RecoveryRequired` otherwise), so
/// the tombstone of a Profile that is absent on this device waited for good.
/// New rule: the review admits an absent Profile and
/// `finish_sync_profile_deletion_followed` completes the deletion at once,
/// without a host effect: the Profile row and its mapping go, the tombstone
/// is settled, the record (absence origin `Followed`, no incarnation)
/// validates, and nothing is published. A host's observation is refused for
/// it. A native Profile of the same basename that appears later is taken in
/// as a new Profile.
#[test]
fn an_account_tombstone_of_an_absent_profile_completes_here_without_a_host_effect() {
    with_pair(|a, ka, b, kb, server, ops| {
        seed_spare(a, ka, b, kb, server, ops);
        let without = [("Default", "Local"), (ORDINARY, "Work")];
        first_admission(a, ka, &without);
        assert_eq!(availability(a, SPARE), Some(2));
        // A peer deletes the Spare Profile on the account.
        server.tombstone(&replica::tag_of(6, SPARE_UUID.as_bytes()));
        let h = admit(a, ka, &without).expect("the round is admitted");
        replica::pull_remaining(a, &h, ka, server, 25);
        let pending = a.pending_sync_profile_deletions(a.token()).unwrap();
        assert_eq!(pending.profiles, [spare_uuid()]);
        assert!(pending.unanswered.is_empty());

        let review = a
            .begin_sync_profile_deletion(a.token(), &h, ops.next(), spare_uuid(), 0)
            .expect("an absent Profile is reviewed");
        assert!(review.absent());
        // An observation proves nothing of a Profile that is not here.
        assert_eq!(
            a.finish_sync_profile_deletion_review(
                review,
                Observation::Present {
                    local: LocalProfileId::new(SPARE.into()).unwrap(),
                    incarnation: [7; 32],
                    blockers: NativeBlockers::default(),
                },
                0,
                1000,
            )
            .err(),
            Some(Error::RecoveryRequired)
        );
        assert_eq!(availability(a, SPARE), Some(2));
        let on_server = served(server);
        let review = a
            .begin_sync_profile_deletion(a.token(), &h, ops.next(), spare_uuid(), 0)
            .unwrap();
        let done = a
            .finish_sync_profile_deletion_followed(review, 0, 1000)
            .unwrap();
        assert!(matches!(done, remote::Work::Completed(_)), "{done:?}");
        assert_eq!(availability(a, SPARE), None);
        let mapped: bool =
            a.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id=?)",
                [SPARE],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!mapped);
        assert_eq!(
            a.pending_sync_profile_deletions(a.token()).unwrap(),
            Default::default()
        );
        assert_eq!(pending_deaths(a), 0);
        validate_local_subset(&a.db).unwrap();
        validate_lifecycle(&a.db, a.token.security).unwrap();

        // The next round is admitted and publishes nothing.
        let h = admit(a, ka, &without).expect("the next round is admitted");
        pull_and_publish(a, &h, ka, server, ops);
        assert_eq!(served(server), on_server, "A published nothing");

        // The native Profile of that basename appears again: a new Profile.
        let back = [("Default", "Local"), (ORDINARY, "Work"), (SPARE, "Spare")];
        assert_eq!(
            admit(a, ka, &back).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        assert_eq!(availability(a, SPARE), Some(0));
        let guid: String =
            a.db.query_row("SELECT guid FROM profiles WHERE local_id=?", [SPARE], |r| {
                r.get(0)
            })
            .unwrap();
        assert_ne!(guid, "spare-guid");
    })
}

/// Slice K3, D(3), the limit. A Profile's deletion needs each of its Spaces
/// deleted with a receipt first (M4, `data_profile_space_cascade.rs`), and
/// the remote hide of a Space of a Profile that is not available is refused
/// (`dispatchable`, `data_space_deletion.rs`). So the account tombstone of
/// an absent Profile that still owns a Space here is not completed: the
/// review is refused, nothing is written, and the tombstone waits for the
/// Profile to return (then the ordinary review runs). Unchanged by K3.
#[test]
fn an_account_tombstone_of_an_absent_profile_with_a_space_waits() {
    with_pair(|a, ka, _b, _kb, server, ops| {
        let without = [("Default", "Local")];
        first_admission(a, ka, &without);
        server.tombstone(&replica::tag_of(6, ORDINARY_UUID.as_bytes()));
        let h = admit(a, ka, &without).expect("the round is admitted");
        replica::pull_remaining(a, &h, ka, server, 25);
        let rows = ordinary_rows(a);
        let review = a
            .begin_sync_profile_deletion(a.token(), &h, ops.next(), ordinary_uuid(), 0)
            .unwrap();
        assert!(review.absent());
        assert_eq!(
            a.finish_sync_profile_deletion_followed(review, 0, 1000)
                .err(),
            Some(Error::RecoveryRequired)
        );
        assert_eq!(availability(a, ORDINARY), Some(2));
        assert_eq!(ordinary_rows(a), rows);
        assert_eq!(
            a.pending_sync_profile_deletions(a.token())
                .unwrap()
                .profiles,
            [ordinary_uuid()]
        );
    })
}

/// Slice K3, D(4). The rule that the brief asked to make consistent was
/// found in place: Pin publication reads the owner's availability
/// (`owner_available` in `data_pins.rs`, used by the live and the initial
/// Pin publication), so an edit and a creation made before the Profile left
/// publish nothing while it is absent and are published when it returns, as
/// bookmarks (`row_snapshot`) and Spaces (metadata `snapshot`) do. A
/// deletion made before it left is published while it is absent, as a
/// bookmark's and a rule's deletion are (deletions carry no owner gate).
#[test]
fn an_absent_profiles_pins_publish_nothing_until_it_returns() {
    with_pair_in(1, |a, ka, b, kb, server, ops| {
        let owner = Owner::Profile(ordinary());
        let kept = pin(a, ops, owner.clone(), "kept");
        let gone = pin(a, ops, owner.clone(), "gone");
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(ordinary_pin_titles(b), ["gone", "kept"]);

        // Before the Profile leaves A: an edit, a creation and a deletion.
        let generation = generation(a);
        assert!(matches!(
            run(
                a,
                ops,
                Command::EditPin(pins::Edit {
                    id: kept,
                    owner: owner.clone(),
                    scope_generation: generation,
                    title: Some("edited".into()),
                    url: None,
                }),
            ),
            Outcome::Changed(_)
        ));
        pin(a, ops, owner.clone(), "added");
        assert!(matches!(
            run(
                a,
                ops,
                Command::DeletePin(pins::Delete {
                    only_this_pane: false,
                    id: gone,
                    owner: owner.clone(),
                    scope_generation: generation,
                }),
            ),
            Outcome::Changed(_)
        ));
        let pins_before = served_pins(server);

        let without = [("Default", "Local")];
        first_admission(a, ka, &without);
        let h = admit(a, ka, &without).expect("admitted");
        pull_and_publish(a, &h, ka, server, ops);
        // Only the deletion went out: one Pin row is a tombstone now, and no
        // row has new content.
        let pins_absent = served_pins(server);
        assert_eq!(pins_absent.len(), pins_before.len());
        assert_eq!(
            pins_absent.iter().filter(|(deleted, _)| *deleted).count(),
            1
        );
        replica::round(b, kb, server, ops, 25);
        assert_eq!(ordinary_pin_titles(b), ["kept"]);

        // Listed again: the edit and the creation are published.
        let back = [("Default", "Local"), (ORDINARY, "Work")];
        assert_eq!(
            admit(a, ka, &back).err(),
            Some(Error::SyncGate(round::Gate::MappingPaused))
        );
        let h = admit(a, ka, &back).expect("admitted after the return");
        pull_and_publish(a, &h, ka, server, ops);
        assert_ne!(served_pins(server), pins_absent);
        replica::round(b, kb, server, ops, 25);
        assert_eq!(ordinary_pin_titles(b), ["added", "edited"]);
        assert_eq!(ordinary_pin_titles(a), ["added", "edited"]);
    })
}

/// Slice K3, D(1), across a round. Old rule: a device on which a Profile is
/// absent never applied a Pin scope change (`ProfileAvailability`) until the
/// Profile returned. New rule: it applies it; the absent Profile's Pins are
/// converted with the others, so both devices end with the same App Pins.
#[test]
fn a_scope_change_is_applied_on_a_device_where_a_profile_is_absent() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    with_pair_in(1, |a, ka, b, kb, server, ops| {
        pin(a, ops, Owner::Profile(ordinary()), "ordinarypin");
        pin(
            a,
            ops,
            Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            "defaultpin",
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let without = [("Default", "Local")];
        first_admission(a, ka, &without);

        // B widens the scope to App and publishes the choice and its Pins.
        let state = b.inspect_pin_scope(b.token()).unwrap().unwrap();
        run(
            b,
            ops,
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: state.actual,
                target: pins::Scope::App,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        );
        let applied = b
            .follow_pin_scope_at(b.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(matches!(applied, Progress::Applied { .. }), "{applied:?}");
        for _ in 0..3 {
            replica::round(b, kb, server, ops, 25);
        }

        // A pulls the choice; its follower applies it although Ordinary is
        // absent there.
        let h = admit(a, ka, &without).expect("admitted");
        replica::pull_remaining(a, &h, ka, server, 25);
        let applied = a
            .follow_pin_scope_at(a.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(applied, Progress::Applied { .. }),
            "an absent Profile must not hold the conversion: {applied:?}"
        );
        let app = |store: &Store<'_, '_>| -> Vec<String> {
            titles(store, 0)
                .into_iter()
                .map(|(title, _)| title)
                .collect()
        };
        assert_eq!(app(a), ["defaultpin", "ordinarypin"]);
        assert_eq!(app(a), app(b));
        assert_eq!(availability(a, ORDINARY), Some(2));
    })
}
