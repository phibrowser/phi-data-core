//! What the sync does with a store that holds the record of a guest's
//! transfer (`docs/guest-transfer.md`, sections 5 and 6): the first setup, a
//! join by merge, "use your account's data", and the publication of the rows.
use super::replica_harness as replica;
use super::*;
use crate::data::guest_transfer::{Fate, Finish, Kind, Outcome as Transferred};
use crate::data::local_replace::LocalReplace;
use crate::data::sync::capacity;
use crate::data::tests::guest_transfer::{
    history::{finish, id, plain_guest, status},
    measure, reference, request, *,
};
use phi_core::{pins::Scope, rules::Target};
use std::collections::BTreeSet;

/// Sets the sync up as a device that joins the account by a merge does. Every
/// Profile of the device is paired with one that the account has, and every
/// Space but the default one is added as a new one.
fn enroll(store: &mut Store<'_, '_>, key: u8) -> DevicePrivateKey {
    let mut choices = pairing_review::Choices::default();
    for space in strip(store) {
        if space.id != default_space() {
            choices.spaces.insert(
                SpaceRef::Space(space.id),
                phi_core::pairing::spaces::Assignment::AddAsNew,
            );
        }
    }
    let native: Vec<pairing_review::NativeProfile> = store
        .db
        .prepare("SELECT local_id,scope=1 FROM profiles WHERE availability=0 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| {
            let id: String = r.get(0)?;
            Ok(pairing_review::NativeProfile {
                name: if id == "Default" {
                    "Local".into()
                } else {
                    id.clone()
                },
                id: LocalProfileId::new(id).unwrap(),
                device_only: r.get(1)?,
            })
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let (private, _, proof, ark) = pairing_preview_tests::setup_with_key(
        store,
        DevicePrivateKey::from_bytes(&[key; 32]).unwrap(),
    );
    let mut rows = Vec::new();
    for native in native.iter().filter(|native| !native.device_only) {
        let default = native.id.as_str() == "Default";
        let remote = phi_core::ids::ProfileUuid::new(global(native.id.as_str())).unwrap();
        rows.push((
            remote.clone(),
            phi_core::keys::profiles::seal(
                &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
                &native.name,
                Some(default),
                &ark,
            )
            .unwrap(),
        ));
        if !default {
            choices.profiles.insert(
                native.id.clone(),
                phi_core::pairing::profiles::Choice::Remote(remote),
            );
        }
    }
    let confirmed =
        pairing_key_tests::confirm_registry(store, &proof, &private, &rows, 0, &native, choices);
    let parent = store
        .begin_pairing_keys(store.token(), id(229), &confirmed, &private, 2)
        .unwrap();
    for ordinal in 0..rows.len() {
        let step = parent.profile_step(ordinal).unwrap();
        let (_, envelope) = rows.iter().find(|(id, _)| *id == step.remote).unwrap();
        let read = store
            .issue_key_read(store.token(), step.key_operation, &proof)
            .unwrap();
        store
            .finish_key_read(read, key_effects::ReadResult::Envelope(envelope), &private)
            .unwrap();
    }
    store
        .complete_pairing(store.token(), id(229), &private)
        .unwrap();
    private
}
/// The account's ID of a Profile that [`enroll`] pairs.
fn global(profile: &str) -> String {
    format!("account-{}", profile.to_lowercase())
}

/// The whole first setup of an account in a store that holds the record, and
/// what the first rounds publish.
#[test]
fn a_first_setup_after_a_transfer_publishes_what_was_moved() {
    let (guest, side) = (plain_guest(), account(&["Default"]));
    let report = moved(&side, &guest, 1);
    side.run(|store| {
        let key = enroll(store, 101);
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
        // Every entity, so that a row that is sent twice shows.
        let mut titles: Vec<String> = server
            .entities(phi_core::wire::commits::Kind::Bookmark)
            .iter()
            .map(|e| match &e.kind {
                Some(phi_core::wire::EntityKind::Bookmark(b)) => {
                    match b.title.as_ref().and_then(|title| title.value.clone()) {
                        Some(phi_core::wire::Scalar::String(title)) => title,
                        other => panic!("{other:?}"),
                    }
                }
                other => panic!("{other:?}"),
            })
            .collect();
        titles.sort();
        let mut moved = ["a", "b", "f", FOLDER];
        moved.sort_unstable();
        assert_eq!(titles, moved);
        assert_eq!(server.entities(phi_core::wire::commits::Kind::Pin).len(), 1);
        assert_eq!(
            server
                .entities(phi_core::wire::commits::Kind::UrlRule)
                .len(),
            1
        );
    });
    assert_eq!(status(&side, 1), Some(report));
    assert_eq!(finish(&side, 1), Finish::Retired);
}

/// "Use your account's data" deletes what was moved with every other local
/// row, and the record stays, so the guest is still not moved again.
#[test]
fn the_record_survives_a_replace_of_the_local_data() {
    let (guest, side) = (plain_guest(), account(&["Default"]));
    let report = moved(&side, &guest, 1);
    side.run(|store| {
        let receipt: LocalReplace = store
            .replace_local_data(store.token(), id(0x16), &BTreeSet::new())
            .unwrap();
        assert!(receipt.purged.pins.len() == 1 && receipt.purged.spaces.len() == 2);
        assert!(tree(store).is_empty() && shown_pins(store).is_empty());
        assert_eq!(strip(store).len(), 1);
    });
    assert_eq!(status(&side, 1), Some(report.clone()));
    assert_eq!(
        side.run(|store| start(store, &guest, 2).unwrap()),
        Transferred::AlreadyTransferred(report)
    );
    side.run(|store| {
        enroll(store, 101);
        assert!(store.require_sync_available().is_ok());
    });
    assert_eq!(finish(&side, 1), Finish::Retired);
}

/// A store in sync publishes the moved rows with its next round, and another
/// device of the account gets them once.
#[test]
fn a_syncing_account_sends_the_moved_rows_to_its_other_device() {
    let guest = plain_guest();
    let (a, b) = (account(&["Default"]), Side::new("staging", 0x74));
    b.run(|store| first_rows(store, &["Default"]));
    let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
    let mut other = Store::open(&mut control, &b.path).unwrap();
    a.run(|store| {
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        let (ka, kb) = (enroll(store, 101), enroll(&mut other, 102));
        replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
        assert!(matches!(
            start(store, &guest, 1).unwrap(),
            Transferred::Committed(_)
        ));
        replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
        assert_eq!(tree(&other), tree(store));
        assert_eq!(grid(&other), grid(store));
        assert_eq!(tree(store).len(), 4);
        assert_eq!(live_rules(&other).len(), 1);
    });
}

/// A join by merge after a transfer: the device's rows go beside the
/// account's, without a match by content. In the window after a cleanup of
/// the setup (or after an import whose setup was not active, as here) the
/// unpublished bookmarks of the device are matched by content, and those that
/// a transfer brought are no exception: the equal tree is there once.
#[test]
fn a_join_by_merge_after_a_transfer_adds_beside_the_accounts() {
    for window in [false, true] {
        let (guest, a) = (plain_guest(), account(&["Default"]));
        a.run(|store| {
            let mut server = replica::Service::default();
            let mut ops = replica::Operations::default();
            let ka = enroll(store, 101);
            // The account has the same tree already.
            let own = in_default("Default");
            let top = folder(store, &own, None, FOLDER);
            let inside = folder(store, &own, Some(&top), "f");
            bookmark(store, &own, Some(&inside), "a");
            replica::settle_all(&mut [store], &[&ka], &[0], &mut server, &mut ops, 25);

            // The window is open in a store that was imported from a legacy
            // device whose own setup was not active.
            let b = if window {
                reference::imported_from_an_unpaired_device("staging", 0x74)
            } else {
                let b = Side::new("staging", 0x74);
                b.run(|store| first_rows(store, &["Default"]));
                b
            };
            moved(&b, &guest, 1);
            let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
            let mut joined = Store::open(&mut control, &b.path).unwrap();
            let kb = enroll(&mut joined, 102);
            replica::settle(store, &ka, &mut joined, &kb, &mut server, &mut ops, 25);
            assert_eq!(sorted(tree(&joined)), sorted(tree(store)));
            // The account's three rows, and the guest's four.
            assert_eq!(tree(store).len(), if window { 4 } else { 3 + 4 });
            assert_eq!(grid(store).len(), 1);
            assert!(
                joined
                    .guest_transfer_status(joined.token(), id(1))
                    .unwrap()
                    .is_some()
            );
        });
    }
}

/// A Profile that the account syncs and that the guest kept on the device:
/// under each scope of the account nothing of it is in the account, in a
/// cursor or with the service, and the rest of the guest moves.
#[test]
fn what_the_guest_kept_on_the_device_is_never_published() {
    for scope in [Scope::App, Scope::Profile, Scope::Space] {
        for of_a_space in [false, true] {
            let guest = guest(&["Default", "Work"]);
            guest.run(|store| {
                let kept = space(store, "Work", "secret Space");
                let own = in_space("Work", &kept);
                let top = folder(store, &own, None, "secret folder");
                bookmark(store, &own, Some(&top), "secret bookmark");
                rule(
                    store,
                    Target::Space(kept.clone()),
                    "secret.test",
                    None,
                    false,
                );
                bookmark(store, &in_default("Default"), None, "shown");
                rule(store, Target::Default, "shown.test", None, false);
                let owners = if of_a_space {
                    set_scope(store, Scope::Space);
                    [
                        of_space("Work", &kept),
                        of_space("Default", &default_space()),
                    ]
                } else {
                    [of_profile("Work"), of_profile("Default")]
                };
                for (owner, title) in owners.into_iter().zip(["secret pin", "shown pin"]) {
                    pin(store, owner, &[title], None);
                }
                reconcile(store, &[("Default", false), ("Work", true)]);
            });
            // The setup pairs both Profiles.
            let side = account(&["Default", "Work"]);
            side.run(|store| {
                let mut server = replica::Service::default();
                let mut ops = replica::Operations::default();
                let key = enroll(store, 101);
                space(store, "Work", "Office");
                set_scope(store, scope);
                replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
                assert_eq!(number(store, "SELECT count(*) FROM profile_mappings"), 2);
                let Transferred::Committed(report) = start(store, &guest, 1).unwrap() else {
                    panic!()
                };
                for kind in [Kind::Space, Kind::Folder, Kind::Bookmark, Kind::Rule, Kind::Pin] {
                    assert_eq!(count(&report, kind, Fate::DeviceOnly), 1, "{scope:?} {kind:?}");
                }
                for kind in [Kind::Bookmark, Kind::Rule, Kind::Pin] {
                    assert_eq!(count(&report, kind, Fate::Moved), 1, "{scope:?} {kind:?}");
                }
                replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
                // The guest's bookmark, its folder; no row of the Profile.
                assert_eq!(tree(store).len(), 2);
                assert!(strip(store).iter().all(|space| space.name != "secret Space"));
                assert!(live_rules(store).iter().all(|rule| rule.host != "secret.test"));
                assert!(shown_pins(store).iter().all(|pin| pin.title != "secret pin"));
                assert_eq!(live_rules(store).len(), 1);
                assert_eq!(
                    number(store, "SELECT count(*) FROM tab_rows WHERE title LIKE 'secret%'"),
                    0
                );
                assert_eq!(
                    number(
                        store,
                        "SELECT count(*) FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE t.profile_id='Work' AND t.row_kind IN (1,2) AND t.parent_id IS NOT NULL"
                    ),
                    0
                );
                assert_eq!(server.entities(phi_core::wire::commits::Kind::Bookmark).len(), 2);
                assert_eq!(server.entities(phi_core::wire::commits::Kind::UrlRule).len(), 1);
                // The default Space's own entity, Office, and no third.
                assert_eq!(server.entities(phi_core::wire::commits::Kind::Space).len(), 2);
                let sent = format!("{:?}", server.entities(phi_core::wire::commits::Kind::Pin));
                assert!(sent.contains("shown pin") && !sent.contains("secret"), "{sent}");
            });
        }
    }
}

/// The same Profile, owner of the guest's default Space and in addition not on
/// the device: missing in the guest or in the account, and kept on the device
/// by the guest alone or by both. Whatever the reason that is counted, nothing
/// of it is in the account, in a cursor or with the service. That includes the
/// rule of the default Space, which names neither the Profile nor a Space that
/// stays behind.
#[test]
fn what_a_missing_device_only_profile_left_is_never_published() {
    for guest_lacks_it in [false, true] {
        for account_keeps_it_too in [false, true] {
            let case = (guest_lacks_it, account_keeps_it_too);
            let guest = guest(&["Work", "Default"]);
            guest.run(|store| {
                let row = bookmark(store, &in_default("Work"), None, "secret default");
                set_image(store, &row, 0, 7);
                rule(store, Target::Default, "secret-default.test", None, false);
                let kept = space(store, "Work", "secret Space");
                bookmark(store, &in_space("Work", &kept), None, "secret bookmark");
                rule(store, Target::Space(kept), "secret.test", None, false);
                pin(store, of_profile("Work"), &["secret pin"], None);
                let open = space(store, "Default", "shown Space");
                bookmark(store, &in_space("Default", &open), None, "shown");
                reconcile(store, &[("Default", false), ("Work", true)]);
                if guest_lacks_it {
                    reconcile(store, &[("Default", false)]);
                }
                assert_eq!(
                    number(
                        store,
                        "SELECT count(*) FROM profiles WHERE local_id='Work' AND scope=1"
                    ),
                    1
                );
            });
            let side = account(&["Default"]);
            side.run(|store| {
                let mut server = replica::Service::default();
                let mut ops = replica::Operations::default();
                let key = enroll(store, 101);
                reconcile(store, &[("Default", false), ("Work", account_keeps_it_too)]);
                if !account_keeps_it_too {
                    // By hand, and not by the setup: a store whose setup paired
                    // a Profile that is missing now fails its own check, with
                    // or without a transfer.
                    store
                        .commit_lifecycle(|db| {
                            let revision = header(db)?.0 + 1;
                            db.execute(
                                "INSERT INTO profile_mappings VALUES('Work',CAST('work' AS BLOB),?,0)",
                                [revision],
                            )?;
                            db.execute(
                                "UPDATE profiles SET display_name='Work',revision=? WHERE local_id='Work'",
                                [revision],
                            )?;
                            Ok(())
                        })
                        .unwrap();
                }
                if !guest_lacks_it {
                    reconcile(store, &[("Default", false)]);
                    assert_eq!(
                        number(
                            store,
                            "SELECT count(*) FROM profiles WHERE local_id='Work' AND availability<>0"
                        ),
                        1
                    );
                }
                replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
                let rules = server.entities(phi_core::wire::commits::Kind::UrlRule).len();
                let Transferred::Committed(report) = start(store, &guest, 1).unwrap() else {
                    panic!()
                };
                // The mark decides when only the guest has it.
                let fate = if account_keeps_it_too {
                    Fate::ProfileUnavailable
                } else {
                    Fate::DeviceOnly
                };
                for (kind, rows) in [
                    (Kind::Space, 2),
                    (Kind::Bookmark, 2),
                    (Kind::Rule, 2),
                    (Kind::Pin, 1),
                ] {
                    assert_eq!(count(&report, kind, fate), rows, "{case:?} {kind:?}");
                }
                for kind in [Kind::Space, Kind::Bookmark] {
                    assert_eq!(count(&report, kind, Fate::Moved), 1, "{case:?} {kind:?}");
                }
                replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
                assert_eq!(tree(store), ["Default shown Space||shown"], "{case:?}");
                assert!(live_rules(store).is_empty(), "{case:?}");
                assert!(shown_pins(store).is_empty(), "{case:?}");
                assert_eq!(
                    number(
                        store,
                        "SELECT (SELECT count(*) FROM tab_rows WHERE title LIKE 'secret%')+(SELECT count(*) FROM spaces WHERE name LIKE 'secret%')+(SELECT count(*) FROM tab_assets)"
                    ),
                    0,
                    "{case:?}"
                );
                assert_eq!(
                    number(
                        store,
                        "SELECT count(*) FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim WHERE t.profile_id='Work' AND t.row_kind IN (1,2) AND t.parent_id IS NOT NULL"
                    ),
                    0,
                    "{case:?}"
                );
                use phi_core::wire::commits::Kind as Sent;
                assert_eq!(server.entities(Sent::UrlRule).len(), rules, "{case:?}");
                assert_eq!(server.entities(Sent::Bookmark).len(), 1, "{case:?}");
                for kind in [Sent::Space, Sent::Bookmark, Sent::Pin, Sent::UrlRule] {
                    let sent = format!("{:?}", server.entities(kind));
                    assert!(!sent.contains("secret"), "{case:?} {sent}");
                }
            });
        }
    }
}

/// A guest with a tree, a rule and a Pin in its default Space.
fn guest_of_a_default_space() -> Side {
    let guest = guest(&["Default"]);
    guest.run(|store| {
        let own = in_default("Default");
        let top = folder(store, &own, None, "f");
        bookmark(store, &own, Some(&top), "a");
        dress(store, &default_space(), "ocean", "#0000ff");
        rule(store, Target::Default, "r.test", None, false);
        set_scope(store, Scope::Space);
        pin(store, of_space("Default", &default_space()), &["p"], None);
    });
    guest
}
/// What a device shows after the transfer into an account without a default
/// Space: the account's own Space and the guest's, and no `default-space`.
fn has_the_guests_space_and_no_default(store: &Store<'_, '_>, own: &str) {
    let default = phi_core::commands::InitializeAccount::SPACE_NAME;
    let shown = strip(store);
    let names: Vec<_> = shown.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, [own, default]);
    assert!(shown.iter().all(|s| s.id != default_space()));
    assert_eq!(
        tree(store),
        [
            format!("Default {default}||f"),
            format!("Default {default}|/f|a")
        ]
    );
    let [rule] = &live_rules(store)[..] else {
        panic!()
    };
    assert_eq!(rule.target, Target::Space(shown[1].id.clone()));
    assert_eq!(shown_pins(store).len(), 1);
}
/// The Spaces that the service has: none is `default-space`.
fn sent_spaces(server: &replica::Service) -> usize {
    let spaces = server.entities(phi_core::wire::commits::Kind::Space);
    for space in &spaces {
        let Some(phi_core::wire::EntityKind::Space(space)) = &space.kind else {
            panic!()
        };
        assert_ne!(space.space_uuid, "default-space");
    }
    spaces.len()
}

/// The default Space of a syncing account was deleted on this device, and the
/// deletion was not published yet, or it was and the service has it. The
/// guest's default Space comes as a new Space, the next rounds publish it, the
/// other device gets it, and the deleted one does not come back on either.
#[test]
fn a_deleted_default_space_stays_deleted_when_the_guests_is_appended() {
    for published in [false, true] {
        let guest = guest_of_a_default_space();
        let (a, b) = (account(&["Default"]), Side::new("staging", 0x74));
        b.run(|store| first_rows(store, &["Default"]));
        let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
        let mut other = Store::open(&mut control, &b.path).unwrap();
        a.run(|store| {
            space(store, "Default", "Home");
            let mut server = replica::Service::default();
            let mut ops = replica::Operations::default();
            let (ka, kb) = (enroll(store, 101), enroll(&mut other, 102));
            replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
            assert_eq!(strip(&other).len(), 2);
            delete_space(store, &default_space());
            if published {
                replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
                assert_eq!(strip(&other).len(), 1);
                assert_eq!(sent_spaces(&server), 1);
            } else {
                // The row waits, hidden, with its deletion still to be sent.
                assert_eq!(
                    number(
                        store,
                        "SELECT count(*) FROM spaces WHERE local_id='default-space' AND visibility<>0"
                    ),
                    1
                );
                assert_eq!(server.entities(phi_core::wire::commits::Kind::Space).len(), 2);
            }
            // A rule for the deleted Space itself is refused, so the guest's
            // goes to the new one.
            let direct = request(
                store,
                create_rule(Target::Default, "direct.test", None, false),
            );
            let direct = store.execute_at(store.token(), &direct, date()).unwrap();
            assert!(
                matches!(
                    direct,
                    phi_core::commands::Outcome::Rejected {
                        reason: phi_core::commands::Rejection::UnavailableOwner,
                        ..
                    }
                ),
                "{direct:?}"
            );
            let Transferred::Committed(report) = start(store, &guest, 1).unwrap() else {
                panic!()
            };
            assert_eq!(count(&report, Kind::Space, Fate::Moved), 1);
            has_the_guests_space_and_no_default(store, "Home");
            replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
            has_the_guests_space_and_no_default(store, "Home");
            has_the_guests_space_and_no_default(&other, "Home");
            assert_eq!(sent_spaces(&server), 2);
        });
        drop(other);
        assert_eq!(finish(&a, 1), Finish::Retired);
    }
}

/// The guest's default Space came as a new one beside the Space `own` of the
/// account, or alone, and everything of it is in it.
fn holds_the_guests_space(store: &Store<'_, '_>, own: Option<&str>, case: &str) {
    let default = phi_core::commands::InitializeAccount::SPACE_NAME;
    let shown = strip(store);
    let mut names: Vec<_> = shown.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    let mut expected: Vec<_> = own.into_iter().chain([default]).collect();
    expected.sort_unstable();
    assert_eq!(names, expected, "{case}");
    let guests = shown.iter().find(|s| s.name == default).unwrap();
    assert_ne!(guests.id, default_space(), "{case}");
    assert_eq!(
        tree(store),
        [
            format!("Default {default}||f"),
            format!("Default {default}|/f|a")
        ],
        "{case}"
    );
    let [rule] = &live_rules(store)[..] else {
        panic!("{case}")
    };
    assert_eq!(rule.target, Target::Space(guests.id.clone()), "{case}");
    assert_eq!(shown_pins(store).len(), 1, "{case}");
}

/// Another device deleted the default Space, and this one knows it but still
/// shows the Space, because it is its last one: the hide waits. The Space that
/// the transfer brings ends the wait, so nothing of the guest may be in the
/// old one by then.
#[test]
fn a_default_space_whose_deletion_waits_takes_nothing() {
    use crate::data::space_deletion::{Decision, Deferral, Observation};
    for scope in [Scope::Profile, Scope::Space] {
        let case = format!("{scope:?}");
        let guest = guest_of_a_default_space();
        let (a, b) = (account(&["Default"]), Side::new("staging", 0x74));
        b.run(|store| first_rows(store, &["Default"]));
        let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
        let mut other = Store::open(&mut control, &b.path).unwrap();
        a.run(|store| {
            set_scope(store, scope);
            let mut server = replica::Service::default();
            let mut ops = replica::Operations::default();
            let (ka, kb) = (enroll(store, 101), enroll(&mut other, 102));
            let home = space(store, "Default", "Home");
            replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
            // Each deletes the Space that the other keeps.
            delete_space(&mut other, &default_space());
            replica::settle_all(&mut [&mut other], &[&kb], &[0], &mut server, &mut ops, 25);
            delete_space(store, &home);

            let round = replica::pull(store, &ka, &server, 25);
            let deleted = phi_core::ids::SpaceUuid::from_utf8(b"default-space").unwrap();
            let review = store
                .begin_sync_space_hide(store.token(), &round, ops.next(), deleted, 0)
                .unwrap();
            let observed = Observation::Present {
                local: default_space(),
                importing: false,
            };
            assert!(matches!(
                store.finish_sync_space_hide_review(review, observed, 0, 1000),
                Ok(Decision::Deferred(Deferral::LastDefault))
            ));
            assert_eq!(strip(store).len(), 1, "{case}: still shown");

            let Transferred::Committed(report) = start(store, &guest, 1).unwrap() else {
                panic!()
            };
            assert_eq!(count(&report, Kind::Space, Fate::Moved), 1, "{case}");
            replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
            holds_the_guests_space(store, None, &case);
            holds_the_guests_space(&other, None, &case);
            assert_eq!(sent_spaces(&server), 1, "{case}");
        });
    }
}

/// The account deleted its default Space before this device joined, and the
/// first round has brought that; the host has not hidden the Space yet.
#[test]
fn a_default_space_that_the_first_round_ends_takes_nothing() {
    let guest = guest_of_a_default_space();
    let (a, b) = (account(&["Default"]), Side::new("staging", 0x74));
    b.run(|store| first_rows(store, &["Default"]));
    let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
    let mut other = Store::open(&mut control, &b.path).unwrap();
    a.run(|store| {
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        let kb = enroll(&mut other, 102);
        space(&mut other, "Default", "Home");
        replica::settle_all(&mut [&mut other], &[&kb], &[0], &mut server, &mut ops, 25);
        delete_space(&mut other, &default_space());
        replica::settle_all(&mut [&mut other], &[&kb], &[0], &mut server, &mut ops, 25);

        let ka = enroll(store, 101);
        drop(replica::pull(store, &ka, &server, 25));
        assert_eq!(strip(store).len(), 2, "both are shown");
        let Transferred::Committed(report) = start(store, &guest, 1).unwrap() else {
            panic!()
        };
        assert_eq!(count(&report, Kind::Space, Fate::Moved), 1);
        replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
        holds_the_guests_space(store, Some("Home"), "here");
        holds_the_guests_space(&other, Some("Home"), "there");
    });
}

/// A deletion of the Profile that owns the default Space is no such state: a
/// Space that the device shows makes it keep the Profile. What the guest
/// brings before that is decided is there after it.
#[test]
fn a_profile_whose_deletion_is_undecided_stays_with_what_the_guest_brings() {
    use crate::data::profile_deletion::{NativeBlockers, Observation, remote::Work};
    let guest = guest(&["Work", "Default"]);
    guest.run(|store| {
        bookmark(store, &in_default("Work"), None, "in the default Space");
        let other = space(store, "Work", "Other");
        bookmark(store, &in_space("Work", &other), None, "in another");
    });
    account(&["Work", "Default"]).run(|store| {
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        let key = enroll(store, 101);
        replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
        server.tombstone(&replica::tag_of(6, global("Work").as_bytes()));
        let round = replica::pull(store, &key, &server, 25);
        let Transferred::Committed(report) = start(store, &guest, 1).unwrap() else {
            panic!()
        };
        assert_eq!(count(&report, Kind::Space, Fate::Merged), 1);
        assert_eq!(count(&report, Kind::Bookmark, Fate::Moved), 2);
        let rows = tree(store);
        // The rows need another look at the store than the pull's.
        drop(round);
        let round = replica::pull(store, &key, &server, 25);
        let review = store
            .begin_sync_profile_deletion(
                store.token(),
                &round,
                ops.next(),
                phi_core::ids::ProfileUuid::new(global("Work")).unwrap(),
                0,
            )
            .unwrap();
        let observed = Observation::Present {
            local: review.local().clone(),
            incarnation: replica::NATIVE_INCARNATION,
            blockers: NativeBlockers::default(),
        };
        assert!(matches!(
            store.finish_sync_profile_deletion_review(review, observed, 0, 1000),
            Ok(Work::Protected(_))
        ));
        replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
        assert_eq!(tree(store), rows);
        assert_eq!(strip(store).len(), 2);
        assert!(strip(store).iter().all(|s| s.profile_available));
    });
}

/// The account's default Space was never edited, so its values have the stamp
/// zero. What the guest had for them must not be there with the same stamp
/// when they arrive, or the larger bytes would win. What stays on the device
/// is filled, and not sent.
#[test]
fn the_accounts_own_default_space_wins_over_the_guests() {
    for (name, color) in [("AAA", "#000001"), ("zzz", "#fffffe")] {
        let guest = guest(&["Default"]);
        guest.run(|store| {
            exec(
                store,
                Command::EditSpace(phi_core::commands::EditSpace {
                    id: default_space(),
                    name: Some(name.into()),
                    color_hex: None,
                    icon_name: Some(name.to_lowercase()),
                }),
            );
            dress(store, &default_space(), "ocean", color);
            bookmark(store, &in_default("Default"), None, "a");
        });
        let (a, b) = (account(&["Default"]), Side::new("staging", 0x74));
        b.run(|store| first_rows(store, &["Default"]));
        let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
        let mut other = Store::open(&mut control, &b.path).unwrap();
        let own = strip(&other).remove(0);
        a.run(|store| {
            let mut server = replica::Service::default();
            let mut ops = replica::Operations::default();
            let kb = enroll(&mut other, 102);
            replica::settle_all(&mut [&mut other], &[&kb], &[0], &mut server, &mut ops, 25);
            assert!(matches!(
                start(store, &guest, 1).unwrap(),
                Transferred::Committed(_)
            ));
            let ka = enroll(store, 101);
            replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
            assert_eq!(strip(&other).remove(0), own, "{name}");
            let here = strip(store).remove(0);
            assert_eq!(
                (&here.name, &here.color_hex, &here.icon_name),
                (&own.name, &own.color_hex, &own.icon_name),
                "{name}"
            );
            assert_eq!(here.appearance.theme.as_deref(), Some("ocean"));
            assert_eq!(here.appearance.opacity_light, None);
        });
    }
}

/// An imported account that never had a default Space, before its setup: the
/// first rounds publish the guest's as a new Space, and none makes one.
#[test]
fn an_imported_account_without_a_default_space_publishes_the_guests() {
    let guest = guest_of_a_default_space();
    let side = reference::imported("staging", 0x70, &reference::without_a_default_space());
    side.run(|store| {
        reconcile(store, &[("Default", false)]);
        assert_eq!(number(store, "SELECT count(*) FROM spaces"), 1);
        let Transferred::Committed(_) = start(store, &guest, 1).unwrap() else {
            panic!()
        };
        has_the_guests_space_and_no_default(store, "Only");
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        let key = enroll(store, 101);
        replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
        has_the_guests_space_and_no_default(store, "Only");
        assert_eq!(sent_spaces(&server), 2);
        assert_eq!(
            number(
                store,
                "SELECT count(*) FROM spaces WHERE local_id='default-space'"
            ),
            0
        );
    });
}

/// What the transfer asks room for is the published state: once the whole
/// account is published, nothing of it is larger, by the check itself and by
/// each sum that the sync takes over the bookmarks.
#[test]
fn the_room_of_a_transfer_covers_the_account_once_it_is_published() {
    let guest = plain_guest();
    guest.run(|store| {
        // A Space that has no mapping yet, with a tree and a wide folder.
        let at = space(store, "Default", "Wide");
        let own = in_space("Default", &at);
        let bar = folder(store, &own, None, "bar");
        let inner = folder(store, &own, Some(&bar), "inner");
        let titles: Vec<_> = (0..60).map(|n| format!("row-{n}")).collect();
        exec(store, import(&own, &inner, &titles));
    });
    account(&["Default"]).run(|store| {
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        let key = enroll(store, 101);
        replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
        assert!(matches!(
            start(store, &guest, 1).unwrap(),
            Transferred::Committed(_)
        ));
        let room = |store: &Store<'_, '_>| {
            [
                capacity::bookmarks(&store.db).unwrap().unwrap() as i64,
                capacity::pins(&store.db).unwrap().1,
                capacity::rules(&store.db).unwrap().1,
            ]
        };
        let asked = room(store);
        replica::settle_all(&mut [store], &[&key], &[0], &mut server, &mut ops, 25);
        assert_eq!(
            number(store, "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,2) AND sync_uuid IS NULL AND local_id NOT IN (SELECT root_id FROM bookmark_roots)"),
            0
        );
        let published = room(store);
        assert!(published[0] <= asked[0], "{published:?} {asked:?}");
        for sql in [ROWS, CURSORS] {
            assert!(number(store, sql) < published[0]);
        }
        // The estimates of the others hold what their cursors hold now.
        for (kind, asked) in [(4, asked[1]), (5, asked[2])] {
            let held = number(store, &CURSORS.replace("kind=3", &format!("kind={kind}")));
            assert!(held > 0 && 2 * held < asked, "{kind}: {held} {asked}");
        }
    });
}
/// The sums of `bookmark state`, over the rows and over the cursors.
const ROWS: &str = "SELECT sum(length(CAST(local_id AS BLOB))+coalesce(length(CAST(parent_id AS BLOB)),0)+coalesce(length(sync_uuid),0)+length(CAST(title AS BLOB))+length(CAST(url AS BLOB))+coalesce(length(CAST(secondary_url AS BLOB)),0)+coalesce(length(CAST(secondary_title AS BLOB)),0)+coalesce(length(rank),0)) FROM tab_rows WHERE row_kind IN(1,2)";
const CURSORS: &str = "SELECT coalesce(sum(length(identity)+coalesce(length(CAST(server_id AS BLOB)),0)+coalesce(length(server_payload),0)+coalesce(length(reconciled_payload),0)+coalesce(length(pending_inbound),0)+coalesce(length(pending_outbound),0)+coalesce(length(CAST(local_claim AS BLOB)),0)+coalesce(length(owner_uuid),0)+coalesce(length(pending_owner_uuid),0)),0) FROM entity_cursors WHERE kind=3";

/// Two devices add to the same moved folder before they hear of each other:
/// both appends derive the same rank from the group's last one, and the
/// accepted order rule puts them in one order on both. A row between two of
/// the group stays there.
#[test]
fn concurrent_rows_in_a_moved_folder_end_in_one_order() {
    let guest = Side::new("local", 0x60);
    guest.run(|store| {
        first_rows(store, &["Default"]);
        let own = in_default("Default");
        let bar = folder(store, &own, None, "bar");
        let titles: Vec<_> = (0..80).map(|n| format!("row-{n:02}")).collect();
        exec(store, import(&own, &bar, &titles));
    });
    let (a, b) = (account(&["Default"]), Side::new("staging", 0x74));
    b.run(|store| first_rows(store, &["Default"]));
    let mut lock = locking::AccountLock::acquire(&b.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &b.identity).unwrap();
    let mut other = Store::open(&mut control, &b.path).unwrap();
    a.run(|store| {
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        let (ka, kb) = (enroll(store, 101), enroll(&mut other, 102));
        assert!(matches!(
            start(store, &guest, 1).unwrap(),
            Transferred::Committed(_)
        ));
        replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
        assert_eq!(tree(store), tree(&other));
        let add = |store: &mut Store<'_, '_>, title: &str, index: Option<i64>| {
            let bar = bookmarks(store)
                .into_iter()
                .find(|row| row.title == "bar")
                .unwrap()
                .id;
            let mut new = plain(&in_default("Default"), Some(&bar), title);
            new.index = index;
            created(exec(store, Command::CreateBookmark(new)));
        };
        add(store, "end of a", None);
        add(&mut other, "end of b", None);
        add(store, "middle of a", Some(40));
        add(&mut other, "middle of b", Some(40));
        replica::settle(store, &ka, &mut other, &kb, &mut server, &mut ops, 25);
        let shown = tree(store);
        assert_eq!(shown, tree(&other));
        let at = |title: &str| {
            shown
                .iter()
                .position(|line| line.ends_with(&format!("|{title}")))
                .unwrap()
        };
        assert_eq!(shown.len(), 80 + 2 + 4);
        for title in ["middle of a", "middle of b"] {
            assert!(at("row-39") < at(title) && at(title) < at("row-40"));
        }
        for title in ["end of a", "end of b"] {
            assert!(at("row-79") < at(title));
        }
    });
}

/// Publishes every bookmark that has no identity yet as rounds of 250 would,
/// parents first, and leaves the rows and cursors as an accepted publication
/// leaves them. Answers how many. The service does not learn of them.
fn publish_at_once(store: &mut Store<'_, '_>) -> usize {
    let tx = store.db.transaction().unwrap();
    let mut waiting: Vec<String> = tx
        .prepare("WITH RECURSIVE t(id,depth) AS (SELECT root_id,0 FROM bookmark_roots UNION ALL SELECT r.local_id,t.depth+1 FROM tab_rows r JOIN t ON r.parent_id=t.id) SELECT id FROM t JOIN tab_rows r ON r.local_id=t.id WHERE t.depth>0 AND r.sync_uuid IS NULL ORDER BY t.depth")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let published = waiting.len();
    for (n, local) in waiting.drain(..).enumerate() {
        let id = phi_core::ids::generate_bookmark_uuid(
            StoreId::from_bytes([77; 16]),
            OperationId::from_bytes([77; 16]),
            n as u64,
        );
        let payload = bookmark_projection::initial(&tx, &local, &id)
            .unwrap()
            .unwrap()
            .encode();
        let owner = bookmark_projection::containing_owner(&tx, &local)
            .unwrap()
            .unwrap();
        tx.execute(
            "UPDATE tab_rows SET sync_uuid=? WHERE local_id=?",
            params![id.as_bytes(), local],
        )
        .unwrap();
        tx.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,server_provenance,reconciled_payload,reconciled_provenance,local_claim,owner_uuid,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,?,?,?,?,3,?,3,?,?,1,0,0,0,0,0,0,0,0,0)",
            params![id.as_bytes(), format!("00000000-0000-4000-8000-{n:012}"), 1_000_000 + n as i64, payload, payload, local, owner.as_bytes()]).unwrap();
    }
    tx.commit().unwrap();
    published
}

/// The stage that shows what a published account costs the sync: a first
/// setup with its first rounds, every other bookmark published at once, and
/// one more round that brings a change of another device.
#[test]
#[ignore = "a measurement, by scripts/measure_guest_transfer.py"]
fn measure_a_published_account() {
    if measure::directory().is_none() {
        return;
    }
    let state = |store: &Store<'_, '_>, what: &str| {
        let (rows, bytes): (i64, i64) = store.db.query_row("SELECT count(*),coalesce(sum(length(identity)+coalesce(length(CAST(server_id AS BLOB)),0)+coalesce(length(server_payload),0)+coalesce(length(reconciled_payload),0)+coalesce(length(pending_inbound),0)+coalesce(length(pending_outbound),0)+coalesce(length(CAST(local_claim AS BLOB)),0)+coalesce(length(owner_uuid),0)+coalesce(length(pending_owner_uuid),0)),0) FROM entity_cursors WHERE kind=3", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        println!("{what}: {rows} cursors with {bytes} bytes");
    };
    measure::measured_account().run(|store| {
        let key = enroll(store, 101);
        let mut server = replica::Service::default();
        let mut ops = replica::Operations::default();
        // What the Spaces publish first, and 250 bookmarks by themselves.
        for _ in 0..3 {
            replica::round(store, &key, &mut server, &mut ops, 200);
        }
        state(store, "by rounds");
        let published = publish_at_once(store);
        state(store, &format!("{published} at once"));
        let title = phi_core::wire::PhiEntity::decode(
            &store
                .db
                .query_row(
                    "SELECT server_payload FROM entity_cursors WHERE kind=3 LIMIT 1",
                    [],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .unwrap(),
        )
        .unwrap();
        println!("a payload has {} bytes", title.encode().len());
        let began = std::time::Instant::now();
        let answer = replica::first_pull(store, &key, &server, 200);
        println!(
            "ms pull {} {}",
            began.elapsed().as_millis(),
            match &answer {
                Ok(_) => "SYNCS".to_owned(),
                Err(error) => format!("STOPS: {error:?}"),
            }
        );
    });
}
