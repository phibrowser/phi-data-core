//! Replica witnesses through the runtime for each data family: what one
//! device does reaches the others through the driver's own rounds, with the
//! host effects that a round asks for answered by each device's host.
use super::*;
use crate::{LocalProfileDeletion, LocalProfileRename, ProfileAddition, SpaceDeletion};
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, CreateFolder, ExtraPane, SecondaryBookmark, UrlInput},
        deletion::DeleteRequest,
        editing::{EditBookmark, Patch},
        movement::{Destination, MoveRequest, Owner as TreeOwner, Parent, Selection},
    },
    commands::{CreateSpace, EmptyTitle},
    settings::Key,
    wire::Scalar,
};

fn local(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}

/// The bookmark tree of the default Space.
fn default_tree() -> TreeOwner {
    TreeOwner {
        profile: local("Default"),
        space: SpaceRef::Default,
    }
}

/// The bookmark tree of a Space of the default Profile.
fn tree(space: &LocalSpaceId) -> TreeOwner {
    TreeOwner {
        profile: local("Default"),
        space: SpaceRef::Space(space.clone()),
    }
}

fn bookmark(owner: &TreeOwner, parent: Parent, title: &str, url: &str) -> CreateBookmark {
    CreateBookmark {
        url: UrlInput::Serialized(url.into()),
        title: Some(title.into()),
        empty_title: EmptyTitle::Preserve,
        secondary: None,
        extra_panes: Vec::new(),
        assets: [None, None],
        destination: Destination {
            owner: owner.clone(),
            parent,
        },
        index: None,
    }
}

fn new_pin(title: &str, partner: Option<usize>, panes: Vec<usize>) -> pins::NewPin {
    let layout = (partner.is_some() || !panes.is_empty()).then(|| "columns".to_owned());
    pins::NewPin {
        title: title.into(),
        url: UrlInput::Serialized(format!("https://{}.test/", title.to_lowercase())),
        partner,
        layout,
        panes,
    }
}

impl Replicas {
    /// The owner of new Pins of the actual scope on a device, and the
    /// generation that Pin commands name.
    fn pin_owner(&mut self, index: usize) -> (pins::Owner, Generation) {
        let (scope, generation) = self.on(index, |device, plan| device.pin_scope(plan));
        let owner = match scope {
            pins::Scope::App => pins::Owner::App,
            pins::Scope::Profile => pins::Owner::Profile(local("Default")),
            pins::Scope::Space => pins::Owner::Space {
                profile: local("Default"),
                space: SpaceRef::Default,
            },
        };
        (owner, generation)
    }

    /// The names of the native Profiles of a device's host.
    fn natives(&self, index: usize) -> Vec<String> {
        let mut names: Vec<String> = self.devices[index]
            .host
            .natives
            .as_deref()
            .unwrap()
            .iter()
            .map(|native| native.name.clone())
            .collect();
        names.sort();
        names
    }

    /// Makes a Space of the default Profile on a device.
    fn make_space(&mut self, index: usize, name: &str) -> LocalSpaceId {
        let created = self.change(
            index,
            Command::CreateSpace(CreateSpace {
                profile: local("Default"),
                name: name.into(),
                color_hex: "#3A6FF8".into(),
                icon_name: "phi:phi-icon-view-grid-add".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        );
        match created {
            Outcome::SpaceCreated { id, .. } => id,
            other => panic!("{other:?}"),
        }
    }

    /// Runs a work of the host on a device and takes its completion.
    fn work(
        &mut self,
        index: usize,
        what: &str,
        work: impl FnOnce(OperationId, StoreId) -> Work,
    ) -> Completion {
        self.on(index, |device, plan| {
            let operation = device.operation();
            let store = device.host.store;
            device.run(plan, work(operation, store), what)
        })
    }
}

#[test]
fn the_eleven_synced_settings_follow_the_edits_of_both_devices() {
    let mut account = Replicas::new(2);
    let settings = match account.on(0, |device, plan| {
        device.read(plan, Family::Settings).content
    }) {
        Content::Settings(settings) => settings,
        other => panic!("{other:?}"),
    };
    let keys: Vec<Key> = settings.iter().map(|setting| setting.key).collect();
    assert_eq!(keys.len(), 11, "{keys:?}");
    let changed = |key: Key, value: &Option<Scalar>, other: bool| -> Scalar {
        match (key, value) {
            (Key::LayoutMode, _) => {
                Scalar::String(if other { "comfortable" } else { "performance" }.into())
            }
            (Key::AutoPictureInPictureMode, _) => {
                Scalar::String(if other { "off" } else { "parked" }.into())
            }
            (Key::Appearance, _) => Scalar::Int(if other { 1 } else { 2 }),
            (Key::Theme, _) => Scalar::String(if other { "aurora" } else { "graphite" }.into()),
            (_, Some(Scalar::Bool(value))) => Scalar::Bool(!value),
            other => panic!("{other:?}"),
        }
    };
    // A changes ten of them; B, before any round, changes the eleventh and
    // then one that A changed too, later.
    let (own, shared) = (Key::SelectionTint, Key::Theme);
    for setting in &settings {
        if setting.key != own {
            account.change(
                0,
                Command::EditSetting {
                    key: setting.key,
                    value: changed(setting.key, &setting.value, false),
                },
            );
        }
    }
    std::thread::sleep(Duration::from_millis(5));
    let tint = settings.iter().find(|s| s.key == own).unwrap();
    account.change(
        1,
        Command::EditSetting {
            key: own,
            value: changed(own, &tint.value, false),
        },
    );
    account.change(
        1,
        Command::EditSetting {
            key: shared,
            value: changed(shared, &None, true),
        },
    );
    account.converge("the settings");
    let after = account.view(1).settings;
    for setting in &settings {
        let expected = if setting.key == shared {
            changed(shared, &None, true)
        } else {
            changed(setting.key, &setting.value, false)
        };
        assert!(
            after.contains(&format!("{:?}={:?}", setting.key, Some(expected))),
            "{:?} {after:?}",
            setting.key
        );
    }
}

fn rule(host: &str, path: &str, ask: bool) -> phi_core::rules::Content {
    phi_core::rules::Content {
        host: host.into(),
        path: Some(path.into()),
        ask,
    }
}

fn rule_edit(id: LocalRuleId, content: phi_core::rules::Content) -> Command {
    Command::EditRules(phi_core::rules::Request {
        edits: vec![phi_core::rules::Edit {
            id,
            content: Some(content),
            target: None,
            index: None,
        }],
        ..Default::default()
    })
}

#[test]
fn url_rules_are_created_edited_deleted_and_concurrent_edits_converge() {
    rules_converge();
}

/// Found by these witnesses on 2026-11-22 (finding 3): after a rule was
/// deleted, the rule landing of every page rewrote rows with equal values,
/// so every later round named Rules. Fixed 2026-11-23: a round whose steps
/// change nothing that a snapshot shows names no family. The convergence's
/// further round checks it; this name keeps the reproduction.
#[test]
fn a_round_after_a_rule_deletion_names_no_family() {
    rules_converge();
}

fn rules_converge() {
    let mut account = Replicas::new(2);
    let space = account.make_space(0, "Desk");
    let create = |host: &str, target: phi_core::rules::Target| phi_core::rules::Create {
        content: rule(host, "/", true),
        target,
        index: None,
    };
    account.change(
        0,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![
                create("one.test", phi_core::rules::Target::Space(space.clone())),
                create("two.test", phi_core::rules::Target::Space(space)),
                create("three.test", phi_core::rules::Target::Incognito),
            ],
            ..Default::default()
        }),
    );
    account.converge("rules created on A");
    assert_eq!(
        account.view(1).rules.len(),
        3,
        "{:?}",
        account.view(1).rules
    );
    // A edits one, B deletes another.
    let one = account.on(0, |device, plan| device.rule_for(plan, "one.test"));
    account.change(0, rule_edit(one, rule("one.test", "/edited", false)));
    let two = account.on(1, |device, plan| device.rule_for(plan, "two.test"));
    account.change(
        1,
        Command::EditRules(phi_core::rules::Request {
            deletes: vec![two],
            ..Default::default()
        }),
    );
    account.converge("a rule edited on A and one deleted on B");
    let rules = account.view(0).rules;
    assert_eq!(rules.len(), 2, "{rules:?}");
    assert!(
        rules
            .iter()
            .any(|rule| rule.contains("one.test Some(\"/edited\") ask=false")),
        "{rules:?}"
    );
    assert!(!rules.iter().any(|rule| rule.contains("two.test")));

    // Both edit the same rule before either syncs: B's edit is the later.
    let three = account.on(0, |device, plan| device.rule_for(plan, "three.test"));
    account.change(0, rule_edit(three, rule("three.test", "/a", true)));
    std::thread::sleep(Duration::from_millis(5));
    let three = account.on(1, |device, plan| device.rule_for(plan, "three.test"));
    account.change(1, rule_edit(three, rule("three.test", "/b", true)));
    account.converge("concurrent edits of one rule");
    let rules = account.view(0).rules;
    assert_eq!(
        rules
            .iter()
            .filter(|rule| rule.contains("three.test"))
            .count(),
        1,
        "{rules:?}"
    );
    assert!(
        rules
            .iter()
            .any(|rule| rule.contains("three.test Some(\"/b\")")),
        "{rules:?}"
    );
}

#[test]
fn bookmarks_folders_and_splits_are_created_edited_moved_and_deleted() {
    let mut account = Replicas::new(2);
    let owner = default_tree();
    account.change(
        0,
        Command::CreateFolder(CreateFolder {
            title: "Work".into(),
            destination: Destination {
                owner: owner.clone(),
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    let folder = account.on(0, |device, plan| device.bookmark_named(plan, "Work").id);
    for (title, url) in [("One", "https://one.test/"), ("Two", "https://two.test/")] {
        account.change(
            0,
            Command::CreateBookmark(bookmark(
                &owner,
                Parent::Explicit(folder.clone()),
                title,
                url,
            )),
        );
    }
    let mut pair = bookmark(&owner, Parent::UseRoot, "Pair", "https://left.test/");
    pair.secondary = Some(SecondaryBookmark {
        url: UrlInput::Serialized("https://right.test/".into()),
        title: Some("Right".into()),
        layout: Some("columns".into()),
    });
    account.change(0, Command::CreateBookmark(pair.clone()));
    let mut four = pair;
    four.title = Some("Four".into());
    four.extra_panes = vec![
        ExtraPane {
            url: UrlInput::Serialized("https://three.test/".into()),
            title: Some("Three".into()),
        },
        ExtraPane {
            url: UrlInput::Serialized("https://four.test/".into()),
            title: Some("Fourth".into()),
        },
    ];
    account.change(0, Command::CreateBookmark(four));
    account.converge("bookmarks created on A");
    let theirs = account.view(1).bookmarks;
    for title in ["\"Work\"", "\"One\"", "\"Two\"", "\"Pair\"", "\"Four\""] {
        assert!(
            theirs.iter().any(|row| row.contains(title)),
            "{title} {theirs:#?}"
        );
    }
    let pair = account.on(1, |device, plan| device.bookmark_named(plan, "Pair"));
    assert_eq!(pair.secondary_url.as_deref(), Some("https://right.test/"));
    let four = account.on(1, |device, plan| device.bookmark_named(plan, "Four"));
    assert_eq!(four.extra_panes.len(), 2, "{four:?}");

    // B edits a bookmark in the folder; A moves the other one out of it.
    let one = account.on(1, |device, plan| device.bookmark_named(plan, "One").id);
    let their_owner = default_tree();
    account.change(
        1,
        Command::EditBookmark(EditBookmark {
            id: one,
            owner: their_owner,
            title: Some("One edited".into()),
            url: Some(UrlInput::Serialized("https://one.example/".into())),
            empty_title: EmptyTitle::Preserve,
            secondary_url: Patch::Keep,
            secondary_title: Patch::Keep,
            layout: Patch::Keep,
            icon: None,
            assets: [Patch::Keep, Patch::Keep],
            extra_panes: Patch::Keep,
        }),
    );
    let two = account.on(0, |device, plan| device.bookmark_named(plan, "Two").id);
    account.change(
        0,
        Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![two]).unwrap(),
            source: owner.clone(),
            destination: Destination {
                owner: owner.clone(),
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    account.converge("an edit on B and a move on A");
    let rows = account.view(0).bookmarks;
    assert!(
        rows.iter()
            .any(|row| row.contains("2 folder=false \"One edited\" https://one.example/")),
        "{rows:#?}"
    );
    assert!(
        rows.iter()
            .any(|row| row.contains("1 folder=false \"Two\"")),
        "{rows:#?}"
    );

    // A deletes the folder with its content.
    account.change(
        0,
        Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![folder]).unwrap(),
            owner,
        }),
    );
    account.converge("a folder with content deleted on A");
    let rows = account.view(1).bookmarks;
    assert!(
        !rows
            .iter()
            .any(|row| row.contains("\"Work\"") || row.contains("One edited")),
        "{rows:#?}"
    );
    assert!(rows.iter().any(|row| row.contains("\"Two\"")), "{rows:#?}");
}

#[test]
fn pins_solo_pair_unit_of_three_and_a_scope_change_converge() {
    pins_converge();
}

/// Found by these witnesses on 2026-11-22 (finding 3): after a pane of a
/// unit of three was deleted, the Pin landing of every page rewrote rows of
/// the Pins that remain, so every later round of both devices named Pins and
/// Bookmarks. Fixed 2026-11-23; the convergence's further round checks it.
#[test]
fn a_round_after_a_pane_deletion_names_no_family() {
    pins_converge();
}

fn pins_converge() {
    let mut account = Replicas::new(2);
    let (owner, generation) = account.pin_owner(0);
    account.change(
        0,
        Command::CreatePins(pins::Create {
            owner: owner.clone(),
            scope_generation: generation,
            entries: vec![
                new_pin("Solo", None, Vec::new()),
                new_pin("Left", Some(2), Vec::new()),
                new_pin("Right", Some(1), Vec::new()),
                new_pin("Ein", None, vec![3, 4, 5]),
                new_pin("Zwei", None, vec![3, 4, 5]),
                new_pin("Drei", None, vec![3, 4, 5]),
            ],
            index: None,
        }),
    );
    account.converge("Pins created on A");
    let theirs = account.view(1).pins;
    for title in ["Solo", "Left", "Right", "Ein", "Zwei", "Drei"] {
        assert!(
            theirs.iter().any(|row| row.contains(&format!("{title:?}"))),
            "{title} {theirs:#?}"
        );
    }
    let left = account.on(1, |device, plan| device.pin_named(plan, "Left"));
    assert!(left.partner.is_some(), "{left:?}");

    // B edits the solo; A deletes one pane of the unit of three.
    let (their_owner, their_generation) = account.pin_owner(1);
    let solo = account.on(1, |device, plan| device.pin_named(plan, "Solo").id);
    account.change(
        1,
        Command::EditPin(pins::Edit {
            id: solo,
            owner: their_owner,
            scope_generation: their_generation,
            title: Some("Solo edited".into()),
            url: Some(UrlInput::Serialized("https://solo.example/".into())),
        }),
    );
    let zwei = account.on(0, |device, plan| device.pin_named(plan, "Zwei").id);
    account.change(
        0,
        Command::DeletePin(pins::Delete {
            id: zwei,
            owner: owner.clone(),
            scope_generation: generation,
            only_this_pane: true,
        }),
    );
    account.converge("a Pin edited on B and a pane deleted on A");
    let theirs = account.view(0).pins;
    assert!(
        theirs
            .iter()
            .any(|row| row.contains("\"Solo edited\" https://solo.example/")),
        "{theirs:#?}"
    );
    assert!(
        !theirs.iter().any(|row| row.contains("\"Zwei\"")),
        "{theirs:#?}"
    );
    assert!(
        theirs.iter().any(|row| row.contains("\"Drei\"")),
        "{theirs:#?}"
    );

    // A changes the Pin scope; the follower of each device applies the
    // account's choice.
    let (scope, generation) = account.on(0, |device, plan| device.pin_scope(plan));
    let target = if scope == pins::Scope::Space {
        pins::Scope::Profile
    } else {
        pins::Scope::Space
    };
    let outcome = account.execute(
        0,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: scope,
            target,
            generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    );
    assert!(
        matches!(outcome, Outcome::PinScopeRequested { .. }),
        "{outcome:?}"
    );
    account.converge("a Pin scope change on A");
    for index in 0..2 {
        let (actual, _) = account.on(index, |device, plan| device.pin_scope(plan));
        assert_eq!(actual, target, "{}", name(index));
    }
}

#[test]
fn a_profile_name_and_a_new_profile_reach_the_other_device() {
    let mut account = Replicas::new(2);
    // A renames its Profile: B's native Profile follows the account's name.
    let renamed = account.work(0, "the rename", |operation, store| {
        Work::RenameLocalProfile {
            operation,
            store,
            profile: local("Default"),
            name: "Home".into(),
        }
    });
    assert!(
        matches!(
            renamed,
            Completion::LocalProfileRename(LocalProfileRename::Renamed { .. })
        ),
        "{renamed:?}"
    );
    account.converge("a Profile renamed on A");
    assert_eq!(account.natives(1), ["Home"]);

    // A makes a Profile: the account registers it and B adopts it with a
    // native Profile of its own.
    let added = account.work(0, "the addition", |operation, store| Work::AddProfile {
        operation,
        store,
        name: "Work".into(),
    });
    assert!(
        matches!(
            added,
            Completion::ProfileAddition(ProfileAddition::Added { .. })
        ),
        "{added:?}"
    );
    account.converge("a Profile made on A");
    assert_eq!(account.keys.profiles.len(), 2);
    assert_eq!(account.natives(1), ["Home", "Work"]);
    assert_eq!(
        account.view(1).profiles,
        ["\"Home\" available=true", "\"Work\" available=true"]
    );
}

#[test]
fn a_deleted_space_and_a_deleted_profile_leave_every_device_with_their_effects() {
    deletions_converge();
}

/// Found by these witnesses on 2026-11-22 (finding 3): after the account
/// deleted a Space, the Space tombstones and the rule landing of every page
/// rewrote rows with equal values, so every later round named Spaces, Pins,
/// Bookmarks and Rules. Fixed 2026-11-23; the convergence's further round
/// checks it.
#[test]
fn a_round_after_a_space_deletion_names_no_family() {
    deletions_converge();
}

fn deletions_converge() {
    let mut account = Replicas::new(2);
    // A makes a Space with a bookmark and a rule; B has them after a round.
    let created = account.change(
        0,
        Command::CreateSpace(CreateSpace {
            profile: local("Default"),
            name: "Trip".into(),
            color_hex: "#3A6FF8".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    );
    let Outcome::SpaceCreated { id: trip, .. } = created else {
        panic!("{created:?}")
    };
    account.change(
        0,
        Command::CreateBookmark(bookmark(
            &tree(&trip),
            Parent::UseRoot,
            "Hotel",
            "https://hotel.test/",
        )),
    );
    account.change(
        0,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: rule("trip.test", "/", false),
                target: phi_core::rules::Target::Space(trip.clone()),
                index: None,
            }],
            ..Default::default()
        }),
    );
    account.converge("a Space made on A");
    let theirs = account.on(1, |device, plan| device.space_named(plan, "Trip"));

    // A deletes it; B's round observes the Space and takes its windows off.
    let deleted = account.work(0, "the deletion of a Space", |operation, store| {
        Work::DeleteSpace {
            operation,
            store,
            space: trip,
        }
    });
    assert!(
        matches!(
            deleted,
            Completion::SpaceDeletion(SpaceDeletion::Deleted(_))
        ),
        "{deleted:?}"
    );
    account.converge("a Space deleted on A");
    assert!(
        account.devices[1]
            .host
            .spaces
            .asked
            .iter()
            .any(|(_, space, _)| *space == theirs),
        "{:?}",
        account.devices[1].host.spaces.asked
    );
    let view = account.view(1);
    assert!(
        !view.spaces.iter().any(|space| space.contains("Trip")),
        "{view:#?}"
    );
    assert!(
        !view.bookmarks.iter().any(|row| row.contains("Hotel")),
        "{view:#?}"
    );
    assert!(
        !view.rules.iter().any(|rule| rule.contains("trip.test")),
        "{view:#?}"
    );

    // A makes a Profile with a Space; B adopts both. Then A deletes the
    // Profile: B's round deletes its native Profile through its host.
    let added = account.work(0, "the addition", |operation, store| Work::AddProfile {
        operation,
        store,
        name: "Work".into(),
    });
    let Completion::ProfileAddition(ProfileAddition::Added { local: work, .. }) = added else {
        panic!("{added:?}")
    };
    account.change(
        0,
        Command::CreateSpace(CreateSpace {
            profile: work.clone(),
            name: "Desk".into(),
            color_hex: "#3A6FF8".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    );
    account.converge("a Profile with a Space made on A");
    assert_eq!(account.natives(1), ["Person 1", "Work"]);
    let store = account.devices[0].host.store;
    let preview = match account.on(0, |device, plan| {
        device.run(
            plan,
            Work::PreviewProfileDeletion {
                store,
                profile: work.clone(),
            },
            "the preview",
        )
    }) {
        Completion::ProfileDeletionPreview(preview) => preview,
        other => panic!("{other:?}"),
    };
    assert_eq!(preview.refusal, None);
    let spaces: Vec<LocalSpaceId> = preview
        .spaces
        .into_iter()
        .map(|space| space.space)
        .collect();
    assert_eq!(spaces.len(), 1);
    let deleted = account.work(0, "the deletion of a Profile", |operation, store| {
        Work::DeleteLocalProfile {
            operation,
            store,
            profile: work,
            spaces,
        }
    });
    assert!(
        matches!(
            deleted,
            Completion::LocalProfileDeletion(LocalProfileDeletion::Deleted(_))
        ),
        "{deleted:?}"
    );
    account.converge("a Profile deleted on A");
    assert_eq!(account.natives(0), ["Person 1"]);
    assert_eq!(account.natives(1), ["Person 1"]);
    assert!(
        account.devices[1]
            .host
            .deletions
            .iter()
            .any(|(_, _, lookup)| !lookup),
        "{:?}",
        account.devices[1].host.deletions
    );
    let view = account.view(1);
    assert_eq!(view.profiles, ["\"Person 1\" available=true"]);
    assert!(
        !view.spaces.iter().any(|space| space.contains("Desk")),
        "{view:#?}"
    );
}

/// A rule of the default Space reaches the other device. Found by these
/// witnesses on 2026-11-22: the rule family asked for a mapping row of the
/// reserved identity `default-space`, which no flow of the core writes, so
/// such a rule waited as held outbound input for good and never landed.
/// Fixed 2026-11-23: the rule family takes the reserved identity as the
/// alias of the device's default Space, as the bookmark family does
/// (`owned_rules::default_alias`).
#[test]
fn a_rule_of_the_default_space_reaches_the_other_device() {
    let mut account = Replicas::new(2);
    account.change(
        0,
        Command::EditRules(phi_core::rules::Request {
            creates: vec![phi_core::rules::Create {
                content: rule("default.test", "/", true),
                target: phi_core::rules::Target::Default,
                index: None,
            }],
            ..Default::default()
        }),
    );
    account.converge("a rule of the default Space made on A");
}

/// Found by these witnesses on 2026-11-22 (finding 2): a Space that arrived
/// empty had no bookmark root on the device that it arrived on, because the
/// bookmark landing made the root only with the Space's first arriving
/// bookmark, so `CreateBookmark` with `UseRoot` there was refused as
/// `InvalidParent`. Fixed 2026-11-23: the landing of a Space makes its root
/// (`data_sync_bookmark_write.rs`, `space_root`).
#[test]
fn a_bookmark_is_made_in_a_space_that_arrived_empty() {
    let mut account = Replicas::new(2);
    account.make_space(0, "Desk");
    account.converge("a Space made on A");
    let desk = account.on(1, |device, plan| device.space_named(plan, "Desk"));
    account.change(
        1,
        Command::CreateBookmark(bookmark(
            &tree(&desk),
            Parent::UseRoot,
            "Lamp",
            "https://lamp.test/",
        )),
    );
    account.converge("a bookmark in an arrived Space on B");
}
