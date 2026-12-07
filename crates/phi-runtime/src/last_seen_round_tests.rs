//! The device-local last seen across two devices of one account: a mark
//! publishes nothing and changes nothing on the other device.
use super::*;
use phi_core::{
    bookmarks::creation::UrlInput,
    ids::{Generation, LocalTabId},
    pins::{self, Owner, Scope},
};

/// A Pin as these witnesses read it: its ID, title and last seen.
type SeenPin = (LocalTabId, String, Option<i64>);

impl Host {
    /// The Pins family: its scope, its generation, and per Pin its ID, title
    /// and last seen.
    fn pins_seen(&mut self) -> (Scope, i64, Vec<SeenPin>) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => {
                    return match snapshot.content {
                        Content::Pins {
                            scope,
                            generation,
                            pins,
                            ..
                        } => (
                            scope,
                            generation.get(),
                            pins.into_iter()
                                .map(|p| (p.id, p.title, p.last_seen_ms))
                                .collect(),
                        ),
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
}

#[test]
fn a_mark_on_one_device_publishes_nothing_and_changes_nothing_on_the_other() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    // The first device makes a Pin, and its round publishes it.
    let (scope, generation, _) = first.pins_seen();
    let owner = match scope {
        Scope::App => Owner::App,
        Scope::Profile => Owner::Profile(local("Default")),
        Scope::Space => Owner::Space {
            profile: local("Default"),
            space: SpaceRef::Default,
        },
    };
    first.next_operation += 1;
    let created = run(
        &first.runtime,
        first.handle,
        first.store,
        first.next_operation,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: Generation::new(generation).unwrap(),
            entries: vec![pins::NewPin {
                panes: Vec::new(),
                title: "Seen".into(),
                url: UrlInput::UserText("seen.test".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    );
    let Outcome::Created { ids, .. } = created else {
        panic!("{created:?}")
    };
    let told = first.round_asks();
    assert!(told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    first.hands_over(&mut second);
    second.round_asks();
    let (_, _, theirs) = second.pins_seen();
    let before: Vec<_> = theirs
        .iter()
        .filter(|(_, title, _)| title == "Seen")
        .cloned()
        .collect();
    assert_eq!(before.len(), 1, "{theirs:?}");
    assert_eq!(before[0].2, None);
    second.hands_over(&mut first);

    // The user opens the Pin on the first device.
    let ticket = first
        .runtime
        .submit(
            first.handle,
            Work::MarkRowSeen {
                store: first.store,
                row: ids[0].clone(),
                seen_ms: 1_763_337_600_123,
            },
        )
        .unwrap();
    loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => {
                assert!(
                    matches!(completion, Completion::RowSeen(crate::RowSeen::Marked(_))),
                    "{completion:?}"
                );
                break;
            }
            Event::Changed { .. } | Event::Sync(_) => {}
            Event::Effect { token, effect } => {
                first.does(token, effect);
            }
            other => panic!("{other:?}"),
        }
    }
    let (_, _, ours) = first.pins_seen();
    assert!(
        ours.iter()
            .any(|(id, _, seen)| id == &ids[0] && *seen == Some(1_763_337_600_123))
    );
    // Its next round has nothing to publish.
    let told = first.round_asks();
    assert!(!told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    // The other device's round brings nothing for it.
    first.hands_over(&mut second);
    second.round_asks();
    let (_, _, theirs) = second.pins_seen();
    let after: Vec<_> = theirs
        .into_iter()
        .filter(|(_, title, _)| title == "Seen")
        .collect();
    assert_eq!(after, before);
}
