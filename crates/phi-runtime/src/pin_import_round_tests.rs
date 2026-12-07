//! A Pin import across two devices of one account: its round publishes the
//! kept Pins, and the other device gets them after its round.
use super::*;
use crate::tests::pin_import::pin_entry;
use phi_core::{
    ids::Generation,
    pins::{
        Owner, Scope,
        import::{CopyOwner, ImportPins},
    },
};

impl Host {
    /// The titles of the Pins of the actual scope, in order, with whether
    /// each has a split partner; the scope and its generation.
    fn pin_titles(&mut self) -> (Scope, i64, Vec<(String, bool)>) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Pins {
                        scope,
                        generation,
                        pins,
                        ..
                    } => {
                        return (
                            scope,
                            generation.get(),
                            pins.into_iter()
                                .map(|p| (p.title, p.partner.is_some()))
                                .collect(),
                        );
                    }
                    other => panic!("{other:?}"),
                },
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
fn the_other_device_gets_the_imported_pins_after_its_round() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    let (scope, generation, _) = first.pin_titles();
    let owner = match scope {
        Scope::App => Owner::App,
        Scope::Profile => Owner::Profile(local("Default")),
        Scope::Space => Owner::Space {
            profile: local("Default"),
            space: SpaceRef::Default,
        },
    };
    first.next_operation += 1;
    let ticket = first
        .runtime
        .submit(
            first.handle,
            Work::Execute(Box::new(Request {
                operation: operation(first.next_operation),
                store: first.store,
                expected_revision: None,
                command: Command::ImportPins(ImportPins {
                    entries: vec![
                        pin_entry(
                            "Imported",
                            "https://imported.test/",
                            Some(("Imported second", "https://imported-two.test/")),
                        ),
                        pin_entry("Skipped", "https://a/a b", None),
                    ],
                    owners: vec![CopyOwner {
                        owner,
                        scope_generation: Generation::new(generation).unwrap(),
                        index: None,
                    }],
                }),
            })),
        )
        .unwrap();
    let answer = loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::PinsImported(answer),
            } if answered == ticket => break answer,
            Event::Changed { .. } | Event::Sync(_) => {}
            Event::Effect { token, effect } => {
                first.does(token, effect);
            }
            other => panic!("{other:?}"),
        }
    };
    assert!(
        matches!(answer.outcome, Outcome::Created { .. }),
        "{answer:?}"
    );
    let told = first.round_asks();
    assert!(told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    first.hands_over(&mut second);
    second.round_asks();
    let (_, _, theirs) = second.pin_titles();
    let imported: Vec<_> = theirs
        .into_iter()
        .filter(|(title, _)| title.starts_with("Imported") || title == "Skipped")
        .collect();
    assert_eq!(
        imported,
        [
            ("Imported".to_owned(), true),
            ("Imported second".to_owned(), true)
        ]
    );
}
