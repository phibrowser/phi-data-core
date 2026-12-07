//! A conversion across two devices of one account: the other device gets the
//! creation and the deletion after its round.
use super::*;
use crate::tests::pin_conversion::{bookmark, to_pins};
use phi_core::pins::{Owner, Scope};

impl Host {
    /// One family as this device reads it, the device answering its effects.
    fn family(&mut self, family: Family) -> Content {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(family))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => return snapshot.content,
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }
    /// The titles of the bookmarks, and of the Pins with their scope.
    fn titles(&mut self) -> (Vec<String>, Vec<String>, Scope, i64) {
        let Content::Bookmarks(rows) = self.family(Family::Bookmarks) else {
            panic!()
        };
        let Content::Pins {
            scope,
            generation,
            pins,
            ..
        } = self.family(Family::Pins)
        else {
            panic!()
        };
        (
            rows.into_iter()
                .filter(|r| !r.folder)
                .map(|r| r.title)
                .collect(),
            pins.into_iter().map(|p| p.title).collect(),
            scope,
            generation.get(),
        )
    }
}

#[test]
fn the_other_device_gets_the_new_pins_and_loses_the_bookmarks_after_its_round() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    first.next_operation += 1;
    let made = run(
        &first.runtime,
        first.handle,
        first.store,
        first.next_operation,
        bookmark(
            "Converted",
            "https://converted.test/",
            Some("https://converted-b.test/"),
        ),
    );
    let Outcome::Created { ids, .. } = made else {
        panic!("{made:?}")
    };
    first.round_asks();
    first.hands_over(&mut second);
    second.round_asks();
    assert!(second.titles().0.contains(&"Converted".to_owned()));
    second.hands_over(&mut first);

    let (_, _, scope, generation) = first.titles();
    let target = match scope {
        Scope::App => Owner::App,
        Scope::Profile => Owner::Profile(local("Default")),
        Scope::Space => Owner::Space {
            profile: local("Default"),
            space: SpaceRef::Default,
        },
    };
    first.next_operation += 1;
    let converted = run(
        &first.runtime,
        first.handle,
        first.store,
        first.next_operation,
        to_pins(&[(ids[0].clone(), true)], target, generation),
    );
    assert!(
        matches!(converted, Outcome::Created { ref ids, .. } if ids.len() == 2),
        "{converted:?}"
    );
    let told = first.round_asks();
    assert!(told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    first.hands_over(&mut second);
    second.round_asks();
    let (bookmarks, pins, _, _) = second.titles();
    assert!(
        !bookmarks.contains(&"Converted".to_owned()),
        "{bookmarks:?}"
    );
    assert_eq!(
        pins.iter().filter(|t| *t == "Converted").count(),
        2,
        "{pins:?}"
    );
}
