//! The device-local images across two devices of one account: a write
//! publishes nothing and changes nothing on the other device, and a row that
//! a pull lands has no image until the host backfills it.
use super::*;
use phi_core::{
    bookmarks::creation::{LocalAsset, UrlInput},
    ids::{Generation, LocalTabId},
    pins::{self, Owner, Scope},
};
use phi_store::data::images::{ImageOutcome, ImageWrite, PaneImage, RowImages};

/// A Pin as these witnesses read it: its ID, title, image presence and
/// revision.
type ImagePin = (LocalTabId, String, [bool; 2], i64);

impl Host {
    /// The Pins family: its scope, its generation, and its Pins.
    fn pins_images(&mut self) -> (Scope, i64, Vec<ImagePin>) {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Pins))
            .unwrap();
        match self.answered(ticket) {
            Completion::Snapshot(snapshot) => match snapshot.content {
                Content::Pins {
                    scope,
                    generation,
                    pins,
                    ..
                } => (
                    scope,
                    generation.get(),
                    pins.into_iter()
                        .map(|p| (p.id, p.title, p.images, p.revision))
                        .collect(),
                ),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    /// The answer to `ticket`, doing every effect before it.
    fn answered(&mut self, ticket: Ticket) -> Completion {
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return completion,
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn sets_image(
        &mut self,
        row: &LocalTabId,
        bytes: &[u8],
        only_if_missing: bool,
    ) -> ImageOutcome {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::SetRowImages {
                    store: self.store,
                    writes: vec![ImageWrite {
                        row: row.clone(),
                        pane: 0,
                        image: Some(LocalAsset::Encoded(bytes.to_vec())),
                        only_if_missing,
                        expected_url: None,
                    }],
                },
            )
            .unwrap();
        match self.answered(ticket) {
            Completion::RowImagesWritten(mut written) => written.outcomes.remove(0),
            other => panic!("{other:?}"),
        }
    }

    fn image_of(&mut self, row: &LocalTabId) -> PaneImage {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::ReadRowImages {
                    store: self.store,
                    rows: vec![row.clone()],
                },
            )
            .unwrap();
        match self.answered(ticket) {
            Completion::RowImages(mut read) => match read.rows.remove(0) {
                RowImages::Found {
                    panes: [primary, _],
                    ..
                } => primary,
                RowImages::NotFound => panic!("not found"),
            },
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn an_image_on_one_device_publishes_nothing_and_a_pulled_row_has_none_until_backfilled() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    // The first device makes a Pin, and its round publishes it.
    let (scope, generation, _) = first.pins_images();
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
                title: "Image".into(),
                url: UrlInput::UserText("image.test".into()),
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

    // The first device's host writes the Pin's image.
    assert_eq!(
        first.sets_image(&ids[0], &[1, 2, 3], false),
        ImageOutcome::Changed
    );
    let (_, _, ours) = first.pins_images();
    assert!(
        ours.iter()
            .any(|(id, _, images, _)| id == &ids[0] && *images == [true, false])
    );
    // Its next round has nothing to publish.
    let told = first.round_asks();
    assert!(!told.iter().any(|t| t.starts_with("commit")), "{told:?}");

    // The other device pulls the Pin, without an image.
    first.hands_over(&mut second);
    second.round_asks();
    let (_, _, theirs) = second.pins_images();
    let pulled: Vec<_> = theirs
        .iter()
        .filter(|(_, title, ..)| title == "Image")
        .cloned()
        .collect();
    assert_eq!(pulled.len(), 1, "{theirs:?}");
    let pulled_id = pulled[0].0.clone();
    assert_eq!(pulled[0].2, [false, false]);
    assert_eq!(second.image_of(&pulled_id), PaneImage::Absent);
    // Its host backfills it only if missing; a second backfill keeps it.
    assert_eq!(
        second.sets_image(&pulled_id, &[9], true),
        ImageOutcome::Changed
    );
    assert_eq!(
        second.sets_image(&pulled_id, &[8], true),
        ImageOutcome::Unchanged
    );
    assert_eq!(
        second.image_of(&pulled_id),
        PaneImage::Image(LocalAsset::Encoded(vec![9]))
    );
    // Its round publishes nothing either.
    let told = second.round_asks();
    assert!(!told.iter().any(|t| t.starts_with("commit")), "{told:?}");

    // The first device's image is its own.
    second.hands_over(&mut first);
    first.round_asks();
    assert_eq!(
        first.image_of(&ids[0]),
        PaneImage::Image(LocalAsset::Encoded(vec![1, 2, 3]))
    );
}
