//! A copy of bookmark rows across two devices of one account: the other
//! device gets the copies after its round.
use super::*;
use crate::tests::{
    bookmark_cloning::{copy, folder, into_folder},
    pin_conversion::bookmark,
};
use phi_store::data::read::Bookmark;

impl Host {
    /// The folders titled `title`, each with its children's titles.
    fn folders(&mut self, title: &str) -> Vec<Vec<String>> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Bookmarks))
            .unwrap();
        let rows: Vec<Bookmark> = loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => match snapshot.content {
                    Content::Bookmarks(rows) => break rows,
                    other => panic!("{other:?}"),
                },
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        };
        rows.iter()
            .filter(|r| r.folder && r.title == title)
            .map(|f| {
                rows.iter()
                    .filter(|r| r.parent.as_ref() == Some(&f.id))
                    .map(|r| r.title.clone())
                    .collect()
            })
            .collect()
    }
}

#[test]
fn the_other_device_gets_the_copies_after_its_round() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    let made = |first: &mut Host, command: Command| {
        first.next_operation += 1;
        match run(
            &first.runtime,
            first.handle,
            first.store,
            first.next_operation,
            command,
        ) {
            Outcome::Created { ids, .. } => ids,
            other => panic!("{other:?}"),
        }
    };
    let f = made(&mut first, folder("Copied"))[0].clone();
    let b1 = made(
        &mut first,
        into_folder(bookmark("One", "https://one.test/", None), &f),
    )[0]
    .clone();
    let copies = made(&mut first, copy(&[(f, true), (b1, false)]));
    assert_eq!(copies.len(), 2);
    let told = first.round_asks();
    assert!(told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    first.hands_over(&mut second);
    second.round_asks();
    assert_eq!(
        second.folders("Copied"),
        [vec!["One".to_owned()], vec!["One".to_owned()]]
    );
}
