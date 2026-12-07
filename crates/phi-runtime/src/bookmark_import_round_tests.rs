//! An imported chunk across two devices of one account: its round publishes
//! the kept rows, and the other device gets them after its round.
use super::*;
use crate::tests::bookmark_import::chunk;
use phi_core::bookmarks::movement::Parent;
use phi_store::data::read::Bookmark;

impl Host {
    /// The folders titled `title`, each with its children's titles.
    fn imported_folders(&mut self, title: &str) -> Vec<Vec<String>> {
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
fn the_other_device_gets_the_imported_rows_after_its_round() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    first.next_operation += 1;
    let ticket = first
        .runtime
        .submit(
            first.handle,
            Work::Execute(Box::new(Request {
                operation: operation(first.next_operation),
                store: first.store,
                expected_revision: None,
                command: chunk(Parent::UseRoot),
            })),
        )
        .unwrap();
    let answer = loop {
        match next(&first.runtime, first.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::BookmarksImported(answer),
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
    assert_eq!(
        second.imported_folders("Imported From Arc"),
        [vec!["One".to_owned(), "Split".to_owned()]]
    );
}
