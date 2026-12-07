//! A folder with its bookmarks across two devices of one account: the other
//! device gets the folder and its bookmarks in order after its round.
use super::*;
use phi_store::data::read::Bookmark;

#[path = "setup_rejoin_tests.rs"]
mod rejoin;

impl Host {
    /// The Bookmarks family as this device reads it.
    fn bookmark_rows(&mut self) -> Vec<Bookmark> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Bookmarks))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => {
                    return match snapshot.content {
                        Content::Bookmarks(rows) => rows,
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

/// The folder titled `title` and its children's titles and URLs, in order.
fn folder_of(rows: &[Bookmark], title: &str) -> Option<Vec<(String, String)>> {
    let folder = rows.iter().find(|r| r.folder && r.title == title)?;
    Some(
        rows.iter()
            .filter(|r| r.parent.as_ref() == Some(&folder.id))
            .map(|r| (r.title.clone(), r.url.clone()))
            .collect(),
    )
}

#[test]
fn the_other_device_gets_the_folder_and_its_bookmarks_in_order_after_its_round() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    first.next_operation += 1;
    let command = crate::tests::folder_bookmarks::folder_with(&["a.test", "b.test", "c.test"]);
    let created = run(
        &first.runtime,
        first.handle,
        first.store,
        first.next_operation,
        Command::CreateFolderWithBookmarks(command),
    );
    let Outcome::Created { ids, .. } = created else {
        panic!("{created:?}")
    };
    assert_eq!(ids.len(), 4);
    let expected: Vec<(String, String)> = ["a", "b", "c"]
        .map(|n| (format!("https://{n}.test"), format!("https://{n}.test")))
        .to_vec();
    assert_eq!(
        folder_of(&first.bookmark_rows(), "Saved tabs"),
        Some(expected.clone())
    );
    assert_eq!(folder_of(&second.bookmark_rows(), "Saved tabs"), None);

    let told = first.round_asks();
    assert!(told.iter().any(|t| t.starts_with("commit")), "{told:?}");
    first.hands_over(&mut second);
    second.round_asks();
    assert_eq!(
        folder_of(&second.bookmark_rows(), "Saved tabs"),
        Some(expected)
    );
}
