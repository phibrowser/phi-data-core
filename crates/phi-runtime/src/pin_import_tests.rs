//! The import of another browser's Pins through the runtime, on a mount that
//! has no sync and the native Profile scope: the answer by entry and owner,
//! one change, the read model, and the repeated operation.
use super::*;
use crate::{ImportedPinAnswer, PinsImported};
use phi_core::{
    bookmarks::{creation::UrlInput, import::RowFate},
    commands::PlannedIds,
    ids::Generation,
    pins::{
        Owner,
        import::{CopyOwner, ImportPins, ImportedPin, SecondPage},
    },
};

pub(crate) fn pin_entry(title: &str, url: &str, second: Option<(&str, &str)>) -> ImportedPin {
    ImportedPin {
        title: title.into(),
        url: UrlInput::Serialized(url.into()),
        layout: second.map(|_| "vertical".into()),
        second: second.map(|(title, url)| SecondPage {
            title: title.into(),
            url: UrlInput::Serialized(url.into()),
        }),
    }
}
/// A split entry, a refused entry and an entry whose second page is refused,
/// for the Profile `Default` at generation 0.
pub(crate) fn pins_command() -> Command {
    Command::ImportPins(ImportPins {
        entries: vec![
            pin_entry(
                "B",
                "https://b.test/",
                Some(("B second", "https://b-two.test/")),
            ),
            pin_entry("Bad", "https://a/a b", None),
            pin_entry("C", "https://c.test/", Some(("Gone", "https://a/a b"))),
        ],
        owners: vec![CopyOwner {
            owner: Owner::Profile(default_profile()),
            scope_generation: Generation::new(0).unwrap(),
            index: None,
        }],
    })
}
pub(crate) fn pins_imported(
    runtime: &Runtime,
    handle: Handle,
    request: Request,
) -> (Vec<(i64, Vec<Family>)>, PinsImported) {
    let ticket = runtime
        .submit(handle, Work::Execute(Box::new(request)))
        .unwrap();
    let mut changes = Vec::new();
    loop {
        match next(runtime, handle) {
            Event::Changed { revision, families } => changes.push((revision.get(), families)),
            Event::Completed {
                ticket: answered,
                completion: Completion::PinsImported(answer),
            } if answered == ticket => return (changes, answer),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_pin_import_answers_each_entry_in_one_change_and_a_repeat_answers_the_same() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    assert!(matches!(
        run(&runtime, handle, store, 1, first_rows()),
        Outcome::Changed(_)
    ));
    while polled(&runtime, handle, Duration::from_millis(100)).is_some() {}
    let request = Request {
        operation: operation(4),
        store,
        expected_revision: None,
        command: pins_command(),
    };
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    // B and its second page, Bad, C and its second page.
    assert_eq!(planned.len(), 5);
    let (changes, answer) = pins_imported(&runtime, handle, request.clone());
    let Outcome::Created { revision, ids } = &answer.outcome else {
        panic!("{answer:?}")
    };
    assert_eq!(
        ids,
        &[planned[0].clone(), planned[1].clone(), planned[3].clone()]
    );
    let fate = |skipped, second_pane_dropped| RowFate {
        skipped,
        second_pane_dropped,
    };
    assert_eq!(
        answer.entries,
        [
            ImportedPinAnswer {
                fate: fate(false, false),
                copies: vec![(planned[0].clone(), Some(planned[1].clone()))],
            },
            ImportedPinAnswer {
                fate: fate(true, false),
                copies: Vec::new(),
            },
            ImportedPinAnswer {
                fate: fate(false, true),
                copies: vec![(planned[3].clone(), None)],
            },
        ]
    );
    assert_eq!(changes, [(revision.get(), vec![Family::Pins])]);
    // The read model shows the pair linked and C alone, after the scope's
    // earlier Pins.
    let read = runtime.submit(handle, Work::Read(Family::Pins)).unwrap();
    let Event::Completed {
        ticket,
        completion: Completion::Snapshot(snapshot),
    } = next(&runtime, handle)
    else {
        panic!()
    };
    assert_eq!(ticket, read);
    let Content::Pins { pins, .. } = snapshot.content else {
        panic!()
    };
    let shown: Vec<(&str, Option<&phi_core::ids::LocalTabId>)> = pins
        .iter()
        .map(|p| (p.title.as_str(), p.partner.as_ref()))
        .collect();
    assert_eq!(
        shown,
        [
            ("B", Some(&planned[1])),
            ("B second", Some(&planned[0])),
            ("C", None)
        ]
    );
    // The same operation again: the receipt answers the same, and nothing is
    // announced.
    let (changes, again) = pins_imported(&runtime, handle, request);
    assert!(changes.is_empty(), "{changes:?}");
    assert_eq!(again, answer);
    // A command whose entries are all skipped: unchanged, no change.
    let (changes, skipped) = pins_imported(
        &runtime,
        handle,
        Request {
            operation: operation(5),
            store,
            expected_revision: None,
            command: Command::ImportPins(ImportPins {
                entries: vec![pin_entry("Bad", "https://a/a b", None)],
                owners: vec![CopyOwner {
                    owner: Owner::Profile(default_profile()),
                    scope_generation: Generation::new(0).unwrap(),
                    index: None,
                }],
            }),
        },
    );
    assert!(changes.is_empty(), "{changes:?}");
    assert!(matches!(skipped.outcome, Outcome::Unchanged(_)));
}
