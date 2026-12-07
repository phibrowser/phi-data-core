//! A Pin import is, for each listed owner, the `CreatePins` of its kept
//! entries; its rows, planned IDs and lineage ordinals follow from the
//! request alone; and the request is checked as the command states.
use phi_core::{
    bookmarks::{creation::UrlInput, import::RowFate},
    commands::Rejection,
    ids::{Generation, LocalProfileId, LocalSpaceId, OperationId, StoreId, generate_local_tab_id},
    pins::{
        NewPin, Owner,
        import::{CopyOwner, ImportPins, ImportedPin, MAX_IMPORTED_PIN_ROWS, SecondPage},
    },
};

fn space(id: &str) -> Owner {
    Owner::Space {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: phi_core::commands::SpaceRef::Space(LocalSpaceId::new(id.into()).unwrap()),
    }
}
fn owner(owner: Owner, index: Option<i64>) -> CopyOwner {
    CopyOwner {
        owner,
        scope_generation: Generation::new(2).unwrap(),
        index,
    }
}
fn entry(title: &str, url: &str, second: Option<(&str, &str)>) -> ImportedPin {
    ImportedPin {
        title: title.into(),
        url: UrlInput::Serialized(url.into()),
        layout: second.map(|_| "horizontal".into()),
        second: second.map(|(title, url)| SecondPage {
            title: title.into(),
            url: UrlInput::Serialized(url.into()),
        }),
    }
}
const REFUSED: &str = "https://a/a b";
fn command() -> ImportPins {
    ImportPins {
        entries: vec![
            entry("A", "https://a.test/", None),
            entry("B", "https://b.test/", Some(("B2", "https://b2.test/"))),
            entry("Bad", REFUSED, Some(("Fine", "https://fine.test/"))),
            entry("C", "https://c.test/", Some(("C2", REFUSED))),
        ],
        owners: vec![owner(space("s1"), None), owner(space("s2"), Some(0))],
    }
}

#[test]
fn each_owner_gets_the_create_pins_of_the_kept_entries() {
    let command = command();
    assert_eq!(
        command.fates(),
        [
            RowFate::default(),
            RowFate::default(),
            RowFate {
                skipped: true,
                second_pane_dropped: false
            },
            RowFate {
                skipped: false,
                second_pane_dropped: true
            },
        ]
    );
    let creates = command.creates();
    assert_eq!(creates.len(), 2);
    for (n, copies) in creates.iter().enumerate() {
        assert_eq!(copies.owner, n);
        assert_eq!(copies.create.owner, command.owners[n].owner);
        assert_eq!(copies.create.index, command.owners[n].index);
        assert_eq!(copies.create.scope_generation, Generation::new(2).unwrap());
        let pin = |title: &str, url: &str, partner, layout: Option<&str>| NewPin {
            panes: Vec::new(),
            title: title.into(),
            url: UrlInput::Serialized(url.into()),
            partner,
            layout: layout.map(str::to_owned),
        };
        assert_eq!(
            copies.create.entries,
            [
                pin("A", "https://a.test/", None, None),
                pin("B", "https://b.test/", Some(2), Some("horizontal")),
                pin("B2", "https://b2.test/", Some(1), Some("horizontal")),
                pin("C", "https://c.test/", None, None),
            ]
        );
        assert_eq!(copies.rows, [(0, false), (1, false), (1, true), (3, false)]);
    }
    // Every named row in answer order, with two ordinals for each entry and
    // owner and two lineage ordinals for each entry.
    assert_eq!(
        command.rows(),
        [
            (0, 0, false),
            (0, 1, false),
            (1, 0, false),
            (1, 0, true),
            (1, 1, false),
            (1, 1, true),
            (2, 0, false),
            (2, 0, true),
            (2, 1, false),
            (2, 1, true),
            (3, 0, false),
            (3, 0, true),
            (3, 1, false),
            (3, 1, true),
        ]
    );
    assert_eq!(command.row_ordinal(1, 1, true), 7);
    assert_eq!(ImportPins::lineage_ordinal(3, true), 7);
    let store = StoreId::from_bytes([2; 16]);
    let operation = OperationId::from_bytes([9; 16]);
    assert_eq!(
        command.planned(store, operation),
        command
            .rows()
            .into_iter()
            .map(|(e, o, s)| generate_local_tab_id(store, operation, command.row_ordinal(e, o, s)))
            .collect::<Vec<_>>()
    );
    // Every entry skipped: no owner gets a `CreatePins`.
    let mut skipped = command.clone();
    skipped.entries = vec![entry("Bad", REFUSED, None)];
    assert!(skipped.creates().is_empty());
}

#[test]
fn a_request_that_is_not_as_the_command_states_is_refused() {
    let refused = |change: &dyn Fn(&mut ImportPins)| {
        let mut command = command();
        change(&mut command);
        command.check().err()
    };
    let state = Some(Rejection::InvalidState);
    assert_eq!(refused(&|_| {}), None);
    assert_eq!(refused(&|c| c.entries.clear()), state);
    assert_eq!(refused(&|c| c.owners.clear()), state);
    assert_eq!(
        refused(&|c| c.entries =
            vec![entry("A", "https://a.test/", None); MAX_IMPORTED_PIN_ROWS / 4 + 1]),
        state
    );
    assert_eq!(
        refused(
            &|c| c.entries = vec![entry("A", "https://a.test/", None); MAX_IMPORTED_PIN_ROWS / 4]
        ),
        None
    );
    assert_eq!(
        refused(&|c| c.entries[0].layout = Some("vertical".into())),
        state
    );
    assert_eq!(refused(&|c| c.owners[1].owner = space("s1")), state);
    assert_eq!(
        refused(&|c| c.owners[1] = owner(space("s1"), Some(3))),
        state
    );
    assert_eq!(
        refused(
            &|c| c.owners[1].owner = Owner::Profile(LocalProfileId::new("Default".into()).unwrap())
        ),
        state
    );
    // Two Profiles at Profile scope are two owners.
    assert_eq!(
        refused(&|c| {
            c.owners = vec![
                owner(
                    Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
                    None,
                ),
                owner(
                    Owner::Profile(LocalProfileId::new("Other".into()).unwrap()),
                    None,
                ),
            ]
        }),
        None
    );
}
