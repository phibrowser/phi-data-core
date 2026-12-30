//! The custom icon of a Pin on two enrolled replicas (ABI 1.37): it is
//! device-local, so a write publishes nothing and changes nothing on the
//! other device, and a landed change of the Pin keeps the icon. The Mac's
//! Pin entity has no icon field (`PhiPinTabEntity`, read at Mac `461fd42d`).
use super::*;
use crate::data::{
    pin_icon::PinIcon,
    read::{Content, Family},
};
use phi_core::{
    bookmarks::creation::UrlInput,
    pins::{self, Owner},
};

fn icons(store: &Store<'_, '_>) -> Vec<(String, Option<String>)> {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins.into_iter().map(|p| (p.title, p.icon)).collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_pin_icon_publishes_nothing_and_survives_a_landed_change() {
    with_pair_in(1, |a, ka, b, kb, server, ops| {
        let owner = Owner::Profile(LocalProfileId::new("Default".into()).unwrap());
        let generation = a.inspect_pin_scope(a.token()).unwrap().unwrap().generation;
        let run = |store: &mut Store<'_, '_>, ops: &mut Operations, command: Command| {
            store
                .execute_at(
                    store.token(),
                    &Request {
                        store: store.token.store,
                        operation: ops.next(),
                        expected_revision: None,
                        command,
                    },
                    date(),
                )
                .unwrap()
        };
        let Outcome::Created { ids, .. } = run(
            a,
            ops,
            Command::CreatePins(pins::Create {
                owner: owner.clone(),
                scope_generation: generation,
                entries: vec![pins::NewPin {
                    title: "Rocket".into(),
                    url: UrlInput::Serialized("https://rocket.test/".into()),
                    partner: None,
                    layout: None,
                    panes: Vec::new(),
                }],
                index: None,
            }),
        ) else {
            panic!()
        };
        let pin = ids[0].clone();
        replica::settle(a, ka, b, kb, server, ops, 25);
        let on_server = served(server);
        let b_view = replica::projection(b);

        assert!(matches!(
            a.set_pin_icon(a.token(), &pin, Some("emoji:1F680"))
                .unwrap(),
            PinIcon::Set(_)
        ));
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(served(server), on_server, "the icon published nothing");
        assert_eq!(replica::projection(b), b_view, "B changed nothing");
        assert_eq!(icons(b), [("Rocket".into(), None)]);
        assert_eq!(icons(a), [("Rocket".into(), Some("emoji:1F680".into()))]);

        // B renames the Pin; A lands the change and keeps its icon.
        let b_pin = match b.read(b.token(), Family::Pins).unwrap().content {
            Content::Pins { pins, .. } => pins[0].id.clone(),
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            run(
                b,
                ops,
                Command::EditPin(pins::Edit {
                    id: b_pin,
                    owner,
                    scope_generation: generation,
                    title: Some("Rocket two".into()),
                    url: None,
                }),
            ),
            Outcome::Changed(_)
        ));
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(
            icons(a),
            [("Rocket two".into(), Some("emoji:1F680".into()))]
        );
        assert_eq!(icons(b), [("Rocket two".into(), None)]);
    })
}

/// ABI 1.74: a change of a bookmark's pages on another device keeps each icon
/// with its page, and the icons themselves publish nothing.
#[test]
fn the_icons_of_a_bookmark_follow_its_pages_through_a_landed_change() {
    use crate::data::row_icons::{Icons, IconsSet};
    use phi_core::{
        bookmarks::{
            creation::{CreateBookmark, SecondaryBookmark},
            editing::{EditBookmark, Patch},
            movement::{Destination, Parent},
        },
        commands::EmptyTitle,
    };
    fn rows(store: &Store<'_, '_>) -> Vec<crate::data::read::Bookmark> {
        match store
            .read(store.token(), Family::Bookmarks)
            .unwrap()
            .content
        {
            Content::Bookmarks(rows) => rows,
            other => panic!("{other:?}"),
        }
    }
    fn split(store: &Store<'_, '_>) -> crate::data::read::Bookmark {
        rows(store)
            .into_iter()
            .find(|row| row.title == "Split")
            .unwrap()
    }
    with_pair_in(1, |a, ka, b, kb, server, ops| {
        // The Space that the two replicas share.
        let owner = rows(a)
            .into_iter()
            .map(|row| row.owner)
            .find(|owner| owner.space != SpaceRef::Default)
            .unwrap();
        let url = |url: &str| UrlInput::Serialized(url.into());
        let run = |store: &mut Store<'_, '_>, ops: &mut Operations, command: Command| {
            let request = Request {
                store: store.token.store,
                operation: ops.next(),
                expected_revision: None,
                command,
            };
            let outcome = store.execute_at(store.token(), &request, date()).unwrap();
            assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
        };
        run(
            a,
            ops,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: url("https://a.test/"),
                title: Some("Split".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: Some(SecondaryBookmark {
                    url: url("https://b.test/"),
                    title: None,
                    layout: None,
                }),
                assets: [None, None],
                destination: Destination {
                    owner,
                    parent: Parent::UseRoot,
                },
                index: None,
            }),
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let on_server = served(server);
        let icon = |value: &str| Some(value.to_owned());
        let id = split(a).id;
        assert!(matches!(
            a.set_row_icons(
                a.token(),
                &id,
                &Icons::Bookmark {
                    panes: vec![icon("emoji:a"), None],
                    split: icon("phi:split"),
                },
            )
            .unwrap(),
            IconsSet::Set { .. }
        ));
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(served(server), on_server, "the icons published nothing");
        assert_eq!(split(b).split_icon, None);

        let edit = |row: crate::data::read::Bookmark, first: &str, secondary_url| {
            Command::EditBookmark(EditBookmark {
                id: row.id,
                owner: row.owner,
                title: None,
                url: Some(url(first)),
                empty_title: EmptyTitle::Preserve,
                secondary_url,
                secondary_title: Patch::Keep,
                layout: Patch::Keep,
                icon: None,
                assets: [Patch::Keep, Patch::Keep],
                extra_panes: Patch::Keep,
            })
        };
        let swap = edit(
            split(b),
            "https://b.test/",
            Patch::Set(url("https://a.test/")),
        );
        run(b, ops, swap);
        replica::settle(a, ka, b, kb, server, ops, 25);
        let landed = split(a);
        assert_eq!(landed.url, "https://b.test/");
        assert_eq!(landed.icon, "default");
        assert_eq!(landed.pane_icons, [icon("emoji:a")]);
        assert_eq!(landed.split_icon, icon("phi:split"));

        run(b, ops, edit(split(b), "https://b.test/", Patch::Clear));
        replica::settle(a, ka, b, kb, server, ops, 25);
        let landed = split(a);
        assert_eq!(landed.secondary_url, None);
        assert_eq!((landed.pane_icons, landed.split_icon), (Vec::new(), None));
    })
}
