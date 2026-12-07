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
