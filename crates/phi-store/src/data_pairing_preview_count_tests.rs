//! Adoption item (c): account-side preview counts for the replace comparison
//! card, driven through the real pairing preview against the synthetic service.
use super::replica_harness::Service;
use super::*;
use crate::data::{
    pairing_preview::{self as preview, AccountCounts},
    pairing_review::{self as review, Choices},
};
use phi_core::{
    keys::{DevicePrivateKey, SymmetricKey, seal_symmetric},
    pairing::preview_counts::ItemCounts,
    sync::prepared::EntityKey,
    wire::{
        BookmarkEntity, EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, ProfileEntity,
        SettingValue, SpaceEntity, UrlRuleEntity, commits::Kind,
    },
};

fn text(s: &str) -> Option<SettingValue> {
    Some(SettingValue::string(s, 1))
}
fn encode(kind: EntityKind) -> Vec<u8> {
    PhiEntity {
        kind: Some(kind),
        ..Default::default()
    }
    .encode()
}
fn profile(id: &str, name: &str) -> Vec<u8> {
    encode(EntityKind::Profile(ProfileEntity {
        profile_uuid: id.into(),
        name: text(name),
        ..Default::default()
    }))
}
fn space(id: &str, name: &str) -> Vec<u8> {
    encode(EntityKind::Space(SpaceEntity {
        space_uuid: id.into(),
        profile_uuid: text("p1"),
        name: text(name),
        ..Default::default()
    }))
}
fn agent_space(id: &str) -> Vec<u8> {
    encode(EntityKind::Space(SpaceEntity {
        space_uuid: id.into(),
        profile_uuid: text("p1"),
        name: text("R7"),
        icon_name: text("emoji:1F916"),
        color_hex: text("#5856D6"),
        ..Default::default()
    }))
}
fn bookmark(id: &str, parent: &str, space: &str, folder: bool) -> Vec<u8> {
    encode(EntityKind::Bookmark(BookmarkEntity {
        bookmark_uuid: id.into(),
        parent_uuid: text(parent),
        space_uuid: text(space),
        is_folder: folder,
        title: text(id),
        url: (!folder).then(|| SettingValue::string("https://example.com/", 1)),
        ..Default::default()
    }))
}
fn pin(id: &str, owner: PinOwner) -> Vec<u8> {
    encode(EntityKind::PinTab(PinTabEntity {
        pin_uuid: id.into(),
        owner,
        url: text("https://example.com/"),
        ..Default::default()
    }))
}
fn rule(id: &str, target: &str, host: &str) -> Vec<u8> {
    encode(EntityKind::UrlRule(UrlRuleEntity {
        rule_uuid: id.into(),
        host: text(host),
        target_space_uuid: text(target),
        ..Default::default()
    }))
}
fn tag(payload: &[u8]) -> String {
    EntityKey::from_payload(payload).unwrap().tag().unwrap()
}
/// The account's Profile `p1`, its Spaces `s1`/`s2`, one refused Agent Space,
/// and two of each counted kind that land.
fn account() -> Service {
    let mut server = Service::default();
    server.seed(Kind::Profile, &profile("p1", "Work"));
    server.seed(Kind::Space, &space("s1", "One"));
    server.seed(Kind::Space, &space("s2", "Two"));
    server.seed(Kind::Space, &agent_space("agent"));
    server.seed(Kind::Bookmark, &bookmark("folder", "", "s1", true));
    server.seed(Kind::Bookmark, &bookmark("child", "folder", "s1", false));
    server.seed(Kind::Bookmark, &bookmark("top", "", "s2", false));
    server.seed(Kind::Pin, &pin("app-pin", PinOwner::App));
    server.seed(Kind::Pin, &pin("space-pin", PinOwner::Space("s1".into())));
    server.seed(Kind::UrlRule, &rule("r1", "s1", "one.example"));
    server.seed(Kind::UrlRule, &rule("r2", "default-space", "two.example"));
    server
}
fn delete(server: &mut Service, payload: &[u8]) {
    server.rows.get_mut(&tag(payload)).unwrap().deleted = true;
}
fn items(bookmarks: usize, pins: usize, rules: usize) -> Option<ItemCounts> {
    Some(ItemCounts {
        bookmarks,
        pins,
        rules,
    })
}
/// The real preview flow: registry list, one envelope, then GetUpdates pages
/// from the service, two entities per page.
fn run_preview(
    store: &mut Store<'_, '_>,
    keys: &(
        DevicePrivateKey,
        registration::DeviceAuthorization,
        SymmetricKey,
    ),
    server: &Service,
    now: u64,
) -> preview::Handle {
    let (private, proof, ark) = keys;
    let h = store
        .start_pairing_preview(store.token(), OperationId::from_bytes([21; 16]), proof, now)
        .unwrap();
    let a = store
        .issue_pairing_profile_list(store.token(), &h, now)
        .unwrap();
    store
        .finish_pairing_profile_list(
            a,
            preview::HttpResponse {
                status: 200,
                body: br#"[{"profile_uuid":"p1"}]"#,
            },
            now,
        )
        .unwrap();
    let a = store
        .issue_pairing_profile_key(store.token(), &h, 0, now)
        .unwrap();
    store
        .finish_pairing_profile_key(
            a,
            preview::HttpResponse {
                status: 200,
                body: &pairing_preview_tests::envelope("p1", "Work", ark),
            },
            private,
            now,
        )
        .unwrap();
    loop {
        let a = store.issue_pairing_page(store.token(), &h, now).unwrap();
        let body = server.pull(a.body(), 2);
        let response = preview::HttpResponse {
            status: 200,
            body: &body,
        };
        if store
            .finish_pairing_page(a, response, private, now)
            .unwrap()
        {
            return h;
        }
    }
}
fn open() -> Fixture {
    Fixture::new()
}
fn keys(
    store: &mut Store<'_, '_>,
) -> (
    DevicePrivateKey,
    registration::DeviceAuthorization,
    SymmetricKey,
) {
    let (private, _, proof, ark) = pairing_preview_tests::setup(store);
    (private, proof, ark)
}

#[test]
fn account_counts_cover_a_seeded_account_end_to_end() {
    let f = open();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let keys = keys(&mut store);
    let mut server = account();
    let h = run_preview(&mut store, &keys, &server, 0);
    assert_eq!(
        store.pairing_preview(store.token(), &h).unwrap().counts(),
        AccountCounts {
            profiles: 1,
            // s1, s2 and the default Space; the Agent Space is refused.
            spaces: 3,
            items: items(2, 2, 2),
        }
    );
    // A tombstone at the highest version removes the item; a deleted Space
    // takes its bookmarks, Space-owned pins and rules with it.
    delete(&mut server, &bookmark("top", "", "s2", false));
    delete(&mut server, &space("s1", "One"));
    let h = run_preview(&mut store, &keys, &server, 1);
    assert_eq!(
        store.pairing_preview(store.token(), &h).unwrap().counts(),
        AccountCounts {
            profiles: 1,
            spaces: 2,
            items: items(0, 1, 1),
        }
    );
}

#[test]
fn account_counts_are_unknown_when_the_service_holds_an_unreadable_entity() {
    let f = open();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let keys = keys(&mut store);
    let mut server = account();
    let payload = pin("sealed-elsewhere", PinOwner::App);
    server.seed(Kind::Pin, &payload);
    let other = SymmetricKey::from_bytes(&[7; 32]).unwrap();
    server.rows.get_mut(&tag(&payload)).unwrap().specifics =
        phi_core::wire::commits::specifics(&seal_symmetric(&payload, &other).unwrap()).unwrap();
    let h = run_preview(&mut store, &keys, &server, 0);
    let counts = store.pairing_preview(store.token(), &h).unwrap().counts();
    // Profiles and Spaces are always counted; every item kind is unknown.
    assert_eq!(
        counts,
        AccountCounts {
            profiles: 1,
            spaces: 3,
            items: None,
        }
    );
}

#[test]
fn a_rule_targeting_a_refused_space_does_not_count() {
    let f = open();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let keys = keys(&mut store);
    let mut server = account();
    server.seed(Kind::UrlRule, &rule("r-agent", "agent", "agent.example"));
    server.seed(
        Kind::Pin,
        &pin("agent-pin", PinOwner::Space("agent".into())),
    );
    server.seed(Kind::Bookmark, &bookmark("agent-bm", "", "agent", false));
    let h = run_preview(&mut store, &keys, &server, 0);
    assert_eq!(
        store
            .pairing_preview(store.token(), &h)
            .unwrap()
            .counts()
            .items,
        items(2, 2, 2)
    );
}

#[test]
fn the_counting_preview_writes_nothing_durable() {
    let f = open();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let keys = keys(&mut store);
    let mut server = account();
    delete(&mut server, &bookmark("top", "", "s2", false));
    let before = f.scan();
    let h = run_preview(&mut store, &keys, &server, 0);
    assert_eq!(
        store
            .pairing_preview(store.token(), &h)
            .unwrap()
            .counts()
            .items,
        items(1, 2, 2)
    );
    // Every table, sync_state, cursors and journals are byte-identical.
    assert_eq!(f.scan(), before);
    store.cancel_pairing_preview(store.token(), &h).unwrap();
    assert_eq!(f.scan(), before);
}

#[test]
fn item_edits_between_review_and_confirmation_keep_consent_but_space_or_profile_changes_refuse() {
    enum Edit {
        Items,
        ItemDeletion,
        Space,
        Profile,
    }
    for edit in [Edit::Items, Edit::ItemDeletion, Edit::Space, Edit::Profile] {
        let f = open();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let keys = keys(&mut store);
        let mut server = account();
        let before = f.scan();
        let scan = run_preview(&mut store, &keys, &server, 0);
        let original = store
            .pairing_preview(store.token(), &scan)
            .unwrap()
            .counts();
        let a = store.issue_pairing_review(store.token(), &scan, 1).unwrap();
        let h = store
            .finish_pairing_review(a, pairing_review_tests::inventory(), 2)
            .unwrap();
        let choices = store
            .choose_pairing(store.token(), &h, Choices::default(), 3)
            .unwrap();
        match edit {
            Edit::Items => {
                server.seed(Kind::Bookmark, &bookmark("added", "", "s1", false));
                server.seed(Kind::Pin, &pin("added-pin", PinOwner::App));
                server.seed(Kind::UrlRule, &rule("r1", "", "edited.example"));
            }
            // Every tombstone hash was reviewed evidence before the counts
            // existed (and is in the persisted review digest), so an item
            // deletion still refuses, unchanged.
            Edit::ItemDeletion => delete(&mut server, &pin("app-pin", PinOwner::App)),
            Edit::Space => server.seed(Kind::Space, &space("s2", "Renamed")),
            Edit::Profile => server.seed(Kind::Profile, &profile("p1", "Renamed")),
        }
        let fresh = run_preview(&mut store, &keys, &server, 4);
        let counts = store
            .pairing_preview(store.token(), &fresh)
            .unwrap()
            .counts();
        let attempt = store.issue_pairing_confirmation(store.token(), &choices, &fresh, 5);
        match edit {
            Edit::Items => {
                assert_eq!(counts.items, items(3, 3, 1));
                assert_ne!(counts, original);
                let confirmed = store
                    .finish_pairing_confirmation(
                        attempt.unwrap(),
                        pairing_review_tests::inventory(),
                        6,
                    )
                    .unwrap();
                store
                    .validate_pairing_confirmation(store.token(), &confirmed, 7)
                    .unwrap();
            }
            Edit::ItemDeletion => {
                assert_eq!(counts.items, items(2, 1, 2));
                assert!(matches!(
                    attempt,
                    Err(Error::PairingReview(review::Refusal::Changed))
                ));
            }
            Edit::Space | Edit::Profile => {
                assert_eq!(counts, original);
                assert!(matches!(
                    attempt,
                    Err(Error::PairingReview(review::Refusal::Changed))
                ));
            }
        }
        assert_eq!(f.scan(), before);
    }
}
