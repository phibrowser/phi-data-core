//! Independent G3 acceptance probes: three replicas, permuted round orders,
//! unknown-field survival for every kind and commit transport failures.
use super::replica_harness::{self as replica, Operations, Service};
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        movement::{Destination, Owner, Parent},
    },
    commands::{EditSpace, EmptyTitle, RenameBookmark, SpaceRef},
    ids::{LocalProfileId, LocalRuleId, LocalSpaceId},
    pins,
    settings::Key,
    wire::{EntityKind, PhiEntity, Scalar, commits, value},
};

const INNER: [u8; 3] = [0xa0, 6, 0x07];
const OUTER: [u8; 3] = [0xa8, 6, 0x09];

fn command(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    command: Command,
    wall: i64,
) -> Outcome {
    let request = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command,
    };
    store
        .execute_at(
            store.token(),
            &request,
            LocalTimestamp::from_unix_milliseconds(wall),
        )
        .unwrap()
}
fn gen0() -> phi_core::ids::Generation {
    phi_core::ids::Generation::new(0).unwrap()
}
fn create_pins(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    tag: &str,
    wall: i64,
) -> Vec<LocalTabId> {
    let Outcome::Created { ids, .. } = command(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: pins::Owner::App,
            scope_generation: gen0(),
            entries: (0..2)
                .map(|n| pins::NewPin {
                    panes: Vec::new(),
                    title: format!("{tag} pin {n}"),
                    url: UrlInput::Serialized(format!("https://{tag}.test/{n}")),
                    partner: Some(1 - n),
                    layout: Some("horizontal".into()),
                })
                .collect(),
            index: Some(0),
        }),
        wall,
    ) else {
        panic!("pin create")
    };
    // Wider splits slice 6 part 2: `CreatePins` now states the pair's layout
    // "horizontal" as a `SplitLayout` intent, which publishes `split_layout`.
    // These G3 scenarios, and the frozen records derived from them (the P4
    // kind-32 v4 lock, the pre-R-g2-8b kind-31 record), are pairs created
    // before slice 6: the intent is removed, which leaves the inputs byte for
    // byte as they were (control: the frozen bytes match). The layout's sync is
    // witnessed in `data_sync_wide_split_wire_replica_tests.rs`.
    let mut q = store
        .db
        .prepare("SELECT local_id,content_intent FROM tab_rows WHERE row_kind=3 AND content_intent IS NOT NULL")
        .unwrap();
    let rows: Vec<(String, Vec<u8>)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(q);
    for (id, raw) in rows {
        let mut intent = phi_core::local_intent::Intents::decode(&raw).unwrap();
        if intent
            .get(phi_core::local_intent::Field::SplitLayout)
            .is_none()
        {
            continue;
        }
        intent.remove(phi_core::local_intent::Field::SplitLayout);
        let value: Option<Vec<u8>> = (!intent.is_empty()).then(|| intent.encode().unwrap());
        store
            .db
            .execute(
                "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
                rusqlite::params![value, id],
            )
            .unwrap();
    }
    ids
}
fn edit_pin(store: &mut Store<'_, '_>, ops: &mut Operations, id: &str, title: &str, wall: i64) {
    assert!(matches!(
        command(
            store,
            ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(id.into()).unwrap(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
                title: Some(title.into()),
                url: None,
            }),
            wall
        ),
        Outcome::Changed(_)
    ));
}
fn edit_rule(store: &mut Store<'_, '_>, ops: &mut Operations, local: &str, host: &str, wall: i64) {
    command(
        store,
        ops,
        Command::EditRules(phi_core::rules::Request {
            edits: vec![phi_core::rules::Edit {
                id: LocalRuleId::new(local.into()).unwrap(),
                content: Some(phi_core::rules::Content {
                    host: host.into(),
                    path: None,
                    ask: false,
                }),
                target: None,
                index: None,
            }],
            ..Default::default()
        }),
        wall,
    );
}
fn rename(store: &mut Store<'_, '_>, ops: &mut Operations, id: &str, title: &str, wall: i64) {
    command(
        store,
        ops,
        Command::RenameBookmark(RenameBookmark {
            id: LocalTabId::new(id.into()).unwrap(),
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
            title: title.into(),
            empty_title: EmptyTitle::UseUrl,
        }),
        wall,
    );
}
fn add_bookmark(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    folder: &str,
    url: &str,
    wall: i64,
) {
    let Outcome::Created { .. } = command(
        store,
        ops,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            title: Some("child".into()),
            url: UrlInput::Serialized(url.into()),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::Explicit(LocalTabId::new(folder.into()).unwrap()),
            },
            index: Some(0),
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
        }),
        wall,
    ) else {
        panic!("bookmark create")
    };
}
fn edit_setting(store: &mut Store<'_, '_>, ops: &mut Operations, on: bool, wall: i64) {
    let outcome = command(
        store,
        ops,
        Command::EditSetting {
            key: Key::SelectionTint,
            value: Scalar::Bool(on),
        },
        wall,
    );
    assert!(
        matches!(outcome, Outcome::Changed(_)),
        "setting edit {outcome:?}"
    );
}
/// Local claim of the row carrying `identity` (Bookmark/Pin/Space cursors).
fn claim(store: &Store<'_, '_>, kind: i64, identity: &[u8]) -> String {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=? AND identity=?",
            rusqlite::params![kind, identity],
            |r| r.get(0),
        )
        .unwrap()
}
fn identity_of(store: &Store<'_, '_>, kind: i64, local: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=? AND local_claim=?",
            rusqlite::params![kind, local],
            |r| r.get(0),
        )
        .unwrap()
}
fn rule_local(store: &Store<'_, '_>) -> String {
    store
        .db
        .query_row(
            "SELECT local_id FROM url_rules WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
type Row = (i64, Vec<u8>, Option<String>, i64, Option<Vec<u8>>);
type Rows = Vec<Row>;
type LocalView = (Vec<Vec<u8>>, Vec<PhiEntity>, Vec<(String, i64, Vec<u8>)>);
fn cursors(store: &Store<'_, '_>) -> Rows {
    store
        .db
        .prepare("SELECT kind,identity,server_id,server_version,server_payload FROM entity_cursors ORDER BY kind,identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn diff_cursors(x: &Store<'_, '_>, y: &Store<'_, '_>, ctx: &str) -> bool {
    let (rx, ry) = (cursors(x), cursors(y));
    if rx == ry {
        return false;
    }
    let key = |r: &Row| (r.0, r.1.clone());
    let mx: std::collections::BTreeMap<_, _> = rx.iter().map(|r| (key(r), r.clone())).collect();
    let my: std::collections::BTreeMap<_, _> = ry.iter().map(|r| (key(r), r.clone())).collect();
    let keys: std::collections::BTreeSet<_> = mx.keys().chain(my.keys()).cloned().collect();
    let show = |r: Option<&Row>| {
        r.map(|r| {
            (
                r.2.clone(),
                r.3,
                r.4.as_deref()
                    .filter(|p| !p.is_empty())
                    .map(|p| PhiEntity::decode(p).unwrap()),
            )
        })
    };
    let local = |s: &Store<'_, '_>,
                 k: &(i64, Vec<u8>)|
     -> Option<(Option<String>, bool, bool, i64)> {
        s.db.query_row("SELECT local_claim,pending_outbound IS NOT NULL,pending_inbound IS NOT NULL,pending_delete FROM entity_cursors WHERE kind=? AND identity=?", rusqlite::params![k.0, k.1], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok()
    };
    for k in keys {
        if mx.get(&k) != my.get(&k) {
            let brief = |r: Option<(Option<String>, i64, Option<PhiEntity>)>| {
                r.map(|(id, v, e)| (id, v, e.is_some()))
            };
            eprintln!(
                "DIFF {ctx} kind={} id={} x(server_id,version,live)={:?} local={:?} y={:?} local={:?}",
                kind_name(k.0),
                String::from_utf8_lossy(&k.1),
                brief(show(mx.get(&k))),
                local(x, &k),
                brief(show(my.get(&k))),
                local(y, &k)
            );
        }
    }
    true
}
fn local_view(store: &Store<'_, '_>) -> LocalView {
    let bookmarks = store.db.prepare("SELECT reconciled_payload FROM entity_cursors WHERE kind IN(3,4) AND local_claim IS NOT NULL ORDER BY kind,identity").unwrap().query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap().map(Result::unwrap).collect();
    let rules = store
        .db
        .prepare("SELECT local_id FROM url_rules WHERE deleted_at IS NULL ORDER BY sync_uuid")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|id| {
            crate::data::rules::projection::project(&store.db, &id.unwrap())
                .unwrap()
                .unwrap()
        })
        .collect();
    let settings = store
        .db
        .prepare("SELECT key,stamp,stamped_signature FROM setting_values ORDER BY key")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (bookmarks, rules, settings)
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
/// The shared strict durable quiescence predicate (G3-F2).
fn assert_quiescent(store: &Store<'_, '_>, who: &str) {
    replica::assert_durably_quiescent(store, who, &[]);
}
/// Three-replica strict settle through the shared harness: fixed point, no
/// further publication, strict quiescence and cross-replica equality.
fn settle3(
    stores: &mut [&mut Store<'_, '_>; 3],
    keys: &[&DevicePrivateKey; 3],
    order: [usize; 3],
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) {
    let [a, b, c] = stores;
    replica::settle_all(
        &mut [&mut **a, &mut **b, &mut **c],
        keys,
        &order,
        server,
        ops,
        limit,
    );
}
/// The edited split member survives its dead partner. Owner decision
/// 2026-10-31: its missing-partner wait is the stable native-parity state once
/// the partner's death is matched, so every replica must hold exactly that
/// death-matched wait (and the strict settle needs no exemption).
fn assert_death_matched_survivor(store: &Store<'_, '_>, pin_id: &[u8], ctx: &str) {
    assert_eq!(
        replica::death_matched_waits(store),
        vec![pin_id.to_vec()],
        "{ctx}: death-matched survivor wait"
    );
}
fn decrypt(specifics: &[u8]) -> PhiEntity {
    let ciphertext = commits::encrypted_payload(specifics).unwrap();
    let payload =
        phi_core::keys::open_symmetric(ciphertext, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    PhiEntity::decode(payload.expose()).unwrap()
}
fn inner_unknown(e: &mut PhiEntity) -> &mut Vec<u8> {
    match e.kind.as_mut().unwrap() {
        EntityKind::Setting(x) => &mut x.unknown,
        EntityKind::Space(x) => &mut x.unknown,
        EntityKind::Bookmark(x) => &mut x.unknown,
        EntityKind::PinTab(x) => &mut x.unknown,
        EntityKind::UrlRule(x) => &mut x.unknown,
        EntityKind::Profile(x) => &mut x.unknown,
    }
}
fn has_unknowns(e: &mut PhiEntity) -> bool {
    let outer = e.unknown.windows(3).any(|w| w == OUTER);
    let inner = inner_unknown(e).windows(3).any(|w| w == INNER);
    outer && inner
}
/// A newer peer adds unknown fields to every live server row (same server ID,
/// newer version). Uses only the service model, not any local journal.
fn inject_unknowns(server: &mut Service) {
    let rows: Vec<_> = server
        .rows
        .values()
        .filter(|r| !r.deleted)
        .cloned()
        .collect();
    for row in rows {
        let mut e = decrypt(&row.specifics);
        e.unknown.extend_from_slice(&OUTER);
        inner_unknown(&mut e).extend_from_slice(&INNER);
        server.seed(row.kind, &e.encode());
        server.rows.get_mut(&row.tag).unwrap().id = row.id.clone();
    }
}
fn kind_name(k: i64) -> &'static str {
    [
        "?", "settings", "space", "bookmark", "pin", "rule", "profile",
    ][k as usize]
}

macro_rules! three_replicas {
    ($fa:ident,$fb:ident,$fc:ident,$la:ident,$lb:ident,$lc:ident,$ca:ident,$cb:ident,$cc:ident,$base:expr) => {
        let $fa = Fixture::new_replica("account", [$base; 16]);
        let $fb = Fixture::new_replica("account", [$base + 1; 16]);
        let $fc = Fixture::new_replica("account", [$base + 2; 16]);
        for f in [&$fa, &$fb, &$fc] {
            let db = f.connection();
            db.execute_batch("DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'").unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            // Same fixture row as data_sync_publish_tests::seed: the
            // SelectionTint key must exist at rest before EditSetting.
            let v = phi_core::wire::SettingValue { value: Some(Scalar::Bool(false)), ..Default::default() };
            db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,0,0,?,0,0,0)", [phi_core::merge::value_signature(&v)]).unwrap();
            db.execute("UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1", []).unwrap();
        }
        let mut $la = locking::AccountLock::acquire(&$fa.dir).unwrap();
        let mut $lb = locking::AccountLock::acquire(&$fb.dir).unwrap();
        let mut $lc = locking::AccountLock::acquire(&$fc.dir).unwrap();
        let mut $ca = ControlStore::open(&mut $la, &$fa.identity).unwrap();
        let mut $cb = ControlStore::open(&mut $lb, &$fb.identity).unwrap();
        let mut $cc = ControlStore::open(&mut $lc, &$fc.identity).unwrap();
    };
}

/// Plan "Time and ordering" + "Whole engine": three independent replicas,
/// concurrent offline edits on overlapping entities of five kinds, two round
/// orders and both page sizes; then unknown-field survival for all six kinds.
#[test]
fn g3_three_replicas_converge_offline_fan_in_in_permuted_orders_and_keep_unknowns() {
    fan_in_and_unknowns(&[[0, 1, 2], [2, 1, 0]]);
}
/// G3.3: the same fan-in and unknown-field scenario in the remaining
/// three-replica round orders (021, 102, 201), so that all six orders run at
/// both page sizes.
#[test]
fn g3_three_replicas_converge_offline_fan_in_in_the_remaining_orders_and_keep_unknowns() {
    fan_in_and_unknowns(&[[0, 2, 1], [1, 0, 2], [2, 0, 1]]);
}
fn fan_in_and_unknowns(orders: &[[usize; 3]]) {
    for limit in [1, 25] {
        for &order in orders {
            three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 101);
            let mut a = Store::open(&mut ca, &fa.path).unwrap();
            let mut b = Store::open(&mut cb, &fb.path).unwrap();
            let mut c = Store::open(&mut cc, &fc.path).unwrap();
            let ka = replica::initialize(&mut a, 141);
            let kb = replica::initialize(&mut b, 142);
            let kc = replica::initialize(&mut c, 143);
            let mut server = Service::default();
            server.seed_profile(&a);
            server.seed(commits::Kind::Space, &bookmark_tests::space());
            let mut ops = Operations::default();
            let (folder, _) = bookmark_replica_tests::tree(&mut a, &mut ops);
            command(
                &mut a,
                &mut ops,
                Command::EditRules(phi_core::rules::Request {
                    creates: vec![phi_core::rules::Create {
                        content: phi_core::rules::Content {
                            host: "g3.test".into(),
                            path: None,
                            ask: false,
                        },
                        target: phi_core::rules::Target::Incognito,
                        index: None,
                    }],
                    ..Default::default()
                }),
                1_000_010,
            );
            let pins_a = create_pins(&mut a, &mut ops, "base", 1_000_020);
            let keys = [&ka, &kb, &kc];
            {
                let mut s = [&mut a, &mut b, &mut c];
                settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
            }
            let kinds: std::collections::BTreeSet<_> =
                server.rows.values().map(|r| r.kind as u8).collect();
            assert_eq!(kinds.len(), 6, "six kinds after initial settle");
            let folder_id = identity_of(&a, 3, folder.as_str());
            let pin_id = identity_of(&a, 4, pins_a[0].as_str());

            // Offline, concurrent: overlapping pin title and rule host edits on
            // all three replicas, subtree rename + child create, settings edit
            // and a new pin pair with partner.
            rename(&mut a, &mut ops, folder.as_str(), "renamed by A", 3_000_000);
            edit_pin(&mut a, &mut ops, pins_a[0].as_str(), "pin by A", 3_000_001);
            let ra = rule_local(&a);
            edit_rule(&mut a, &mut ops, &ra, "a.g3.test", 3_000_002);
            let rb = rule_local(&b);
            edit_rule(&mut b, &mut ops, &rb, "b.g3.test", 3_000_102);
            edit_setting(&mut b, &mut ops, true, 3_000_103);
            let pb = claim(&b, 4, &pin_id);
            edit_pin(&mut b, &mut ops, &pb, "pin by B", 3_000_101);
            let fc_local = claim(&c, 3, &folder_id);
            add_bookmark(
                &mut c,
                &mut ops,
                &fc_local,
                "https://c.g3.test/child",
                3_000_200,
            );
            let pc = claim(&c, 4, &pin_id);
            edit_pin(&mut c, &mut ops, &pc, "pin by C", 3_000_201);
            create_pins(&mut c, &mut ops, "cnew", 3_000_202);
            let rc = rule_local(&c);
            edit_rule(&mut c, &mut ops, &rc, "c.g3.test", 3_000_203);
            {
                let mut s = [&mut a, &mut b, &mut c];
                settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
            }
            let ctx = format!("limit={limit} order={order:?}");
            assert_eq!(cursors(&a), cursors(&b), "{ctx}: A/B cursors");
            assert_eq!(cursors(&a), cursors(&c), "{ctx}: A/C cursors");
            assert_eq!(local_view(&a), local_view(&b), "{ctx}: A/B local");
            assert_eq!(local_view(&a), local_view(&c), "{ctx}: A/C local");
            for (s, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
                assert_quiescent(s, &format!("{ctx} {who}"));
            }
            // Latest field stamp wins for overlapping edits (LWW per field).
            let pin_row = cursors(&a)
                .into_iter()
                .find(|r| r.0 == 4 && r.1 == pin_id)
                .unwrap();
            let Some(EntityKind::PinTab(p)) = PhiEntity::decode(&pin_row.4.unwrap()).unwrap().kind
            else {
                panic!()
            };
            assert_eq!(value(&p.title).str(), "pin by C", "{ctx}: latest pin title");
            let rules = server.rules();
            assert_eq!(rules.len(), 1, "{ctx}: one live rule");
            let Some(EntityKind::UrlRule(r)) = &rules[0].kind else {
                panic!()
            };
            assert_eq!(value(&r.host).str(), "c.g3.test", "{ctx}: latest rule host");
            assert_eq!(
                server.entities(commits::Kind::Pin).len(),
                4,
                "{ctx}: two pin pairs"
            );
            assert_eq!(
                server.entities(commits::Kind::Bookmark).len(),
                3,
                "{ctx}: folder + two children"
            );

            // A newer peer adds unknown fields to every kind; B edits each
            // editable kind; unknowns must survive into the service and A/C.
            inject_unknowns(&mut server);
            {
                let mut s = [&mut a, &mut b, &mut c];
                settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
            }
            let fb_local = claim(&b, 3, &folder_id);
            rename(&mut b, &mut ops, &fb_local, "renamed by B", 4_000_000);
            let pb = claim(&b, 4, &pin_id);
            edit_pin(&mut b, &mut ops, &pb, "pin by B again", 4_000_001);
            let rb = rule_local(&b);
            edit_rule(&mut b, &mut ops, &rb, "b2.g3.test", 4_000_002);
            edit_setting(&mut b, &mut ops, false, 4_000_003);
            let space_local: String =
                b.db.query_row(
                    "SELECT local_claim FROM entity_cursors WHERE kind=2",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            command(
                &mut b,
                &mut ops,
                Command::EditSpace(EditSpace {
                    id: LocalSpaceId::new(space_local).unwrap(),
                    name: Some("space by B".into()),
                    color_hex: None,
                    icon_name: None,
                }),
                4_000_004,
            );
            let before = server.deliveries.len();
            {
                let mut s = [&mut a, &mut b, &mut c];
                settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
            }
            let published: std::collections::BTreeSet<_> = server.deliveries[before..]
                .iter()
                .flat_map(|d| {
                    commits::Request::restore(&d.body)
                        .unwrap()
                        .entries()
                        .iter()
                        .map(|e| e.kind as u8)
                        .collect::<Vec<_>>()
                })
                .collect();
            for k in [
                commits::Kind::Settings,
                commits::Kind::Space,
                commits::Kind::Bookmark,
                commits::Kind::Pin,
                commits::Kind::UrlRule,
            ] {
                assert!(
                    published.contains(&(k as u8)),
                    "{ctx}: B's {k:?} edit must be republished; got {published:?}"
                );
            }
            let mut lost = vec![];
            for row in server.rows.values().filter(|r| !r.deleted) {
                let mut e = decrypt(&row.specifics);
                if !has_unknowns(&mut e) {
                    lost.push(format!("{:?}", row.kind));
                }
            }
            assert!(
                lost.is_empty(),
                "{ctx}: unknown fields lost on service rows {lost:?}; kinds published after edits {published:?}"
            );
            for (s, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
                for (k, _, _, _, payload) in cursors(s) {
                    if let Some(p) = payload
                        && !p.is_empty()
                    {
                        let mut e = PhiEntity::decode(&p).unwrap();
                        if e.kind.is_some() {
                            assert!(
                                has_unknowns(&mut e),
                                "{ctx} {who}: {} server_payload lost unknowns",
                                kind_name(k)
                            );
                        }
                    }
                }
                assert_quiescent(s, &format!("{ctx} {who} after unknown round"));
            }
            assert_eq!(
                cursors(&a),
                cursors(&b),
                "{ctx}: A/B cursors after unknown round"
            );
            assert_eq!(
                cursors(&a),
                cursors(&c),
                "{ctx}: A/C cursors after unknown round"
            );
            assert_eq!(
                local_view(&a),
                local_view(&c),
                "{ctx}: A/C local after unknown round"
            );
        }
    }
}

fn finish_status(
    store: &mut Store<'_, '_>,
    a: sync::publish::Attempt,
    status: u16,
    body: &[u8],
) -> Result<sync::publish::Progress, Error> {
    store.finish_sync_commit(
        a,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: store.sync_session.observed_time(),
            },
            status,
            body,
        },
    )
}

/// A5/A19 in a replica: the service applies a request but the client sees
/// HTTP 500, then a malformed 200, then an empty (zero-result) 200. The exact
/// request is retried after restart, no false ACK occurs, and a concurrent
/// peer edit on another field is merged.
#[test]
fn g3_replica_commit_500_malformed_and_short_ack_retry_exact_bytes_without_false_ack() {
    for (status, body) in [
        (500u16, b"".to_vec()),
        (200, b"\xff\xff".to_vec()),
        (200, [bytes(4, &[]), bytes(6, b"birthday")].concat()),
    ] {
        let fa = Fixture::new_replica("account", [121; 16]);
        let fb = Fixture::new_replica("account", [122; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 151);
        let kb = replica::initialize(&mut b, 152);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let ids = create_pins(&mut a, &mut ops, "fail", 1_000_020);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let pin_id = identity_of(&a, 4, ids[0].as_str());
        edit_pin(&mut a, &mut ops, ids[0].as_str(), "A title", 2_000_000);
        let h = replica::pull(&mut a, &ka, &server, 25);
        let attempt = replica::next(&mut a, &h, &ka, &mut ops).unwrap();
        let exact = attempt.body().to_vec();
        let real = server.commit(attempt.device_id(), attempt.body());
        let ctx = format!("status={status} body={body:?}");
        let progress = finish_status(&mut a, attempt, status, &body);
        assert!(
            matches!(progress, Ok(sync::publish::Progress::RetryLater)) || progress.is_err(),
            "{ctx}: must not acknowledge, got {progress:?}; real reply {real:?}"
        );
        assert_eq!(
            count(
                &a.db,
                "SELECT count(*) FROM prepared_batches WHERE status IN(0,1,3)"
            ),
            1,
            "{ctx}: request stays uncertain"
        );
        // Peer edits the URL concurrently.
        let pb = claim(&b, 4, &pin_id);
        assert!(matches!(
            command(
                &mut b,
                &mut ops,
                Command::EditPin(pins::Edit {
                    id: LocalTabId::new(pb).unwrap(),
                    owner: pins::Owner::App,
                    scope_generation: gen0(),
                    title: None,
                    url: Some(UrlInput::Serialized("https://fail.test/b".into())),
                }),
                2_000_100
            ),
            Outcome::Changed(_)
        ));
        drop(h);
        drop(a);
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let before = server.deliveries.len();
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        assert!(
            server.deliveries[before..].iter().any(|d| d.body == exact),
            "{ctx}: exact bytes retried"
        );
        let row = cursors(&a)
            .into_iter()
            .find(|r| r.0 == 4 && r.1 == pin_id)
            .unwrap();
        assert_eq!(cursors(&a), cursors(&b), "{ctx}: converged");
        let Some(EntityKind::PinTab(p)) = PhiEntity::decode(&row.4.unwrap()).unwrap().kind else {
            panic!()
        };
        assert_eq!(value(&p.title).str(), "A title", "{ctx}");
        assert_eq!(value(&p.url).str(), "https://fail.test/b", "{ctx}");
        assert_quiescent(&a, &ctx);
        assert_quiescent(&b, &ctx);
    }
}

/// A7 "edit/delete both ways" across three replicas: one replica deletes a
/// pin, a rule and a bookmark subtree while another edits those entities
/// offline (earlier and later than the delete), in both role directions,
/// two round orders and both page sizes. Convergence and quiescence only;
/// the winner is reported, not assumed.
#[test]
fn g3_three_replicas_concurrent_edit_and_delete_both_ways_converge() {
    edit_and_delete_both_ways(&[[2, 1, 0], [0, 1, 2]]);
}
/// G3.3: the same edit/delete scenario in the remaining three-replica round
/// orders (021, 102, 201), so that all six orders run at both page sizes.
#[test]
fn g3_three_replicas_concurrent_edit_and_delete_both_ways_converge_in_the_remaining_orders() {
    edit_and_delete_both_ways(&[[0, 2, 1], [1, 0, 2], [2, 0, 1]]);
}
fn edit_and_delete_both_ways(orders: &[[usize; 3]]) {
    let mut failures = vec![];
    for limit in [25, 1] {
        for (deleter, editor) in [(0usize, 2usize), (2, 0)] {
            for &order in orders {
                three_replicas!(fa, fb, fc, la, lb, lc, ca, cb, cc, 111);
                let mut a = Store::open(&mut ca, &fa.path).unwrap();
                let mut b = Store::open(&mut cb, &fb.path).unwrap();
                let mut c = Store::open(&mut cc, &fc.path).unwrap();
                let ka = replica::initialize(&mut a, 161);
                let kb = replica::initialize(&mut b, 162);
                let kc = replica::initialize(&mut c, 163);
                let keys = [&ka, &kb, &kc];
                let mut server = Service::default();
                server.seed_profile(&a);
                server.seed(commits::Kind::Space, &bookmark_tests::space());
                let mut ops = Operations::default();
                let (folder, child) = bookmark_replica_tests::tree(&mut a, &mut ops);
                command(
                    &mut a,
                    &mut ops,
                    Command::EditRules(phi_core::rules::Request {
                        creates: vec![phi_core::rules::Create {
                            content: phi_core::rules::Content {
                                host: "del.test".into(),
                                path: None,
                                ask: false,
                            },
                            target: phi_core::rules::Target::Incognito,
                            index: None,
                        }],
                        ..Default::default()
                    }),
                    1_000_010,
                );
                let pins_a = create_pins(&mut a, &mut ops, "del", 1_000_020);
                let mut s = [&mut a, &mut b, &mut c];
                settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
                let folder_id = identity_of(s[0], 3, folder.as_str());
                let child_id = identity_of(s[0], 3, child.as_str());
                let pin_id = identity_of(s[0], 4, pins_a[0].as_str());
                {
                    let d = &mut *s[deleter];
                    let pd = claim(d, 4, &pin_id);
                    let out = command(
                        d,
                        &mut ops,
                        Command::DeletePin(pins::Delete {
                            only_this_pane: false,
                            id: LocalTabId::new(pd).unwrap(),
                            owner: pins::Owner::App,
                            scope_generation: gen0(),
                        }),
                        3_000_100,
                    );
                    assert!(matches!(out, Outcome::Changed(_)), "pin delete {out:?}");
                    let rd = rule_local(d);
                    command(
                        d,
                        &mut ops,
                        Command::EditRules(phi_core::rules::Request {
                            deletes: vec![LocalRuleId::new(rd).unwrap()],
                            ..Default::default()
                        }),
                        3_000_101,
                    );
                    let fd = claim(d, 3, &folder_id);
                    command(
                        d,
                        &mut ops,
                        Command::DeleteBookmarks(phi_core::bookmarks::deletion::DeleteRequest {
                            selection: phi_core::bookmarks::movement::Selection::new(vec![
                                LocalTabId::new(fd).unwrap(),
                            ])
                            .unwrap(),
                            owner: Owner {
                                profile: LocalProfileId::new("Default".into()).unwrap(),
                                space: SpaceRef::Default,
                            },
                        }),
                        3_000_102,
                    );
                }
                {
                    let e = &mut *s[editor];
                    let pe = claim(e, 4, &pin_id);
                    edit_pin(e, &mut ops, &pe, "edited after delete", 3_000_200);
                    let re = rule_local(e);
                    edit_rule(e, &mut ops, &re, "edited-before-delete.test", 3_000_050);
                    let ce = claim(e, 3, &child_id);
                    rename(e, &mut ops, &ce, "child edited after delete", 3_000_201);
                }
                settle3(&mut s, &keys, order, &mut server, &mut ops, limit);
                let ctx =
                    format!("limit={limit} deleter={deleter} editor={editor} order={order:?}");
                let [a, b, c] = s;
                let held = |st: &Store<'_, '_>| {
                    count(
                        &st.db,
                        "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8)",
                    )
                };
                let bad = |a: &Store<'_, '_>, b: &Store<'_, '_>, c: &Store<'_, '_>, tag: &str| {
                    let d1 = diff_cursors(a, b, &format!("{ctx} {tag} A/B"));
                    let d2 = diff_cursors(a, c, &format!("{ctx} {tag} A/C"));
                    let lv = local_view(a) != local_view(b) || local_view(a) != local_view(c);
                    let h = [held(a), held(b), held(c)];
                    (d1 || d2 || lv || h != [0, 0, 0]).then(|| {
                        format!(
                            "{tag}: cursor_diverge={} local_diverge={lv} held(0,3,8)={h:?}",
                            d1 || d2
                        )
                    })
                };
                if let Some(first) = bad(&*a, &*b, &*c, "after settle") {
                    let mut s2 = [a, b, c];
                    settle3(&mut s2, &keys, order, &mut server, &mut ops, limit);
                    let [a2, b2, c2] = s2;
                    let again = bad(&*a2, &*b2, &*c2, "after 2nd settle")
                        .unwrap_or_else(|| "resolved by 2nd settle".into());
                    failures.push(format!("{ctx}: {first}; {again}"));
                    continue;
                }
                for (st, who) in [(&*a, "A"), (&*b, "B"), (&*c, "C")] {
                    assert_quiescent(st, &format!("{ctx} {who}"));
                    assert_death_matched_survivor(st, &pin_id, &format!("{ctx} {who}"));
                }
                let rule_stamps: Vec<_> = server
                    .rules()
                    .iter()
                    .map(|e| {
                        let Some(EntityKind::UrlRule(r)) = &e.kind else {
                            panic!()
                        };
                        (
                            value(&r.host).str().to_string(),
                            value(&r.host).updated_at_ms,
                        )
                    })
                    .collect();
                let pin_titles: Vec<_> = server
                    .entities(commits::Kind::Pin)
                    .iter()
                    .map(|e| {
                        let Some(EntityKind::PinTab(p)) = &e.kind else {
                            panic!()
                        };
                        (
                            value(&p.title).str().to_string(),
                            value(&p.title).updated_at_ms,
                        )
                    })
                    .collect();
                eprintln!(
                    "OUTCOME {ctx}: live pins={pin_titles:?} rules={rule_stamps:?} bookmarks={}",
                    server.entities(commits::Kind::Bookmark).len()
                );
                // Per-kind deletion policy (sync-design.md): a pending local rule
                // delete is cancelled only by a newer content stamp. The editor's
                // HLC makes its rule edit 3_000_201 (after its pin edit), so it
                // is newer than the delete; check the actual stamp.
                if !rule_stamps.is_empty() && rule_stamps[0].1 < 3_000_101 {
                    failures.push(format!(
                        "{ctx}: rule delete@3_000_101 lost to older edit {rule_stamps:?}"
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "edit/delete divergence:\n{}",
        failures.join("\n")
    );
}

/// Minimal two-replica reproduction of the split-pair delete/edit divergence:
/// A deletes one member of a split pair (the unit delete tombstones both),
/// B edits the same member later. B publishes first; A then publishes the
/// partner tombstone. With batched pages B never applies that tombstone.
/// The state is checked again after reopening B.
#[test]
fn g3_two_replica_split_pin_delete_vs_later_edit_editor_first_converges_after_restart() {
    let mut report = vec![];
    for limit in [25, 1] {
        let fa = Fixture::new_replica("account", [131; 16]);
        let fb = Fixture::new_replica("account", [132; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 171);
        let kb = replica::initialize(&mut b, 172);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let ids = create_pins(&mut a, &mut ops, "min", 1_000_020);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
        let pin_id = identity_of(&a, 4, ids[0].as_str());
        let out = command(
            &mut a,
            &mut ops,
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: ids[0].clone(),
                owner: pins::Owner::App,
                scope_generation: gen0(),
            }),
            3_000_100,
        );
        assert!(matches!(out, Outcome::Changed(_)));
        let pb = claim(&b, 4, &pin_id);
        edit_pin(&mut b, &mut ops, &pb, "edited after delete", 3_000_200);
        // Editor first, then deleter. The edited member survives its dead
        // partner and keeps the death-matched missing-partner wait on both.
        replica::settle(&mut b, &kb, &mut a, &ka, &mut server, &mut ops, limit);
        for st in [&a, &b] {
            assert_death_matched_survivor(st, &pin_id, &format!("limit={limit}"));
        }
        let held = |st: &Store<'_, '_>| {
            count(
                &st.db,
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8)",
            )
        };
        let state = |a: &Store<'_, '_>, b: &Store<'_, '_>| {
            (
                cursors(a) == cursors(b),
                local_view(a) == local_view(b),
                held(a),
                held(b),
            )
        };
        let first = state(&a, &b);
        drop(b);
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        replica::settle(&mut b, &kb, &mut a, &ka, &mut server, &mut ops, limit);
        for st in [&a, &b] {
            assert_death_matched_survivor(st, &pin_id, &format!("limit={limit}"));
        }
        let after_restart = state(&a, &b);
        let live = server.entities(commits::Kind::Pin).len();
        let local_pins = count(&b.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3");
        let probe = b.execute_at(
            b.token(),
            &Request {
                store: b.token.store,
                operation: ops.next(),
                expected_revision: None,
                command: Command::CreatePins(pins::Create {
                    owner: pins::Owner::App,
                    scope_generation: gen0(),
                    entries: vec![pins::NewPin {
                        panes: Vec::new(),
                        title: "later".into(),
                        url: UrlInput::Serialized("https://later.test/".into()),
                        partner: None,
                        layout: None,
                    }],
                    index: Some(0),
                }),
            },
            LocalTimestamp::from_unix_milliseconds(4_000_000),
        );
        let created = matches!(probe, Ok(Outcome::Created { .. }));
        let before = server.deliveries.len();
        replica::settle(&mut b, &kb, &mut a, &ka, &mut server, &mut ops, limit);
        for st in [&a, &b] {
            assert_death_matched_survivor(st, &pin_id, &format!("limit={limit}"));
        }
        let published = server.deliveries.len() - before;
        report.push(format!("limit={limit}: (cursors_equal, local_equal, held_A, held_B) after settle={first:?} after B restart={after_restart:?}; service live pins={live}; B local pin rows={local_pins}; later B create ok={created} ({:?}) published_requests={published}", probe.as_ref().map(std::mem::discriminant).ok()));
    }
    eprintln!("MIN {}", report.join("\nMIN "));
    assert!(
        report
            .iter()
            .all(|r| !r.contains("false") && !r.contains(", 1)") && !r.contains(", 2)")),
        "{}",
        report.join("\n")
    );
}

/// A19 "all codes": RETRY(3), OVER_QUOTA(5) and TRANSIENT_ERROR(6) per-entry
/// results through a real Store commit. The service never applied the request.
/// No ACK may be recorded and a later round must publish the same intent.
#[test]
fn g3_replica_retry_overquota_transient_results_never_ack_and_later_publish() {
    for code in [3u64, 5, 6] {
        let fa = Fixture::new_replica("account", [141; 16]);
        let fb = Fixture::new_replica("account", [142; 16]);
        for f in [&fa, &fb] {
            let db = f.connection();
            db.execute_batch(
                "DELETE FROM entity_cursors WHERE kind=3; DELETE FROM tab_rows WHERE local_id='a'",
            )
            .unwrap();
            fixture_pin_scope(&db, 0).unwrap();
            db.execute(
                "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
                [],
            )
            .unwrap();
        }
        let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
        let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
        let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
        let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
        let mut a = Store::open(&mut ca, &fa.path).unwrap();
        let mut b = Store::open(&mut cb, &fb.path).unwrap();
        let ka = replica::initialize(&mut a, 181);
        let kb = replica::initialize(&mut b, 182);
        let mut server = Service::default();
        server.seed_profile(&a);
        server.seed(commits::Kind::Space, &bookmark_tests::space());
        let mut ops = Operations::default();
        let ids = create_pins(&mut a, &mut ops, "codes", 1_000_020);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        let pin_id = identity_of(&a, 4, ids[0].as_str());
        let before = cursors(&a);
        edit_pin(
            &mut a,
            &mut ops,
            ids[0].as_str(),
            "after transient",
            2_000_000,
        );
        let h = replica::pull(&mut a, &ka, &server, 25);
        let attempt = replica::next(&mut a, &h, &ka, &mut ops).unwrap();
        let n = commits::Request::restore(attempt.body())
            .unwrap()
            .entries()
            .len();
        let groups: Vec<u8> = (0..n)
            .flat_map(|_| [vec![11], int(2, code), vec![12]].concat())
            .collect();
        let body = [bytes(1, &groups), int(4, 0), bytes(6, b"birthday")].concat();
        let progress = finish_status(&mut a, attempt, 200, &body);
        assert!(
            !matches!(progress, Ok(sync::publish::Progress::Accepted)),
            "code {code}: must not acknowledge: {progress:?}"
        );
        assert_eq!(
            cursors(&a).into_iter().find(|r| r.0 == 4 && r.1 == pin_id),
            before.into_iter().find(|r| r.0 == 4 && r.1 == pin_id),
            "code {code}: server association/version unchanged"
        );
        drop(h);
        replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, 25);
        assert_eq!(cursors(&a), cursors(&b), "code {code}: converged");
        let row = cursors(&b)
            .into_iter()
            .find(|r| r.0 == 4 && r.1 == pin_id)
            .unwrap();
        let Some(EntityKind::PinTab(p)) = PhiEntity::decode(&row.4.unwrap()).unwrap().kind else {
            panic!()
        };
        assert_eq!(
            value(&p.title).str(),
            "after transient",
            "code {code}: later publication"
        );
        assert_quiescent(&a, &format!("code {code} A"));
        assert_quiescent(&b, &format!("code {code} B"));
        eprintln!("CODE {code}: first progress {progress:?}");
    }
}

#[path = "data_sync_accept_g3_protocol_tests.rs"]
mod protocol;

#[path = "data_sync_accept_rg2_replica_tests.rs"]
mod rg2_replica;

#[path = "data_sync_accept_p4dead_tests.rs"]
mod p4dead;

#[path = "data_sync_accept_lj3_tests.rs"]
mod lj3;
