//! R-g7-1 (acceptor's ruling 2026-11-04, owner may override): after "Use your
//! account's data" a derived setting seed (stamp 0, no intent, adoption tag 0)
//! never competes with the account. An account register for its key replaces
//! it at any stamp, including a stamp-zero tie in either encoding order, and the
//! seed is never published; it only fills keys the account lacks.
use super::*;
use crate::data::pin_scope::State;
use phi_core::wire::{EntityKind, SettingValue};

const SCOPE: &str = "PhiPinnedTabScope";
const TINT: &str = "PhiSelectionTintEnabled";

fn number(scope: pins::Scope) -> i64 {
    match scope {
        pins::Scope::App => 0,
        pins::Scope::Profile => 1,
        pins::Scope::Space => 2,
    }
}
/// `store_fixture` with the given actual Pin scope (and its stamp-zero seed).
fn fixture_at(seed: u8, extra: bool, scope: pins::Scope) -> Fixture {
    let f = store_fixture(seed, extra);
    let db = f.connection();
    fixture_pin_scope(&db, number(scope)).unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    f
}
/// One explicit whole-scope conversion through `ChangePinScope` + `ApplyPinScope`.
fn convert(store: &mut Store<'_, '_>, ops: &mut Operations, target: pins::Scope) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ChangePinScope(pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let at = LocalTimestamp::from_unix_milliseconds(2_000_000);
    let chosen = store.execute_at(store.token(), &choice, at).unwrap();
    let apply = Request {
        store: store.token.store,
        operation: ops.next(),
        expected_revision: None,
        command: Command::ApplyPinScope(pins::scope::ApplyScope {
            transition: choice.operation,
            desired_revision: chosen.revision(),
        }),
    };
    let applied = store.execute_at(store.token(), &apply, at).unwrap();
    assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!((state.actual, state.desired), (target, target));
}
/// The account's settings registers, by key.
fn account(server: &Service) -> Vec<(String, SettingValue)> {
    let entities = server.entities(commits::Kind::Settings);
    assert_eq!(entities.len(), 1, "one account settings entity");
    let Some(EntityKind::Setting(settings)) = &entities[0].kind else {
        panic!("{entities:?}");
    };
    settings
        .values
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}
/// value kind, bool, text, stamp, adoption tag, pending intent.
type RegisterRow = (i64, Option<bool>, Option<String>, i64, i64, Option<Vec<u8>>);
fn register(store: &Store<'_, '_>, key: &str) -> (SettingValue, i64, i64) {
    let (kind, boolean, text, stamp, adoption, intent): RegisterRow = store
        .db
        .query_row(
            "SELECT value_kind,bool_value,text_value,stamp,adoption_state,pending_intent FROM setting_values WHERE key=?",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap();
    // Only a core edit (tag 3) carries intent; a seed or an adopted value never does.
    assert_eq!(intent.is_some(), adoption == 3, "{key}");
    let value = match kind {
        1 => Some(Scalar::Bool(boolean.unwrap())),
        3 => Some(Scalar::String(text.unwrap())),
        other => panic!("{key}: kind {other}"),
    };
    (
        SettingValue {
            value,
            updated_at_ms: stamp,
            ..Default::default()
        },
        stamp,
        adoption,
    )
}
fn yields(store: &Store<'_, '_>) -> bool {
    crate::data::local_replace::seeds_yield(&store.db).unwrap()
}
fn scope(store: &Store<'_, '_>) -> State {
    store.inspect_pin_scope(store.token()).unwrap().unwrap()
}
fn same(a: &State, b: &State) -> bool {
    (a.actual, a.desired, a.generation, a.pending.is_some())
        == (b.actual, b.desired, b.generation, b.pending.is_some())
}

struct Paired {
    account_before: Vec<(String, SettingValue)>,
    account_after: Vec<(String, SettingValue)>,
    a: State,
    b_before: State,
    b_after: State,
    a_scope: (SettingValue, i64, i64),
    /// Remote scope decision records (kind 33) on A.
    a_decisions: i64,
}
/// A (never enrolled, fixture scope `a_start`) converts locally through
/// `a_conversions`, replaces, then pairs into B's account. B starts at
/// `b_start` and, when `b_edit` is set, converts explicitly before A pairs
/// (an account register with a positive stamp). `after` adds a reopen
/// between the replace and pairing, or a real local edit after the replace.
#[derive(Clone, Copy, Default)]
struct After {
    reopen: bool,
    edit: Option<pins::Scope>,
    /// After settling, check that A's yielded kind-33 decision mounts only
    /// while its replace receipt governs (R-g7-8).
    forge_mount: bool,
}
fn pair_after_replace(
    seed: u8,
    a_start: pins::Scope,
    a_conversions: &[pins::Scope],
    b_start: pins::Scope,
    b_edit: Option<pins::Scope>,
    after: After,
) -> Paired {
    let limit = 25;
    let fa = fixture_at(seed, true, a_start);
    let fb = fixture_at(seed + 1, false, b_start);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut ops = Operations::default();
    populate(&mut a, &mut ops, false);
    for target in a_conversions {
        convert(&mut a, &mut ops, *target);
    }
    if !a_conversions.is_empty() {
        assert!(register(&a, SCOPE).1 > 0, "A's local edit carries a stamp");
    }
    let kb = replica::initialize(&mut b, seed.wrapping_add(10));
    let mut server = Service::default();
    server.seed_profile(&b);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    tree(&mut b, &mut ops);
    replica::settle_all(&mut [&mut b], &[&kb], &[0], &mut server, &mut ops, limit);
    if let Some(target) = b_edit {
        convert(&mut b, &mut ops, target);
        replica::settle_all(&mut [&mut b], &[&kb], &[0], &mut server, &mut ops, limit);
    }
    let account_before = account(&server);
    let b_before = scope(&b);
    a.replace_local_data(a.token(), replace_op(), &deleting())
        .unwrap();
    // The replace left a derived seed (stamp 0, no intent, adoption tag 0) where
    // A had a register; a never-edited fixture has none until inventory seeds it.
    let seed_value = (!a_conversions.is_empty()).then(|| register(&a, SCOPE));
    if let Some(seed) = &seed_value {
        assert_eq!((seed.1, seed.2), (0, 0));
    }
    assert!(yields(&a), "the newest event is the replace");
    if after.reopen {
        drop(a);
        a = Store::open(&mut ca, &fa.path).unwrap();
        assert!(yields(&a), "the rule survives a reopen");
        if let Some(seed) = &seed_value {
            assert_eq!(&register(&a, SCOPE), seed);
        }
    }
    if let Some(target) = after.edit {
        // A real local edit after the replace is a stamped core edit (tag 3).
        convert(&mut a, &mut ops, target);
        assert!(register(&a, SCOPE).1 > 0);
    }
    let ka = replica::initialize(&mut a, seed.wrapping_add(11));
    // Nothing of A's competes or is published before the account lands,
    // except a local edit made after the replace.
    assert_eq!(
        crate::data::settings::sync::publication(&a.db)
            .unwrap()
            .is_some(),
        after.edit.is_some(),
        "a derived seed is never published"
    );
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    let paired = Paired {
        account_after: account(&server),
        account_before,
        a: scope(&a),
        b_after: scope(&b),
        b_before,
        a_scope: register(&a, SCOPE),
        a_decisions: a
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=33",
                [],
                |r| r.get(0),
            )
            .unwrap(),
    };
    if after.forge_mount {
        let decision: i64 =
            a.db.query_row(
                "SELECT expected_revision FROM lifecycle_journals WHERE kind=33",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let receipt = a
            .inspect_local_replace(a.token(), replace_op())
            .unwrap()
            .unwrap()
            .revision
            .unwrap();
        drop(a);
        forge_mount(&mut ca, &fa, decision, receipt);
    }
    paired
}
/// R-g7-8: the yielded decision (winner = the account's register, not the LWW
/// outcome) mounts while the replace receipt governs at its revision. With the
/// receipt's revision forged to the decision's own revision, or with no
/// receipt at all, nothing governed the decision and mount refuses it.
fn forge_mount(ca: &mut ControlStore<'_>, fa: &Fixture, decision: i64, receipt: i64) {
    assert!(receipt < decision);
    let edit = |sql: &dyn Fn(&Connection)| {
        let db = fa.connection();
        sql(&db);
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    };
    assert!(
        Store::open(ca, &fa.path).is_ok(),
        "the genuine decision mounts"
    );
    edit(&|db| crate::data::local_replace::forge_revision(db, replace_op(), decision));
    let before = fa.scan();
    assert!(
        Store::open(ca, &fa.path).is_err(),
        "a decision no replace governed is refused"
    );
    assert_eq!(fa.scan(), before);
    edit(&|db| crate::data::local_replace::forge_revision(db, replace_op(), receipt));
    assert!(Store::open(ca, &fa.path).is_ok(), "restored");
    edit(&|db| {
        db.execute("DELETE FROM lifecycle_journals WHERE kind=38", [])
            .unwrap();
    });
    assert!(
        Store::open(ca, &fa.path).is_err(),
        "without a receipt the decision is refused"
    );
}
fn assert_account_won(o: &Paired, expected: pins::Scope) {
    assert_eq!(o.account_after, o.account_before, "A published nothing");
    assert!(
        same(&o.b_after, &o.b_before),
        "B did not convert: {:?} -> {:?}",
        o.b_before,
        o.b_after
    );
    assert_eq!(
        (o.b_after.actual, o.a.actual, o.a.desired),
        (expected, expected, expected)
    );
    assert!(o.a.pending.is_none());
    // A followed the account through the ordinary remote-choice path.
    assert_eq!(o.a_decisions, 1);
    let account_scope = o
        .account_after
        .iter()
        .find(|(k, _)| k == SCOPE)
        .map(|(_, v)| v.clone())
        .unwrap();
    assert_eq!(
        account_scope.value,
        Some(Scalar::String(
            crate::data::settings::pin_scope::name(expected).into()
        ))
    );
    // A adopted the account's register exactly (established, tag 2).
    assert_eq!(o.a_scope.0, account_scope);
    assert_eq!(o.a_scope.2, 2);
}

/// The reviewer's scenario: A converted App -> Profile, replaced, and pairs
/// into an account at App with stamp 0. "profile" encodes larger, so the old
/// LWW tie kept A's seed and converted B. The account's value now wins; A
/// converts its own Pins back to App through the remote-choice path.
#[test]
fn replace_seed_yields_to_the_account_at_a_tie_where_the_seed_encodes_larger() {
    let o = pair_after_replace(
        231,
        pins::Scope::App,
        &[pins::Scope::Profile],
        pins::Scope::App,
        None,
        After {
            forge_mount: true,
            ..After::default()
        },
    );
    assert_eq!(
        o.account_before
            .iter()
            .find(|(k, _)| k == SCOPE)
            .unwrap()
            .1
            .updated_at_ms,
        0
    );
    assert_account_won(&o, pins::Scope::App);
}
/// The opposite encoding order: the account's "profile" encodes larger than
/// A's "app" seed. The outcome is the same.
#[test]
fn replace_seed_yields_to_the_account_at_a_tie_where_the_account_encodes_larger() {
    let o = pair_after_replace(
        233,
        pins::Scope::Profile,
        &[pins::Scope::App],
        pins::Scope::Profile,
        None,
        After::default(),
    );
    assert_eq!(
        o.account_before
            .iter()
            .find(|(k, _)| k == SCOPE)
            .unwrap()
            .1
            .updated_at_ms,
        0
    );
    assert_account_won(&o, pins::Scope::Profile);
}
/// A positive account stamp (B's explicit choice) already beat a stamp-0 seed;
/// that is unchanged.
#[test]
fn replace_seed_against_a_stamped_account_value_is_unchanged() {
    let o = pair_after_replace(
        235,
        pins::Scope::App,
        &[pins::Scope::Profile],
        pins::Scope::Profile,
        Some(pins::Scope::App),
        After::default(),
    );
    assert!(
        o.account_before
            .iter()
            .find(|(k, _)| k == SCOPE)
            .unwrap()
            .1
            .updated_at_ms
            > 0
    );
    assert_account_won(&o, pins::Scope::App);
}
/// A key the account lacks keeps A's seed value; A publishes nothing for it.
/// B keeps its own different unpublished display seed for that key. Both
/// replicas settle together at the strict fixed point under the LS-1 local-seed
/// rule (R-g7-9): the two seeds are local history, not shared state.
#[test]
fn replace_seed_fills_a_key_the_account_lacks_and_is_not_published() {
    let limit = 25;
    let fa = store_fixture(237, true);
    let fb = store_fixture(238, false);
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let mut ops = Operations::default();
    // A edits the tint locally (stamped core edit) before it ever enrolls.
    populate(&mut a, &mut ops, true);
    assert!(register(&a, TINT).1 > 0);
    let kb = replica::initialize(&mut b, 248);
    let mut server = Service::default();
    server.seed_profile(&b);
    server.seed(commits::Kind::Space, &bookmark_tests::space());
    tree(&mut b, &mut ops);
    replica::settle_all(&mut [&mut b], &[&kb], &[0], &mut server, &mut ops, limit);
    let before = account(&server);
    assert!(
        before.iter().all(|(k, _)| k != TINT),
        "the account lacks the key"
    );
    a.replace_local_data(a.token(), replace_op(), &deleting())
        .unwrap();
    let ka = replica::initialize(&mut a, 247);
    replica::settle(&mut a, &ka, &mut b, &kb, &mut server, &mut ops, limit);
    assert_eq!(account(&server), before, "A published nothing");
    let (value, stamp, adoption) = register(&a, TINT);
    assert_eq!(value.value, Some(Scalar::Bool(true)), "A keeps its value");
    assert_eq!((stamp, adoption), (0, 0), "still a derived seed");
    let (value, stamp, adoption) = register(&b, TINT);
    assert_eq!(
        (value.value, stamp, adoption),
        (Some(Scalar::Bool(false)), 0, 0),
        "B keeps its own different seed"
    );
    // The keys the account has were adopted exactly.
    for (key, account_value) in &before {
        let stamp: i64 =
            a.db.query_row(
                "SELECT stamp FROM setting_values WHERE key=? AND adoption_state=2",
                [key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stamp, account_value.updated_at_ms, "{key}");
    }
}

/// Reopening between the replace and pairing keeps the rule: the receipt's
/// revision is durable, so the seed still yields at a stamp-zero tie.
#[test]
fn replace_seed_still_yields_after_a_reopen_before_pairing() {
    let o = pair_after_replace(
        239,
        pins::Scope::App,
        &[pins::Scope::Profile],
        pins::Scope::App,
        None,
        After {
            reopen: true,
            edit: None,
            forge_mount: false,
        },
    );
    assert_account_won(&o, pins::Scope::App);
}
/// A real local edit after the replace (stamp above 0, intent recorded)
/// competes by the ordinary rules: it beats the account's stamp-zero value,
/// is published, and B converts through its remote-choice path.
#[test]
fn a_local_edit_after_the_replace_competes_by_the_ordinary_rules() {
    let o = pair_after_replace(
        241,
        pins::Scope::App,
        &[],
        pins::Scope::App,
        None,
        After {
            reopen: false,
            edit: Some(pins::Scope::Profile),
            forge_mount: false,
        },
    );
    let account_scope = |a: &[(String, SettingValue)]| {
        a.iter()
            .find(|(k, _)| k == SCOPE)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(account_scope(&o.account_before).updated_at_ms, 0);
    let published = account_scope(&o.account_after);
    assert_eq!(published.value, Some(Scalar::String("profile".into())));
    assert!(published.updated_at_ms > 0, "A's stamped edit won");
    assert_eq!(o.a_scope.0, published);
    assert_eq!(
        (o.a.actual, o.a.desired, o.b_after.actual, o.b_after.desired),
        (
            pins::Scope::Profile,
            pins::Scope::Profile,
            pins::Scope::Profile,
            pins::Scope::Profile
        )
    );
    assert!(o.a.pending.is_none() && o.b_after.pending.is_none());
}
/// Receipt format 2 records the committed revision; format 1 stays readable.
/// A format-1 receipt is unordered and governs only while no cleanup has
/// completed. A forged revision above the store's revision, or zero, refuses
/// mount; the control store still mounts.
#[test]
fn replace_receipt_v2_records_its_revision_and_v1_stays_readable() {
    let f = store_fixture(243, true);
    let receipt = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let receipt = store
            .replace_local_data(store.token(), replace_op(), &deleting())
            .unwrap();
        assert_eq!(
            receipt.revision,
            Some(header(&store.db).unwrap().0),
            "the committed revision"
        );
        let format: i64 = store
            .db
            .query_row(
                "SELECT format_version FROM lifecycle_journals WHERE kind=38",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(format, 2);
        assert!(yields(&store));
        receipt
    };
    let head = receipt.revision.unwrap();
    let edit = |change: &dyn Fn(&Connection)| {
        let db = f.connection();
        change(&db);
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    };
    let open = |check: &dyn Fn(Result<&Store<'_, '_>, &Error>)| {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let opened = Store::open(&mut control, &f.path);
        check(opened.as_ref());
    };
    let original: (i64, Vec<u8>, Vec<u8>) = f
        .connection()
        .query_row(
            "SELECT format_version,evidence,decision_digest FROM lifecycle_journals WHERE kind=38",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    for forged in [head + 1, 0] {
        edit(&|db| crate::data::local_replace::forge_revision(db, replace_op(), forged));
        let before = f.scan();
        open(&|opened| assert!(opened.is_err(), "forged revision {forged}"));
        assert_eq!(f.scan(), before, "refusal erased nothing");
        edit(&|db| {
            db.execute(
                "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=38",
                params![original.0, original.1, original.2],
            )
            .unwrap();
        });
    }
    // An edited revision byte without a matching digest is refused too.
    edit(&|db| {
        db.execute(
            "UPDATE lifecycle_journals SET evidence=CAST(substr(evidence,1,length(evidence)-1)||x'7f' AS BLOB) WHERE kind=38",
            [],
        )
        .unwrap();
    });
    let before = f.scan();
    open(&|opened| assert!(opened.is_err(), "edited revision byte"));
    assert_eq!(f.scan(), before);
    edit(&|db| {
        db.execute(
            "UPDATE lifecycle_journals SET format_version=?,evidence=?,decision_digest=? WHERE kind=38",
            params![original.0, original.1, original.2],
        )
        .unwrap();
    });
    open(&|opened| {
        let store = opened.unwrap();
        assert_eq!(
            store
                .inspect_local_replace(store.token(), replace_op())
                .unwrap(),
            Some(receipt.clone())
        );
    });
    // The legacy shape: readable, unordered, governing while no cleanup exists.
    edit(&|db| crate::data::local_replace::downgrade_to_v1(db, replace_op()));
    open(&|opened| {
        let store = opened.unwrap();
        assert_eq!(
            store
                .inspect_local_replace(store.token(), replace_op())
                .unwrap(),
            Some(LocalReplace {
                revision: None,
                ..receipt.clone()
            })
        );
        assert!(yields(store));
    });
}
