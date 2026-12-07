//! Synthetic common rows populated from independent pinned SwiftData output.
use super::*;
use base64::Engine;
use rusqlite::types::Value;
use serde_json::Value as Json;

fn text_value(v: &Json) -> Value {
    v.as_str().map_or(Value::Null, |s| Value::Text(s.into()))
}
fn blob_value(v: &Json) -> Value {
    v.as_str()
        .map_or(Value::Null, |s| Value::Blob(s.as_bytes().to_vec()))
}
fn time_value(v: &Json) -> Value {
    if v.is_null() {
        return Value::Null;
    }
    let bits = u64::from_str_radix(v["reference_seconds_f64_bits"].as_str().unwrap(), 16).unwrap();
    Value::Blob(
        LocalTimestamp::from_apple_reference_bits(bits)
            .unwrap()
            .encode(),
    )
}
fn values(r: &Json) -> Vec<Value> {
    let i = |key: &str| Value::Integer(r[key].as_i64().unwrap());
    let b = |key: &str| Value::Integer(i64::from(r[key].as_bool().unwrap()));
    vec![
        text_value(&r["guid"]),
        Value::Integer(if r["type"] == 0 { 4 } else { 5 }),
        i("type"),
        text_value(&r["title"]),
        text_value(&r["url"]),
        text_value(&r["overrideTitle"]),
        i("index"),
        time_value(&r["createdDate"]),
        time_value(&r["updatedDate"]),
        i("source"),
        text_value(&r["icon"]),
        b("isOpenned"),
        b("isCreatedByChromium"),
        b("needUpdateMetaData"),
        text_value(&r["profileId"]),
        if r["spaceId"].is_null() {
            Value::Null
        } else {
            Value::Integer(1)
        },
        text_value(&r["spaceId"]),
        text_value(&r["secondaryUrl"]),
        text_value(&r["secondaryTitle"]),
        text_value(&r["layout"]),
        text_value(&r["splitPartnerGuid"]),
        time_value(&r["lastSeen"]),
        blob_value(&r["pinLineageId"]),
        b("isPinnedTabDormant"),
        blob_value(&r["syncId"]),
        time_value(&r["contentUpdatedDate"]),
        time_value(&r["locationUpdatedDate"]),
        Value::Null,
        Value::Null,
        text_value(&r["parent"]),
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Integer(0),
        Value::Null,
        Value::Null,
        Value::Null,
        // Schema 11: split anchor and slot, bookmark panes 3 and 4.
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    ]
}
fn fixture() -> Fixture {
    let f = Fixture::new();
    let db = f.connection();
    db.execute_batch("BEGIN").unwrap();
    let reference: Json = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-local-tabs.json"
    ))
    .unwrap();
    let date = TimestampValue(date());
    for id in ["work", "default-space"] {
        db.execute(
            "INSERT INTO spaces VALUES(?,'Default','Space','#fff','x',0,0,?,?,0,0)",
            params![id, date, date],
        )
        .unwrap();
    }
    for r in reference["snapshot"]["entities"]["TabDataModel"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["guid"].as_str().unwrap().starts_with("local-"))
    {
        let fields = values(r);
        let placeholders = vec!["?"; fields.len()].join(",");
        db.execute(
            &format!("INSERT INTO tab_rows VALUES({placeholders})"),
            rusqlite::params_from_iter(&fields),
        )
        .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(r["favicon"].as_str().unwrap())
            .unwrap();
        db.execute(
            "INSERT INTO tab_assets VALUES(?,0,0,?,NULL,NULL)",
            params![r["guid"].as_str().unwrap(), bytes],
        )
        .unwrap();
    }
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    db.execute_batch("COMMIT").unwrap();
    f
}
fn preserved(db: &Connection) -> Vec<Vec<Value>> {
    let mut all = Vec::new();
    for query in [
        "SELECT * FROM tab_rows WHERE row_kind IN(4,5) ORDER BY local_id",
        "SELECT * FROM tab_assets WHERE tab_id LIKE 'local-%' ORDER BY tab_id,pane",
    ] {
        let mut q = db.prepare(query).unwrap();
        let n = q.column_count();
        all.extend(
            q.query_map([], |r| {
                (0..n)
                    .map(|i| r.get(i))
                    .collect::<rusqlite::Result<Vec<Value>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap(),
        );
    }
    all
}

#[test]
fn local_tabs_native_fields_survive_mount_unrelated_edit_and_reopen_without_sync_identity() {
    let f = fixture();
    let before = preserved(&f.connection());
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.control.state().unwrap().high_water,
        50,
        "raw dates are not logical stamps"
    );
    store
        .execute_at(store.token(), &request(240, "unrelated"), date())
        .unwrap();
    assert_eq!(preserved(&store.db), before);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM entity_cursors", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    let mut req = request(241, "must stay opaque");
    req.expected_revision = None;
    let Command::RenameBookmark(ref mut rename) = req.command else {
        panic!()
    };
    rename.id = LocalTabId::new("local-0".into()).unwrap();
    rename.space = SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap());
    assert!(matches!(
        store.execute_at(store.token(), &req, date()).unwrap(),
        Outcome::Rejected { .. }
    ));
    assert_eq!(preserved(&store.db), before);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(preserved(&store.db), before);
}

#[test]
fn local_tabs_invalid_domains_and_cross_family_parent_graphs_refuse_without_writes() {
    for sql in [
        "UPDATE tab_rows SET source_type=1 WHERE local_id='local-0'",
        "UPDATE tab_rows SET source_type=0 WHERE local_id='local-1'",
        "UPDATE tab_rows SET profile_id=NULL WHERE local_id='local-0'",
        "UPDATE tab_rows SET space_ref_kind=NULL,space_id=NULL WHERE local_id='local-0'",
        "UPDATE tab_rows SET revision=1 WHERE local_id='local-0'",
        "UPDATE tab_rows SET parent_id='local-0' WHERE local_id='local-1'",
        "UPDATE tab_rows SET parent_id='local-0' WHERE local_id='local-0'",
        "UPDATE tab_rows SET parent_id='root' WHERE local_id='local-1'",
        "UPDATE entity_cursors SET local_claim='local-0' WHERE kind=3",
    ] {
        let f = fixture();
        f.connection().execute_batch(sql).unwrap();
        let before = f.scan();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let clock = control.state().unwrap();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::InvalidData | Error::UnsupportedState)
            ),
            "{sql}"
        );
        assert_eq!(before, f.scan());
        assert_eq!(clock, control.state().unwrap());
    }
}

#[test]
fn local_tabs_space_cascade_preserves_survivors_and_recovers_whole_domain_after_faults() {
    use crate::data::space_deletion::{
        Observation, Outcome as Native, Stage,
        local::{Decision, Start, Work},
    };
    for fault in [
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let local = LocalSpaceId::new("work".into()).unwrap();
        let operation = OperationId::from_bytes([242; 16]);
        let Start::Review(a) = store
            .request_local_space_deletion(store.token(), operation, local.clone(), 0)
            .unwrap()
        else {
            panic!()
        };
        let Decision::Dispatch(a) = store
            .finish_local_space_deletion_review(
                a,
                Observation::Present {
                    local,
                    importing: false,
                },
                0,
            )
            .unwrap()
        else {
            panic!()
        };
        let before = f.scan();
        let survivor = preserved(&store.db)
            .into_iter()
            .filter(|r| r[0] == Value::Text("local-5".into()))
            .collect::<Vec<_>>();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER fail_local_cascade BEFORE UPDATE OF visibility ON spaces BEGIN SELECT RAISE(ABORT,'local row rollback'); END;").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .finish_local_space_deletion(a, Native::Hidden, 0, date())
                .is_err()
        );
        if fault != Some(Failure::Commit) {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let work = store
            .lookup_local_space_deletion(store.token(), operation, 0)
            .unwrap();
        if fault == Some(Failure::Commit) {
            assert!(matches!(work,Work::Done(ref op) if op.stage==Stage::Applied));
        } else {
            let Work::Lookup(a) = work else { panic!() };
            store
                .finish_local_space_deletion(a, Native::Hidden, 0, date())
                .unwrap();
        }
        assert_eq!(preserved(&store.db), survivor);
        let native: Json = serde_json::from_str(include_str!(
            "../../../compatibility/store/mac-local-tab-cascade.json"
        ))
        .unwrap();
        let survivors = store
            .db
            .prepare("SELECT local_id FROM tab_rows WHERE row_kind IN(4,5) ORDER BY local_id")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            survivors,
            native["after"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["id"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM entity_cursors", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(preserved(&store.db), survivor);
    }
}
