use super::*;
use crate::pin_evidence::{self, Image};
use phi_core::{
    ids::LocalTabId,
    pin_identity::{Key, allocation as a, components as c},
};
use rusqlite::types::Value;
#[path = "data_pin_evidence_decode_tests.rs"]
mod decoding;

fn id(s: &str) -> LocalTabId {
    LocalTabId::new(s.into()).unwrap()
}
fn images(db: &mut Connection, rows: &[LocalTabId]) -> Vec<Image> {
    let tx = db.transaction().unwrap();
    pin_evidence::capture(
        &tx,
        StoreId::from_bytes([2; 16]),
        StoreRevision::new(0).unwrap(),
        rows,
    )
    .unwrap()
}
fn copy(db: &Connection) {
    let q = db.prepare("SELECT * FROM tab_rows LIMIT 0").unwrap();
    let fields: Vec<_> = q
        .column_names()
        .iter()
        .map(|s| {
            match *s {
                "local_id" => "'pin-b'",
                "profile_id" => "'Default'",
                "pin_owner_kind" => "1",
                "pin_owner_id" => "'Default'",
                "local_index" => "99",
                other => other,
            }
            .to_owned()
        })
        .collect();
    db.execute(
        &format!(
            "INSERT INTO tab_rows SELECT {} FROM tab_rows WHERE local_id='pin-a'",
            fields.join(",")
        ),
        [],
    )
    .unwrap();
    db.execute("INSERT INTO tab_assets SELECT 'pin-b',pane,format,bytes,width,height FROM tab_assets WHERE tab_id='pin-a'",[]).unwrap();
}

// Independent test reader for the documented image framing. It does not call
// the capture encoder or use its selected-column list.
type Parsed = Vec<(u32, Vec<Vec<(u32, Value)>>)>;
fn parse(mut input: &[u8], mode: u8) -> Parsed {
    fn take<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
        let (a, b) = input.split_at(n);
        *input = b;
        a
    }
    fn u32v(input: &mut &[u8]) -> u32 {
        u32::from_be_bytes(take(input, 4).try_into().unwrap())
    }
    fn u64v(input: &mut &[u8]) -> u64 {
        u64::from_be_bytes(take(input, 8).try_into().unwrap())
    }
    assert_eq!(take(&mut input, 21), b"phi-pin-row-image-v1\0");
    assert_eq!(u32v(&mut input), 10);
    assert_eq!(take(&mut input, 1), [mode]);
    let mut tables = Vec::new();
    while !input.is_empty() {
        let table = u32v(&mut input);
        let cols = u32v(&mut input);
        let count = u64v(&mut input);
        let mut rows = Vec::new();
        for _ in 0..count {
            let mut row = Vec::new();
            for _ in 0..cols {
                let col = u32v(&mut input);
                let value = match take(&mut input, 1)[0] {
                    0 => Value::Null,
                    1 => {
                        Value::Integer(i64::from_be_bytes(take(&mut input, 8).try_into().unwrap()))
                    }
                    2 => Value::Real(f64::from_bits(u64v(&mut input))),
                    tag @ (3 | 4) => {
                        let size = u64v(&mut input) as usize;
                        let bytes = take(&mut input, size).to_vec();
                        if tag == 3 {
                            Value::Text(String::from_utf8(bytes).unwrap())
                        } else {
                            Value::Blob(bytes)
                        }
                    }
                    _ => panic!("invalid image class"),
                };
                row.push((col, value));
            }
            rows.push(row);
        }
        tables.push((table, rows));
    }
    tables
}

#[test]
fn images_cover_every_registered_pin_column_and_both_asset_panes_without_coercion() {
    let f = fixture(0);
    let mut db = f.connection();
    db.execute(
        "UPDATE tab_rows SET title=?,override_title='',created_at=? WHERE local_id='pin-a'",
        params!["é\0tail", TimestampValue(date())],
    )
    .unwrap();
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-a',1,1,x'00ff00aa',1,1)",
        [],
    )
    .unwrap();
    let before = f.scan();
    let image = images(&mut db, &[id("pin-a")]).remove(0);
    assert_eq!(f.scan().digest(), before.digest());
    let original = parse(&image.original, 0);
    let comparable = parse(&image.comparable, 1);
    assert_eq!(original.iter().map(|t| t.0).collect::<Vec<_>>(), vec![6, 7]);
    assert_eq!(original[0].1.len(), 1);
    assert_eq!(original[0].1[0].len(), 43);
    let actual: Vec<Value> = db
        .query_row("SELECT * FROM tab_rows WHERE local_id='pin-a'", [], |r| {
            (0..43).map(|i| r.get(i)).collect()
        })
        .unwrap();
    assert_eq!(
        original[0].1[0]
            .iter()
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>(),
        actual
    );
    assert_eq!(original[0].1[0][3].1, Value::Text("é\0tail".into()));
    assert_eq!(original[0].1[0][7].1, Value::Blob(date().encode()));
    let expected_ids: Vec<u32> = (1..=43)
        .filter(|id| ![1, 7, 15, 16, 17, 21, 23, 24, 32, 33, 34, 38].contains(id))
        .collect();
    assert_eq!(
        comparable[0].1[0]
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        expected_ids
    );
    assert_eq!(original[1].1.len(), 2);
    assert_eq!(original[1].1[1][3].1, Value::Blob(vec![0, 255, 0, 170]));
    assert_eq!(
        comparable[1].1[0]
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        vec![2, 3, 4, 5, 6]
    );
    assert!(
        comparable[1].1[0]
            .iter()
            .any(|(id, v)| *id == 5 && *v == Value::Null)
    );
    assert!(
        comparable[1].1[1]
            .iter()
            .any(|(id, v)| *id == 5 && *v == Value::Integer(1))
    );
}

#[test]
fn captured_sqlite_images_drive_component_losslessness_and_detect_asset_or_local_metadata_loss() {
    let f = fixture(0);
    let mut db = f.connection();
    copy(&db);
    let mut candidates = Vec::new();
    let mut bindings = Vec::new();
    for (i, name) in ["pin-a", "pin-b"].iter().enumerate() {
        let source = Key::new(
            "lineage".into(),
            if i == 0 {
                wire::PinOwner::App
            } else {
                wire::PinOwner::Profile("profile".into())
            },
        )
        .unwrap();
        candidates.push(a::Candidate {
            id: i as u64,
            row: id(name),
            source_row: id(name),
            source_revision: StoreRevision::new(0).unwrap(),
            source_identity: source,
            base: Key::new("lineage".into(), wire::PinOwner::App).unwrap(),
            index: i as i64,
            signature: a::Signature::new("é".into(), "https://pin.test/".into(), None),
        });
        bindings.push(c::Binding {
            candidate: i as u64,
            sources: vec![id(name)],
        });
    }
    let context = a::Context {
        operation: OperationId::from_bytes([4; 16]),
        generation: Generation::new(4).unwrap(),
        evidence_digest: [7; 32],
    };
    let proposals = a::plan(&context, &candidates, &[], &[]).unwrap();
    let evaluate = |db: &mut Connection| {
        let images = images(db, &[id("pin-a"), id("pin-b")]);
        let evidence: Vec<_> = images
            .into_iter()
            .enumerate()
            .map(|(i, image)| c::RowEvidence {
                row: image.row,
                revision: image.revision,
                identity: candidates[i].source_identity.clone(),
                signature: candidates[i].signature.clone(),
                partner: None,
                original: image.original,
                comparable: image.comparable,
            })
            .collect();
        c::plan(&proposals, &bindings, &evidence, &[]).unwrap()
    };
    let same = evaluate(&mut db);
    assert_eq!(same.len(), 1);
    assert!(same[0].reasons.is_empty());
    assert_ne!(same[0].sources[0].original, same[0].sources[1].original); // IDs/owners remain retained.
    for (sql, undo) in [
        (
            "UPDATE tab_rows SET override_title=NULL WHERE local_id='pin-b'",
            "UPDATE tab_rows SET override_title='local' WHERE local_id='pin-b'",
        ),
        (
            "UPDATE tab_rows SET content_stamp=81 WHERE local_id='pin-b'",
            "UPDATE tab_rows SET content_stamp=80 WHERE local_id='pin-b'",
        ),
        (
            "UPDATE tab_assets SET bytes=x'00ff02' WHERE tab_id='pin-b'",
            "UPDATE tab_assets SET bytes=x'00ff01' WHERE tab_id='pin-b'",
        ),
    ] {
        db.execute(sql, []).unwrap();
        let result = evaluate(&mut db);
        assert!(result[0].reasons.contains(&c::Reason::LocalFieldsDiffer));
        assert_eq!(result[0].sources.len(), 2);
        db.execute(undo, []).unwrap();
    }
}

#[test]
fn capture_is_bound_to_one_wal_snapshot_store_and_view_revision() {
    let f = fixture(0);
    let mut db = f.connection();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    let tx = db.transaction().unwrap();
    let first = pin_evidence::capture(
        &tx,
        StoreId::from_bytes([2; 16]),
        StoreRevision::new(0).unwrap(),
        &[id("pin-a")],
    )
    .unwrap();
    let other = f.connection();
    other.execute_batch("BEGIN IMMEDIATE; UPDATE tab_rows SET icon='new',revision=1 WHERE local_id='pin-a'; UPDATE store_meta SET view_revision=1,storage_commit_sequence=3; COMMIT").unwrap();
    assert_eq!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("pin-a")]
        )
        .unwrap(),
        first
    );
    tx.commit().unwrap();
    let tx = db.transaction().unwrap();
    assert!(matches!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("pin-a")]
        ),
        Err(pin_evidence::Error::StaleRevision)
    ));
    let updated = pin_evidence::capture(
        &tx,
        StoreId::from_bytes([2; 16]),
        StoreRevision::new(1).unwrap(),
        &[id("pin-a")],
    )
    .unwrap();
    assert_ne!(updated[0].comparable, first[0].comparable);
}

#[test]
fn capture_refuses_wrong_store_duplicate_missing_or_future_rows_without_writes() {
    let f = fixture(0);
    let mut db = f.connection();
    db.pragma_update(None, "query_only", true).unwrap();
    let before = f.scan();
    let tx = db.transaction().unwrap();
    assert_eq!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("pin-a")]
        )
        .unwrap()
        .len(),
        1
    );
    assert!(matches!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([3; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("pin-a")]
        ),
        Err(pin_evidence::Error::WrongStore)
    ));
    assert!(matches!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("pin-a"), id("pin-a")]
        ),
        Err(pin_evidence::Error::DuplicateRow)
    ));
    assert!(matches!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("a")]
        ),
        Err(pin_evidence::Error::MissingPin)
    ));
    tx.commit().unwrap();
    assert_eq!(f.scan().digest(), before.digest());
    db.pragma_update(None, "query_only", false).unwrap();
    db.execute("UPDATE tab_rows SET revision=1 WHERE local_id='pin-a'", [])
        .unwrap();
    let tx = db.transaction().unwrap();
    assert!(matches!(
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[id("pin-a")]
        ),
        Err(pin_evidence::Error::StaleRevision)
    ));
}
