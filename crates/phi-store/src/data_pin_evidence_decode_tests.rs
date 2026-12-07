use super::*;
use crate::pin_evidence::{DecodeError, decode_original};
use rusqlite::types::FromSql;

// Independently encode the documented framing, with explicit columns/counts.
// Used to author malformed inputs and a comparison oracle, not the library codec.
fn encode(tables: &Parsed, mode: u8) -> Vec<u8> {
    let mut out = b"phi-pin-row-image-v1\0".to_vec();
    out.extend_from_slice(&10u32.to_be_bytes());
    out.push(mode);
    for (table, rows) in tables {
        out.extend_from_slice(&table.to_be_bytes());
        let empty_columns = if *table == 7 {
            if mode == 0 { 6 } else { 5 }
        } else {
            43
        };
        out.extend_from_slice(&(rows.first().map_or(empty_columns, Vec::len) as u32).to_be_bytes());
        out.extend_from_slice(&(rows.len() as u64).to_be_bytes());
        for row in rows {
            for (column, value) in row {
                out.extend_from_slice(&column.to_be_bytes());
                match value {
                    Value::Null => out.push(0),
                    Value::Integer(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_be_bytes());
                    }
                    Value::Real(v) => {
                        out.push(2);
                        out.extend_from_slice(&v.to_bits().to_be_bytes());
                    }
                    Value::Text(v) => {
                        out.push(3);
                        out.extend_from_slice(&(v.len() as u64).to_be_bytes());
                        out.extend_from_slice(v.as_bytes());
                    }
                    Value::Blob(v) => {
                        out.push(4);
                        out.extend_from_slice(&(v.len() as u64).to_be_bytes());
                        out.extend_from_slice(v);
                    }
                }
            }
        }
    }
    out
}
fn input() -> Image {
    let f = fixture(0);
    let mut db = f.connection();
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-a',1,1,x'000000ff',1,1)",
        [],
    )
    .unwrap();
    images(&mut db, &[id("pin-a")]).remove(0)
}
fn owned(cells: &[pin_evidence::Cell<'_>]) -> Vec<(u32, Value)> {
    cells
        .iter()
        .map(|c| (c.id(), Value::column_result(c.value()).unwrap()))
        .collect()
}
fn comparison(mut parsed: Parsed) -> Vec<u8> {
    for row in &mut parsed[0].1 {
        row.retain(|(id, _)| ![1, 7, 15, 16, 17, 21, 23, 24, 32, 33, 34, 38].contains(id));
    }
    for row in &mut parsed[1].1 {
        row.retain(|(id, _)| *id != 1);
    }
    encode(&parsed, 1)
}

#[test]
fn original_decoder_preserves_every_cell_and_derives_comparison_from_original_only() {
    let image = input();
    let base = parse(&image.original, 0);
    assert_eq!(encode(&base, 0), image.original);
    for assets in 0..=2 {
        let mut parsed = base.clone();
        parsed[1].1.truncate(assets);
        // Raw evidence must remain inspectable even if an individual domain
        // codec cannot admit its dates, local intent, rank or projection seed.
        for column in [8, 9, 22, 26, 27, 31, 35, 36] {
            parsed[0].1[0][column - 1].1 = Value::Blob(vec![255, 0, column as u8]);
        }
        parsed[0].1[0][3].1 = Value::Text("e\u{301}\0raw".into());
        parsed[0].1[0][5].1 = Value::Text(String::new());
        let bytes = encode(&parsed, 0);
        let decoded = decode_original(&bytes).unwrap();
        assert_eq!(decoded.original(), bytes);
        assert_eq!(decoded.row(), "pin-a");
        assert_eq!(decoded.revision(), StoreRevision::new(0).unwrap());
        assert_eq!(owned(decoded.pin()), parsed[0].1[0]);
        assert_eq!(
            decoded
                .assets()
                .iter()
                .map(|r| owned(r))
                .collect::<Vec<_>>(),
            parsed[1].1
        );
        assert_eq!(decoded.comparable(), comparison(parsed));
    }
    let decoded = image.validate().unwrap();
    assert_eq!(decoded.comparable(), image.comparable);
    assert_eq!(
        decode_original(&image.comparable).unwrap_err(),
        DecodeError::Mode
    );
    for case in 0..3 {
        let mut wrong = image.clone();
        match case {
            0 => wrong.row = id("another-pin"),
            1 => wrong.revision = StoreRevision::new(1).unwrap(),
            2 => wrong.comparable.push(0),
            _ => unreachable!(),
        }
        assert_eq!(wrong.validate().unwrap_err(), DecodeError::ImageMismatch);
    }
}

#[test]
fn original_decoder_refuses_every_truncation_unknown_version_mode_and_length_bomb() {
    let image = input();
    for len in 0..image.original.len() {
        assert!(
            decode_original(&image.original[..len]).is_err(),
            "prefix {len}"
        );
    }
    for (offset, replacement, expected) in [
        (0, vec![0], DecodeError::Format),
        (21, 4u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        (21, 5u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        (21, 6u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        (21, 7u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        (21, 8u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        // Version 9 (schema 9 and 10) has no decoder after schema 11.
        (21, 9u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        (21, 11u32.to_be_bytes().to_vec(), DecodeError::SchemaVersion),
        (25, vec![1], DecodeError::Mode),
        (25, vec![255], DecodeError::Mode),
        (34, u64::MAX.to_be_bytes().to_vec(), DecodeError::Structure),
        (47, u64::MAX.to_be_bytes().to_vec(), DecodeError::Truncated),
        (55, vec![255], DecodeError::InvalidText),
        (46, vec![255], DecodeError::CellType),
    ] {
        let mut bytes = image.original.clone();
        bytes[offset..offset + replacement.len()].copy_from_slice(&replacement);
        assert_eq!(
            decode_original(&bytes).unwrap_err(),
            expected,
            "offset {offset}"
        );
    }
    let mut bytes = image.original.clone();
    bytes.push(0);
    assert_eq!(
        decode_original(&bytes).unwrap_err(),
        DecodeError::TrailingBytes
    );
}

#[test]
fn original_decoder_requires_complete_ordered_tables_columns_and_storage_classes() {
    let parsed = parse(&input().original, 0);
    for case in 0..10 {
        let mut bad = parsed.clone();
        match case {
            0 => bad.reverse(),
            1 => bad[0].1[0].swap(0, 1),
            2 => bad[0].1[0][1].0 = 1,
            3 => {
                bad[0].1[0].pop();
            }
            4 => {
                let cell = bad[0].1[0][0].clone();
                bad[0].1[0].push(cell);
            }
            5 => bad[0].1[0][0].1 = Value::Null,
            6 => bad[0].1[0][0].1 = Value::Blob(b"pin-a".to_vec()),
            7 => bad[0].1[0][1].1 = Value::Real(3.0),
            8 => bad[0].1[0][7].1 = Value::Integer(0),
            9 => {
                let row = bad[0].1[0].clone();
                bad[0].1.push(row);
            }
            _ => unreachable!(),
        }
        assert!(decode_original(&encode(&bad, 0)).is_err(), "case {case}");
    }
}

#[test]
fn original_decoder_checks_local_identity_revision_and_self_contained_row_constraints() {
    let parsed = parse(&input().original, 0);
    for (column, value) in [
        (1, Value::Text(String::new())),
        (2, Value::Integer(1)),
        (12, Value::Integer(2)),
        (13, Value::Integer(-1)),
        (14, Value::Integer(2)),
        (24, Value::Integer(2)),
        (16, Value::Integer(1)),
        (17, Value::Text("space-with-no-role".into())),
        (23, Value::Blob(vec![])),
        (25, Value::Blob(vec![])),
        (32, Value::Integer(9)),
        (33, Value::Text("unexpected-app-owner".into())),
        (34, Value::Integer(-1)),
        (37, Value::Blob(vec![211; 32])),
        // Schema 11: an anchor without a slot, a slot without an anchor, and
        // the bookmark-only panes 3 and 4 on a Pin.
        (38, Value::Text("pin-a".into())),
        (39, Value::Integer(0)),
        (40, Value::Text("https://three.test/".into())),
        (41, Value::Text("Three".into())),
        (42, Value::Text("https://four.test/".into())),
        (43, Value::Text("Four".into())),
    ] {
        let mut bad = parsed.clone();
        bad[0].1[0][column - 1].1 = value;
        assert_eq!(
            decode_original(&encode(&bad, 0)).map(|_| ()),
            Err(DecodeError::InvalidRow),
            "column {column}"
        );
    }
    // Schema 11 unit membership: (anchor, slot, partner) of the image's row.
    let unit = |anchor: &str, slot: i64, partner: Option<&str>| {
        let mut row = parsed.clone();
        row[0].1[0][37].1 = Value::Text(anchor.into());
        row[0].1[0][38].1 = Value::Integer(slot);
        row[0].1[0][20].1 = partner.map_or(Value::Null, |p| Value::Text(p.into()));
        decode_original(&encode(&row, 0)).map(|_| ())
    };
    assert_eq!(unit("pin-a", 0, None), Ok(()));
    assert_eq!(unit("anchor", 3, None), Ok(()));
    for (anchor, slot, partner) in [
        ("pin-a", 1, None),
        ("anchor", 0, None),
        ("anchor", 4, None),
        ("anchor", -1, None),
        ("anchor", 1, Some("partner")),
    ] {
        assert_eq!(
            unit(anchor, slot, partner),
            Err(DecodeError::InvalidRow),
            "{anchor} {slot} {partner:?}"
        );
    }
    // Original relationship ambiguity is evidence, not a reason to discard the
    // image. Reference and owner-graph admission occurs in the component worker.
    let mut original = parsed;
    original[0].1[0][20].1 = Value::Text("missing-partner".into());
    original[0].1[0][29].1 = Value::Text("retained-parent".into());
    assert!(decode_original(&encode(&original, 0)).is_ok());
}

#[test]
fn original_decoder_refuses_wrong_asset_owner_duplicate_or_reversed_panes_and_bad_dimensions() {
    let parsed = parse(&input().original, 0);
    for case in 0..11 {
        let mut bad = parsed.clone();
        match case {
            0 => bad[1].1[0][0].1 = Value::Text("pin-b".into()),
            1 => bad[1].1.reverse(),
            2 => bad[1].1[1][1].1 = Value::Integer(0),
            3 => bad[1].1[1][1].1 = Value::Integer(2),
            4 => bad[1].1[1][2].1 = Value::Integer(2),
            5 => bad[1].1[0][4].1 = Value::Integer(1),
            6 => bad[1].1[1][4].1 = Value::Null,
            7 => bad[1].1[1][5].1 = Value::Null,
            8 => bad[1].1[1][4].1 = Value::Integer(-1),
            9 => bad[1].1[1][5].1 = Value::Integer(-1),
            10 => {
                let row = bad[1].1[0].clone();
                bad[1].1.push(row);
            }
            _ => unreachable!(),
        }
        assert!(decode_original(&encode(&bad, 0)).is_err(), "case {case}");
    }
}

#[test]
fn arbitrary_image_mutations_never_panic_and_success_keeps_exact_nonmechanical_spans() {
    let image = input();
    for position in 0..image.original.len() {
        for mask in [1, 0x80, 0xff] {
            let mut bytes = image.original.clone();
            bytes[position] ^= mask;
            if let Ok(decoded) = decode_original(&bytes) {
                assert_eq!(decoded.original(), bytes);
                assert_eq!(decoded.comparable(), comparison(parse(&bytes, 0)));
            }
        }
    }
}
