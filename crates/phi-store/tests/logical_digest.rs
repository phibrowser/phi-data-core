//! Expected streams were transcribed from the reviewed format before the Rust
//! encoder existed. They are not regenerated from the implementation.
use phi_store::digest::{Cell, Column, Encoder, Error, Registry, Table, ValueType};
use serde_json::Value;
use std::io::{self, Write};

fn col(id: u32, kind: ValueType, nullable: bool) -> Column {
    Column { id, kind, nullable }
}

fn table(id: u32, columns: Vec<Column>, primary_key: Vec<u32>) -> Table {
    Table {
        id,
        columns,
        primary_key,
    }
}

fn integer_registry() -> Registry {
    Registry::new(
        1,
        vec![table(1, vec![col(1, ValueType::Integer, false)], vec![1])],
    )
    .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(text.len() % 2, 0);
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn check_golden(name: &str, registry: &Registry, tables: &[(u32, Vec<Vec<Cell<'_>>>)]) {
    let fixtures: Value =
        serde_json::from_str(include_str!("fixtures/logical_digest_v1.json")).unwrap();
    let expected = fixtures["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    let bytes = expected["segments_hex"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| unhex(s.as_str().unwrap()))
        .collect::<Vec<_>>();
    let mut encoder = Encoder::new(registry, Vec::new()).unwrap();
    for (id, rows) in tables {
        encoder.begin_table(*id, rows.len() as u64).unwrap();
        for row in rows {
            encoder.row(row).unwrap();
        }
    }
    let encoded = encoder.finish().unwrap();
    assert_eq!(encoded.output, bytes, "{name}: canonical bytes");
    assert_eq!(
        hex(&encoded.sha256),
        expected["sha256"].as_str().unwrap(),
        "{name}: SHA-256"
    );
    assert_eq!(encoded.byte_count, bytes.len() as u64);
}

#[test]
fn golden_empty_schema_and_empty_table_are_distinct() {
    check_golden("empty_schema", &Registry::new(1, vec![]).unwrap(), &[]);
    let registry = Registry::new(
        1,
        vec![table(3, vec![col(2, ValueType::Integer, false)], vec![2])],
    )
    .unwrap();
    check_golden("empty_table", &registry, &[(3, vec![])]);
}

#[test]
fn golden_all_cell_types_preserve_raw_bytes_and_optional_presence() {
    let registry = Registry::new(
        1,
        vec![table(
            7,
            vec![
                col(6, ValueType::Text, true),
                col(5, ValueType::Blob, false),
                col(4, ValueType::Text, false),
                col(3, ValueType::Real, false),
                col(2, ValueType::Integer, false),
                col(1, ValueType::Integer, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    check_golden(
        "mixed_cells",
        &registry,
        &[(
            7,
            vec![
                vec![
                    Cell::Integer(0),
                    Cell::Integer(i64::MIN),
                    Cell::Real(-0.0),
                    Cell::Text("a\0é"),
                    Cell::Blob(&[0, 255, 128]),
                    Cell::Null,
                ],
                vec![
                    Cell::Integer(1),
                    Cell::Integer(i64::MAX),
                    Cell::Real(1.5),
                    Cell::Text(""),
                    Cell::Blob(&[0x7f, 0xf8, 0, 0, 0, 0, 0, 1]),
                    Cell::Text(""),
                ],
                vec![
                    Cell::Integer(-1),
                    Cell::Integer(-2),
                    Cell::Real(f64::from_bits(1)),
                    Cell::Text("e\u{301}"),
                    Cell::Blob(&[]),
                    Cell::Null,
                ],
            ],
        )],
    );
}

fn composite_registry() -> Registry {
    Registry::new(
        2,
        vec![table(
            9,
            vec![
                col(9, ValueType::Blob, true),
                col(1, ValueType::Text, false),
                col(7, ValueType::Integer, false),
            ],
            vec![7, 1],
        )],
    )
    .unwrap()
}

fn composite_rows() -> Vec<Vec<Cell<'static>>> {
    vec![
        vec![Cell::Text("z"), Cell::Integer(0), Cell::Null],
        vec![Cell::Text("aa"), Cell::Integer(0), Cell::Blob(&[])],
        vec![Cell::Text("a"), Cell::Integer(-1), Cell::Blob(&[128, 255])],
    ]
}

#[test]
fn golden_composite_key_uses_declared_key_order_and_encoded_bytes() {
    check_golden(
        "composite_key",
        &composite_registry(),
        &[(9, composite_rows())],
    );
}

#[test]
fn golden_tables_are_ordered_by_registry_ids_not_declaration_order() {
    let registry = Registry::new(
        1,
        vec![
            table(10, vec![col(5, ValueType::Blob, false)], vec![5]),
            table(1, vec![col(1, ValueType::Integer, false)], vec![1]),
        ],
    )
    .unwrap();
    check_golden(
        "two_tables",
        &registry,
        &[
            (1, vec![vec![Cell::Integer(0)], vec![Cell::Integer(-1)]]),
            (10, vec![]),
        ],
    );
}

#[test]
fn golden_finite_real_bits_include_subnormals_extremes_and_integral_real() {
    let registry = Registry::new(
        1,
        vec![table(
            1,
            vec![
                col(1, ValueType::Integer, false),
                col(2, ValueType::Real, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    let values = [
        f64::MAX,
        -f64::MAX,
        f64::MIN_POSITIVE,
        -f64::from_bits(1),
        42.0,
    ];
    let rows = values
        .iter()
        .enumerate()
        .map(|(i, v)| vec![Cell::Integer(i as i64), Cell::Real(*v)])
        .collect();
    check_golden("finite_reals", &registry, &[(1, rows)]);
}

fn hash_rows(registry: &Registry, id: u32, rows: &[Vec<Cell<'_>>]) -> [u8; 32] {
    let mut encoder = Encoder::new(registry, io::sink()).unwrap();
    encoder.begin_table(id, rows.len() as u64).unwrap();
    for row in rows {
        encoder.row(row).unwrap();
    }
    encoder.finish().unwrap().sha256
}

#[test]
fn every_insertion_permutation_has_one_canonical_stream() {
    let registry = composite_registry();
    let rows = composite_rows();
    let expected = hash_rows(&registry, 9, &rows);
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut reordered: Vec<_> = order.map(|i| rows[i].clone()).into();
        reordered.sort_by_cached_key(|row| registry.key(9, row).unwrap());
        assert_eq!(hash_rows(&registry, 9, &reordered), expected);
    }
    // The order differs from both signed numeric ordering and string collation.
    assert!(registry.key(9, &rows[0]).unwrap() < registry.key(9, &rows[1]).unwrap());
    assert!(registry.key(9, &rows[1]).unwrap() < registry.key(9, &rows[2]).unwrap());
}

#[test]
fn malformed_registries_are_refused_before_any_output() {
    let integer = col(1, ValueType::Integer, false);
    let one = table(1, vec![integer], vec![1]);
    assert!(matches!(
        Registry::new(1, vec![one.clone(), one]),
        Err(Error::DuplicateTable(1))
    ));
    assert!(matches!(
        Registry::new(1, vec![table(1, vec![integer, integer], vec![1])]),
        Err(Error::DuplicateColumn { .. })
    ));
    assert!(matches!(
        Registry::new(1, vec![table(1, vec![], vec![1])]),
        Err(Error::EmptyColumns(1))
    ));
    assert!(matches!(
        Registry::new(1, vec![table(1, vec![integer], vec![])]),
        Err(Error::MissingPrimaryKey(1))
    ));
    assert!(matches!(
        Registry::new(1, vec![table(1, vec![integer], vec![9])]),
        Err(Error::UnknownKeyColumn { .. })
    ));
    assert!(matches!(
        Registry::new(1, vec![table(1, vec![integer], vec![1, 1])]),
        Err(Error::DuplicateKeyColumn { .. })
    ));
    assert!(matches!(
        Registry::new(
            1,
            vec![table(1, vec![col(1, ValueType::Integer, true)], vec![1])]
        ),
        Err(Error::NullableKeyColumn { .. })
    ));
}

#[test]
fn missing_extra_repeated_or_reordered_tables_and_rows_cannot_finish() {
    let registry = integer_registry();
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    assert!(matches!(
        encoder.row(&[Cell::Integer(0)]),
        Err(Error::NoActiveTable)
    ));
    assert!(matches!(encoder.finish(), Err(Error::Failed)));
    assert!(matches!(
        Encoder::new(&registry, io::sink()).unwrap().finish(),
        Err(Error::MissingTable(1))
    ));
    for count in [1, u64::MAX] {
        let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
        encoder.begin_table(1, count).unwrap();
        assert!(matches!(encoder.finish(), Err(Error::RowCount { .. })));
    }
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    assert!(matches!(
        encoder.begin_table(2, 0),
        Err(Error::UnexpectedTable { .. })
    ));
    assert!(matches!(encoder.finish(), Err(Error::Failed)));
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    encoder.begin_table(1, 0).unwrap();
    assert!(matches!(
        encoder.row(&[Cell::Integer(0)]),
        Err(Error::TooManyRows(1))
    ));
    assert!(matches!(encoder.finish(), Err(Error::Failed)));
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    encoder.begin_table(1, 0).unwrap();
    assert!(matches!(
        encoder.begin_table(1, 0),
        Err(Error::UnexpectedTable { .. })
    ));
    assert!(matches!(encoder.finish(), Err(Error::Failed)));
    let registry = Registry::new(
        1,
        vec![
            table(1, vec![col(1, ValueType::Integer, false)], vec![1]),
            table(2, vec![col(1, ValueType::Integer, false)], vec![1]),
        ],
    )
    .unwrap();
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    encoder.begin_table(1, 1).unwrap();
    assert!(matches!(
        encoder.begin_table(2, 0),
        Err(Error::RowCount { .. })
    ));
    assert!(matches!(encoder.finish(), Err(Error::Failed)));
}

#[test]
fn row_shape_and_classes_are_checked_without_coercion() {
    let registry = integer_registry();
    for row in [
        vec![],
        vec![Cell::Integer(1), Cell::Integer(2)],
        vec![Cell::Null],
        vec![Cell::Text("1")],
        vec![Cell::Real(1.0)],
        vec![Cell::Blob(&[1])],
    ] {
        let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
        encoder.begin_table(1, 1).unwrap();
        assert!(matches!(
            encoder.row(&row),
            Err(Error::ColumnCount { .. } | Error::NullNotAllowed { .. } | Error::CellType { .. })
        ));
        assert!(matches!(
            encoder.row(&[Cell::Integer(1)]),
            Err(Error::Failed)
        ));
        assert!(matches!(encoder.finish(), Err(Error::Failed)));
    }
    assert!(matches!(
        registry.key(999, &[Cell::Integer(0)]),
        Err(Error::UnknownTable(999))
    ));
}

#[test]
fn every_column_class_and_nullability_combination_is_explicit() {
    let types = [
        ValueType::Integer,
        ValueType::Real,
        ValueType::Text,
        ValueType::Blob,
    ];
    let values = [
        Cell::Integer(42),
        Cell::Real(42.0),
        Cell::Text("42"),
        Cell::Blob(b"42"),
        Cell::Null,
    ];
    for (type_index, kind) in types.into_iter().enumerate() {
        for nullable in [false, true] {
            let registry = Registry::new(
                1,
                vec![table(
                    1,
                    vec![col(1, ValueType::Integer, false), col(2, kind, nullable)],
                    vec![1],
                )],
            )
            .unwrap();
            for (value_index, value) in values.into_iter().enumerate() {
                let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
                encoder.begin_table(1, 1).unwrap();
                let allowed = value_index == type_index || (value_index == 4 && nullable);
                assert_eq!(encoder.row(&[Cell::Integer(0), value]).is_ok(), allowed);
                assert_eq!(encoder.finish().is_ok(), allowed);
            }
        }
    }
}

#[test]
fn nonfinite_reals_fail_in_nullable_columns_but_raw_bits_survive_in_blobs() {
    let registry = Registry::new(
        1,
        vec![table(
            1,
            vec![
                col(1, ValueType::Integer, false),
                col(2, ValueType::Real, true),
            ],
            vec![1],
        )],
    )
    .unwrap();
    for bits in [
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_0000_0000_0001,
        0x7ff0_0000_0000_0001,
        0xfff8_0000_0000_0002,
    ] {
        let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
        encoder.begin_table(1, 1).unwrap();
        assert!(matches!(
            encoder.row(&[Cell::Integer(0), Cell::Real(f64::from_bits(bits))]),
            Err(Error::NonFiniteReal { .. })
        ));
        assert!(matches!(encoder.finish(), Err(Error::Failed)));
    }
    let zero = hash_rows(&registry, 1, &[vec![Cell::Integer(0), Cell::Real(0.0)]]);
    assert_eq!(
        zero,
        hash_rows(&registry, 1, &[vec![Cell::Integer(0), Cell::Real(-0.0)]])
    );
    assert_ne!(
        zero,
        hash_rows(&registry, 1, &[vec![Cell::Integer(0), Cell::Null]])
    );
    let blobs = Registry::new(
        1,
        vec![table(1, vec![col(1, ValueType::Blob, false)], vec![1])],
    )
    .unwrap();
    assert_ne!(
        hash_rows(
            &blobs,
            1,
            &[vec![Cell::Blob(&0x7ff8_0000_0000_0001_u64.to_be_bytes())]]
        ),
        hash_rows(
            &blobs,
            1,
            &[vec![Cell::Blob(&0x7ff8_0000_0000_0002_u64.to_be_bytes())]]
        )
    );
}

#[test]
fn duplicate_or_out_of_order_keys_including_signed_zero_fail_closed() {
    let registry = integer_registry();
    for keys in [[0, 0], [1, 0], [-1, 0]] {
        let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
        encoder.begin_table(1, 2).unwrap();
        encoder.row(&[Cell::Integer(keys[0])]).unwrap();
        assert!(matches!(
            encoder.row(&[Cell::Integer(keys[1])]),
            Err(Error::KeyOrder(1))
        ));
        assert!(matches!(encoder.finish(), Err(Error::Failed)));
    }
    let registry = Registry::new(
        1,
        vec![table(1, vec![col(1, ValueType::Real, false)], vec![1])],
    )
    .unwrap();
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    encoder.begin_table(1, 2).unwrap();
    encoder.row(&[Cell::Real(-0.0)]).unwrap();
    assert!(matches!(
        encoder.row(&[Cell::Real(0.0)]),
        Err(Error::KeyOrder(1))
    ));
}

#[test]
fn unchanged_sequence_does_not_hide_changed_rows_or_retained_bytes() {
    let registry = Registry::new(
        1,
        vec![table(
            1,
            vec![
                col(1, ValueType::Integer, false),
                col(2, ValueType::Integer, false),
                col(3, ValueType::Text, false),
                col(4, ValueType::Blob, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    // Column 2 represents an unchanged storage sequence. Every data cell matters.
    let original = vec![
        Cell::Integer(1),
        Cell::Integer(5),
        Cell::Text("é"),
        Cell::Blob(&[128, 0, 255]),
    ];
    let digest = hash_rows(&registry, 1, std::slice::from_ref(&original));
    for (column, change) in [
        (0, Cell::Integer(2)),
        (1, Cell::Integer(6)),
        (2, Cell::Text("e\u{301}")),
        (3, Cell::Blob(&[128, 0, 254])),
    ] {
        let mut row = original.clone();
        row[column] = change;
        assert_ne!(digest, hash_rows(&registry, 1, &[row]));
    }
    let another_version = Registry::new(
        2,
        vec![table(
            1,
            vec![
                col(1, ValueType::Integer, false),
                col(2, ValueType::Integer, false),
                col(3, ValueType::Text, false),
                col(4, ValueType::Blob, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    assert_ne!(digest, hash_rows(&another_version, 1, &[original]));
}

struct FailAfter(usize);
impl Write for FailAfter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::Error::other("injected output failure"));
        }
        let n = bytes.len().min(self.0);
        self.0 -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn every_output_byte_failure_and_explicit_abort_prevent_a_digest() {
    let registry = integer_registry();
    let mut reference = Encoder::new(&registry, Vec::new()).unwrap();
    reference.begin_table(1, 1).unwrap();
    reference.row(&[Cell::Integer(7)]).unwrap();
    let length = reference.finish().unwrap().output.len();
    for budget in 0..length {
        let Ok(mut encoder) = Encoder::new(&registry, FailAfter(budget)) else {
            continue;
        };
        if encoder.begin_table(1, 1).is_ok() {
            let _ = encoder.row(&[Cell::Integer(7)]);
        }
        assert!(
            matches!(encoder.finish(), Err(Error::Failed)),
            "byte budget {budget}"
        );
    }
    let mut encoder = Encoder::new(&registry, io::sink()).unwrap();
    encoder.begin_table(1, 0).unwrap();
    encoder.abort();
    assert!(matches!(encoder.finish(), Err(Error::Failed)));
}

#[derive(Default)]
struct BoundedSink {
    count: usize,
    largest: usize,
}

struct ShortWriter {
    bytes: Vec<u8>,
    fail_flush: bool,
    interrupt_next: bool,
}
impl Write for ShortWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupt_next = true;
        let count = bytes.len().min(1);
        self.bytes.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.fail_flush {
            Err(io::Error::other("injected flush failure"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn short_interrupted_writes_hash_only_accepted_bytes_and_flush_can_fail() {
    let registry = integer_registry();
    let mut complete = Encoder::new(&registry, Vec::new()).unwrap();
    complete.begin_table(1, 1).unwrap();
    complete.row(&[Cell::Integer(7)]).unwrap();
    let expected = complete.finish().unwrap();
    for fail_flush in [false, true] {
        let writer = ShortWriter {
            bytes: Vec::new(),
            fail_flush,
            interrupt_next: true,
        };
        let mut encoder = Encoder::new(&registry, writer).unwrap();
        encoder.begin_table(1, 1).unwrap();
        encoder.row(&[Cell::Integer(7)]).unwrap();
        match encoder.finish() {
            Ok(actual) => {
                assert!(!fail_flush);
                assert_eq!(actual.output.bytes, expected.output);
                assert_eq!(actual.sha256, expected.sha256);
                assert_eq!(actual.byte_count, expected.byte_count);
            }
            Err(Error::Io(_)) => assert!(fail_flush),
            Err(other) => panic!("unexpected error {other}"),
        }
    }
}

#[test]
fn zero_length_and_invalid_writer_results_return_errors_without_panicking() {
    struct BrokenWriter(usize);
    impl Write for BrokenWriter {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Ok(self.0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let registry = integer_registry();
    for count in [0, usize::MAX] {
        assert!(matches!(
            Encoder::new(&registry, BrokenWriter(count)),
            Err(Error::Io(_))
        ));
    }
}
impl Write for BoundedSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.count += bytes.len();
        self.largest = self.largest.max(bytes.len());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn large_assets_stream_in_bounded_chunks_without_buffering_the_database() {
    let registry = Registry::new(
        1,
        vec![table(
            1,
            vec![
                col(1, ValueType::Integer, false),
                col(2, ValueType::Blob, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    let asset = vec![0xa5; 1024 * 1024 + 1];
    let mut encoder = Encoder::new(&registry, BoundedSink::default()).unwrap();
    encoder.begin_table(1, 32).unwrap();
    for id in 0..32 {
        encoder
            .row(&[Cell::Integer(id), Cell::Blob(&asset)])
            .unwrap();
    }
    let result = encoder.finish().unwrap();
    assert!(result.output.count > 32 * 1024 * 1024);
    assert!(result.output.largest <= 64 * 1024);
    assert_eq!(result.byte_count, result.output.count as u64);
}
