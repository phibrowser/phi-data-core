use phi_core::timestamp::{Error, LocalTimestamp, MillisecondRounding, Parts};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
fn encoded_cases() -> Vec<(LocalTimestamp, Vec<u8>)> {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/local_timestamp_v1.json")).unwrap();
    fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let timestamp = match row["kind"].as_str().unwrap() {
                "unix_ms" => LocalTimestamp::from_unix_milliseconds(
                    row["milliseconds"].as_str().unwrap().parse().unwrap(),
                ),
                "apple_bits" => LocalTimestamp::from_apple_reference_bits(
                    u64::from_str_radix(row["bits"].as_str().unwrap(), 16).unwrap(),
                )
                .unwrap(),
                "unix_ns" => LocalTimestamp::from_unix_seconds_and_nanoseconds(
                    row["seconds"].as_str().unwrap().parse().unwrap(),
                    row["nanoseconds"].as_u64().unwrap() as u32,
                )
                .unwrap(),
                _ => unreachable!(),
            };
            (timestamp, unhex(row["hex"].as_str().unwrap()))
        })
        .collect()
}

#[test]
fn fixed_binary_vectors_preserve_every_representation_bit() {
    for (value, bytes) in encoded_cases() {
        assert_eq!(value.encode(), bytes);
        assert_eq!(LocalTimestamp::decode(&bytes).unwrap(), value);
    }
    let positive = LocalTimestamp::from_apple_reference_bits(0).unwrap();
    let negative = LocalTimestamp::from_apple_reference_bits(1_u64 << 63).unwrap();
    assert_ne!(positive, negative);
    assert_ne!(positive.encode(), negative.encode());
    assert_eq!(positive.parts(), Parts::AppleReferenceSecondsBits(0));
    assert_eq!(
        negative.parts(),
        Parts::AppleReferenceSecondsBits(1_u64 << 63)
    );
    assert_ne!(
        positive,
        LocalTimestamp::from_unix_milliseconds(978307200000)
    );
}

#[test]
fn pinned_swift_projection_vectors_preserve_field_specific_rounding() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/apple_timestamp_projection.json")).unwrap();
    assert_eq!(
        fixture["source_revision"],
        "686381487f281e9cd6278bd002666a5fef1f283b"
    );
    let mut differences = 0;
    let mut refusals = 0;
    for case in fixture["cases"].as_array().unwrap() {
        let bits = u64::from_str_radix(case["reference_bits"].as_str().unwrap(), 16).unwrap();
        let value = LocalTimestamp::from_apple_reference_bits(bits).unwrap();
        for (field, rounding) in [
            ("rounded_ms", MillisecondRounding::NearestTiesAwayFromZero),
            ("truncated_ms", MillisecondRounding::TowardZero),
        ] {
            let actual = value.to_wire_milliseconds(rounding);
            if let Some(expected) = case[field].as_str() {
                assert_eq!(
                    actual.unwrap(),
                    expected.parse::<i64>().unwrap(),
                    "{bits:016x}: {field}"
                );
            } else {
                assert_eq!(actual, Err(Error::WireRange), "{bits:016x}: {field}");
                refusals += 1;
            }
        }
        if case["rounded_ms"] != case["truncated_ms"] {
            differences += 1;
        }
        assert_eq!(
            LocalTimestamp::decode(&value.encode()).unwrap().parts(),
            Parts::AppleReferenceSecondsBits(bits)
        );
    }
    assert!(differences > 10);
    assert!(refusals > 10);
}

#[test]
fn new_timestamps_round_negative_and_positive_submilliseconds_exactly() {
    // seconds is the floor-second, and nanos is always nonnegative.
    let cases = [
        (0, 0, 0, 0),
        (0, 499999, 0, 0),
        (0, 500000, 1, 0),
        (0, 500001, 1, 0),
        (0, 999999999, 1000, 999),
        (-1, 999999999, 0, 0),
        (-1, 999500001, 0, 0),
        (-1, 999500000, -1, 0),
        (-1, 999499999, -1, 0),
        (-1, 0, -1000, -1000),
        (-2, 999500000, -1001, -1000),
    ];
    for (seconds, nanos, rounded, truncated) in cases {
        let value = LocalTimestamp::from_unix_seconds_and_nanoseconds(seconds, nanos).unwrap();
        assert_eq!(
            value
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .unwrap(),
            rounded
        );
        assert_eq!(
            value
                .to_wire_milliseconds(MillisecondRounding::TowardZero)
                .unwrap(),
            truncated
        );
    }
}

#[test]
fn integer_millisecond_extremes_never_pass_through_floating_point() {
    for ms in [
        i64::MIN,
        i64::MIN + 1,
        -9007199254740993,
        -1,
        0,
        1,
        9007199254740993,
        i64::MAX - 1,
        i64::MAX,
    ] {
        let value = LocalTimestamp::from_unix_milliseconds(ms);
        for rule in [
            MillisecondRounding::NearestTiesAwayFromZero,
            MillisecondRounding::TowardZero,
        ] {
            assert_eq!(value.to_wire_milliseconds(rule).unwrap(), ms);
            let canonical = LocalTimestamp::from_unix_seconds_and_nanoseconds(
                ms.div_euclid(1000),
                ms.rem_euclid(1000) as u32 * 1000000,
            )
            .unwrap();
            assert_eq!(canonical.to_wire_milliseconds(rule).unwrap(), ms);
        }
    }
}

#[test]
fn canonical_range_checks_happen_after_rounding_without_clamping() {
    let upper_seconds = i64::MAX.div_euclid(1000);
    let upper_nanos = i64::MAX.rem_euclid(1000) as u32 * 1000000;
    let lower_seconds = i64::MIN.div_euclid(1000);
    let lower_nanos = i64::MIN.rem_euclid(1000) as u32 * 1000000;
    for (seconds, nanos, edge, rounded_ok) in [
        (upper_seconds, upper_nanos + 499999, i64::MAX, true),
        (upper_seconds, upper_nanos + 500000, i64::MAX, false),
        (lower_seconds, lower_nanos - 499999, i64::MIN, true),
        (lower_seconds, lower_nanos - 500000, i64::MIN, false),
    ] {
        let value = LocalTimestamp::from_unix_seconds_and_nanoseconds(seconds, nanos).unwrap();
        assert_eq!(
            value
                .to_wire_milliseconds(MillisecondRounding::TowardZero)
                .unwrap(),
            edge
        );
        assert_eq!(
            value.to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero),
            if rounded_ok {
                Ok(edge)
            } else {
                Err(Error::WireRange)
            }
        );
    }
    for seconds in [i64::MIN, i64::MAX] {
        let value = LocalTimestamp::from_unix_seconds_and_nanoseconds(seconds, 0).unwrap();
        assert_eq!(
            value.to_wire_milliseconds(MillisecondRounding::TowardZero),
            Err(Error::WireRange)
        );
    }
}

#[test]
fn constructors_and_decoders_refuse_nonfinite_or_malformed_values() {
    for bits in [
        0x7ff0000000000000,
        0xfff0000000000000,
        0x7ff8000000000001,
        0x7ff0000000000001,
        0xfff8000000000001,
    ] {
        assert_eq!(
            LocalTimestamp::from_apple_reference_bits(bits),
            Err(Error::NonFinite)
        );
        let mut bytes = vec![1, 2];
        bytes.extend_from_slice(&bits.to_be_bytes());
        assert_eq!(LocalTimestamp::decode(&bytes), Err(Error::NonFinite));
    }
    for nanos in [1000000000, u32::MAX] {
        assert_eq!(
            LocalTimestamp::from_unix_seconds_and_nanoseconds(0, nanos),
            Err(Error::Nanoseconds)
        );
        let mut bytes = vec![1, 3];
        bytes.extend_from_slice(&0_i64.to_be_bytes());
        bytes.extend_from_slice(&nanos.to_be_bytes());
        assert_eq!(LocalTimestamp::decode(&bytes), Err(Error::Nanoseconds));
    }
    for (_, bytes) in encoded_cases() {
        for length in 0..bytes.len() {
            assert!(LocalTimestamp::decode(&bytes[..length]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(LocalTimestamp::decode(&trailing).is_err());
        for version in [0, 2, 255] {
            let mut invalid = bytes.clone();
            invalid[0] = version;
            assert_eq!(
                LocalTimestamp::decode(&invalid),
                Err(Error::Version(version))
            );
        }
        for kind in [0, 4, 255] {
            let mut invalid = bytes.clone();
            invalid[1] = kind;
            assert_eq!(LocalTimestamp::decode(&invalid), Err(Error::Kind(kind)));
        }
    }
}

#[test]
fn all_pinned_local_dates_remain_exact_in_the_storage_encoding() {
    fn mac_dates(value: &Value, count: &mut usize) {
        match value {
            Value::Object(fields) => {
                if let Some(bits) = fields.get("reference_seconds_f64_bits") {
                    let bits = u64::from_str_radix(bits.as_str().unwrap(), 16).unwrap();
                    let value = LocalTimestamp::from_apple_reference_bits(bits).unwrap();
                    assert_eq!(
                        LocalTimestamp::decode(&value.encode()).unwrap().parts(),
                        Parts::AppleReferenceSecondsBits(bits)
                    );
                    *count += 1;
                } else {
                    for value in fields.values() {
                        mac_dates(value, count);
                    }
                }
            }
            Value::Array(values) => {
                for value in values {
                    mac_dates(value, count);
                }
            }
            _ => {}
        }
    }
    let mac: Value =
        serde_json::from_str(include_str!("../../../compatibility/store/mac-v13.json")).unwrap();
    let mut count = 0;
    mac_dates(&mac, &mut count);
    assert_eq!(count, 29);
    let windows: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/windows-v13.json"
    ))
    .unwrap();
    let fields = [
        "createdDate",
        "updatedDate",
        "lastSeen",
        "contentUpdatedDate",
        "locationUpdatedDate",
        "targetUpdatedDate",
        "deletedDate",
    ];
    let mut present = 0;
    let mut absent = 0;
    for event in windows.as_array().unwrap() {
        for table in event["snapshot"]["tables"].as_object().unwrap().values() {
            for (index, column) in table["columns"].as_array().unwrap().iter().enumerate() {
                if !fields.contains(&column.as_str().unwrap()) {
                    continue;
                }
                for row in table["rows"].as_array().unwrap() {
                    let value = &row[index];
                    if value.is_null() {
                        absent += 1;
                        continue;
                    }
                    let ms = value["integer"].as_str().unwrap().parse::<i64>().unwrap();
                    let value = LocalTimestamp::from_unix_milliseconds(ms);
                    assert_eq!(
                        LocalTimestamp::decode(&value.encode()).unwrap().parts(),
                        Parts::UnixMilliseconds(ms)
                    );
                    present += 1;
                }
            }
        }
    }
    assert_eq!(present, 1250);
    assert_eq!(absent, 1043);
}
