use phi_core::numeric::{FiniteReal, RawNumber};

#[test]
fn raw_number_bytes_preserve_representation_including_nonfinite_evidence() {
    // Hand-authored format vectors, independent of the encoder.
    for (number, expected) in [
        (RawNumber::Integer(i64::MIN), "01018000000000000000"),
        (RawNumber::Integer(i64::MAX), "01017fffffffffffffff"),
        (RawNumber::Integer(0), "01010000000000000000"),
        (RawNumber::Binary64(0), "01020000000000000000"),
        (
            RawNumber::Binary64(0x8000000000000000),
            "01028000000000000000",
        ),
        (
            RawNumber::Binary64(0x3ff0000000000000),
            "01023ff0000000000000",
        ),
        (
            RawNumber::Binary64(0x7ff0000000000000),
            "01027ff0000000000000",
        ),
        (
            RawNumber::Binary64(0x7ff8000000000042),
            "01027ff8000000000042",
        ),
        (
            RawNumber::Binary64(0xfff0000000000001),
            "0102fff0000000000001",
        ),
        (RawNumber::Binary32(0x80000000), "010380000000"),
        (RawNumber::Binary32(0x7fc00042), "01037fc00042"),
        (RawNumber::Binary32(0x3f800000), "01033f800000"),
    ] {
        let bytes: Vec<_> = expected
            .as_bytes()
            .chunks_exact(2)
            .map(|part| u8::from_str_radix(std::str::from_utf8(part).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(number.encode(), bytes);
        assert_eq!(RawNumber::decode(&bytes).unwrap(), number);
        for length in 0..bytes.len() {
            assert!(RawNumber::decode(&bytes[..length]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(RawNumber::decode(&trailing).is_err());
        let mut version = bytes.clone();
        version[0] = 2;
        assert!(RawNumber::decode(&version).is_err());
        let mut tag = bytes.clone();
        tag[1] = 4;
        assert!(RawNumber::decode(&tag).is_err());
    }
}

#[test]
fn finite_real_refuses_nan_infinity_and_canonicalizes_only_zero() {
    for bits in [
        0x7ff0000000000000,
        0xfff0000000000000,
        0x7ff8000000000042,
        0xfff0000000000001,
    ] {
        assert!(FiniteReal::new(f64::from_bits(bits)).is_err());
    }
    for bits in [0, 0x8000000000000000] {
        assert_eq!(
            FiniteReal::new(f64::from_bits(bits))
                .unwrap()
                .get()
                .to_bits(),
            0
        );
    }
    for bits in [
        1,
        0x8000000000000001,
        0x7fefffffffffffff,
        0xffefffffffffffff,
        0x3ff0000000000000,
    ] {
        assert_eq!(
            FiniteReal::new(f64::from_bits(bits))
                .unwrap()
                .get()
                .to_bits(),
            bits
        );
    }
}
