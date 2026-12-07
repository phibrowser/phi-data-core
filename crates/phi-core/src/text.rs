//! Explicit legacy content comparison. Never normalize stored strings or IDs.
use unicode_normalization::UnicodeNormalization;

/// Swift String equality uses canonical equivalence. Compatibility forms (for
/// example a circled digit) stay distinct, as do case and variation selectors.
/// Use only at reviewed Mac-compatible local content-change boundaries; wire
/// signatures, protobuf map keys and local identity remain separate contracts.
pub fn content_equal(left: &str, right: &str) -> bool {
    left == right || left.nfd().eq(right.nfd())
}

/// Native canonical order, then exact bytes to keep canonically equal physical
/// IDs deterministic and distinct. This comparison never rewrites either ID.
pub fn source_order(left: &str, right: &str) -> std::cmp::Ordering {
    left.nfc().cmp(right.nfc()).then_with(|| left.cmp(right))
}
