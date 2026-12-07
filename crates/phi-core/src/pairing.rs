//! Read-only setup decisions. Plans are not enrollment or publication authority.
pub mod preview;
pub mod preview_counts;
pub mod profiles;
pub mod registry;
pub mod spaces;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputError {
    TooLarge,
    AmbiguousIdentity,
}

pub(crate) fn check_size<'a>(values: impl Iterator<Item = &'a str>) -> Result<(), InputError> {
    let mut size = 0usize;
    for value in values {
        size = size
            .checked_add(value.len())
            .and_then(|n| n.checked_add(8))
            .ok_or(InputError::TooLarge)?;
        if size > crate::wire::MAX_MESSAGE_BYTES {
            return Err(InputError::TooLarge);
        }
    }
    Ok(())
}
pub(crate) fn identities<'a>(values: impl Iterator<Item = &'a str>) -> Result<(), InputError> {
    use unicode_normalization::UnicodeNormalization;
    let mut seen = std::collections::BTreeMap::new();
    for value in values {
        let canonical: String = value.nfc().collect();
        if let Some(old) = seen.insert(canonical, value)
            && old != value
        {
            return Err(InputError::AmbiguousIdentity);
        }
    }
    Ok(())
}
