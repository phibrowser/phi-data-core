//! The default role is a local holder derived from a separate account register.
//! A fallback never authors an account value. Eligibility and identity mappings
//! are supplied by the account owner, not inferred from local names.
use crate::timestamp::LocalTimestamp;

pub struct Candidate<'a> {
    pub local: &'a str,
    pub order: i64,
    pub created: LocalTimestamp,
}

pub fn current(persisted: Option<&str>, eligible: &[Candidate<'_>]) -> String {
    if eligible.is_empty() {
        return persisted.unwrap_or("default-space").to_owned();
    }
    if let Some(local) = persisted
        && eligible.iter().any(|s| s.local == local)
    {
        return local.to_owned();
    }
    if eligible.iter().any(|s| s.local == "default-space") {
        return "default-space".into();
    }
    first(eligible).unwrap_or("default-space").to_owned()
}

/// First account-ordered eligible row, without the default-role preference.
/// Used for the native deletion successor after pending targets are excluded.
pub fn first<'a>(eligible: &[Candidate<'a>]) -> Option<&'a str> {
    eligible
        .iter()
        .min_by(|a, b| {
            a.order
                .cmp(&b.order)
                .then_with(|| {
                    a.created
                        .native_date()
                        .partial_cmp(&b.created.native_date())
                        .expect("validated finite dates")
                })
                .then_with(|| crate::text::source_order(a.local, b.local))
        })
        .map(|s| s.local)
}

/// The new persisted local holder, if the account identity currently resolves
/// to an eligible Space and differs from the saved holder. No fallback is saved.
pub fn apply(
    persisted: Option<&str>,
    eligible: &[Candidate<'_>],
    resolved: Option<&str>,
) -> Option<String> {
    resolved
        .filter(|local| Some(*local) != persisted && eligible.iter().any(|s| s.local == *local))
        .map(str::to_owned)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reseed<'a> {
    Seed(&'a str),
    Noop,
    ApplyRegister(&'a str),
}

/// The pinned mount-time mirror rule. A seed has stamp zero and matching value
/// sidecars; it represents no user edit. Existing account mirrors are authoritative.
/// Callers retain unsupported typed register evidence outside this string policy.
pub fn reseed<'a>(local_uuid: Option<&'a str>, mirrored: Option<&'a str>) -> Reseed<'a> {
    let Some(mirror) = mirrored.filter(|s| !s.is_empty()) else {
        return Reseed::Seed(local_uuid.unwrap_or("default-space"));
    };
    if local_uuid == Some(mirror) {
        Reseed::Noop
    } else {
        Reseed::ApplyRegister(mirror)
    }
}
