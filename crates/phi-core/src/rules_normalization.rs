//! Native inbound normalization, before M1 identity matching and page merging.
//! This is a comparison/application view, not admission or publication authority.
//! The owner retains original received bytes and independently gates unsupported
//! scalar shapes, identity/tag/server bindings, ownership and pending requests.
use super::{
    convergence::{MAX_INPUT_BYTES, MAX_ROWS},
    landing::Arrival,
};
use crate::{
    ids::RuleUuid,
    normalize, text,
    wire::{EntityKind, Message, PhiEntity, Scalar, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidProjection,
    CanonicalIdentityAlias,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Normalized {
    pub arrivals: Vec<Arrival>,
    /// Combine with M1/ordinary merge republication only for admitted identities.
    /// Normalization alone neither creates an identity nor clears pending work.
    pub must_republish: BTreeSet<RuleUuid>,
}
fn charge(total: &mut usize, n: usize) -> Result<(), Error> {
    *total = total.checked_add(n).ok_or(Error::Limit)?;
    if *total > MAX_INPUT_BYTES {
        return Err(Error::Limit);
    }
    Ok(())
}
/// Preserve input order and protocol tuples. If either native readout changes,
/// set BOTH host/path string oneofs, preserving each field's own stamp/unknowns.
/// If neither changes under Swift canonical equality, retain the exact original
/// bytes, including noncanonical field order/presence. No clocks are consulted.
pub fn arrivals(input: &[Arrival]) -> Result<Normalized, Error> {
    if input.len() > MAX_ROWS {
        return Err(Error::Limit);
    }
    let mut input_bytes = 0;
    for item in input {
        charge(&mut input_bytes, item.payload.len())?;
        charge(&mut input_bytes, item.server_id.len())?;
    }
    let mut output_bytes = 0;
    let mut aliases = BTreeMap::new();
    let mut out = Normalized {
        arrivals: Vec::new(),
        must_republish: BTreeSet::new(),
    };
    for item in input {
        let mut entity = PhiEntity::decode(&item.payload).map_err(|_| Error::InvalidProjection)?;
        let Some(EntityKind::UrlRule(rule)) = &mut entity.kind else {
            return Err(Error::InvalidProjection);
        };
        if let Some(previous) = aliases.insert(
            rule.rule_uuid.nfc().collect::<String>(),
            rule.rule_uuid.clone(),
        ) && previous != rule.rule_uuid
        {
            return Err(Error::CanonicalIdentityAlias);
        }
        let host = value(&rule.host).str();
        let path = value(&rule.path_prefix).str();
        let normalized_host = normalize::host(host);
        let normalized_path =
            normalize::path_prefix((!path.is_empty()).then_some(path)).unwrap_or_default();
        let changed = !text::content_equal(host, &normalized_host)
            || !text::content_equal(path, &normalized_path);
        let payload = if changed {
            rule.host.get_or_insert_default().value = Some(Scalar::String(normalized_host));
            rule.path_prefix.get_or_insert_default().value = Some(Scalar::String(normalized_path));
            if !rule.rule_uuid.is_empty() {
                out.must_republish.insert(
                    RuleUuid::new(rule.rule_uuid.clone()).map_err(|_| Error::InvalidProjection)?,
                );
            }
            entity.encode()
        } else {
            item.payload.clone()
        };
        charge(&mut output_bytes, payload.len())?;
        charge(&mut output_bytes, item.server_id.len())?;
        out.arrivals.push(Arrival {
            payload,
            server_id: item.server_id.clone(),
            version: item.version,
        });
    }
    Ok(out)
}
