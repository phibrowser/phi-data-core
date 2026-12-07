//! Current pin intent projection and same-identity incoming merge. Neither
//! function establishes a claim, allocates a stamp, or authorizes publication.
use super::{Key, Seed, accepts_lineage};
use crate::{
    local_intent::{Field, Intents},
    merge, projection,
    rank::StoredRank,
    wire::{self, EntityKind, Message, PhiEntity, PinTabEntity, SettingValue},
};

#[derive(Clone, Copy, Debug)]
pub enum Partner<'a> {
    Resolved(Option<&'a Key>),
    /// A known baseline link has not materialized locally. This is not an
    /// explicit unlink and cannot coexist with accepted split intent.
    AwaitingLocal,
}
pub struct Local<'a> {
    pub title: &'a str,
    pub url: &'a str,
    pub partner: Partner<'a>,
    pub rank: &'a StoredRank,
    pub source: i32,
    pub created_at_ms: i64,
    pub intents: &'a Intents,
    /// The normalized member lineages of the Pin's split of three or four
    /// panes in pane order, its own included; empty for a solo and a pair
    /// (wider splits slice 6).
    pub panes: &'a [String],
    /// The row's local split layout.
    pub layout: Option<&'a str>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Identity,
    UnsupportedValue,
    MissingIntent,
    InconsistentIntent,
    InvalidPartner,
    Encoding,
}

fn pin(seed: &Seed) -> Result<&PinTabEntity, Error> {
    projection::validate_known_scalars(seed.entity()).map_err(|_| Error::UnsupportedValue)?;
    let Some(EntityKind::PinTab(pin)) = &seed.entity().kind else {
        return Err(Error::Identity);
    };
    if !accepts_lineage(&pin.pin_uuid)
        || !crate::rank::is_legal(wire::value(&pin.rank).str())
        || crate::bookmarks::creation::UrlInput::Serialized(wire::value(&pin.url).str().into())
            .resolve()
            .is_err()
    {
        return Err(Error::UnsupportedValue);
    }
    Ok(pin)
}
fn bound(entity: PhiEntity) -> Result<Seed, Error> {
    let bytes = entity.encode();
    let seed = Seed::new(bytes).map_err(|_| Error::Encoding)?;
    // Core-authored bytes cannot smuggle known fields through unknown carriers.
    if seed.entity() != &entity {
        return Err(Error::Encoding);
    }
    pin(&seed)?;
    Ok(seed)
}

/// The wider-split fields (slice 6) change on the wire only through a
/// command's intent or an arrival: an intent that states the current value is
/// published; any other value re-emits the baseline's field unchanged (absent
/// stays absent), as the Mac re-emits it for a member that waits.
fn split_field(
    intent: Option<&SettingValue>,
    current: &str,
    baseline: Option<SettingValue>,
) -> Option<SettingValue> {
    match intent {
        Some(intent) if intent.str() == current => Some(intent.clone()),
        _ => baseline,
    }
}

/// Use accepted field/rank stamps verbatim. Missing legacy intent is not an
/// invitation to mint an edit from today's clock; the importer must attribute
/// and persist that intent first. Baseline and carrier identities are exact,
/// including owner kind and spelling. A retained cross-owner seed must undergo
/// its separately validated identity transition before calling this function.
pub fn project(
    key: &Key,
    local: Local<'_>,
    baseline: Option<&Seed>,
    server: Option<&Seed>,
) -> Result<Seed, Error> {
    if !accepts_lineage(key.lineage()) {
        return Err(Error::Identity);
    }
    for seed in [baseline, server].into_iter().flatten() {
        if seed.key() != key {
            return Err(Error::Identity);
        }
        pin(seed)?;
    }
    if local.intents.iter().any(|(field, _)| {
        !matches!(
            field,
            Field::Title
                | Field::Url
                | Field::SplitPartner
                | Field::SplitPanes
                | Field::SplitLayout
        )
    }) {
        return Err(Error::InconsistentIntent);
    }
    let base = baseline.map(pin).transpose()?;
    let field = |field: Field, current: &str, previous: Option<&Option<SettingValue>>| {
        if let Some(intent) = local.intents.get(field) {
            let same = if field == Field::SplitPartner {
                super::local_lineages_equal(intent.str(), current)
            } else {
                intent.str() == current
            };
            if !same {
                return Err(Error::InconsistentIntent);
            }
            return Ok(Some(intent.clone()));
        }
        match previous {
            Some(value) if wire::value(value).str() == current => Ok(value.clone()),
            _ => Err(Error::MissingIntent),
        }
    };
    let partner = match local.partner {
        Partner::Resolved(partner) => {
            if partner.is_some_and(|p| {
                p.owner() != key.owner()
                    || super::local_lineages_equal(p.lineage(), key.lineage())
                    || !accepts_lineage(p.lineage())
            }) {
                return Err(Error::InvalidPartner);
            }
            let current = partner.map_or("", Key::lineage);
            if local.intents.get(Field::SplitPartner).is_none()
                && let Some(base) = base
                && super::local_lineages_equal(wire::value(&base.split_partner_uuid).str(), current)
            {
                // Resolving a legacy spelling through the native local-lineage
                // boundary is mechanical. Keep the exact original wire field;
                // this does not alter LWW or tuple identity comparison.
                base.split_partner_uuid.clone()
            } else if local.intents.get(Field::SplitPartner).is_none()
                && let Some(base) = base
                && (!local.panes.is_empty()
                    || super::local_lineages_equal(
                        &crate::split_wire::effective_partner(base),
                        current,
                    ))
            {
                // Slice 6: the wire states this split by its member list (a
                // unit, or a pair landed from a two-member list): the partner
                // field changes only through an intent or an arrival.
                base.split_partner_uuid.clone()
            } else {
                field(
                    Field::SplitPartner,
                    current,
                    base.map(|p| &p.split_partner_uuid),
                )?
            }
        }
        Partner::AwaitingLocal => {
            let baseline = base.ok_or(Error::InvalidPartner)?;
            if local.intents.get(Field::SplitPartner).is_some()
                || wire::value(&baseline.split_partner_uuid).str().is_empty()
            {
                return Err(Error::InvalidPartner);
            }
            baseline.split_partner_uuid.clone()
        }
    };
    if local.rank.legal_value().is_none() {
        return Err(Error::UnsupportedValue);
    }
    let in_split = !local.panes.is_empty()
        || !crate::wire::value(&partner).str().is_empty()
        || matches!(local.partner, Partner::Resolved(Some(_)));
    let entity = PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: key.lineage().into(),
            owner: key.owner().clone(),
            title: field(Field::Title, local.title, base.map(|p| &p.title))?,
            url: field(Field::Url, local.url, base.map(|p| &p.url))?,
            split_partner_uuid: partner,
            rank: Some(local.rank.as_wire().clone()),
            source: base
                .filter(|p| p.source != 0)
                .map_or(local.source, |p| p.source),
            created_at_ms: base.map_or(local.created_at_ms, |p| {
                merge::created_at(local.created_at_ms, p.created_at_ms)
            }),
            split_pane_uuids: split_field(
                local.intents.get(Field::SplitPanes),
                &crate::split_wire::encode_pane_lineages(local.panes),
                base.and_then(|p| p.split_pane_uuids.clone()),
            ),
            split_layout: if in_split {
                split_field(
                    local.intents.get(Field::SplitLayout),
                    crate::split_wire::wire_layout(local.layout),
                    base.and_then(|p| p.split_layout.clone()),
                )
            } else {
                base.and_then(|p| p.split_layout.clone())
            },
            ..Default::default()
        })),
        ..Default::default()
    };
    bound(
        projection::carry_unknown(
            &entity,
            server.map(Seed::entity),
            baseline.map(Seed::entity),
        )
        .map_err(|_| Error::Encoding)?,
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Merged {
    /// Exact incoming bytes, independent of the canonical comparison encoding.
    pub server: Seed,
    pub reconciled: Seed,
    pub owes_publication: bool,
    pub high_water: i64,
}

/// The caller must prove the existing row/identity/server association, or the
/// complete recorded P4 lossless match, or a validated explicit repair decision
/// establishing the first association, before using this result. Equality of
/// keys alone is never that proof. Unknown carriers come from this arrival before
/// field ballots, so a winning local edit cannot republish obsolete extensions.
pub fn merge_arrival(local: &Seed, incoming: &Seed) -> Result<Merged, Error> {
    if local.key() != incoming.key() {
        return Err(Error::Identity);
    }
    pin(local)?;
    let remote = pin(incoming)?;
    let carried = projection::carry_unknown(local.entity(), Some(incoming.entity()), None)
        .map_err(|_| Error::Encoding)?;
    let Some(EntityKind::PinTab(carried)) = &carried.kind else {
        return Err(Error::Identity);
    };
    let mut merged = incoming.entity().clone();
    merged.kind = Some(EntityKind::PinTab(merge::pin(carried, remote)));
    let reconciled = bound(merged)?;
    let comparison = |seed: &Seed| {
        projection::comparison(
            seed.payload(),
            projection::Kind::Pin,
            projection::Encoding {
                source: projection::Source::Core,
                version: 1,
            },
        )
        .map_err(|_| Error::Encoding)
    };
    Ok(Merged {
        owes_publication: comparison(&reconciled)? != comparison(incoming)?,
        high_water: [local.entity(), incoming.entity()]
            .into_iter()
            .filter_map(projection::logical_max)
            .max()
            .unwrap_or(0)
            .max(0),
        server: incoming.clone(),
        reconciled,
    })
}
