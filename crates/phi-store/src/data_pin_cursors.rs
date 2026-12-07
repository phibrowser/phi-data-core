//! Established pin claims and deletion history. No new remote claim is inferred.
use super::*;
use phi_core::{
    pin_identity::{self, Key},
    wire::PinOwner,
};

pub(super) struct Cursor {
    pub key: Key,
    pub claim: Option<LocalTabId>,
    pub effective: Option<wire::PinTabEntity>,
    pub carrier: Option<wire::PinTabEntity>,
    pub high: i64,
    pub seed: Option<pin_identity::Seed>,
}

pub(in crate::data) fn owner(db: &Connection, local: &Owner) -> Result<Option<PinOwner>, Error> {
    let (sql, arguments, profile) = match local {
        Owner::App => return Ok(Some(PinOwner::App)),
        Owner::Profile(id) => (
            "SELECT global_uuid FROM profile_mappings WHERE local_id=?",
            vec![id.as_str()],
            true,
        ),
        Owner::Space {
            space: SpaceRef::Default,
            ..
        } => (
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=0 AND local_ref_id=?",
            vec![""],
            false,
        ),
        Owner::Space {
            space: SpaceRef::Space(id),
            ..
        } => (
            "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            vec![id.as_str()],
            false,
        ),
    };
    let bytes: Option<Vec<u8>> = db
        .query_row(sql, rusqlite::params_from_iter(arguments), |r| r.get(0))
        .optional()?;
    if bytes.is_none()
        && let Owner::Space { profile, space: SpaceRef::Default } = local
        && db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors c JOIN spaces s ON s.local_id=c.local_claim WHERE c.kind=2 AND c.identity=CAST('default-space' AS BLOB) AND c.local_claim='default-space' AND c.server_id IS NOT NULL AND c.server_version>0 AND c.reconciled_payload IS NOT NULL AND s.profile_id=?)",[profile.as_str()],|r|r.get::<_,bool>(0))?
    {
        // The reserved Space has no ordinary mapping row. Its actual accepted
        // cursor and containing Profile establish the binding, including while
        // hidden. Availability gates writes separately; a hidden owner does not
        // change a retained Pin's identity. Explicit legacy mappings win above.
        return Ok(Some(PinOwner::Space("default-space".into())));
    }
    bytes
        .map(|bytes| {
            let name =
                phi_core::ids::AccountName::from_utf8(&bytes).map_err(|_| Error::InvalidData)?;
            Ok(if profile {
                PinOwner::Profile(name.as_str().into())
            } else {
                PinOwner::Space(name.as_str().into())
            })
        })
        .transpose()
}

pub(in crate::data) fn payload(bytes: &[u8], key: &Key) -> Result<wire::PhiEntity, Error> {
    let entity = wire::PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
        return Err(Error::InvalidData);
    };
    if Key::from_entity(pin).map_err(|_| Error::InvalidData)? != *key {
        return Err(Error::InvalidData);
    }
    phi_core::projection::validate_known_scalars(&entity).map_err(|_| Error::UnsupportedState)?;
    if !pin_identity::accepts_lineage(&pin.pin_uuid)
        || !phi_core::rank::is_legal(wire::value(&pin.rank).str())
        || phi_core::bookmarks::creation::UrlInput::Serialized(wire::value(&pin.url).str().into())
            .resolve()
            .is_err()
    {
        return Err(Error::UnsupportedState);
    }
    Ok(entity)
}

pub(super) fn read(db: &Connection) -> Result<Vec<Cursor>, Error> {
    let mut statement = db.prepare("SELECT identity,local_claim,server_payload,reconciled_payload,pending_outbound,delete_decided_at,owner_uuid,pending_owner_uuid,pending_partner_lineage,held_global_profile,held_local_profile,server_id FROM entity_cursors WHERE kind=4")?;
    let mut rows = statement.query([])?;
    let mut results = Vec::new();
    let mut claims = BTreeSet::new();
    let mut tags = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        if !pin_identity::accepts_lineage(key.lineage()) || !tags.insert(key.client_tag()) {
            return Err(Error::UnsupportedState);
        }
        if row.get::<_, Option<Vec<u8>>>(6)?.as_deref() != Some(key.owner_key().as_bytes()) {
            return Err(Error::InvalidData);
        }
        for column in [7, 9] {
            if row.get::<_, Option<Vec<u8>>>(column)?.is_some() {
                return Err(Error::UnsupportedState);
            }
        }
        if row.get::<_, Option<String>>(10)?.is_some() {
            return Err(Error::UnsupportedState);
        }
        if row.get::<_, Option<String>>(11)?.as_deref() == Some("") {
            return Err(Error::InvalidData);
        }
        let claim = row
            .get::<_, Option<String>>(1)?
            .map(LocalTabId::new)
            .transpose()
            .map_err(|_| Error::InvalidData)?;
        if claim.is_none() && row.get::<_, Option<Vec<u8>>>(4)?.is_some() {
            return Err(Error::UnsupportedState);
        }
        if claim.as_ref().is_some_and(|id| !claims.insert(id.clone())) {
            return Err(Error::InvalidData);
        }
        let mut high = row.get::<_, Option<i64>>(5)?.unwrap_or(0);
        let mut decoded = Vec::new();
        for column in 2..=4 {
            let entity = row
                .get::<_, Option<Vec<u8>>>(column)?
                .map(|bytes| payload(&bytes, &key))
                .transpose()?;
            if let Some(entity) = &entity {
                high = high.max(phi_core::projection::logical_max(entity).unwrap_or(0));
            }
            decoded.push(entity);
        }
        let effective = decoded[2]
            .clone()
            .or_else(|| decoded[1].clone())
            .or_else(|| decoded[0].clone());
        let carrier = decoded[0]
            .clone()
            .or_else(|| decoded[1].clone())
            .or_else(|| decoded[2].clone());
        let mut seed = effective
            .as_ref()
            .map(|e| {
                let seed = phi_core::projection::carry_unknown(e, carrier.as_ref(), None)
                    .map_err(|_| Error::InvalidData)?;
                pin_identity::Seed::new(seed.encode()).map_err(|_| Error::InvalidData)
            })
            .transpose()?;
        if let Some(bytes) = row.get::<_, Option<Vec<u8>>>(8)? {
            let partner = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidData)?;
            let current = seed.take().ok_or(Error::UnsupportedState)?;
            let Some(wire::EntityKind::PinTab(pin)) = &current.entity().kind else {
                return Err(Error::InvalidData);
            };
            if claim.is_none()
                || partner
                    != pin_identity::local_lineage_key(wire::value(&pin.split_partner_uuid).str())
            {
                return Err(Error::UnsupportedState);
            }
            seed = Some(
                current
                    .with_awaiting_partner()
                    .map_err(|_| Error::UnsupportedState)?,
            );
        }
        let pin = |e: wire::PhiEntity| {
            if let Some(wire::EntityKind::PinTab(pin)) = e.kind {
                Some(pin)
            } else {
                None
            }
        };
        results.push(Cursor {
            key,
            claim,
            effective: effective.and_then(pin),
            carrier: carrier.and_then(pin),
            high,
            seed,
        });
    }
    Ok(results)
}

pub(super) fn partner_lineage(
    rows: &[Row],
    cursors: &[Cursor],
    partner: &LocalTabId,
) -> Result<String, Error> {
    if let Some(cursor) = cursors.iter().find(|c| c.claim.as_ref() == Some(partner)) {
        return Ok(cursor.key.lineage().into());
    }
    let row = rows
        .iter()
        .find(|r| &r.id == partner)
        .ok_or(Error::InvalidData)?;
    Ok(row
        .seed
        .as_ref()
        .map(|s| s.key().lineage().to_owned())
        .unwrap_or_else(|| pin_identity::local_lineage_key(row.lineage.as_str())))
}

fn content_matches(
    rows: &[Row],
    cursors: &[Cursor],
    row: &Row,
    baseline: &wire::PinTabEntity,
    awaiting: bool,
) -> Result<(), Error> {
    if awaiting && (row.partner.is_some() || row.intent.get(Field::SplitPartner).is_some()) {
        return Err(Error::UnsupportedState);
    }
    let partner = if awaiting {
        wire::value(&baseline.split_partner_uuid).str().to_owned()
    } else {
        row.partner
            .as_ref()
            .map(|id| partner_lineage(rows, cursors, id))
            .transpose()?
            .unwrap_or_default()
    };
    for (field, saved, value) in [
        (Field::Title, &baseline.title, row.content.title.as_str()),
        (Field::Url, &baseline.url, row.content.url.as_str()),
        (
            Field::SplitPartner,
            &baseline.split_partner_uuid,
            partner.as_str(),
        ),
    ] {
        // Slice 6: a pair landed from a two-member list states its partner
        // by the list (`split_wire::effective_partner`).
        let effective =
            (field == Field::SplitPartner && !awaiting && row.intent.get(field).is_none())
                .then(|| phi_core::split_wire::effective_partner(baseline));
        let accepted = effective.as_deref().unwrap_or_else(|| {
            row.intent
                .get(field)
                .or(saved.as_ref())
                .map_or("", wire::SettingValue::str)
        });
        let matches = if field == Field::SplitPartner && !awaiting {
            // Exact admitted tuple spellings remain valid (including
            // titlecase scalars accepted by the native lineage guard).
            pin_identity::local_lineages_equal(accepted, value)
        } else {
            accepted == value
        };
        if !matches {
            return Err(Error::UnsupportedState);
        }
    }
    Ok(())
}

pub(super) fn validate(db: &Connection, rows: &[Row], cursors: &[Cursor]) -> Result<i64, Error> {
    let mut high = 0;
    for cursor in cursors {
        high = high.max(cursor.high);
        let Some(claim) = &cursor.claim else { continue };
        let row = rows
            .iter()
            .find(|r| &r.id == claim)
            .ok_or(Error::InvalidData)?;
        if row.dormant
            || owner(db, &row.owner)?.as_ref() != Some(cursor.key.owner())
            || !pin_identity::local_lineages_equal(row.lineage.as_str(), cursor.key.lineage())
        {
            return Err(Error::UnsupportedState);
        }
        let Some(baseline) = &cursor.effective else {
            return Err(Error::UnsupportedState);
        };
        content_matches(
            rows,
            cursors,
            row,
            baseline,
            cursor.seed.as_ref().is_some_and(|s| s.awaiting_partner()),
        )?;
    }
    for row in rows {
        if let Some(seed) = &row.seed {
            let entity = payload(seed.payload(), seed.key())?;
            if !pin_identity::local_lineages_equal(seed.key().lineage(), row.lineage.as_str()) {
                return Err(Error::InvalidData);
            }
            high = high.max(phi_core::projection::logical_max(&entity).unwrap_or(0));
            if !cursors.iter().any(|c| c.claim.as_ref() == Some(&row.id)) {
                let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
                    return Err(Error::InvalidData);
                };
                content_matches(rows, cursors, row, pin, seed.awaiting_partner())?;
            }
        }
        let Some(key) = unclaimed_key(db, rows, cursors, row)? else {
            continue;
        };
        if cursors.iter().any(|c| occupies(&c.key, &key)) {
            return Err(Error::UnsupportedState);
        }
    }
    Ok(high)
}

/// The identity that a Pin row that no cursor claims would take (its seed's
/// lineage, or its own, under its mapped owner), or `None` when a cursor
/// claims it or its owner is not mapped. No cursor may exist at such an
/// identity ([`validate`]); an owner that records a cursor of a key without
/// a claim checks [`occupied_by_rows`] first.
pub(super) fn unclaimed_key(
    db: &Connection,
    rows: &[Row],
    cursors: &[Cursor],
    row: &Row,
) -> Result<Option<Key>, Error> {
    if cursors.iter().any(|c| c.claim.as_ref() == Some(&row.id)) {
        return Ok(None);
    }
    let Some(owner) = owner(db, &row.owner)? else {
        return Ok(None);
    };
    Key::new(partner_lineage(rows, cursors, &row.id)?, owner)
        .map(Some)
        .map_err(|_| Error::InvalidData)
}

/// Whether a cursor at `cursor` stands at the identity `key` for the rule
/// of [`validate`]: the same key, or the same client tag.
pub(super) fn occupies(cursor: &Key, key: &Key) -> bool {
    cursor == key || cursor.client_tag() == key.client_tag()
}

/// Whether a Pin row that no cursor claims would take the identity `key`
/// (2026-11-30): a cursor recorded there without a claim would break the
/// rule of [`validate`] and fail the whole page that records it.
pub(super) fn occupied_by_rows(db: &Connection, key: &Key) -> Result<bool, Error> {
    let rows = super::read(db)?;
    let cursors = read(db)?;
    for row in &rows {
        if unclaimed_key(db, &rows, &cursors, row)?.is_some_and(|own| occupies(key, &own)) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn delete(
    db: &Connection,
    row: &Row,
    stamp: i64,
    wall: i64,
    date: LocalTimestamp,
    revision: i64,
) -> Result<(), Error> {
    let cursor = read(db)?
        .into_iter()
        .find(|c| c.claim.as_ref() == Some(&row.id));
    if let Some(cursor) = cursor {
        let identity = cursor.key.encode();
        local_deletion::record(db, &identity, row, date, stamp, revision)?;
        let published:bool=db.query_row("SELECT server_id IS NOT NULL OR server_version<>0 OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&identity],|r|r.get(0))?;
        let published = published || page::deletions::origin(db, &cursor.key)?.is_some();
        db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_partner_lineage=NULL,pending_delete=?,delete_decided_at=?,delete_rejections=0,deleted_before_publish=?,deleted_at_ms=? WHERE kind=4 AND identity=?",params![published,stamp,!published,if published {None} else {Some(wall)},identity])?;
    } else if let Some(owner) = owner(db, &row.owner)? {
        let lineage = row
            .seed
            .as_ref()
            .map(|s| s.key().lineage().to_owned())
            .unwrap_or_else(|| pin_identity::local_lineage_key(row.lineage.as_str()));
        let key = Key::new(lineage, owner).map_err(|_| Error::InvalidData)?;
        local_deletion::record(db, &key.encode(), row, date, stamp, revision)?;
        // A never-claimed pin with no resolvable owner has no wire identity to
        // tombstone. A known tuple retains cancellation history and cannot be
        // reused just because its physical row was removed.
        db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,owner_uuid,pending_tombstone,pending_delete,delete_decided_at,delete_rejections,rekey_rejections,deleted_at_ms,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,0,1,?,0,0,?,0,0,?,0,0,0,0,1)",params![key.encode(),key.owner_key().as_bytes(),stamp,wall])?;
    }
    Ok(())
}

/// Current claims supersede a historical transfer/cleanup seed, including its
/// old wait flag. An unclaimed row retains the explicit local seed state.
pub(super) fn waiting_lineage(row: &Row, cursors: &[Cursor]) -> Option<String> {
    let seed = if let Some(cursor) = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id)) {
        cursor.seed.as_ref()
    } else {
        row.seed.as_ref()
    }?;
    if !seed.awaiting_partner() {
        return None;
    }
    let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
        return None;
    };
    Some(pin_identity::local_lineage_key(
        wire::value(&pin.split_partner_uuid).str(),
    ))
}

/// Part of an admitted local split/link transaction; never called for a content
/// edit or a physical no-op inferred from missing remote data.
pub(super) fn clear_wait(db: &Connection, id: &LocalTabId) -> Result<(), Error> {
    db.execute(
        "UPDATE entity_cursors SET pending_partner_lineage=NULL WHERE kind=4 AND local_claim=?",
        [id.as_str()],
    )?;
    let seed: Option<PinSeedValue> = db.query_row(
        "SELECT pin_projection_seed FROM tab_rows WHERE local_id=? AND row_kind=3",
        [id.as_str()],
        |r| r.get(0),
    )?;
    if let Some(PinSeedValue(seed)) = seed.filter(|s| s.0.awaiting_partner()) {
        db.execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![PinSeedValue(seed.without_awaiting_partner()), id.as_str()],
        )?;
    }
    Ok(())
}

/// History reserves the full tuple AND its non-injective native tag. A fresh
/// local allocation cannot recycle a deleted or possibly published identity.
pub(super) fn reserved(db: &Connection, lineage: &str, local: &Owner) -> Result<bool, Error> {
    let cursors = read(db)?;
    let Some(owner) = owner(db, local)? else {
        // No wire identity exists yet. Future mapping/claim planning must check
        // history before publication; local commands do not invent an owner.
        return Ok(false);
    };
    let key = Key::new(lineage.to_owned(), owner).map_err(|_| Error::InvalidData)?;
    Ok(cursors
        .iter()
        .any(|c| c.key == key || c.key.client_tag() == key.client_tag()))
}
