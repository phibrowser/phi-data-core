//! The record of a guest's transfer: a lifecycle journal of kind 44, written
//! in the transaction that moved the rows. It decides every repeat, so that a
//! host that forgot the answer never moves a guest twice.
//!
//! Stage 1 keeps the mappings; the finish drops them (stage 2) and keeps the
//! rest for good. The record is no enrollment: it names no epoch and no
//! security generation, like the other records that a store may hold before
//! its first setup (`enrollment::PRE_ENROLLMENT_HISTORY`), so no setup,
//! cleanup or replace of the account's data touches it. The format of the
//! evidence is in `docs/storage-types.md`, "Guest transfer v1 (kind 44)".
use super::{Mapping, PinOwner, Report};
use crate::data::*;
use phi_core::ids::LocalTabId;
use std::collections::BTreeMap;

/// The lifecycle kind of a guest's transfer.
pub(in crate::data) const KIND: i64 = 44;
const MAGIC: &[u8] = b"phi-guest-transfer-v1\0";

/// What a count is about.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Kind {
    Space = 1,
    Folder = 2,
    Bookmark = 3,
    Pin = 4,
    Rule = 5,
}
/// What became of the rows of a count.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Fate {
    /// A new row of the account, or several for a Pin.
    Moved = 1,
    /// The account had it: its default Space, an equal Pin, a rule for the
    /// same target, host and path.
    Merged = 2,
    /// Left out: hidden, dormant or of a scope that is not in use, so the
    /// guest did not show it.
    NotShown = 3,
    /// Left out: its Profile is not available on this device.
    ProfileUnavailable = 4,
    /// Left out: it names a Space that the guest does not have.
    SpaceMissing = 5,
    /// Left out: it belongs to a Profile that stays on this device, and its
    /// place in the account would be another Profile's or everybody's.
    DeviceOnly = 6,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Count {
    pub kind: Kind,
    pub fate: Fate,
    pub rows: u64,
}

/// The snapshot of the guest that was read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::data) struct Snapshot {
    pub sequence: i64,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data) struct Record {
    pub transfer: OperationId,
    pub guest: StoreId,
    pub snapshot: Snapshot,
    pub moved: bool,
    pub finished: bool,
    /// Where the finish finds the guest.
    pub guest_identity: control::Identity,
    pub guest_path: PathBuf,
    pub counts: BTreeMap<(Kind, Fate), u64>,
    pub mappings: Vec<Mapping>,
}
impl Record {
    pub fn report(&self) -> Report {
        Report {
            transfer: self.transfer,
            guest: self.guest,
            moved: self.moved,
            finished: self.finished,
            counts: self
                .counts
                .iter()
                .map(|(&(kind, fate), &rows)| Count { kind, fate, rows })
                .collect(),
            mappings: self.mappings.len(),
        }
    }
}

fn put(out: &mut Vec<u8>, text: &str) -> Result<(), Error> {
    let len = u32::try_from(text.len()).map_err(|_| Error::Exhausted)?;
    out.extend(len.to_be_bytes());
    out.extend(text.as_bytes());
    Ok(())
}
fn put_owner(out: &mut Vec<u8>, owner: &PinOwner) -> Result<(), Error> {
    match owner {
        PinOwner::App => out.push(0),
        PinOwner::Profile(profile) => {
            out.push(1);
            put(out, profile.as_str())?;
        }
        PinOwner::Space { profile, space } => {
            out.push(match space {
                SpaceRef::Default => 2,
                SpaceRef::Space(_) => 3,
            });
            put(out, profile.as_str())?;
            if let SpaceRef::Space(space) = space {
                put(out, space.as_str())?;
            }
        }
    }
    Ok(())
}
fn put_mapping(out: &mut Vec<u8>, mapping: &Mapping) -> Result<(), Error> {
    let (tag, from, to) = match mapping {
        Mapping::Profile { from, to } => (1, from.as_str(), to.as_str()),
        Mapping::Space { from, to } => (2, from.as_str(), to.as_str()),
        Mapping::Bookmark { from, to } => (3, from.as_str(), to.as_str()),
        Mapping::Pin { from, to, .. } => (4, from.as_str(), to.as_str()),
    };
    out.push(tag);
    put(out, from)?;
    put(out, to)?;
    if let Mapping::Pin {
        owner,
        merged,
        dormant,
        panes,
        ..
    } = mapping
    {
        out.push(u8::from(*merged) | u8::from(*dormant) << 1);
        put_owner(out, owner)?;
        out.push(u8::try_from(panes.len()).map_err(|_| Error::InvalidData)?);
        for pane in panes {
            put(out, pane.as_str())?;
        }
    }
    Ok(())
}
fn encode(record: &Record) -> Result<Vec<u8>, Error> {
    let mut out = MAGIC.to_vec();
    out.push(u8::from(record.moved));
    out.extend(record.snapshot.sequence.to_be_bytes());
    out.extend(record.snapshot.digest);
    put(&mut out, record.guest_identity.backend())?;
    put(&mut out, record.guest_identity.storage())?;
    put(
        &mut out,
        record.guest_path.to_str().ok_or(Error::InvalidPath)?,
    )?;
    out.push(u8::try_from(record.counts.len()).map_err(|_| Error::InvalidData)?);
    for (&(kind, fate), rows) in &record.counts {
        out.extend([kind as u8, fate as u8]);
        out.extend(rows.to_be_bytes());
    }
    let mappings = u32::try_from(record.mappings.len()).map_err(|_| Error::Exhausted)?;
    out.extend(mappings.to_be_bytes());
    for mapping in &record.mappings {
        put_mapping(&mut out, mapping)?;
    }
    Ok(out)
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(Error::InvalidData)?;
        self.0 = rest;
        Ok(*head)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.bytes::<1>()?[0])
    }
    fn text(&mut self) -> Result<String, Error> {
        let len = u32::from_be_bytes(self.bytes()?) as usize;
        let (head, rest) = self.0.split_at_checked(len).ok_or(Error::InvalidData)?;
        self.0 = rest;
        Ok(std::str::from_utf8(head)
            .map_err(|_| Error::InvalidData)?
            .to_owned())
    }
    fn tab(&mut self) -> Result<LocalTabId, Error> {
        LocalTabId::new(self.text()?).map_err(|_| Error::InvalidData)
    }
    fn profile(&mut self) -> Result<LocalProfileId, Error> {
        LocalProfileId::new(self.text()?).map_err(|_| Error::InvalidData)
    }
    fn space(&mut self) -> Result<LocalSpaceId, Error> {
        LocalSpaceId::new(self.text()?).map_err(|_| Error::InvalidData)
    }
    fn owner(&mut self) -> Result<PinOwner, Error> {
        Ok(match self.byte()? {
            0 => PinOwner::App,
            1 => PinOwner::Profile(self.profile()?),
            2 => PinOwner::Space {
                profile: self.profile()?,
                space: SpaceRef::Default,
            },
            3 => PinOwner::Space {
                profile: self.profile()?,
                space: SpaceRef::Space(self.space()?),
            },
            _ => return Err(Error::InvalidData),
        })
    }
    fn mapping(&mut self) -> Result<Mapping, Error> {
        Ok(match self.byte()? {
            1 => Mapping::Profile {
                from: self.profile()?,
                to: self.profile()?,
            },
            2 => Mapping::Space {
                from: self.space()?,
                to: self.space()?,
            },
            3 => Mapping::Bookmark {
                from: self.tab()?,
                to: self.tab()?,
            },
            4 => {
                let (from, to) = (self.tab()?, self.tab()?);
                let flags = self.byte()?;
                let owner = self.owner()?;
                let count = self.byte()?;
                if flags > 3 || count > 4 {
                    return Err(Error::InvalidData);
                }
                Mapping::Pin {
                    from,
                    to,
                    owner,
                    merged: flags & 1 != 0,
                    dormant: flags & 2 != 0,
                    panes: (0..count).map(|_| self.tab()).collect::<Result<_, _>>()?,
                }
            }
            _ => return Err(Error::InvalidData),
        })
    }
}
fn kind(value: u8) -> Result<Kind, Error> {
    [
        Kind::Space,
        Kind::Folder,
        Kind::Bookmark,
        Kind::Pin,
        Kind::Rule,
    ]
    .into_iter()
    .find(|kind| *kind as u8 == value)
    .ok_or(Error::InvalidData)
}
fn fate(value: u8) -> Result<Fate, Error> {
    [
        Fate::Moved,
        Fate::Merged,
        Fate::NotShown,
        Fate::ProfileUnavailable,
        Fate::SpaceMissing,
        Fate::DeviceOnly,
    ]
    .into_iter()
    .find(|fate| *fate as u8 == value)
    .ok_or(Error::InvalidData)
}
fn decode(
    transfer: OperationId,
    guest: StoreId,
    finished: bool,
    evidence: &[u8],
) -> Result<Record, Error> {
    let mut r = Reader(evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?);
    let moved = match r.byte()? {
        0 => false,
        1 => true,
        _ => return Err(Error::InvalidData),
    };
    let snapshot = Snapshot {
        sequence: i64::from_be_bytes(r.bytes()?),
        digest: r.bytes()?,
    };
    let guest_identity =
        control::Identity::new(r.text()?, r.text()?).map_err(|_| Error::InvalidData)?;
    let guest_path = PathBuf::from(r.text()?);
    let mut counts = BTreeMap::new();
    for _ in 0..r.byte()? {
        let key = (kind(r.byte()?)?, fate(r.byte()?)?);
        let rows = u64::from_be_bytes(r.bytes()?);
        // Written in key order and without zeros.
        if rows == 0
            || counts
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
        {
            return Err(Error::InvalidData);
        }
        counts.insert(key, rows);
    }
    let mappings = (0..u32::from_be_bytes(r.bytes()?))
        .map(|_| r.mapping())
        .collect::<Result<Vec<_>, _>>()?;
    if !r.0.is_empty() || snapshot.sequence < 0 || (finished && !mappings.is_empty()) {
        return Err(Error::InvalidData);
    }
    Ok(Record {
        transfer,
        guest,
        snapshot,
        moved,
        finished,
        guest_identity,
        guest_path,
        counts,
        mappings,
    })
}

fn stage(record: &Record) -> i64 {
    if record.finished { 2 } else { 1 }
}
fn digest(transfer: &[u8], guest: &[u8], stage: i64, evidence: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"phi-guest-transfer-journal-v1\0");
    h.update(transfer);
    h.update(guest);
    h.update(stage.to_be_bytes());
    h.update(evidence);
    h.finalize().into()
}

pub(super) fn insert(db: &Connection, record: &Record) -> Result<(), Error> {
    let evidence = encode(record)?;
    let (transfer, guest) = (record.transfer.as_bytes(), record.guest.as_bytes());
    db.execute(
        "INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,1,?,0,0,?,?,?,0,1)",
        params![
            transfer.as_slice(),
            KIND,
            stage(record),
            guest.as_slice(),
            evidence,
            digest(transfer, guest, stage(record), &evidence).as_slice()
        ],
    )?;
    Ok(())
}
/// Drops the mappings of a record whose guest is retired.
pub(super) fn finish(db: &Connection, record: &Record) -> Result<(), Error> {
    let finished = Record {
        finished: true,
        mappings: vec![],
        ..record.clone()
    };
    if db.execute(
        "DELETE FROM lifecycle_journals WHERE operation_uuid=? AND kind=? AND stage=1",
        params![record.transfer.as_bytes().as_slice(), KIND],
    )? != 1
    {
        return Err(Error::RecoveryRequired);
    }
    insert(db, &finished)
}

/// operation, format, stage, epoch, security, target, evidence, digest, and
/// whether a column that the record never writes holds something.
type Raw = (
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    Option<Vec<u8>>,
    Vec<u8>,
    Option<Vec<u8>>,
    bool,
);
fn read(db: &Connection, only: Option<OperationId>) -> Result<Vec<Record>, Error> {
    let mut query = db.prepare(
        "SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,evidence,decision_digest,expected_revision IS NOT NULL OR request_id IS NOT NULL OR public_key_identity IS NOT NULL OR secret_reference IS NOT NULL OR attempt_count<>0 OR outcome IS NOT 1 FROM lifecycle_journals WHERE kind=?1 AND (?2 IS NULL OR operation_uuid=?2) ORDER BY operation_uuid",
    )?;
    let rows = query
        .query_map(params![KIND, only.map(|id| id.as_bytes().to_vec())], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?
        .collect::<Result<Vec<Raw>, _>>()?;
    rows.into_iter()
        .map(
            |(transfer, format, stage, epoch, security, guest, evidence, stored, other)| {
                let guest = guest.ok_or(Error::InvalidData)?;
                if format != 1
                    || !(1..=2).contains(&stage)
                    || epoch != 0
                    || security != 0
                    || other
                    || stored.as_deref()
                        != Some(digest(&transfer, &guest, stage, &evidence).as_slice())
                {
                    return Err(Error::InvalidData);
                }
                decode(
                    OperationId::from_bytes(transfer.try_into().map_err(|_| Error::InvalidData)?),
                    StoreId::from_bytes(guest.try_into().map_err(|_| Error::InvalidData)?),
                    stage == 2,
                    &evidence,
                )
            },
        )
        .collect()
}
pub(super) fn all(db: &Connection) -> Result<Vec<Record>, Error> {
    read(db, None)
}
pub(super) fn find(db: &Connection, transfer: OperationId) -> Result<Option<Record>, Error> {
    Ok(read(db, Some(transfer))?.pop())
}
/// The records of transfers that moved something out of this guest.
pub(super) fn moved_from(db: &Connection, guest: StoreId) -> Result<Vec<Record>, Error> {
    Ok(all(db)?
        .into_iter()
        .filter(|record| record.moved && record.guest == guest)
        .collect())
}
/// Mount validation: every record reads back, and one guest was moved once.
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    let mut guests = std::collections::BTreeSet::new();
    for record in all(db)? {
        if record.moved && !guests.insert(record.guest) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
