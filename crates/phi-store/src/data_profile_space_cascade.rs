//! Exact completed native child receipts retained by physical Profile removal.
//! Their independent cursor and strict-retention owners retain authority.
use super::*;
#[path = "data_profile_cascade_evidence.rs"]
mod evidence;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(in crate::data) enum ChildKind {
    Remote = 5,
    Local = 6,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data) struct Child {
    pub kind: ChildKind,
    pub operation: OperationId,
    pub local: String,
    pub completed_revision: i64,
    pub proof: [u8; 32],
    pub rules: Vec<Vec<u8>>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Manifest {
    pub children: Vec<Child>,
    digest: [u8; 32],
}
impl Manifest {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend((self.children.len() as u64).to_be_bytes());
        for c in &self.children {
            out.push(c.kind as u8);
            out.extend(c.operation.as_bytes());
            out.extend((c.local.len() as u64).to_be_bytes());
            out.extend(c.local.as_bytes());
            out.extend(c.completed_revision.to_be_bytes());
            out.extend(c.proof);
            out.extend((c.rules.len() as u64).to_be_bytes());
            for rule in &c.rules {
                out.extend((rule.len() as u64).to_be_bytes());
                out.extend(rule);
            }
        }
        out.extend(self.digest);
    }
    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let count =
            usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
        if count == 0 || count > input.len() / 74 {
            return Err(Error::InvalidData);
        }
        let mut children = Vec::new();
        let mut operations = std::collections::BTreeSet::new();
        for _ in 0..count {
            let kind = match take::<1>(input)?[0] {
                5 => ChildKind::Remote,
                6 => ChildKind::Local,
                _ => return Err(Error::UnsupportedState),
            };
            let operation = OperationId::from_bytes(take(input)?);
            let local = text_field(input)?;
            LocalSpaceId::new(local.clone()).map_err(|_| Error::InvalidData)?;
            let completed_revision = i64::from_be_bytes(take(input)?);
            let proof = take(input)?;
            let n = usize::try_from(u64::from_be_bytes(take(input)?))
                .map_err(|_| Error::InvalidData)?;
            if n > input.len() / 9 {
                return Err(Error::InvalidData);
            }
            let mut rules = Vec::new();
            for _ in 0..n {
                let id = phi_core::ids::RuleUuid::new(text_field(input)?)
                    .map_err(|_| Error::InvalidData)?;
                rules.push(id.as_bytes().to_vec());
            }
            if local == "default-space"
                || completed_revision < 1
                || !operations.insert(operation)
                || rules.windows(2).any(|v| v[0] >= v[1])
            {
                return Err(Error::InvalidData);
            }
            children.push(Child {
                kind,
                operation,
                local,
                completed_revision,
                proof,
                rules,
            });
        }
        if children.windows(2).any(|v| v[0].local >= v[1].local) {
            return Err(Error::InvalidData);
        }
        Ok(Self {
            children,
            digest: take(input)?,
        })
    }
}
pub(super) fn capture(db: &Connection, profile: &str) -> Result<Option<Manifest>, Error> {
    let locals = db
        .prepare("SELECT local_id FROM spaces WHERE profile_id=? ORDER BY local_id")?
        .query_map([profile], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if locals.is_empty() {
        return Ok(None);
    }
    // Never-mapped child domains have no account key for exact request-owner
    // exclusion. Keep the same conservative barrier as their offline retention.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=1 AND p.kind IN(3,4,5))",[],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    let children = locals
        .iter()
        .map(
            |local| match space_deletion::local::profile_link::capture(db, profile, local) {
                Err(Error::RecoveryRequired) => {
                    space_deletion::profile_link::capture(db, profile, local)
                }
                result => result,
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Manifest {
        children,
        digest: evidence::capture(db, profile)?,
    }))
}
pub(super) fn validate_completed(db: &Connection, r: &Record) -> Result<(), Error> {
    let Some(manifest) = &r.e.spaces else {
        return Ok(());
    };
    if r.stage != Stage::Completed {
        return Err(Error::InvalidData);
    }
    let completed = r.e.completed_revision.ok_or(Error::InvalidData)?;
    for c in &manifest.children {
        if c.completed_revision>=r.e.reservation_revision || completed<r.e.reservation_revision
            || (completed==r.e.reservation_revision && !absence::immediate(r))
            || !match c.kind {
                ChildKind::Local => space_deletion::local::profile_link::matches(db,&r.e.local,c)?,
                ChildKind::Remote => space_deletion::profile_link::matches(db,&r.e.local,c)?,
            }
            || !sync::metadata::space_retention::absent(db,&c.local)?
            || db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?)",[&c.local],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
    }
    Ok(())
}
pub(super) fn apply(db: &Connection, manifest: &Manifest) -> Result<(), Error> {
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    for c in &manifest.children {
        db.execute("UPDATE entity_cursors SET local_claim=NULL WHERE kind=2 AND identity IN(SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?)",[&c.local])?;
        sync::metadata::space_retention::cascade(db, &c.local, revision)?;
        db.execute(
            "DELETE FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
            [&c.local],
        )?;
    }
    Ok(())
}
pub(in crate::data) fn removed(
    db: &Connection,
    operation: OperationId,
    proof: [u8; 32],
) -> Result<bool, Error> {
    for r in completed(db)? {
        if r.e.spaces.as_ref().is_some_and(|m| {
            m.children
                .iter()
                .any(|c| c.operation == operation && c.proof == proof)
        }) {
            validate_completed(db, &r)?;
            return Ok(true);
        }
    }
    Ok(false)
}
pub(in crate::data) fn removed_rule(
    db: &Connection,
    id: &[u8],
    parent: &str,
) -> Result<bool, Error> {
    for r in completed(db)? {
        if r.e.spaces.as_ref().is_some_and(|m| {
            m.children.iter().any(|c| {
                parent == c.local && c.rules.binary_search_by(|v| v.as_slice().cmp(id)).is_ok()
            })
        }) {
            validate_completed(db, &r)?;
            return Ok(true);
        }
    }
    Ok(false)
}
fn completed(db: &Connection) -> Result<Vec<Record>, Error> {
    db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=13 AND stage=3")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|id| {
            read(
                db,
                OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?),
            )?
            .ok_or(Error::InvalidData)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_hidden_space_manifest_rejects_noncanonical_links_and_length_bombs() {
        let child = Child {
            kind: ChildKind::Local,
            operation: OperationId::from_bytes([1; 16]),
            local: "child".into(),
            completed_revision: 4,
            proof: [2; 32],
            rules: vec![b"rule-a".to_vec()],
        };
        let valid = Manifest {
            children: vec![child.clone()],
            digest: [3; 32],
        };
        let mut bytes = vec![];
        valid.encode(&mut bytes);
        let mut input = bytes.as_slice();
        assert_eq!(Manifest::decode(&mut input).unwrap(), valid);
        assert!(input.is_empty());
        let mut remote = valid.clone();
        remote.children[0].kind = ChildKind::Remote;
        let mut remote_bytes = vec![];
        remote.encode(&mut remote_bytes);
        assert_eq!(
            Manifest::decode(&mut remote_bytes.as_slice()).unwrap(),
            remote
        );
        let mut unknown = bytes.clone();
        unknown[8] = 4;
        assert!(Manifest::decode(&mut unknown.as_slice()).is_err());
        for end in 0..bytes.len() {
            assert!(Manifest::decode(&mut &bytes[..end]).is_err(), "{end}");
        }
        for offset in [0, 25] {
            let mut bomb = bytes.clone();
            bomb[offset..offset + 8].fill(255);
            assert!(Manifest::decode(&mut bomb.as_slice()).is_err());
        }
        for mutate in 0..5 {
            let mut m = valid.clone();
            match mutate {
                0 => m.children.clear(),
                1 => m.children.push(child.clone()),
                2 => m.children[0].local = "default-space".into(),
                3 => m.children[0].completed_revision = 0,
                _ => m.children[0].rules.push(b"rule-a".to_vec()),
            }
            let mut bytes = vec![];
            m.encode(&mut bytes);
            assert!(Manifest::decode(&mut bytes.as_slice()).is_err());
        }
    }
}
