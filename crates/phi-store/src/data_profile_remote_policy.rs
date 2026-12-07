//! Canonical remote-deletion policy evidence, separate from physical execution.
use super::*;
use phi_core::sync::profile_deletion as policy;

#[derive(Clone)]
pub(super) struct PolicyEvidence {
    pub before: policy::Cursor,
    pub blockers: policy::Blockers,
    pub observed_at: i64,
}
fn boolean(input: &mut &[u8]) -> Result<bool, Error> {
    match take::<1>(input)?[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidData),
    }
}
fn write_option(out: &mut Vec<u8>, value: Option<i64>) {
    out.push(u8::from(value.is_some()));
    if let Some(value) = value {
        out.extend(value.to_be_bytes());
    }
}
pub(super) fn write_cursor(out: &mut Vec<u8>, c: &policy::Cursor) {
    out.push(u8::from(c.id.is_some()));
    if let Some(id) = &c.id {
        out.extend((id.len() as u64).to_be_bytes());
        out.extend(id.as_bytes());
    }
    out.extend(c.version.to_be_bytes());
    for value in [
        c.server,
        c.pending_apply,
        c.pending_projection,
        c.pending_delete,
        c.pending_tombstone,
    ] {
        out.push(u8::from(value));
    }
    for value in [c.deleted, c.purged, c.first_deferred] {
        write_option(out, value);
    }
    out.push(match c.deleted_before_publish {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    });
    out.extend(c.delete_rejections.to_be_bytes());
    out.extend(c.defer_rounds.to_be_bytes());
}
pub(super) fn read_cursor(input: &mut &[u8]) -> Result<policy::Cursor, Error> {
    let id = if boolean(input)? {
        Some(text_field(input)?)
    } else {
        None
    };
    let version = i64::from_be_bytes(take(input)?);
    let server = boolean(input)?;
    let pending_apply = boolean(input)?;
    let pending_projection = boolean(input)?;
    let pending_delete = boolean(input)?;
    let pending_tombstone = boolean(input)?;
    let deleted = optional_i64(input)?;
    let purged = optional_i64(input)?;
    let first_deferred = optional_i64(input)?;
    let deleted_before_publish = match take::<1>(input)?[0] {
        0 => None,
        1 => Some(false),
        2 => Some(true),
        _ => return Err(Error::InvalidData),
    };
    Ok(policy::Cursor {
        id,
        version,
        server,
        pending_apply,
        pending_projection,
        deleted,
        purged,
        first_deferred,
        deleted_before_publish,
        pending_delete,
        pending_tombstone,
        delete_rejections: u64::from_be_bytes(take(input)?),
        defer_rounds: u64::from_be_bytes(take(input)?),
    })
}
impl PolicyEvidence {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        write_cursor(out, &self.before);
        out.extend(self.observed_at.to_be_bytes());
        for value in [
            self.blockers.is_default,
            self.blockers.persistent_agent,
            self.blockers.running_agent,
            self.blockers.importing,
        ] {
            out.push(u8::from(value));
        }
        out.extend((self.blockers.spaces.len() as u64).to_be_bytes());
        for space in &self.blockers.spaces {
            out.push(match space {
                policy::Space::Unmapped => 0,
                policy::Space::Unknown => 1,
                policy::Space::Live => 2,
                policy::Space::PendingDeletion => 3,
                policy::Space::Hidden => 4,
            });
        }
    }
    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let before = read_cursor(input)?;
        let observed_at = i64::from_be_bytes(take(input)?);
        let is_default = boolean(input)?;
        let persistent_agent = boolean(input)?;
        let running_agent = boolean(input)?;
        let importing = boolean(input)?;
        let n =
            usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
        if n > input.len() {
            return Err(Error::InvalidData);
        }
        let mut spaces = Vec::new();
        for _ in 0..n {
            spaces.push(match take::<1>(input)?[0] {
                0 => policy::Space::Unmapped,
                1 => policy::Space::Unknown,
                2 => policy::Space::Live,
                3 => policy::Space::PendingDeletion,
                4 => policy::Space::Hidden,
                _ => return Err(Error::InvalidData),
            });
        }
        let result = Self {
            before,
            observed_at,
            blockers: policy::Blockers {
                is_default,
                persistent_agent,
                running_agent,
                importing,
                spaces,
            },
        };
        policy::reconcile_local(
            result.before.clone(),
            policy::LocalPresence::Unknown,
            false,
            observed_at,
        )
        .map_err(|_| Error::InvalidData)?;
        Ok(result)
    }
}

pub(super) fn blockers(
    db: &Connection,
    local: &str,
    native: NativeBlockers,
) -> Result<policy::Blockers, Error> {
    let mut result = policy::Blockers {
        is_default: local == "Default",
        persistent_agent: native.persistent_agent,
        running_agent: native.running_agent,
        importing: native.importing,
        spaces: Vec::new(),
    };
    let mut q=db.prepare("SELECT s.local_id,s.name,s.color_hex,s.icon_name,s.visibility,m.global_uuid,c.hidden,c.deleted_at_ms,c.purged_at_ms,c.pending_delete,c.pending_tombstone FROM spaces s LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id LEFT JOIN entity_cursors c ON c.kind=2 AND c.identity=m.global_uuid WHERE s.profile_id=? ORDER BY s.local_id")?;
    let mut rows = q.query([local])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        if id == "incognito-space" || id.starts_with("space.incognito") {
            continue;
        }
        let name: String = r.get(1)?;
        let color: String = r.get(2)?;
        let icon: String = r.get(3)?;
        let agent = wire::SpaceEntity {
            name: Some(wire::SettingValue::string(&name, 0)),
            color_hex: Some(wire::SettingValue::string(&color, 0)),
            icon_name: Some(wire::SettingValue::string(&icon, 0)),
            ..Default::default()
        };
        if phi_core::merge::space_refuses(&agent) {
            if color == "#5856D6" {
                result.persistent_agent = true;
            } else {
                result.running_agent = true;
            }
            continue;
        }
        let visibility: i64 = r.get(4)?;
        if visibility != 0 {
            continue;
        }
        let mapped: Option<Vec<u8>> = r.get(5)?;
        let hidden: Option<bool> = r.get(6)?;
        result.spaces.push(if mapped.is_none() {
            policy::Space::Unmapped
        } else if hidden.is_none() {
            policy::Space::Unknown
        } else if hidden == Some(true)
            || r.get::<_, Option<i64>>(7)?.is_some()
            || r.get::<_, Option<i64>>(8)?.is_some()
        {
            policy::Space::Hidden
        } else if r.get::<_, bool>(9)? || r.get::<_, bool>(10)? {
            policy::Space::PendingDeletion
        } else {
            policy::Space::Live
        });
    }
    Ok(result)
}
