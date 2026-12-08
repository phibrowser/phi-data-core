//! The boundary between a device-only Profile and the account
//! (`docs/sync-design.md`, "Device-only Profiles").
//!
//! A device-only Profile and everything it owns stay on this device. No local
//! command carries a row across the boundary in either direction: a move, a
//! copy or a conversion of bookmarks or Pins, a transfer of a Pin, the rebind
//! of a Space, the new target of a URL rule, the default Space role, and the
//! preferred owner of a Pin scope change. Each is refused with
//! `UnavailableOwner` and changes nothing, so nothing of a device-only Profile
//! reaches the account and nothing of it is lost. Whether a user may move
//! data out of or into such a Profile is a product question that the refusal
//! leaves open. Commands within one side are unchanged, and so is a creation
//! or an import into a device-only Profile.
use super::*;
use phi_core::{bookmarks::movement, pins, rules};

/// Whether the Profile is device-only (`profiles.scope=1`).
pub(in crate::data) fn profile(db: &Connection, profile: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND scope=1)",
        [profile],
        |r| r.get(0),
    )?)
}

/// Whether the Space belongs to a device-only Profile.
fn space(db: &Connection, space: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=? AND p.scope=1)",
        [space],
        |r| r.get(0),
    )?)
}

/// The side of a Pin's owner: an App Pin is the account's.
fn pin_owner(db: &Connection, owner: &pins::Owner) -> Result<bool, Error> {
    match owner {
        pins::Owner::App => Ok(false),
        pins::Owner::Profile(p) | pins::Owner::Space { profile: p, .. } => profile(db, p.as_str()),
    }
}

/// The side of a rule's target: only a Space can be a device-only one.
fn rule_target(db: &Connection, target: &rules::Target) -> Result<bool, Error> {
    match target {
        rules::Target::Space(id) => space(db, id.as_str()),
        _ => Ok(false),
    }
}

/// The side of a stored rule's current target.
fn stored_rule(db: &Connection, rule: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM url_rules u JOIN spaces s ON s.local_id=u.space_id JOIN profiles p ON p.local_id=s.profile_id WHERE u.local_id=? AND u.target_kind=1 AND p.scope=1)",
        [rule],
        |r| r.get(0),
    )?)
}

/// The side of a stored Pin.
fn stored_pin(db: &Connection, pin: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN profiles p ON p.local_id=t.profile_id WHERE t.local_id=? AND t.row_kind=3 AND p.scope=1)",
        [pin],
        |r| r.get(0),
    )?)
}

fn owner(db: &Connection, owner: &movement::Owner) -> Result<bool, Error> {
    profile(db, owner.profile.as_str())
}

/// Whether the command carries a row across the boundary; see the module.
pub(in crate::data) fn crosses(db: &Connection, command: &Command) -> Result<bool, Error> {
    let sides: Vec<bool> = match command {
        Command::MoveBookmarks(c) => vec![owner(db, &c.source)?, owner(db, &c.destination.owner)?],
        Command::MoveBookmarkSelection(c) => vec![
            profile(db, c.source_profile.as_str())?,
            owner(db, &c.destination.owner)?,
        ],
        Command::CloneBookmarks(c) => vec![owner(db, &c.source)?, owner(db, &c.destination.owner)?],
        Command::ConvertBookmarksToPins(c) => {
            vec![owner(db, &c.source)?, pin_owner(db, &c.target)?]
        }
        Command::ConvertPinToBookmark(c) => vec![
            pin_owner(db, &c.owner)? || stored_pin(db, c.pin.as_str())?,
            owner(db, &c.destination.owner)?,
        ],
        Command::TransferPin(c) => vec![
            pin_owner(db, &c.transfer.source)? || stored_pin(db, c.transfer.id.as_str())?,
            pin_owner(db, &c.transfer.target)?,
        ],
        Command::RebindSpace(c) => {
            vec![space(db, c.id.as_str())?, profile(db, c.profile.as_str())?]
        }
        Command::EditRules(c) => {
            for edit in &c.edits {
                if let Some(target) = &edit.target
                    && stored_rule(db, edit.id.as_str())? != rule_target(db, target)?
                {
                    return Ok(true);
                }
            }
            vec![]
        }
        // The default Space role is a setting of the account.
        Command::SetDefaultSpace(id) => vec![false, space(db, id.as_str())?],
        // The preferred owner decides which copies the account keeps.
        Command::ChangePinScope(c) => {
            let mut sides = vec![false];
            if let Some(p) = &c.preferred_profile {
                sides.push(profile(db, p.as_str())?);
            }
            if let Some(s) = &c.preferred_space {
                sides.push(space(db, s.as_str())?);
            }
            sides
        }
        _ => vec![],
    };
    Ok(sides.iter().any(|s| *s) && sides.iter().any(|s| !*s))
}
