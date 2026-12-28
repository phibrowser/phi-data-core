//! Which Profiles of a legacy Mac store belong to agents rather than the user.
//!
//! The Mac client at `3d5863f2` keeps them on the device: they are hidden from
//! every list the user sees and never synced. Its rule
//! (`ProfileManager.userAssignableProfiles(in:agentOnly:)`, with
//! `PhiPreferences.AgentSpaces.agentOnlyProfileIds`) leaves out a Profile whose
//! display name is exactly the reserved name of the agents' dedicated Profile,
//! and a Profile whose ID is in the device's defaults `PhiAgentOnlyProfileIds`
//! or is the dedicated Profile's recorded ID `PhiAgentFallbackProfileId`. The
//! reference is `compatibility/agent-profiles.json`, recorded from the Mac's
//! own code.
//!
//! The rule is a legacy one: an import applies it to the Profiles of the
//! store it reads. A host reports its own rule's answer with each native
//! Profile it lists, and the core hard-codes no name anywhere else.
use std::collections::BTreeSet;

/// The display name of the agents' dedicated Profile in the Mac client
/// (`PhiPreferences.AgentSpaces.agentFallbackProfileName`).
pub const RESERVED_NAME: &str = "Phi Agent (reserved)";

/// The device's defaults keys that hold the marks.
pub const AGENT_ONLY_IDS_KEY: &str = "PhiAgentOnlyProfileIds";
pub const FALLBACK_ID_KEY: &str = "PhiAgentFallbackProfileId";

/// The marks that the device's defaults hold.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Marks {
    /// `PhiAgentOnlyProfileIds`, when the device holds it.
    pub ids: Option<Vec<String>>,
    /// `PhiAgentFallbackProfileId`, when the device holds it.
    pub fallback: Option<String>,
}
impl Marks {
    /// The IDs that belong to agents: the recorded ones and the dedicated
    /// Profile's (`agentOnlyProfileIds`).
    pub fn ids(&self) -> BTreeSet<&str> {
        let mut ids: BTreeSet<&str> = self.ids.iter().flatten().map(String::as_str).collect();
        if let Some(fallback) = &self.fallback {
            ids.insert(fallback.as_str());
        }
        ids
    }

    /// Whether the Profile with this ID and display name belongs to agents,
    /// as the Mac's user-assignable list leaves it out.
    pub fn agent(&self, id: &str, name: &str) -> bool {
        name == RESERVED_NAME || self.ids().contains(id)
    }

    /// Reads a device default that marks the agents' Profiles, as the Mac
    /// reads it: `stringArray(forKey:)` (an array of strings, or nothing) and
    /// `string(forKey:)` (a string, or nothing). Other keys and other values
    /// mark nothing.
    pub fn read(&mut self, key: &str, bytes: &[u8]) {
        use crate::legacy_import::plist;
        match (key, plist::decode(bytes)) {
            (AGENT_ONLY_IDS_KEY, Ok(plist::Value::Array(items))) => {
                self.ids = items
                    .into_iter()
                    .map(|item| match item {
                        plist::Value::String(id) => Some(id),
                        _ => None,
                    })
                    .collect();
            }
            (FALLBACK_ID_KEY, Ok(plist::Value::String(id))) => {
                self.fallback = Some(id);
            }
            _ => {}
        }
    }

    /// The marks of an export: its device defaults (every domain but the
    /// account's), as the import's planner reads them.
    pub fn of(records: &[crate::legacy_export::Record]) -> Self {
        use crate::legacy_export::{Body, DefaultsDomain};
        let mut marks = Self::default();
        for record in records {
            if let Body::Default(value) = &record.body
                && value.domain != DefaultsDomain::Account
            {
                marks.read(&value.key, &value.value);
            }
        }
        marks
    }
}

#[cfg(test)]
#[path = "legacy_agent_profiles_tests.rs"]
mod tests;
