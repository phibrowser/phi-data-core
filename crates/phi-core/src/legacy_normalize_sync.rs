//! The legacy sync parts of a normalized export (see `legacy_normalize`):
//! reading a part as JSON, writing it back, and the binary property list
//! that wraps a defaults value.
use super::*;
use serde_json::Value;

/// The JSON of a legacy sync part: an owned cursor file or `marker.json`
/// joined from its file parts, or the data object of an account defaults
/// value, with the first of a repeated key, as the legacy client reads it.
/// `None` when the part is absent or is not JSON.
pub(super) fn read(records: &[Record], name: &str) -> Option<Value> {
    crate::legacy_sync::first_of_repeated(&bytes(records, name)?)
}

fn bytes(records: &[Record], name: &str) -> Option<Vec<u8>> {
    if is_file(name) {
        let mut parts: Vec<&FilePart> = records
            .iter()
            .filter_map(|r| match &r.body {
                Body::FilePart(p) if p.kind == FileKind::MacSync && p.name == name => Some(p),
                _ => None,
            })
            .collect();
        if parts.is_empty() {
            return None;
        }
        parts.sort_by_key(|p| p.offset);
        let mut out = Vec::new();
        for p in parts {
            if p.offset != out.len() as u64 {
                return None;
            }
            out.extend_from_slice(&p.content);
        }
        Some(out)
    } else {
        records.iter().find_map(|r| match &r.body {
            Body::Default(d) if d.domain == DefaultsDomain::Account && d.key == name => {
                match crate::legacy_import::plist::decode(&d.value) {
                    Ok(crate::legacy_import::plist::Value::Data(bytes)) => Some(bytes),
                    _ => None,
                }
            }
            _ => None,
        })
    }
}

/// The content of the `sync/` file `name` as far as its parts carry it, in
/// offset order, also when they do not join.
fn raw_file(records: &[Record], name: &str) -> Vec<u8> {
    let mut parts: Vec<&FilePart> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::FilePart(p) if p.kind == FileKind::MacSync && p.name == name => Some(p),
            _ => None,
        })
        .collect();
    parts.sort_by_key(|p| p.offset);
    parts
        .iter()
        .flat_map(|p| p.content.iter().copied())
        .collect()
}

fn is_file(name: &str) -> bool {
    crate::legacy_sync::OWNED_FILES.contains(&name) || name == crate::legacy_sync::MARKER_FILE
}

impl Work {
    /// Writes `value` as the part `name`. A file keeps its first part's
    /// record, which takes the whole content; its other parts are merged
    /// into it. The edited entries carry the dispositions.
    pub(super) fn write_part(&mut self, name: &str, value: &Value) {
        let Ok(json) = serde_json::to_vec(value) else {
            return;
        };
        if is_file(name) {
            let mut handles: Vec<(u64, Vec<u8>)> = self
                .records
                .iter()
                .filter_map(|r| match &r.body {
                    Body::FilePart(p) if p.kind == FileKind::MacSync && p.name == name => {
                        Some((p.offset, r.handle.clone()))
                    }
                    _ => None,
                })
                .collect();
            handles.sort();
            let Some((_, first)) = handles.first().cloned() else {
                return;
            };
            // The part's entries carry the disposition; the records of a
            // rewritten part are not counted again.
            for (_, handle) in handles.iter().skip(1) {
                self.records.retain(|r| r.handle != *handle);
                self.moved.set(true);
            }
            if let Some(record) = self.records.iter_mut().find(|r| r.handle == first)
                && let Body::FilePart(p) = &mut record.body
            {
                p.offset = 0;
                p.content = json.clone();
            }
            if let Some(entry) = self
                .manifest
                .files
                .iter_mut()
                .find(|f| f.kind == FileKind::MacSync && f.name == name)
            {
                entry.size = json.len() as u64;
                entry.digest = crate::legacy_export::sha256(&json);
            }
        } else {
            let value = plist_data(&json);
            for record in &mut self.records {
                if let Body::Default(d) = &mut record.body
                    && d.domain == DefaultsDomain::Account
                    && d.key == name
                {
                    d.value = value.clone();
                }
            }
            if let Some(entry) = self
                .manifest
                .defaults
                .iter_mut()
                .find(|d| d.domain == DefaultsDomain::Account && d.key == name)
            {
                entry.digest = crate::legacy_export::sha256(&value);
            }
        }
        self.changes += 1;
    }

    /// Drops what `kept` leaves out of the legacy sync state.
    pub(super) fn keep_sync(&mut self, kept: SyncKept) {
        use crate::legacy_sync::{MARKER_FILE, OWNED_FILES, SPACE_TABLE_KEY};
        // A part that the planner could not read is dropped by its refusal.
        let reason = RefusalReason::SyncPartMalformed;
        match kept {
            SyncKept::All => {}
            SyncKept::Without(parts) => {
                for part in parts {
                    if *part == SPACE_TABLE_KEY {
                        self.drop_space_cursors(reason);
                    } else {
                        self.drop_part(part, reason);
                    }
                }
            }
            SyncKept::Nothing => {
                for part in OWNED_FILES {
                    self.drop_part(part, reason);
                }
                // Without an enrollment the device has to be set up anyway.
                self.remove_part(MARKER_FILE, reason);
                let keys: BTreeSet<String> = self
                    .records
                    .iter()
                    .filter_map(|r| match &r.body {
                        Body::Default(d)
                            if d.domain == DefaultsDomain::Account
                                && crate::legacy_sync::ACCOUNT_KEYS.contains(&d.key.as_str()) =>
                        {
                            Some(d.key.clone())
                        }
                        _ => None,
                    })
                    .collect();
                for key in keys {
                    self.drop_part(&key, reason);
                }
            }
        }
    }

    /// Drops the cursors of the Space table but those of deleted and hidden
    /// Spaces and Profiles: the import carries none of these and reads from
    /// them what it must not publish.
    fn drop_space_cursors(&mut self, reason: RefusalReason) {
        let name = crate::legacy_sync::SPACE_TABLE_KEY;
        let Some(mut table) = read(&self.records, name) else {
            return;
        };
        self.give_up_deletions(name, &table, reason);
        let finalized = |cursor: &Value| {
            let set = |key: &str| cursor.get(key).is_some_and(|v| !v.is_null());
            set("deletedAtMs") || set("purgedAtMs") || cursor.get("hidden") == Some(&true.into())
        };
        for key in ["cursors", "profileCursors"] {
            if let Some(cursors) = table.get_mut(key).and_then(Value::as_object_mut) {
                cursors.retain(|_, cursor| finalized(cursor));
            }
        }
        remove(Some(&mut table), "inboundAcceptanceVersion");
        self.write_part(name, &table);
        self.count_entry(name, "", reason, Action::BookkeepingDropped);
    }

    /// Counts each pending deletion of the part `name`, which is dropped.
    fn give_up_deletions(&mut self, name: &str, part: &Value, reason: RefusalReason) {
        for key in ["cursors", "profileCursors"] {
            let Some(cursors) = part.get(key).and_then(Value::as_object) else {
                continue;
            };
            for id in cursors.keys() {
                if pending_delete(part.get(key), id) {
                    self.count_entry(name, id, reason, Action::PendingDeletionGivenUp);
                }
            }
        }
    }

    /// Drops the whole part `name` (an unreadable part: the legacy client
    /// discards the table and replays). Of `marker.json` the required setup
    /// stays: sync never goes on without it because the marker, or another
    /// value in it, could not be read.
    pub(super) fn drop_part(&mut self, name: &str, reason: RefusalReason) {
        if name == crate::legacy_sync::MARKER_FILE {
            let flags = crate::legacy_sync::setup_flags(&raw_file(&self.records, name));
            if !flags.is_empty() {
                let mut marker = serde_json::json!({
                    "formatVersion": crate::legacy_sync::MARKER_FORMAT,
                    "storeBirthday": "",
                });
                for flag in flags {
                    // A reset's operation is not carried (its ID may be what
                    // could not be read), only the setup that it requires.
                    let flag = match flag {
                        "resetOperationId" => "requiresReconfiguration",
                        flag => flag,
                    };
                    marker[flag] = true.into();
                }
                self.write_part(name, &marker);
                self.count_entry(name, "", reason, Action::BookkeepingDropped);
                return;
            }
        }
        self.remove_part(name, reason);
    }

    fn remove_part(&mut self, name: &str, reason: RefusalReason) {
        if let Some(part) = read(&self.records, name) {
            self.give_up_deletions(name, &part, reason);
        }
        let handles: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| match &r.body {
                Body::FilePart(p) => p.kind == FileKind::MacSync && p.name == name,
                Body::Default(d) => d.domain == DefaultsDomain::Account && d.key == name,
                _ => false,
            })
            .map(|r| r.handle.clone())
            .collect();
        for handle in handles {
            self.drop_record(&handle, reason, Action::BookkeepingDropped);
        }
        self.manifest
            .files
            .retain(|f| !(f.kind == FileKind::MacSync && f.name == name));
        self.manifest
            .defaults
            .retain(|d| !(d.domain == DefaultsDomain::Account && d.key == name));
    }

    /// Brings the part `name` to the reviewed shape, counted once for the
    /// part: removes the keys that the shape does not have
    /// (`legacy_sync::prune`), keeps the first of a repeated key, as the legacy
    /// client's decoder does, and takes a newer format version, which that
    /// client reads like its own, for the reviewed one. Answers whether
    /// anything changed. The two parts that say whether sync goes on at all,
    /// the marker and the enrollment, are left when they repeat a key: which of
    /// the two counts is not decided for the user, who sets up again.
    pub(super) fn reviewed_part(&mut self, name: &str, reason: RefusalReason) -> bool {
        use crate::legacy_sync::{ENROLLMENT_KEY, MARKER_FILE};
        let Some(content) = bytes(&self.records, name) else {
            return false;
        };
        let Some(mut value) = crate::legacy_sync::first_of_repeated(&content) else {
            return false;
        };
        let repeated = crate::legacy_sync::repeats_a_key(&content);
        if repeated && (name == MARKER_FILE || name == ENROLLMENT_KEY) {
            return false;
        }
        let pruned = crate::legacy_sync::prune(name, &mut value);
        if !crate::legacy_sync::reviewed_format(name, &mut value) && !pruned && !repeated {
            return false;
        }
        self.write_part(name, &value);
        self.count_entry(name, "", reason, Action::BookkeepingDropped);
        true
    }

    /// Edits the entry `key` of the part `name`: `edit` receives the part's
    /// JSON and the key and answers the entry's action, or `None` when it
    /// changed nothing. A part that cannot be edited is dropped.
    pub(super) fn edit_entry(
        &mut self,
        name: &str,
        key: &str,
        reason: RefusalReason,
        edit: impl FnOnce(&mut Value, &str) -> Option<Action>,
    ) {
        let Some(mut value) = read(&self.records, name) else {
            self.drop_part(name, reason);
            return;
        };
        let Some(action) = edit(&mut value, key) else {
            return;
        };
        self.write_part(name, &value);
        self.count_entry(name, key, reason, action);
    }

    fn count_entry(&mut self, name: &str, key: &str, reason: RefusalReason, action: Action) {
        let kind = self
            .records
            .iter()
            .find(|r| match &r.body {
                Body::FilePart(p) => p.name == name,
                Body::Default(d) => d.key == name,
                _ => false,
            })
            .map_or(RefusedRecordKind::Default, RefusedRecordKind::of);
        self.entries
            .entry((name.to_owned(), key.to_owned()))
            // A deletion that is given up after the repair of its time counts as
            // given up.
            .and_modify(|entry| {
                if action == Action::PendingDeletionGivenUp {
                    entry.2 = action;
                }
            })
            .or_insert((reason, kind, action));
    }
}

/// Removes `key` from the object `map`.
pub(super) fn remove(map: Option<&mut Value>, key: &str) -> bool {
    map.and_then(Value::as_object_mut)
        .is_some_and(|m| m.remove(key).is_some())
}

/// Whether the cursor `key` of the object `map` has a pending deletion.
pub(super) fn pending_delete(map: Option<&Value>, key: &str) -> bool {
    map.and_then(|m| m.get(key))
        .and_then(|c| c.get("pendingDelete"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// A binary property list whose one object is `bytes` as data, as the Mac
/// stores the sync state's JSON in its defaults.
pub fn plist_data(bytes: &[u8]) -> Vec<u8> {
    let mut out = b"bplist00".to_vec();
    let len = bytes.len();
    if len < 15 {
        out.push(0x40 | len as u8);
    } else {
        out.push(0x4f);
        match len {
            0..=0xff => {
                out.push(0x10);
                out.push(len as u8);
            }
            0x100..=0xffff => {
                out.push(0x11);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(0x12);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
            _ => {
                out.push(0x13);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
    }
    out.extend_from_slice(bytes);
    let table = out.len() as u64;
    // One offset, one byte wide: the object starts after the header.
    out.push(8);
    out.extend_from_slice(&[0; 6]);
    out.push(1);
    out.push(1);
    out.extend_from_slice(&1u64.to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&table.to_be_bytes());
    out
}
