//! Preflight for a guest merge. Both account runtimes and host sidecars must
//! already be stopped. These locks fence cooperating mounts until drop.
//! Matching control authority does not establish a completed transfer.
use crate::{
    control::{self, Authority, Identity, State},
    locking::AccountLock,
    snapshot::Control,
    verification::{self, DataState, StoreSnapshot},
};
use std::path::Path;

const GUEST: &str = "default-account-id";

#[derive(Debug)]
pub enum Error {
    Identity,
    Lock(crate::locking::Error),
    Scan(crate::snapshot::Error),
    Changed,
    Unsupported,
    Control(control::Error),
    Data(crate::data::Error),
}

pub struct GuestMergeSession {
    source: AccountLock,
    destination: AccountLock,
    before: [StoreSnapshot; 2],
    controls: [State; 2],
}

fn scan(lock: &AccountLock) -> Result<StoreSnapshot, Error> {
    verification::scan(
        &lock.directory().join("data.sqlite"),
        &Control::default(),
        |_| {},
    )
    .map_err(Error::Scan)
}

fn authority(lock: &AccountLock, snapshot: &StoreSnapshot) -> Result<State, Error> {
    let identity = Identity::new(
        snapshot.backend_identity().to_owned(),
        snapshot.account_storage_id().to_owned(),
    )
    .map_err(Error::Control)?;
    let state = control::inspect_locked(lock, &identity).map_err(Error::Control)?;
    let expected = Authority::Core {
        store_uuid: snapshot.store_uuid(),
        schema: crate::schema::DATA_VERSION,
        activation_sequence: snapshot.activation_sequence(),
    };
    if state.authority != expected {
        return Err(Error::Identity);
    }
    Ok(state)
}

impl GuestMergeSession {
    /// Acquire in path order, preserving the caller's source/destination roles.
    /// Paths must be private stable absolute control directories.
    pub fn acquire(
        guest: &Path,
        target: &Path,
        backend: &str,
        account: &str,
    ) -> Result<Self, Error> {
        if guest.starts_with(target)
            || target.starts_with(guest)
            || account == GUEST
            || account.is_empty()
            || backend.is_empty()
            || account.contains('\0')
            || backend.contains('\0')
        {
            return Err(Error::Identity);
        }
        let first = AccountLock::acquire(guest.min(target)).map_err(Error::Lock)?;
        let second = AccountLock::acquire(guest.max(target)).map_err(Error::Lock)?;
        let (source, destination) = if guest < target {
            (first, second)
        } else {
            (second, first)
        };
        let before = [scan(&source)?, scan(&destination)?];
        if before.iter().any(|s| {
            s.state() != DataState::Active
                || s.backend_identity() != backend
                || s.store_uuid() == [0; 16]
                || s.activation_sequence() == 0
        }) || before[0].account_storage_id() != GUEST
            || before[1].account_storage_id() != account
            || before[0].store_uuid() == before[1].store_uuid()
        {
            return Err(Error::Identity);
        }
        let controls = [
            authority(&source, &before[0])?,
            authority(&destination, &before[1])?,
        ];
        Ok(Self {
            controls,
            source,
            destination,
            before,
        })
    }

    /// Consume the preflight under both locks. The caller must supply the
    /// complete mapped plan. The source is never deleted by this operation.
    pub fn commit(
        self,
        folder_title: &str,
        requests: &[phi_core::commands::Request],
    ) -> Result<Vec<phi_core::commands::Outcome>, Error> {
        // Only the exact planner output can select rows for local metadata.
        let (expected, all) = self.all_mappings(folder_title)?;
        if expected != requests {
            return Err(Error::Changed);
        }
        let source = reader(&self.source)?;
        let mut locals = Vec::new();
        let mut query = source.prepare(
            "SELECT override_title,source,icon,last_seen FROM tab_rows WHERE local_id=?",
        )?;
        for (old, new) in all {
            locals.push(query.query_row([old], |r| {
                Ok(crate::data::GuestLocal {
                    id: new,
                    override_title: r.get(0)?,
                    source: r.get(1)?,
                    icon: r.get(2)?,
                    last_seen: r.get(3)?,
                })
            })?);
        }
        drop(query);
        drop(source);
        self.finish(requests, false, &locals)?.ok_or(Error::Changed)
    }

    /// Resolve a lost reply against the original plan without issuing writes
    /// to the destination data tables. Absence is not permission to replan.
    pub fn resolve(
        self,
        requests: &[phi_core::commands::Request],
    ) -> Result<Option<Vec<phi_core::commands::Outcome>>, Error> {
        self.finish(requests, true, &[])
    }

    fn finish(
        mut self,
        requests: &[phi_core::commands::Request],
        resolve_only: bool,
        locals: &[crate::data::GuestLocal],
    ) -> Result<Option<Vec<phi_core::commands::Outcome>>, Error> {
        self.revalidate()?;
        let target = &self.before[1];
        let identity = Identity::new(
            target.backend_identity().to_owned(),
            target.account_storage_id().to_owned(),
        )
        .map_err(Error::Control)?;
        let path = self.destination.directory().join("data.sqlite");
        let mut control = control::ControlStore::open(&mut self.destination, &identity)
            .map_err(Error::Control)?;
        let mut store = crate::data::Store::open(&mut control, &path).map_err(Error::Data)?;
        let token = store.token();
        let digest = self.before[0].digest();
        let outcomes = if resolve_only {
            store.lookup_guest_plan(token, digest, requests)
        } else {
            store
                .apply_guest_with_locals(token, digest, requests, locals)
                .map(Some)
        }
        .map_err(Error::Data)?;
        store
            .close(&Control::default(), |_| {})
            .map_err(Error::Data)?;
        Ok(outcomes)
    }

    /// Ordered guest and target full-schema snapshots, including hidden state.
    pub fn snapshots(&self) -> &[StoreSnapshot; 2] {
        &self.before
    }

    /// Reject stale plans even when only non-presentation records have changed.
    /// A writer must still compare the target revision inside its transaction.
    pub fn revalidate(&self) -> Result<(), Error> {
        for ((lock, original), control) in [&self.source, &self.destination]
            .into_iter()
            .zip(&self.before)
            .zip(&self.controls)
        {
            if scan(lock)?.digest() != original.digest() || authority(lock, original)? != *control {
                return Err(Error::Changed);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::fs;

    #[test]
    fn locks_both_roles_and_detects_drift() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("phi-guest-pair-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let guest = root.join("z");
        let target = root.join("a");
        for (dir, id, who) in [(&guest, 1u8, GUEST), (&target, 2, "user")] {
            fs::create_dir(dir).unwrap();
            let mut lock = AccountLock::acquire(dir).unwrap();
            let identity = Identity::new("backend".into(), who.into()).unwrap();
            drop(
                control::ControlStore::bootstrap_legacy(&mut lock, &identity, [1; 32], 0).unwrap(),
            );
            let control = Connection::open(dir.join("control.sqlite")).unwrap();
            control.execute("UPDATE control_meta SET authority_kind=1,store_uuid=?,data_schema=13,activation_sequence=7",[&[id;16][..]]).unwrap();
            let mut db = Connection::open(dir.join("data.sqlite")).unwrap();
            crate::schema::create_data(&mut db).unwrap();
            db.execute(
                "INSERT INTO store_meta VALUES(1,?,'backend',?,13,13,NULL,0,1,NULL,1,7,1)",
                rusqlite::params![&[id; 16][..], who],
            )
            .unwrap();
            db.execute(
                "INSERT INTO schema_history VALUES(13,?,0)",
                [&crate::schema::definition_digest()[..]],
            )
            .unwrap();
        }
        let start = || GuestMergeSession::acquire(&guest, &target, "backend", "user");
        let busy = AccountLock::acquire(&guest).unwrap();
        assert!(matches!(start(), Err(Error::Lock(_))));
        drop(AccountLock::acquire(&target).unwrap());
        drop(busy);
        assert!(matches!(
            GuestMergeSession::acquire(&guest, &target, "backend", "other"),
            Err(Error::Identity)
        ));
        let pair = start().unwrap();
        assert_eq!(pair.snapshots()[0].account_storage_id(), GUEST);
        pair.revalidate().unwrap();
        assert!(AccountLock::acquire(&guest).is_err());
        assert!(AccountLock::acquire(&target).is_err());
        for path in [&guest, &target] {
            let db = Connection::open(path.join("data.sqlite")).unwrap();
            db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
                .unwrap();
            assert!(matches!(pair.revalidate(), Err(Error::Changed)));
            db.execute("UPDATE store_meta SET storage_commit_sequence=1", [])
                .unwrap();
            pair.revalidate().unwrap();
        }
        let control = Connection::open(target.join("control.sqlite")).unwrap();
        control
            .execute("UPDATE control_meta SET activation_sequence=8", [])
            .unwrap();
        assert!(pair.revalidate().is_err());
        drop(pair);
        assert!(start().is_err());
        control
            .execute("UPDATE control_meta SET activation_sequence=7", [])
            .unwrap();
        drop(control);
        drop(start().unwrap());
        fs::remove_dir_all(root).unwrap();
    }
}

use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, CreateFolder, ExtraPane, LocalAsset, SecondaryBookmark, UrlInput,
        },
        movement::{Destination, Owner, Parent},
    },
    commands::{Command, CreateSpace, EmptyTitle, Request, SpaceRef},
    ids::{
        Generation, LocalProfileId, OperationId, StoreId, StoreRevision, generate_local_space_id,
        generate_local_tab_id,
    },
    pins, rules,
};
use rusqlite::{Connection, OpenFlags};
use std::collections::{BTreeMap, VecDeque};
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unsupported
    }
}

fn reader(lock: &AccountLock) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(
        lock.directory().join("data.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN")?;
    Ok(db)
}

impl GuestMergeSession {
    /// Map only verified native profile identities. Never guess by display name,
    /// create a Chromium profile, or transfer sync cursors and credentials.
    pub fn guest_plan(&self, folder_title: &str) -> Result<Vec<Request>, Error> {
        self.mapped_plan(folder_title).map(|(plan, _)| plan)
    }
    pub fn mapped_plan(
        &self,
        folder_title: &str,
    ) -> Result<(Vec<Request>, Vec<(String, String)>), Error> {
        let (plan, mut bindings) = self.all_mappings(folder_title)?;
        // Rebind a visible tab only once even when a Pin fans out.
        let mut seen = std::collections::BTreeSet::new();
        bindings.retain(|(from, _)| seen.insert(from.clone()));
        Ok((plan, bindings))
    }
    fn all_mappings(
        &self,
        folder_title: &str,
    ) -> Result<(Vec<Request>, Vec<(String, String)>), Error> {
        let mut bindings = Vec::new();
        use sha2::{Digest, Sha256};
        self.revalidate()?;
        let db = reader(&self.source)?;
        let dest = reader(&self.destination)?;
        if folder_title.is_empty() || db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors)
 OR EXISTS(SELECT 1 FROM profiles WHERE availability!=0 OR scope!=0)
 OR EXISTS(SELECT 1 FROM spaces WHERE visibility!=0)
 OR EXISTS(SELECT 1 FROM tab_rows WHERE row_kind NOT IN(1,2,3) OR pin_dormant!=0 OR (parent_id IS NULL AND row_kind!=3 AND (override_title IS NOT NULL OR icon NOT IN('','default') OR source!=0 OR last_seen IS NOT NULL)) OR content_intent IS NOT NULL
 OR (row_kind!=3 AND (split_partner IS NOT NULL OR split_anchor IS NOT NULL OR pin_lineage IS NOT NULL))
 OR (row_kind!=1 AND secondary_url IS NOT NULL))
 OR EXISTS(SELECT 1 FROM tab_assets a LEFT JOIN tab_rows t ON a.tab_id=t.local_id WHERE t.row_kind IS NOT 1)
 OR (SELECT count(*) FROM tab_rows)>99999",[],|r|r.get::<_,bool>(0))? {return Err(Error::Unsupported)}
        let mut profiles = BTreeMap::new();
        // Unreferenced native cache entries have no content to rebind.
        // Never choose between ambiguous owners of actual guest data.
        let mut stmt = db.prepare("SELECT local_id,guid FROM profiles p
            WHERE EXISTS(SELECT 1 FROM spaces WHERE profile_id=p.local_id)
               OR EXISTS(SELECT 1 FROM bookmark_roots WHERE profile_id=p.local_id)
               OR EXISTS(SELECT 1 FROM tab_rows WHERE profile_id=p.local_id
                         OR (pin_owner_kind=1 AND pin_owner_id=p.local_id))
            ORDER BY local_id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let guid: String = r.get(1)?;
            // Non-default folders can be renamed between installations.
            // Require exactly one native GUID match and an injective mapping.
            // Only canonical GUIDs have case-insensitive hex digits. Opaque
            // legacy identifiers must continue to match byte for byte.
            let canonical = guid.len() == 36 && guid.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
            });
            let mut query=dest.prepare("SELECT local_id FROM profiles WHERE availability=0 AND scope=0 AND ((?1='Default' AND local_id='Default') OR (?1!='Default' AND local_id!='Default' AND ?2!='' AND (guid=?2 OR (?3 AND guid=?2 COLLATE NOCASE))))")?;
            let mut matches = query.query(rusqlite::params![id, guid, canonical])?;
            let target: String = matches.next()?.ok_or(Error::Identity)?.get(0)?;
            let mapped = LocalProfileId::new(target).map_err(|_| Error::Identity)?;
            if matches.next()?.is_some() || profiles.values().any(|v| v == &mapped) {
                return Err(Error::Identity);
            }
            profiles.insert(id, mapped);
        }
        let profile = |id: &str| profiles.get(id).cloned().ok_or(Error::Identity);
        let store = StoreId::from_bytes(self.before[1].store_uuid());
        let mut revision =
            StoreRevision::new(self.before[1].view_revision()).map_err(|_| Error::Changed)?;
        let mut requests = vec![];
        let mut emit = |family: u8, id: &str, command: Command| -> Result<OperationId, Error> {
            let mut h = Sha256::new();
            if family == 0 {
                h.update(b"phi-guest-bookmark-v1\0")
            } else {
                h.update(b"phi-guest-family-v1\0");
                h.update([family]);
            }
            h.update(self.before[0].digest());
            h.update(store.as_bytes());
            h.update(id.as_bytes());
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&h.finalize()[..16]);
            let operation = OperationId::from_bytes(bytes);
            if family == 0 {
                bindings.push((
                    id.into(),
                    generate_local_tab_id(store, operation, 0).as_str().into(),
                ));
            }
            requests.push(Request {
                operation,
                store,
                expected_revision: Some(revision),
                command,
            });
            revision = revision.next().map_err(|_| Error::Changed)?;
            Ok(operation)
        };
        let mut spaces = BTreeMap::new();
        let mut stmt=db.prepare("SELECT s.local_id,s.profile_id,s.name,s.color_hex,s.icon_name,t.title FROM spaces s LEFT JOIN bookmark_roots b ON b.space_ref_id=s.local_id AND b.space_ref_kind=1 AND b.profile_id=s.profile_id LEFT JOIN tab_rows t ON t.local_id=b.root_id WHERE s.local_id!='default-space' ORDER BY s.display_order,s.local_id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let owner = profile(&r.get::<_, String>(1)?)?;
            let op = emit(
                1,
                &id,
                Command::CreateSpace(CreateSpace {
                    profile: owner.clone(),
                    name: r.get(2)?,
                    color_hex: r.get(3)?,
                    icon_name: r.get(4)?,
                    root_title: r.get(5)?,
                    after: None,
                }),
            )?;
            spaces.insert(id, (owner, generate_local_space_id(store, op, 0)));
        }
        let space = |id: &str, p: &LocalProfileId| -> Result<SpaceRef, Error> {
            if id == "default-space" || id.is_empty() {
                return Ok(SpaceRef::Default);
            }
            let (owner, target) = spaces.get(id).ok_or(Error::Unsupported)?;
            if owner != p {
                return Err(Error::Identity);
            }
            Ok(SpaceRef::Space(target.clone()))
        };
        let mut assets = BTreeMap::new();
        let mut stmt =
            db.prepare("SELECT tab_id,pane,format,bytes,width,height FROM tab_assets")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let bytes = r.get(3)?;
            let a = match r.get::<_, i64>(2)? {
                0 => LocalAsset::Encoded(bytes),
                1 => LocalAsset::Bgra {
                    bytes,
                    width: r.get(4)?,
                    height: r.get(5)?,
                },
                _ => return Err(Error::Unsupported),
            };
            a.validate().map_err(|_| Error::Unsupported)?;
            assets.insert((r.get::<_, String>(0)?, r.get::<_, i64>(1)?), a);
        }
        let mut children = BTreeMap::new();
        let mut stmt=db.prepare("SELECT local_id,parent_id,row_kind,title,url,secondary_url,secondary_title,layout,pane3_url,pane3_title,pane4_url,pane4_title,profile_id,coalesce(space_id,'') FROM tab_rows WHERE row_kind IN (1,2) AND parent_id IS NOT NULL ORDER BY parent_id,local_index,local_id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let p = profile(&r.get::<_, String>(12)?)?;
            let owner = Owner {
                space: space(&r.get::<_, String>(13)?, &p)?,
                profile: p,
            };
            let secondary = match r.get::<_, Option<String>>(5)? {
                Some(url) => Some(SecondaryBookmark {
                    url: UrlInput::Serialized(url),
                    title: r.get(6)?,
                    layout: r.get(7)?,
                }),
                None => None,
            };
            let mut extra = vec![];
            for i in [8, 10] {
                if let Some(url) = r.get::<_, Option<String>>(i)? {
                    if secondary.is_none() || (i == 10 && extra.is_empty()) {
                        return Err(Error::Unsupported);
                    }
                    extra.push(ExtraPane {
                        url: UrlInput::Serialized(url),
                        title: r.get(i + 1)?,
                    });
                }
            }
            children
                .entry(r.get::<_, String>(1)?)
                .or_insert_with(Vec::new)
                .push((
                    id,
                    owner,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    secondary,
                    extra,
                ));
        }
        let mut fallback_spaces = Vec::new();
        let mut pending = VecDeque::new();
        let mut stmt=db.prepare("SELECT b.root_id,b.profile_id,b.space_ref_id FROM bookmark_roots b JOIN tab_rows t ON b.root_id=t.local_id AND t.row_kind=2 AND t.parent_id IS NULL AND t.profile_id=b.profile_id ORDER BY b.root_id")?;
        let mut rows = stmt.query([])?;
        let mut roots = 0;
        while let Some(r) = rows.next()? {
            roots += 1;
            let id: String = r.get(0)?;
            let p = profile(&r.get::<_, String>(1)?)?;
            let owner = Owner {
                space: space(&r.get::<_, String>(2)?, &p)?,
                profile: p,
            };
            let mut mapped = owner.clone();
            let mut parent = Parent::UseRoot;
            if owner.space == SpaceRef::Default && children.contains_key(&id) {
                // Some legacy destinations only have named Space roots.
                // Create a dedicated Space in the same atomic plan, without
                // claiming an unrelated existing Space as the Default owner.
                if !dest.query_row("SELECT EXISTS(SELECT 1 FROM bookmark_roots WHERE profile_id=? AND space_ref_kind=0)",[owner.profile.as_str()],|r|r.get::<_,bool>(0))? {
                    let operation=emit(5,&id,Command::CreateSpace(CreateSpace{
                        profile:owner.profile.clone(),name:folder_title.into(),
                        color_hex:"#3A6FF8".into(),icon_name:"phi:phi-icon-view-grid-add".into(),
                        root_title:folder_title.into(),after:None,
                    }))?;
                    let mapped_id=generate_local_space_id(store,operation,0); fallback_spaces.push((owner.profile.clone(),mapped_id.clone())); mapped.space=SpaceRef::Space(mapped_id);
                }
                let op = emit(
                    0,
                    &id,
                    Command::CreateFolder(CreateFolder {
                        title: folder_title.into(),
                        destination: Destination {
                            owner: mapped.clone(),
                            parent,
                        },
                        index: None,
                    }),
                )?;
                parent = Parent::Explicit(generate_local_tab_id(store, op, 0));
            }
            pending.push_back((id, owner, mapped, parent));
        }
        if roots
            != db.query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind IN (1,2) AND parent_id IS NULL",
                [],
                |r| r.get::<_, i64>(0),
            )?
        {
            return Err(Error::Unsupported);
        }
        while let Some((parent_id, owner, mapped, parent)) = pending.pop_front() {
            for (id, child, kind, title, url, secondary, extra_panes) in
                children.remove(&parent_id).unwrap_or_default()
            {
                if child != owner {
                    return Err(Error::Identity);
                }
                let destination = Destination {
                    owner: mapped.clone(),
                    parent: parent.clone(),
                };
                if kind == 2 {
                    let op = emit(
                        0,
                        &id,
                        Command::CreateFolder(CreateFolder {
                            title,
                            destination,
                            index: None,
                        }),
                    )?;
                    pending.push_back((
                        id,
                        owner.clone(),
                        mapped.clone(),
                        Parent::Explicit(generate_local_tab_id(store, op, 0)),
                    ));
                } else {
                    emit(
                        0,
                        &id,
                        Command::CreateBookmark(CreateBookmark {
                            title: Some(title),
                            url: UrlInput::Serialized(url),
                            empty_title: EmptyTitle::Preserve,
                            secondary,
                            extra_panes,
                            assets: [
                                assets.remove(&(id.clone(), 0)),
                                assets.remove(&(id.clone(), 1)),
                            ],
                            destination,
                            index: None,
                        }),
                    )?;
                }
            }
        }
        if !children.is_empty() || !assets.is_empty() {
            return Err(Error::Unsupported);
        }
        let mut pin_bindings = vec![];
        let mut groups = BTreeMap::new();
        let mut stmt=db.prepare("SELECT local_id,pin_owner_kind,pin_owner_id,profile_id,title,url,split_partner,layout,split_anchor,split_slot FROM tab_rows WHERE row_kind=3 ORDER BY local_index,local_id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let key = (
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            );
            groups.entry(key).or_insert_with(Vec::new).push((
                r.get::<_, String>(0)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<u32>>(9)?,
            ));
        }
        for ((kind, id, p), group) in groups {
            let (scope,generation):(i64,i64)=dest.query_row("SELECT actual_pin_scope,scope_generation FROM data_settings WHERE singleton=1 AND desired_pin_scope=actual_pin_scope AND pending_scope_operation IS NULL",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let source_profile = match kind {
                0 => None,
                1 => Some(profile(&id)?),
                2 => Some(profile(&p.ok_or(Error::Identity)?)?),
                _ => return Err(Error::Unsupported),
            };
            let mut owners = vec![];
            match scope {
                0 => owners.push(pins::Owner::App),
                1 | 2 => {
                    let mut eligible = vec![];
                    if let Some(p) = source_profile {
                        eligible.push(p)
                    } else {
                        let mut q=dest.prepare("SELECT local_id FROM profiles WHERE availability=0 AND scope=0 ORDER BY local_id")?;
                        for row in q.query_map([], |r| r.get::<_, String>(0))? {
                            eligible.push(LocalProfileId::new(row?).map_err(|_| Error::Identity)?);
                        }
                    }
                    for profile in eligible {
                        if scope == 1 {
                            owners.push(pins::Owner::Profile(profile));
                            continue;
                        }
                        if kind == 2 {
                            let mut target = space(&id, &profile)?;
                            if target == SpaceRef::Default {
                                if let Some((_, space_id)) = fallback_spaces.iter().find(|(p, _)| p == &profile) {
                                    target = SpaceRef::Space(space_id.clone());
                                }
                            }
                            owners.push(pins::Owner::Space { space: target, profile });
                            continue;
                        }
                        // Stable union on retry, when imported spaces already exist.
                        let mut ids = std::collections::BTreeSet::new();
                        let mut q = dest.prepare(
                            "SELECT local_id FROM spaces WHERE profile_id=? AND visibility=0",
                        )?;
                        for row in q.query_map([profile.as_str()], |r| r.get::<_, String>(0))? {
                            ids.insert(row?);
                        }
                        for (owner, target) in spaces.values().chain(&fallback_spaces) {
                            if owner == &profile {
                                ids.insert(target.as_str().to_owned());
                            }
                        }
                        if profile.as_str() == "Default" {
                            ids.insert("default-space".into());
                        }
                        if ids.is_empty() {
                            return Err(Error::Unsupported);
                        }
                        for key in ids {
                            let space = if key == "default-space" {
                                SpaceRef::Default
                            } else {
                                SpaceRef::Space(
                                    phi_core::ids::LocalSpaceId::new(key)
                                        .map_err(|_| Error::Identity)?,
                                )
                            };
                            owners.push(pins::Owner::Space {
                                profile: profile.clone(),
                                space,
                            });
                        }
                    }
                }
                _ => return Err(Error::Unsupported),
            }
            if owners.is_empty() || owners.len().saturating_mul(group.len()) > 100000 {
                return Err(Error::Unsupported);
            }
            let mut entries = vec![];
            for (_, title, url, pair, layout, anchor, _) in &group {
                let partner = pair
                    .as_ref()
                    .map(|x| {
                        group
                            .iter()
                            .position(|r| &r.0 == x)
                            .ok_or(Error::Unsupported)
                    })
                    .transpose()?;
                let mut panes = Vec::new();
                if anchor.is_some() {
                    for (i, r) in group.iter().enumerate() {
                        if &r.5 == anchor {
                            panes.push((r.6.ok_or(Error::Unsupported)?, i));
                        }
                    }
                    panes.sort();
                }
                entries.push(pins::NewPin {
                    title: title.clone(),
                    url: UrlInput::Serialized(url.clone()),
                    partner,
                    layout: layout.clone(),
                    panes: panes.into_iter().map(|x| x.1).collect(),
                });
            }
            for (index, owner) in owners.into_iter().enumerate() {
                let key = if index == 0 {
                    group[0].0.clone()
                } else {
                    format!("{}:{}:{}", group[0].0.len(), group[0].0, index)
                };
                let op = emit(
                    if index == 0 { 2 } else { 4 },
                    &key,
                    Command::CreatePins(pins::Create {
                        owner,
                        scope_generation: Generation::new(generation)
                            .map_err(|_| Error::Changed)?,
                        entries: entries.clone(),
                        index: None,
                    }),
                )?;
                {
                    for (ordinal, row) in group.iter().enumerate() {
                        pin_bindings.push((
                            row.0.clone(),
                            generate_local_tab_id(store, op, ordinal as u64)
                                .as_str()
                                .to_owned(),
                        ));
                    }
                }
            }
        }
        let mut edits = rules::Request::default();
        let mut stmt=db.prepare("SELECT host,path_prefix,ask,target_kind,space_id FROM url_rules WHERE deleted_at IS NULL ORDER BY sort_order,local_id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let target = match r.get::<_, i64>(3)? {
                0 => rules::Target::Default,
                1 => rules::Target::Space(
                    spaces
                        .get(&r.get::<_, String>(4)?)
                        .ok_or(Error::Unsupported)?
                        .1
                        .clone(),
                ),
                2 => rules::Target::Kiosk,
                3 => rules::Target::Incognito,
                _ => return Err(Error::Unsupported),
            };
            edits.creates.push(rules::Create {
                content: rules::Content {
                    host: r.get(0)?,
                    path: r.get(1)?,
                    ask: r.get(2)?,
                },
                target,
                index: None,
            });
        }
        if !edits.creates.is_empty() {
            emit(3, "rules", Command::EditRules(edits))?;
        }
        if requests.is_empty() || requests.len() > 100000 {
            return Err(Error::Unsupported);
        }
        self.revalidate()?;
        bindings.extend(pin_bindings);
        Ok((requests, bindings))
    }
}
