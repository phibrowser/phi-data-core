//! The plan of a guest's transfer, made and written step by step inside the
//! one transaction of `Store::transfer_guest`.
//!
//! A step is a part: an ordinary command, or a prepared creation of at most
//! [`BATCH`] rows, with an operation derived from the account's store, the
//! transfer ID and its ordinal, and with an ordinary receipt. The new IDs
//! are the planned IDs of the parts, so the same transfer of the same guest
//! into the same state gives the same rows. A part that the Store refuses
//! ends the transfer with its reason.
use super::{Fate, Kind, Mapping, Refusal, Transfer, laps, operation_used, source::Source};
use crate::data::*;
use phi_core::{
    bookmarks::{
        cloning::CloneStep,
        creation::{BookmarkPlan, CreateFolder},
        editing::Patch,
        movement::{Destination, Owner, Parent as At},
        transfer::Parent,
    },
    commands::{CreateSpace, EditSpaceOpacity, InitializeAccount, SetSpaceTheme, SpaceTheme},
    ids::{LocalTabId, SpaceUuid},
    legacy_metadata::opacity_milli,
    numeric::FiniteReal,
    pins::{
        Owner as PinOwner, Scope,
        guest::{Inventory, NoOwner, owners},
    },
    rules::{self, Target, partners::Signature},
};
use std::collections::{BTreeMap, BTreeSet};

/// The most rows of one part, as in the Store's batch creations.
const BATCH: usize = 1_000;

pub(super) struct Planned {
    /// Something of the guest is in the account now that was not there, or is
    /// the account's own.
    pub moved: bool,
    pub counts: BTreeMap<(Kind, Fate), u64>,
    pub mappings: Vec<Mapping>,
}

/// What became of a Space of the guest.
enum Home {
    /// The Space of the account, with the Profile that owns it there.
    In(LocalSpaceId, LocalProfileId),
    Out(Fate),
}

struct Run<'r, 'owner, 'lock> {
    store: &'r mut Store<'owner, 'lock>,
    transfer: OperationId,
    guest: &'r Source,
    stop: &'r snapshot::Control,
    date: LocalTimestamp,
    parts: u64,
    out: Planned,
    /// The Profile of the account's default Space, if it has that Space.
    default_owner: Option<LocalProfileId>,
    /// The account's Profiles: available, and kept on this device only.
    profiles: BTreeMap<String, (bool, bool)>,
    /// The guest's Spaces by ID.
    homes: BTreeMap<String, Home>,
    /// The new parents of the guest's folders, by the guest's row.
    parents: BTreeMap<LocalTabId, Parent>,
    /// How many children each folder of the guest has.
    children: BTreeMap<LocalTabId, usize>,
}

pub(super) fn run(
    store: &mut Store<'_, '_>,
    transfer: &Transfer,
    guest: &Source,
    stop: &snapshot::Control,
    date: LocalTimestamp,
) -> Result<Result<Planned, Refusal>, Error> {
    let Some(scope) = pin_scope::state(&store.db)? else {
        return Ok(Err(Refusal::TargetNotReady));
    };
    // The user or another device can have deleted the default Space, and an
    // imported account may never have had it. The guest's becomes a Space
    // like its others then, and it does as well when the account's is still
    // shown and is to go: what is put into it would go with it. A hidden row
    // of that ID is a deletion under way.
    let strip = read::strip(&store.db)?;
    if strip.is_empty() {
        return Ok(Err(Refusal::TargetNotReady));
    }
    let default_owner = match strip
        .into_iter()
        .find(|space| space.id.as_str() == InitializeAccount::SPACE_ID)
    {
        Some(space) if space_deletion::doomed(&store.db, space.id.as_str())? => None,
        Some(space) => {
            let rooted: bool = store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM bookmark_roots WHERE profile_id=? AND space_ref_kind=0)",
                [space.profile.as_str()],
                |r| r.get(0),
            )?;
            if !rooted || !writable_owner(&store.db, &space.profile, &SpaceRef::Default)? {
                return Ok(Err(Refusal::TargetNotReady));
            }
            Some(space.profile)
        }
        None => None,
    };
    if scope.pending.is_some() || scope.actual != scope.desired {
        return Ok(Err(Refusal::TargetScopeChangePending));
    }
    let profiles: BTreeMap<String, (bool, bool)> = store
        .db
        .prepare("SELECT local_id,availability=0,scope=1 FROM profiles")?
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
        .collect::<Result<_, _>>()?;
    // The account takes in the native Profiles by itself. One that the guest
    // showed and the account does not know yet will be there after its next
    // look at them; its rows are not given up for that.
    let known = |id: &str| -> bool {
        profiles.contains_key(id) || !guest.profiles.get(id).is_some_and(|p| p.0)
    };
    // The Profiles of what the guest showed.
    let shown: BTreeSet<&str> = guest
        .strip
        .iter()
        .map(|space| space.profile.as_str())
        .chain(guest.pins.iter().filter_map(|unit| match &unit.owner {
            PinOwner::App => None,
            PinOwner::Profile(id) | PinOwner::Space { profile: id, .. } => Some(id.as_str()),
        }))
        .collect();
    for id in shown {
        if !known(id) {
            return Ok(Err(Refusal::TargetNotReady));
        }
    }
    let mut run = Run {
        store,
        transfer: transfer.id,
        guest,
        stop,
        date,
        parts: 0,
        out: Planned {
            moved: false,
            counts: BTreeMap::new(),
            mappings: vec![],
        },
        default_owner,
        profiles,
        homes: BTreeMap::new(),
        parents: BTreeMap::new(),
        children: guest
            .bookmarks
            .iter()
            .filter_map(|row| row.parent.clone())
            .fold(BTreeMap::new(), |mut children, parent| {
                *children.entry(parent).or_default() += 1;
                children
            }),
    };
    run.profile_mappings()?;
    run.spaces()?;
    run.bookmarks(&transfer.folder_title)?;
    run.pins(scope.actual)?;
    run.rules()?;
    Ok(Ok(run.out))
}

fn space_ref(id: &str) -> Result<SpaceRef, Error> {
    Ok(if id == InitializeAccount::SPACE_ID {
        SpaceRef::Default
    } else {
        SpaceRef::Space(LocalSpaceId::new(id.into()).map_err(|_| Error::InvalidData)?)
    })
}
fn space_id(space: &SpaceRef) -> &str {
    match space {
        SpaceRef::Default => InitializeAccount::SPACE_ID,
        SpaceRef::Space(id) => id.as_str(),
    }
}

impl Run<'_, '_, '_> {
    fn count(&mut self, kind: Kind, fate: Fate, rows: u64) {
        if rows == 0 {
            return;
        }
        *self.out.counts.entry((kind, fate)).or_default() += rows;
        self.out.moved |= matches!(fate, Fate::Moved | Fate::Merged);
    }

    /// The operation of the next part. It names nothing else in the store.
    fn operation(&mut self) -> Result<OperationId, Error> {
        self.stop.check().map_err(verification_error)?;
        #[cfg(test)]
        self.store
            .fail(tests::Failure::GuestPart(self.parts as usize))?;
        let id = phi_core::ids::generate_guest_transfer_operation(
            self.store.token.store,
            self.transfer,
            self.parts,
        );
        self.parts += 1;
        if enrollment::contains(&self.store.db, id)? || operation_used(&self.store.db, id)? {
            return Err(Error::OperationIdConflict);
        }
        scope_conversion::require_unused_operation(&self.store.db, id)?;
        Ok(id)
    }

    /// The digest of a part's receipt: the transfer, the snapshot and what
    /// the part is. No command of a host has it.
    fn digest(&self, part: &[u8]) -> [u8; 32] {
        let snapshot = self.guest.snapshot();
        let mut hash = Sha256::new();
        hash.update(b"phi-guest-transfer-part-v1\0");
        hash.update(self.transfer.as_bytes());
        hash.update(self.guest.store().as_bytes());
        hash.update(snapshot.sequence.to_be_bytes());
        hash.update(snapshot.digest);
        hash.update(part);
        hash.finalize().into()
    }

    fn write(
        &mut self,
        operation: OperationId,
        digest: [u8; 32],
        request: Option<&Request>,
        planned: Result<Option<super::Planned>, Rejection>,
    ) -> Result<phi_core::commands::Outcome, Error> {
        laps::lap("plan");
        let (revision, sequence) = header(&self.store.db)?;
        let entry = Entry {
            operation,
            digest,
            request,
            joined: true,
        };
        let outcome = self.store.write_planned(
            &entry,
            StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            sequence.checked_add(1).ok_or(Error::Exhausted)?,
            planned,
            self.date,
        )?;
        laps::lap("write");
        match outcome {
            phi_core::commands::Outcome::Rejected { reason, .. } => {
                Err(Error::GuestTransferRejected(reason))
            }
            outcome => Ok(outcome),
        }
    }

    /// One ordinary command.
    fn command(&mut self, command: Command) -> Result<phi_core::commands::Outcome, Error> {
        let request = Request {
            operation: self.operation()?,
            store: self.store.token.store,
            expected_revision: None,
            command,
        };
        let planned = plan(&self.store.db, &request)?;
        let digest = self.digest(&request.digest());
        self.write(request.operation, digest, Some(&request), planned)
    }

    /// One prepared creation, with the gates of an open Pin identity case.
    fn prepared(
        &mut self,
        operation: OperationId,
        mutation: Mutation,
        floor: i64,
    ) -> Result<(), Error> {
        let db = &self.store.db;
        let gates = repairs::load(db, header(db)?.0)?;
        let planned = match gates.mutation(db, &mutation)? {
            Some(case) => Err(Rejection::PinIdentityRepairRequired(case)),
            None => Ok(Some(super::Planned {
                mutation,
                overwritten: Some(floor),
            })),
        };
        let digest = self.digest(operation.as_bytes());
        self.write(operation, digest, None, planned)?;
        Ok(())
    }

    /// Whether the account can give rows to the Profile.
    fn available(&self, profile: &str) -> bool {
        self.profiles.get(profile).is_some_and(|p| p.0)
            && self.guest.profiles.get(profile).is_some_and(|p| p.0)
    }
    /// Whether the rows of a Profile of the guest may go to the same Profile
    /// of the account, or why they stay behind. What the guest kept on this
    /// device never gets into a Profile that the account publishes; the other
    /// way round nothing is published, so those rows go. The mark is asked
    /// first: it does not depend on whether the Profile is on the device.
    fn admits(&self, profile: &str) -> Result<(), Fate> {
        let kept = |side: &BTreeMap<String, (bool, bool)>| side.get(profile).is_some_and(|p| p.1);
        if kept(&self.guest.profiles) && !kept(&self.profiles) {
            return Err(Fate::DeviceOnly);
        }
        if !self.available(profile) {
            return Err(Fate::ProfileUnavailable);
        }
        Ok(())
    }
    /// Why the guest's default Space stays behind, when its Profile is kept
    /// on the device. What hangs on the Space without naming it stays with it
    /// then, whatever the reason of the Space itself is.
    fn default_kept_back(&self) -> Option<Fate> {
        let id = InitializeAccount::SPACE_ID;
        match self.homes.get(id) {
            Some(Home::Out(fate))
                if self
                    .guest
                    .spaces
                    .get(id)
                    .is_some_and(|space| self.device_only(&space.profile)) =>
            {
                Some(*fate)
            }
            _ => None,
        }
    }
    /// Whether either side keeps the Profile on this device only.
    fn device_only(&self, profile: &str) -> bool {
        self.profiles.get(profile).is_some_and(|p| p.1)
            || self.guest.profiles.get(profile).is_some_and(|p| p.1)
    }

    fn profile_mappings(&mut self) -> Result<(), Error> {
        for profile in self.guest.profiles.keys() {
            if self.admits(profile).is_ok() {
                let id = LocalProfileId::new(profile.clone()).map_err(|_| Error::InvalidData)?;
                self.out.mappings.push(Mapping::Profile {
                    from: id.clone(),
                    to: id,
                });
            }
        }
        Ok(())
    }

    /// The guest's default Space goes into the account's, if it has one;
    /// every other one that the guest showed is appended with its looks.
    fn spaces(&mut self) -> Result<(), Error> {
        let guest = self.guest;
        let mut hidden = 0;
        for (id, row) in &guest.spaces {
            if row.hidden {
                self.homes.insert(id.clone(), Home::Out(Fate::NotShown));
                hidden += 1;
            }
        }
        self.count(Kind::Space, Fate::NotShown, hidden);
        for space in &guest.strip {
            let id = space.id.as_str().to_owned();
            if let Err(fate) = self.admits(space.profile.as_str()) {
                self.count(Kind::Space, fate, 1);
                self.homes.insert(id, Home::Out(fate));
                continue;
            }
            let into = if id != InitializeAccount::SPACE_ID {
                None
            } else if let Some(owner) = &self.default_owner {
                Some((space.id.clone(), owner.clone()))
            } else if self.empty_guest() {
                self.role_holder()?
            } else {
                None
            };
            let (to, owner) = match into {
                Some((to, owner)) => {
                    if self.device_only(space.profile.as_str()) && space.profile != owner {
                        // Its rows would be the account's in the other Profile.
                        self.count(Kind::Space, Fate::DeviceOnly, 1);
                        self.homes.insert(id, Home::Out(Fate::DeviceOnly));
                        continue;
                    }
                    self.merge_default(space)?;
                    (to, owner)
                }
                None => {
                    let to = self.create_space(space)?;
                    self.count(Kind::Space, Fate::Moved, 1);
                    (to, space.profile.clone())
                }
            };
            self.out.mappings.push(Mapping::Space {
                from: space.id.clone(),
                to: to.clone(),
            });
            self.homes.insert(id, Home::In(to, owner));
        }
        Ok(())
    }

    /// The Space of the account that holds the default role, with its owner.
    fn role_holder(&self) -> Result<Option<(LocalSpaceId, LocalProfileId)>, Error> {
        let db = &self.store.db;
        let holder = settings::default_space::holder(db)?;
        Ok(read::strip(db)?
            .into_iter()
            .find(|space| space.id.as_str() == holder)
            .map(|space| (space.id, space.profile)))
    }
    /// Whether the guest is as its first launch made it: only the default
    /// Space, in its first looks, and nothing in it. It adds no Space to an
    /// account without a default one; its windows go to the Space that holds
    /// the role there.
    fn empty_guest(&self) -> bool {
        let guest = self.guest;
        matches!(&guest.strip[..], [space] if space.id.as_str() == InitializeAccount::SPACE_ID
            && space.name == InitializeAccount::SPACE_NAME
            && space.color_hex == InitializeAccount::SPACE_COLOR_HEX
            && space.icon_name == InitializeAccount::SPACE_ICON_NAME
            && space.appearance == read::Appearance::default())
            && guest.bookmarks.iter().all(|row| row.parent.is_none())
            && guest.pins.is_empty()
            && guest.rules.is_empty()
    }

    fn merge_default(&mut self, space: &read::Space) -> Result<(), Error> {
        // Not a Space that only stands in for the default one.
        let filled = self.default_owner.is_some()
            && space_content::fill_default(
                &self.store.db,
                self.guest.db(),
                space,
                header(&self.store.db)?.0,
            )?;
        // The Space itself is no news: every guest has one.
        *self
            .out
            .counts
            .entry((Kind::Space, Fate::Merged))
            .or_default() += 1;
        self.out.moved |= filled;
        Ok(())
    }

    fn create_space(&mut self, space: &read::Space) -> Result<LocalSpaceId, Error> {
        let root = self.guest.bookmarks.iter().find(|row| {
            // An import can leave a default root in another Profile as well.
            row.parent.is_none()
                && space_id(&row.owner.space) == space.id.as_str()
                && row.owner.profile == space.profile
        });
        let phi_core::commands::Outcome::SpaceCreated { id, root: to, .. } =
            self.command(Command::CreateSpace(CreateSpace {
                profile: space.profile.clone(),
                name: space.name.clone(),
                color_hex: space.color_hex.clone(),
                icon_name: space.icon_name.clone(),
                root_title: root.map(|row| row.title.clone()).unwrap_or_default(),
                after: None,
            }))?
        else {
            return Err(Error::InvalidData);
        };
        if let Some(root) = root {
            self.adopt(
                &root.id,
                to,
                Owner {
                    profile: space.profile.clone(),
                    space: SpaceRef::Space(id.clone()),
                },
            );
        }
        if let Some(theme) = &space.appearance.theme {
            self.command(Command::SetSpaceTheme(SetSpaceTheme {
                id: id.clone(),
                theme: SpaceTheme::Pinned {
                    theme: theme.clone(),
                    resolved_color_hex: space.color_hex.clone(),
                },
                keep_palette: true,
            }))?;
        }
        // A value that no command would write is no override that shows.
        let patch = |value: Option<read::Number>| {
            value
                .map(read::Number::get)
                .filter(|value| opacity_milli(Some(*value)).is_ok())
                .and_then(|value| FiniteReal::new(value).ok())
                .map_or(Patch::Keep, Patch::Set)
        };
        let (light, dark) = (
            patch(space.appearance.opacity_light),
            patch(space.appearance.opacity_dark),
        );
        if light != Patch::Keep || dark != Patch::Keep {
            self.command(Command::EditSpaceOpacity(EditSpaceOpacity {
                id: id.clone(),
                light,
                dark,
            }))?;
        }
        space_presentation::copy(
            self.guest.db(),
            space.id.as_str(),
            &self.store.db,
            id.as_str(),
            false,
        )?;
        Ok(id)
    }

    /// The row of the account that takes the children of a folder.
    fn adopt(&mut self, from: &LocalTabId, to: LocalTabId, owner: Owner) {
        self.out.mappings.push(Mapping::Bookmark {
            from: from.clone(),
            to: to.clone(),
        });
        // Every row of the guest that names the folder, moved or not.
        let children = self.children.get(from).copied().unwrap_or_default();
        self.parents
            .insert(from.clone(), Parent::new(to, owner, children));
    }

    /// Whole trees in their order. The guest's rows are a tree read parents
    /// first, so a parent is always placed before its children.
    fn bookmarks(&mut self, folder_title: &str) -> Result<(), Error> {
        let guest = self.guest;
        self.count(Kind::Folder, Fate::NotShown, guest.hidden_rows.0);
        self.count(Kind::Bookmark, Fate::NotShown, guest.hidden_rows.1);
        let mut rows = Vec::new();
        for row in &guest.bookmarks {
            let kind = if row.folder {
                Kind::Folder
            } else {
                Kind::Bookmark
            };
            let id = space_id(&row.owner.space);
            // The root of the default Space exists for each Profile; only the
            // one of the Profile that owns the Space is shown.
            let fate = match (self.homes.get(id), guest.spaces.get(id)) {
                (Some(Home::In(..)), Some(space))
                    if space.profile == row.owner.profile.as_str() =>
                {
                    None
                }
                (Some(Home::Out(fate)), _) => Some(*fate),
                _ => Some(Fate::NotShown),
            };
            match fate {
                None if row.parent.is_some() => rows.push(row),
                None => {}
                Some(_) if row.parent.is_none() => {}
                Some(fate) => self.count(kind, fate, 1),
            }
        }
        // Only the bookmarks that meet the account's own go into a folder.
        let into_default = |row: &&read::Bookmark| row.owner.space == SpaceRef::Default;
        if let Some(owner) = self.default_owner.clone()
            && let Some(first) = rows.iter().find(|row| into_default(row))
        {
            // The first row of a tree is a child of its root.
            let root = first.parent.clone().ok_or(Error::InvalidData)?;
            let owner = Owner {
                profile: owner,
                space: SpaceRef::Default,
            };
            let phi_core::commands::Outcome::Created { ids, .. } =
                self.command(Command::CreateFolder(CreateFolder {
                    title: folder_title.to_owned(),
                    destination: Destination {
                        owner: owner.clone(),
                        parent: At::UseRoot,
                    },
                    index: None,
                }))?
            else {
                return Err(Error::InvalidData);
            };
            let folder = ids.into_iter().next().ok_or(Error::InvalidData)?;
            self.adopt(&root, folder, owner);
        }
        if rows.is_empty() {
            return Ok(());
        }
        let floor = movement::snapshot(&self.store.db)?.max_stamp;
        for batch in rows.chunks(BATCH) {
            self.bookmark_batch(batch, floor)?;
        }
        Ok(())
    }

    fn bookmark_batch(&mut self, rows: &[&read::Bookmark], floor: i64) -> Result<(), Error> {
        let operation = self.operation()?;
        let mut steps = Vec::with_capacity(rows.len());
        let mut locals = Vec::with_capacity(rows.len());
        for (ordinal, row) in rows.iter().enumerate() {
            let id = phi_core::ids::generate_local_tab_id(
                self.store.token.store,
                operation,
                ordinal as u64,
            );
            if self.store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [id.as_str()],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Error::OperationIdConflict);
            }
            let parent = row
                .parent
                .as_ref()
                .and_then(|parent| self.parents.get_mut(parent))
                .ok_or(Error::InvalidData)?;
            let owner = parent.owner().clone();
            let node = parent
                .append(id.clone(), row.title.clone())
                .map_err(Error::GuestTransferRejected)?;
            let device = self.guest.device(&row.id)?;
            steps.push(if row.folder {
                CloneStep::Folder(node)
            } else {
                CloneStep::Bookmark(BookmarkPlan {
                    node,
                    url: row.url.clone(),
                    secondary_url: row.secondary_url.clone(),
                    secondary_title: row.secondary_title.clone(),
                    layout: row.layout.clone(),
                    extra_panes: row.extra_panes.clone(),
                    assets: self.guest.images(&row.id)?,
                })
            });
            locals.push(bookmark_cloning::Local {
                id: id.clone(),
                override_title: device.override_title.clone(),
                source: device.source,
                icon: device.icon.clone(),
                last_seen: device.last_seen,
            });
            if row.folder {
                self.adopt(&row.id, id, owner);
                self.count(Kind::Folder, Fate::Moved, 1);
            } else {
                self.out.mappings.push(Mapping::Bookmark {
                    from: row.id.clone(),
                    to: id,
                });
                self.count(Kind::Bookmark, Fate::Moved, 1);
            }
        }
        self.prepared(
            operation,
            Mutation::Clone(Box::new(bookmark_cloning::Plan { steps, locals })),
            floor,
        )
    }

    /// The owners that the account can give a Pin now.
    fn inventory(&self) -> Result<Inventory, Error> {
        let mut inventory = Inventory::default();
        for (id, (available, device_only)) in &self.profiles {
            let profile = LocalProfileId::new(id.clone()).map_err(|_| Error::InvalidData)?;
            if *available {
                inventory.profiles.push(profile.clone());
            }
            if *device_only || self.device_only(id) {
                inventory.device_only.insert(profile);
            }
        }
        for space in read::strip(&self.store.db)? {
            let reference = space_ref(space.id.as_str())?;
            // No copy goes into a Space that is to go.
            if space.profile_available
                && writable_owner(&self.store.db, &space.profile, &reference)?
                && !space_deletion::doomed(&self.store.db, space.id.as_str())?
            {
                inventory.spaces.push((reference, space.profile));
            }
        }
        Ok(inventory)
    }

    /// Where a Pin of the guest belongs before the account's `scope` is asked:
    /// its owner in the account, or why it stays behind.
    ///
    /// The store admits a Pin of the default Space for another Profile than
    /// the Space's. Such a Pin keeps its Profile, and both have to be able to
    /// move. It cannot be in a Space that is not the default one.
    fn pin_source(&self, unit: &pins::guest::Unit, scope: Scope) -> Result<PinOwner, Fate> {
        if !unit.dormant && unit.owner.scope() != self.guest.scope {
            return Err(Fate::NotShown);
        }
        match &unit.owner {
            PinOwner::App => Ok(PinOwner::App),
            PinOwner::Profile(profile) => {
                self.admits(profile.as_str())?;
                Ok(unit.owner.clone())
            }
            PinOwner::Space {
                profile: own,
                space,
            } => {
                let from = space_id(space);
                let (id, profile) = match self.homes.get(from) {
                    Some(Home::In(id, profile)) => (id, profile),
                    Some(Home::Out(fate)) => return Err(*fate),
                    None => return Err(Fate::SpaceMissing),
                };
                let to = space_ref(id.as_str()).map_err(|_| Fate::SpaceMissing)?;
                let with_its_space = self
                    .guest
                    .spaces
                    .get(from)
                    .is_some_and(|space| space.profile == own.as_str());
                if with_its_space {
                    return Ok(PinOwner::Space {
                        profile: profile.clone(),
                        space: to,
                    });
                }
                self.admits(own.as_str())?;
                if scope == Scope::Space && own != profile {
                    if self.device_only(own.as_str()) {
                        // A Pin of the default Space is sent with the Space.
                        return Err(Fate::DeviceOnly);
                    }
                    if to != SpaceRef::Default {
                        return Err(Fate::NotShown);
                    }
                }
                Ok(PinOwner::Space {
                    profile: own.clone(),
                    space: to,
                })
            }
        }
    }

    fn pins(&mut self, scope: Scope) -> Result<(), Error> {
        let guest = self.guest;
        if guest.pins.is_empty() {
            return Ok(());
        }
        // The grids meet in the order of the strip that the guest showed.
        let place = |unit: &pins::guest::Unit| {
            let at = guest.strip.iter().position(|space| match &unit.owner {
                PinOwner::App => true,
                PinOwner::Profile(profile) => space.profile == *profile,
                PinOwner::Space { space: of, .. } => space.id.as_str() == space_id(of),
            });
            (
                unit.dormant,
                at.unwrap_or(usize::MAX),
                unit.owner.clone(),
                unit.index,
                unit.members[0].id.clone(),
            )
        };
        let mut units: Vec<_> = guest.pins.iter().collect();
        units.sort_by_cached_key(|unit| place(unit));
        let (lineages, rows) = (self.operation()?, self.operation()?);
        let mut planner = pins::guest::Planner::new(
            &self.store.db,
            self.store.token.store,
            self.inventory()?,
            lineages,
            rows,
        )?;
        for unit in units {
            let members = unit.members.len() as u64;
            let source = match self.pin_source(unit, scope) {
                Ok(source) => source,
                Err(fate) => {
                    self.count(Kind::Pin, fate, members);
                    continue;
                }
            };
            let targets = if unit.dormant {
                // The guest kept it out of sight for its Profile. Only the
                // Space scope has such Pins.
                if scope != Scope::Space {
                    self.count(Kind::Pin, Fate::NotShown, members);
                    continue;
                }
                vec![(source, true)]
            } else {
                match owners(&source, scope, &planner.inventory) {
                    Ok(targets) => targets.into_iter().map(|t| (t, false)).collect(),
                    // A Profile without a Space keeps its Pins dormant, as
                    // the change of the scope to Spaces keeps them.
                    Err(NoOwner::Absent)
                        if scope == Scope::Space && matches!(source, PinOwner::Profile(_)) =>
                    {
                        vec![(source, true)]
                    }
                    Err(NoOwner::Absent) => {
                        self.count(Kind::Pin, Fate::ProfileUnavailable, members);
                        continue;
                    }
                    Err(NoOwner::DeviceOnly) => {
                        self.count(Kind::Pin, Fate::DeviceOnly, members);
                        continue;
                    }
                }
            };
            let before = planner.placed.len();
            for (owner, dormant) in targets {
                planner.place(unit, owner, dormant);
            }
            let created = planner.placed[before..].iter().any(|placed| !placed.merged);
            self.count(
                Kind::Pin,
                if created { Fate::Moved } else { Fate::Merged },
                members,
            );
        }
        let placed = std::mem::take(&mut planner.placed);
        self.out
            .mappings
            .extend(placed.into_iter().map(|placed| Mapping::Pin {
                from: placed.from,
                to: placed.to,
                owner: placed.owner,
                merged: placed.merged,
                dormant: placed.dormant,
                panes: placed.panes,
            }));
        while let Some(batch) = planner.next(&self.store.db, BATCH)? {
            let operation = self.operation()?;
            self.prepared(
                operation,
                Mutation::CreatePins(Box::new(batch.plan)),
                batch.floor,
            )?;
            let mut locals = Vec::with_capacity(batch.rows.len());
            for (to, from) in batch.rows {
                let device = guest.device(&from)?;
                for (pane, image) in guest.images(&from)?.iter().enumerate() {
                    if image.is_some() {
                        creation::replace_asset(&self.store.db, to.as_str(), pane, image.as_ref())?;
                    }
                }
                if batch.dormant {
                    self.store.db.execute(
                        "UPDATE tab_rows SET pin_dormant=1 WHERE local_id=?",
                        [to.as_str()],
                    )?;
                }
                locals.push(bookmark_cloning::Local {
                    id: to,
                    override_title: device.override_title.clone(),
                    source: device.source,
                    icon: device.icon.clone(),
                    last_seen: device.last_seen,
                });
            }
            bookmark_cloning::apply_locals(&self.store.db, &locals)?;
        }
        Ok(())
    }

    /// Live rules only; the rule that the account had wins for its target,
    /// host and path. The rules of the guest are not compared with each
    /// other.
    fn rules(&mut self) -> Result<(), Error> {
        let guest = self.guest;
        // The target is compared beside the signature, which wants an owner.
        // An imported store can hold a rule in another spelling than the one
        // that a creation stores.
        let nobody = SpaceUuid::from_uuid_bytes([0; 16]);
        let signature = |host: &str, path: &Option<String>| {
            Signature::new(
                &rules::Content {
                    host: host.to_owned(),
                    path: path.clone(),
                    ask: false,
                }
                .normalized(),
                &nobody,
            )
            .ok()
        };
        let mut live: BTreeMap<Target, i64> = BTreeMap::new();
        let mut held = BTreeSet::new();
        for rule in read::rules(&self.store.db)? {
            *live.entry(rule.target.clone()).or_default() += 1;
            if let Some(signature) = signature(&rule.host, &rule.path_prefix) {
                held.insert((rule.target, signature));
            }
        }
        let mut creates = Vec::new();
        let kept_back = self.default_kept_back();
        for rule in &guest.rules {
            let target = match &rule.target {
                // A rule of the default Space stays with a Space that is kept
                // on the device.
                Target::Default if let Some(fate) = kept_back => {
                    self.count(Kind::Rule, fate, 1);
                    continue;
                }
                Target::Default if self.default_owner.is_some() => Target::Default,
                Target::Kiosk | Target::Incognito => rule.target.clone(),
                // Without a default Space in the account its rules go where the
                // guest's went: a creation for a Space that is not there is
                // refused.
                Target::Default | Target::Space(_) => {
                    let id = match &rule.target {
                        Target::Space(space) => space.as_str(),
                        _ => InitializeAccount::SPACE_ID,
                    };
                    match self.homes.get(id) {
                        Some(Home::In(id, _)) => match space_ref(id.as_str())? {
                            SpaceRef::Default => Target::Default,
                            SpaceRef::Space(id) => Target::Space(id),
                        },
                        Some(Home::Out(fate)) => {
                            let fate = *fate;
                            self.count(Kind::Rule, fate, 1);
                            continue;
                        }
                        None => {
                            self.count(Kind::Rule, Fate::SpaceMissing, 1);
                            continue;
                        }
                    }
                }
            };
            if let Some(signature) = signature(&rule.host, &rule.path_prefix)
                && held.contains(&(target.clone(), signature))
            {
                self.count(Kind::Rule, Fate::Merged, 1);
                continue;
            }
            // The place is named, because creations without one are ordered
            // by their new IDs.
            let index = live.entry(target.clone()).or_default();
            creates.push(rules::Create {
                content: rules::Content {
                    host: rule.host.clone(),
                    path: rule.path_prefix.clone(),
                    ask: rule.ask,
                },
                target,
                index: Some(*index),
            });
            *index += 1;
            self.count(Kind::Rule, Fate::Moved, 1);
        }
        while !creates.is_empty() {
            let rest = creates.split_off(creates.len().min(BATCH));
            self.command(Command::EditRules(rules::Request {
                creates: std::mem::replace(&mut creates, rest),
                ..rules::Request::default()
            }))?;
        }
        Ok(())
    }
}
