//! Presentation reads. A snapshot is one family at one view revision, read in
//! one transaction. A host keeps the latest snapshot of each family as its
//! cache and never reads the database. Design: docs/architecture.md, "Read
//! models".
use super::*;
use phi_core::{
    bookmarks::{creation::StoredPane, movement::Owner as TreeOwner},
    commands::PaletteHarmony,
    ids::{Generation, LocalRuleId, LocalTabId},
    metadata_intent::Field,
    pins::{Owner as PinOwner, Scope},
    row_icons::{self, RowIcons},
    rules::Target as RuleTarget,
};
use std::collections::BTreeMap;

/// A stored number of a preference as its exact binary64 value. It can be a
/// value that no command would write: the host decides what it shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Number(u64);

impl Number {
    pub fn new(value: f64) -> Self {
        Self(value.to_bits())
    }
    pub fn get(self) -> f64 {
        f64::from_bits(self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Palette {
    pub hue: Number,
    pub saturation: Number,
    pub brightness: Number,
    pub harmony: PaletteHarmony,
}

/// The stored appearance overrides of a Space. `None` is no override.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Appearance {
    pub theme: Option<String>,
    pub opacity_light: Option<Number>,
    pub opacity_dark: Option<Number>,
    pub pure_theme_slider: Option<Number>,
    pub overlay_light_saturation: Option<Number>,
    pub overlay_dark_saturation: Option<Number>,
    pub window_background_dark_saturation: Option<Number>,
    pub palette: Option<Palette>,
    pub mac_palette_json: Option<String>,
}

/// A part of the presentation state that changes and is read as a whole.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Family {
    Profiles,
    Spaces,
    Pins,
    Bookmarks,
    Rules,
    Settings,
}

impl Family {
    pub const ALL: [Self; 6] = [
        Self::Profiles,
        Self::Spaces,
        Self::Pins,
        Self::Bookmarks,
        Self::Rules,
        Self::Settings,
    ];

    fn bit(self) -> u8 {
        match self {
            Self::Profiles => 1,
            Self::Spaces => 2,
            Self::Pins => 4,
            Self::Bookmarks => 8,
            Self::Rules => 16,
            Self::Settings => 32,
        }
    }
}

/// A set of families: what a step of a round changed. A writer that cannot
/// say which families it changed names all of them; a set may name more
/// than changed, never fewer (docs/architecture.md, "Read models").
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Families(u8);

impl Families {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(63);

    pub const fn of(families: &[Family]) -> Self {
        let mut bits = 0;
        let mut at = 0;
        while at < families.len() {
            bits |= match families[at] {
                Family::Profiles => 1,
                Family::Spaces => 2,
                Family::Pins => 4,
                Family::Bookmarks => 8,
                Family::Rules => 16,
                Family::Settings => 32,
            };
            at += 1;
        }
        Self(bits)
    }
    pub fn insert(&mut self, families: Self) {
        self.0 |= families.0;
    }
    /// The families of `self` that `other` does not name.
    pub fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
    pub fn contains(self, family: Family) -> bool {
        self.0 & family.bit() != 0
    }
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// The families of the set in the order of [`Family::ALL`].
    pub fn to_vec(self) -> Vec<Family> {
        Family::ALL
            .into_iter()
            .filter(|family| self.contains(*family))
            .collect()
    }
}

/// One ordinary preference of the account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Setting {
    pub key: phi_core::settings::Key,
    /// The account value. `None` when the register holds a value that this
    /// version does not accept for the key; the host then keeps what it shows.
    pub value: Option<phi_core::wire::Scalar>,
}

/// A bookmark or a folder. The root of an owner has no parent and is the
/// folder that commands address with `UseRoot`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bookmark {
    pub id: LocalTabId,
    pub parent: Option<LocalTabId>,
    pub owner: TreeOwner,
    pub folder: bool,
    pub title: String,
    pub url: String,
    pub override_title: Option<String>,
    /// The custom icon of the folder or of the bookmark's first page, or
    /// `"default"`. Device-local, as the next three.
    pub icon: String,
    /// The color of a folder (ABI 1.74).
    pub folder_color: Option<String>,
    /// The custom icons of the pages after the first, in pane order and
    /// without the empty end (ABI 1.74).
    pub pane_icons: Vec<Option<String>>,
    /// The icon of the whole split (ABI 1.74).
    pub split_icon: Option<String>,
    pub secondary_url: Option<String>,
    pub secondary_title: Option<String>,
    pub layout: Option<String>,
    /// Panes 3 and 4 of a split bookmark, in order; empty otherwise (wider
    /// splits, changed after M4 by the owner's decision of 2026-11-18). The
    /// host member is `BookmarkRow.extra_panes` (ABI 1.35).
    pub extra_panes: Vec<StoredPane>,
    pub needs_metadata: bool,
    /// When the user last opened the bookmark on this device, in
    /// milliseconds since 1970; absent when never. Device-local.
    pub last_seen_ms: Option<i64>,
    /// Whether the row's primary and second panes hold an image. The bytes
    /// are read with `read_row_images`. Device-local.
    pub images: [bool; 2],
    /// The row's revision: the tag of its images. An image write moves it,
    /// and so does any other edit of the row.
    pub revision: i64,
    /// `tab_rows.source`: the browser the row was imported from (0 none, 1
    /// Chromium, 2 Safari, 3 Arc); it syncs with the row.
    pub source: i64,
    /// `tab_rows.created_at` in milliseconds since 1970: the creating
    /// command's date, or the synced creation time a landed row arrived with
    /// (0 when it arrived with none).
    pub created_ms: i64,
    /// `tab_rows.updated_at` in milliseconds since 1970: the raw date of the
    /// row's last local write, device-local writes included. Never synced.
    pub updated_ms: i64,
}

/// A live URL rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    pub id: LocalRuleId,
    pub host: String,
    pub path_prefix: Option<String>,
    pub target: RuleTarget,
    pub ask: bool,
}

/// A materialized Pin of the actual scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pin {
    pub id: LocalTabId,
    pub owner: PinOwner,
    pub title: String,
    pub url: String,
    pub needs_metadata: bool,
    pub partner: Option<LocalTabId>,
    pub layout: Option<String>,
    /// The members of the Pin's split of three or four panes in pane order,
    /// the Pin included; empty for a solo and a pair (a pair is `partner`).
    /// Local: the members publish as solos.
    pub panes: Vec<LocalTabId>,
    /// When the user last opened the Pin on this device, in milliseconds
    /// since 1970; absent when never. Device-local.
    pub last_seen_ms: Option<i64>,
    /// Whether the row's primary and second panes hold an image. The bytes
    /// are read with `read_row_images`. Device-local.
    pub images: [bool; 2],
    /// The row's revision: the tag of its images. An image write moves it,
    /// and so does any other edit of the row.
    pub revision: i64,
    /// `tab_rows.created_at` in milliseconds since 1970, as for a bookmark.
    pub created_ms: i64,
    /// `tab_rows.updated_at` in milliseconds since 1970, as for a bookmark.
    pub updated_ms: i64,
    /// The Pin's custom icon, the host's storage value (ABI 1.37); `None`
    /// when it has none (`"default"` in the column). Device-local.
    pub icon: Option<String>,
    /// The icon of the Pin's whole split (ABI 1.74); `None` for a Pin in no
    /// split. A member that joined after it was set has none. Device-local.
    pub split_icon: Option<String>,
    /// The title that the row holds in place of `title` for the host's search
    /// (ABI 1.70), as a bookmark's; a Pin has one only from the import of a
    /// legacy store. Device-local.
    pub override_title: Option<String>,
}

/// A requested scope that is neither applied nor cancelled. `transition` and
/// `desired_revision` are what `ApplyPinScope` and `CancelPinScope` name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingScope {
    pub transition: OperationId,
    pub target: Scope,
    pub desired_revision: StoreRevision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Profile {
    pub id: LocalProfileId,
    pub display_name: Option<String>,
    /// False while the Profile is being deleted or is absent natively. Its
    /// rows accept no command.
    pub available: bool,
    /// The host keeps this Profile on this device only: neither it nor
    /// anything it owns is in the account (`docs/sync-design.md`,
    /// "Device-only Profiles").
    pub device_only: bool,
    /// The Profile is mapped to a Profile of the account (ABI 1.71).
    pub in_account: bool,
    /// The Profile was taken out of the account and the tombstone of its
    /// account Profile is not settled yet (ABI 1.71;
    /// `profile_deletion::removal`). Such a Profile is device-only, and a
    /// native list that no longer marks it does not make it ordinary yet.
    pub leaving_account: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Space {
    pub id: LocalSpaceId,
    pub profile: LocalProfileId,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
    /// False when the owning Profile is not available. The Space is still a
    /// member of the strip that `ReorderSpaces` must name completely.
    pub profile_available: bool,
    pub appearance: Appearance,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Content {
    /// Every Profile row in local ID order.
    Profiles(Vec<Profile>),
    /// The visible persistent strip in its order, and the Space that holds
    /// the default role. Incognito and hidden Spaces are not part of it.
    Spaces {
        strip: Vec<Space>,
        default_space: LocalSpaceId,
    },
    /// The Pin scope with the generation that every Pin command names, a
    /// pending scope request, and the Pins of that scope in owner and index
    /// order. A dormant row, a backup row of another scope and held sync
    /// input are never part of it.
    Pins {
        scope: Scope,
        generation: Generation,
        pending: Option<PendingScope>,
        pins: Vec<Pin>,
    },
    /// Every bookmark tree that has a root: the roots in owner order, each
    /// followed by its subtree, parents before children and siblings in index
    /// order. The tree of a hidden Space is not part of it.
    Bookmarks(Vec<Bookmark>),
    /// The live URL rules grouped by target (default Space, each Space, Kiosk,
    /// Incognito), each group in its order: a rule's order counts inside its
    /// target. A deleted rule is never shown.
    Rules(Vec<Rule>),
    /// The ordinary preferences that have a register, in key order. The Pin
    /// scope and the default Space role are parts of the Pins and Spaces
    /// families. Whether an edit waits for publication is not shown.
    Settings(Vec<Setting>),
}

impl Content {
    pub fn family(&self) -> Family {
        match self {
            Self::Profiles(_) => Family::Profiles,
            Self::Spaces { .. } => Family::Spaces,
            Self::Pins { .. } => Family::Pins,
            Self::Bookmarks(_) => Family::Bookmarks,
            Self::Rules(_) => Family::Rules,
            Self::Settings(_) => Family::Settings,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub store: StoreId,
    pub revision: StoreRevision,
    pub content: Content,
}

/// The families that the local deletion of a Space can change: the strip with
/// the default role, and the Pins, the bookmark tree and the rules of the
/// Space. It is a superset, as `families` is.
pub const SPACE_DELETION_FAMILIES: [Family; 4] = [
    Family::Spaces,
    Family::Pins,
    Family::Bookmarks,
    Family::Rules,
];

/// The families that a command can change. The list is a superset: a command
/// that changes nothing in a named family is allowed, a command that changes a
/// family it does not name is a defect. Every command is listed, so a new
/// command needs a decision here.
pub fn families(command: &Command) -> &'static [Family] {
    match command {
        // The first rows include the owner's bookmark root and the setting seeds.
        Command::InitializeAccount(_) => &[
            Family::Profiles,
            Family::Spaces,
            Family::Bookmarks,
            Family::Settings,
        ],
        // Bookmarks and the Pins of an active Space scope follow their Space
        // to its new Profile.
        Command::RebindSpace(_) => &[Family::Spaces, Family::Pins, Family::Bookmarks],
        // A new Space has a bookmark root.
        Command::CreateSpace(_) => &[Family::Spaces, Family::Bookmarks],
        Command::SetDefaultSpace(_)
        | Command::EditSpace(_)
        | Command::ReorderSpaces(_)
        // A pinned theme also writes the Space's colour.
        | Command::SetSpaceTheme(_)
        | Command::EditSpaceOpacity(_)
        | Command::SetSpacePresentation(_) => &[Family::Spaces],
        Command::RenameBookmark(_)
        | Command::MoveBookmarks(_)
        | Command::MoveBookmarkSelection(_)
        | Command::DeleteBookmarks(_)
        | Command::CreateFolder(_)
        | Command::CreateBookmark(_)
        | Command::CreateFolderWithBookmarks(_)
        | Command::CloneBookmarks(_)
        | Command::ImportBookmarks(_)
        | Command::EditBookmark(_) => &[Family::Bookmarks],
        Command::EditRules(_) => &[Family::Rules],
        Command::EditSetting { .. } => &[Family::Settings],
        Command::EditPin(_)
        | Command::CreatePins(_)
        | Command::DeletePin(_)
        | Command::TransferPin(_)
        | Command::SetPinSplit(_)
        | Command::ChangePinScope(_)
        | Command::CancelPinScope(_)
        | Command::ApplyPinScope(_)
        | Command::RecordPinRepairDecision(_)
        | Command::ApplyPinRepair(_)
        | Command::ImportPins(_) => &[Family::Pins],
        Command::ConvertBookmarksToPins(_) | Command::ConvertPinToBookmark(_) => {
            &[Family::Pins, Family::Bookmarks]
        }
    }
}

fn profiles(db: &Connection) -> Result<Vec<Profile>, Error> {
    let leaving = profile_deletion::removal::leaving(db)?;
    let mut query = db.prepare(
        "SELECT local_id,display_name,availability=0,scope=1,EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=profiles.local_id) FROM profiles ORDER BY local_id",
    )?;
    let rows = query.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, bool>(2)?,
            r.get::<_, bool>(3)?,
            r.get::<_, bool>(4)?,
        ))
    })?;
    rows.map(|row| {
        let (id, display_name, available, device_only, in_account) = row?;
        Ok(Profile {
            leaving_account: leaving.contains(&id),
            id: LocalProfileId::new(id).map_err(|_| Error::InvalidData)?,
            display_name,
            available,
            device_only,
            in_account,
        })
    })
    .collect()
}

/// The stored overrides, read with the readers of the commands that write
/// them. Unknown preference keys are not shown.
fn appearance(db: &Connection, local: &str) -> Result<Appearance, Error> {
    let number = |value: Option<f64>| value.map(Number::new);
    let opacity = |field| {
        Ok::<_, Error>(
            space_opacity::read(db, local, field)?
                .map(space_presentation::number)
                .map(Number::new),
        )
    };
    let stored = space_presentation::stored(db, local)?;
    Ok(Appearance {
        theme: space_theme::read(db, local)?,
        opacity_light: opacity(Field::OpacityLight)?,
        opacity_dark: opacity(Field::OpacityDark)?,
        pure_theme_slider: number(stored.slider),
        overlay_light_saturation: number(stored.light),
        overlay_dark_saturation: number(stored.dark),
        window_background_dark_saturation: number(stored.window_dark),
        mac_palette_json: if stored.palette.is_some() {
            space_presentation::mac_json(db, local)?
        } else {
            None
        },
        palette: stored
            .palette
            .map(|(hue, saturation, brightness, harmony)| Palette {
                hue: Number::new(hue),
                saturation: Number::new(saturation),
                brightness: Number::new(brightness),
                harmony,
            }),
    })
}

/// The strip of `ReorderSpaces` and of the insert-after placement: visible
/// rows in `display_order, local_id` order, without runtime Incognito rows.
pub(in crate::data) fn strip(db: &Connection) -> Result<Vec<Space>, Error> {
    let mut query = db.prepare(
        "SELECT s.local_id,s.profile_id,s.name,s.color_hex,s.icon_name,p.availability=0 \
         FROM spaces s JOIN profiles p ON p.local_id=s.profile_id \
         WHERE s.visibility=0 ORDER BY s.display_order,s.local_id",
    )?;
    let rows = query.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, bool>(5)?,
        ))
    })?;
    let mut strip = Vec::new();
    for row in rows {
        let (id, profile, name, color_hex, icon_name, profile_available) = row?;
        if id == "incognito-space" || id.starts_with("space.incognito") {
            continue;
        }
        let appearance = appearance(db, &id)?;
        strip.push(Space {
            id: LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?,
            profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
            name,
            color_hex,
            icon_name,
            profile_available,
            appearance,
        });
    }
    Ok(strip)
}

/// Rows only: Pins never materialize from held sync input, so a copy parked
/// for another scope cannot appear. Among the rows, a dormant row and a backup
/// row whose owner kind is not the actual scope are left out.
/// The panes that hold an image, read in one pass over the keys of the
/// asset table. The snapshots asked each row with `EXISTS(... WHERE tab_id=?
/// AND pane=?)` before; that seeks in a `WITHOUT ROWID` table, where SQLite
/// reads a whole overflowing row to compare its key, so a read of a family
/// cost in proportion to the bytes of its images (measured 2026-11-23:
/// docs/testing.md, the measured limits). The pass reads the two key columns
/// only. The columns of the image presence stay in the queries as constants,
/// so the other column positions are unchanged.
fn image_panes(db: &Connection) -> Result<std::collections::BTreeSet<(String, i64)>, Error> {
    let mut query = db.prepare("SELECT tab_id,pane FROM tab_assets")?;
    let rows = query.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}
fn held(assets: &std::collections::BTreeSet<(String, i64)>, id: &str) -> [bool; 2] {
    [0, 1].map(|pane| assets.contains(&(id.to_owned(), pane)))
}

/// The rows of the Pins that the host's read of the Pins family shows
/// (finding V10): the rows of [`pins`] for the actual scope, the same
/// predicate, so a backup of another scope and a dormant copy are not counted.
pub(super) fn visible_pin_ids(db: &Connection) -> Result<Vec<LocalTabId>, Error> {
    Ok(pins(db, pin_scope::current(db)?.actual)?
        .into_iter()
        .map(|pin| pin.id)
        .collect())
}

fn pins(db: &Connection, scope: Scope) -> Result<Vec<Pin>, Error> {
    let assets = image_panes(db)?;
    let kind = match scope {
        Scope::App => 0,
        Scope::Profile => 1,
        Scope::Space => 2,
    };
    let mut query = db.prepare(
        "SELECT local_id,profile_id,space_ref_kind,space_id,pin_owner_id,title,url,needs_metadata,split_partner,layout,local_index,last_seen,\
         0,0,revision,split_anchor,split_slot,\
         created_at,updated_at,icon,override_title \
         FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=?",
    )?;
    let mut rows = query.query([kind])?;
    let mut pins = Vec::new();
    let mut units: std::collections::BTreeMap<String, Vec<(i64, LocalTabId)>> =
        std::collections::BTreeMap::new();
    while let Some(row) = rows.next()? {
        let profile = row
            .get::<_, Option<String>>(1)?
            .map(LocalProfileId::new)
            .transpose()
            .map_err(|_| Error::InvalidData)?;
        let owner_id: String = row.get(4)?;
        let owner = match (
            scope,
            profile,
            row.get::<_, Option<i64>>(2)?,
            row.get::<_, Option<String>>(3)?,
        ) {
            (Scope::App, None, None, None) if owner_id.is_empty() => PinOwner::App,
            (Scope::Profile, Some(profile), None, None) if owner_id == profile.as_str() => {
                PinOwner::Profile(profile)
            }
            (Scope::Space, Some(profile), Some(0), None) if owner_id == "default-space" => {
                PinOwner::Space {
                    profile,
                    space: SpaceRef::Default,
                }
            }
            (Scope::Space, Some(profile), Some(1), Some(space)) if owner_id == space => {
                PinOwner::Space {
                    profile,
                    space: SpaceRef::Space(
                        LocalSpaceId::new(space).map_err(|_| Error::InvalidData)?,
                    ),
                }
            }
            _ => return Err(Error::InvalidData),
        };
        let index: i64 = row.get(10)?;
        let RowIcons {
            panes: [icon, ..],
            split: split_icon,
            ..
        } = RowIcons::from_column(&row.get::<_, String>(19)?);
        pins.push((
            index,
            Pin {
                id: LocalTabId::new(row.get(0)?).map_err(|_| Error::InvalidData)?,
                owner,
                title: row.get(5)?,
                url: row.get(6)?,
                needs_metadata: row.get(7)?,
                partner: row
                    .get::<_, Option<String>>(8)?
                    .map(LocalTabId::new)
                    .transpose()
                    .map_err(|_| Error::InvalidData)?,
                layout: row.get(9)?,
                last_seen_ms: seen_ms(row.get(11)?)?,
                images: held(&assets, &row.get::<_, String>(0)?),
                revision: row.get(14)?,
                panes: Vec::new(),
                created_ms: date_ms(row.get(17)?)?,
                updated_ms: date_ms(row.get(18)?)?,
                icon,
                split_icon,
                override_title: row.get(20)?,
            },
        ));
        if let (Some(anchor), Some(slot)) = (
            row.get::<_, Option<String>>(15)?,
            row.get::<_, Option<i64>>(16)?,
        ) {
            let id = LocalTabId::new(row.get(0)?).map_err(|_| Error::InvalidData)?;
            units.entry(anchor).or_default().push((slot, id));
        }
    }
    // A unit has one owner and one dormancy (admission), so every member of
    // a listed member is listed too.
    for (_, pin) in &mut pins {
        if let Some(members) = units
            .values()
            .find(|members| members.iter().any(|(_, id)| id == &pin.id))
        {
            let mut members = members.clone();
            members.sort();
            pin.panes = members.into_iter().map(|(_, id)| id).collect();
        }
        if pin.partner.is_none() && pin.panes.is_empty() {
            pin.split_icon = None;
        }
    }
    pins.sort_by(|(a_index, a), (b_index, b)| {
        (&a.owner, a_index, &a.id).cmp(&(&b.owner, b_index, &b.id))
    });
    Ok(pins.into_iter().map(|(_, pin)| pin).collect())
}

/// A stored last-seen date in wire milliseconds.
fn seen_ms(stored: Option<TimestampValue>) -> Result<Option<i64>, Error> {
    stored.map(date_ms).transpose()
}

/// A stored row date (`created_at`, `updated_at`) in wire milliseconds, as
/// the projection rounds `created_at` for the wire.
fn date_ms(TimestampValue(date): TimestampValue) -> Result<i64, Error> {
    date.to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::InvalidData)
}

fn tree_owner(profile: String, kind: i64, space: Option<String>) -> Result<TreeOwner, Error> {
    Ok(TreeOwner {
        profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
        space: match (kind, space) {
            (0, None) => SpaceRef::Default,
            (1, Some(id)) => {
                SpaceRef::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?)
            }
            _ => return Err(Error::InvalidData),
        },
    })
}

/// The trees under the root aliases of visible owners. A row that no such root
/// reaches is not shown.
fn bookmarks(db: &Connection) -> Result<Vec<Bookmark>, Error> {
    let assets = image_panes(db)?;
    let mut query = db.prepare(
        "SELECT local_id,parent_id,row_kind,profile_id,space_ref_kind,space_id,local_index,title,url,override_title,icon,secondary_url,secondary_title,layout,needs_metadata,last_seen,\
         0,0,revision,\
         pane3_url,pane3_title,pane4_url,pane4_title,source,created_at,updated_at \
         FROM tab_rows WHERE row_kind IN (1,2)",
    )?;
    let mut rows = query.query([])?;
    let mut nodes = BTreeMap::new();
    let mut children: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let parent: Option<String> = row.get(1)?;
        if let Some(parent) = &parent {
            children
                .entry(parent.clone())
                .or_default()
                .push((row.get(6)?, id.clone()));
        }
        let Some(profile) = row.get::<_, Option<String>>(3)? else {
            return Err(Error::InvalidData);
        };
        let Some(kind) = row.get::<_, Option<i64>>(4)? else {
            return Err(Error::InvalidData);
        };
        let mut extra_panes = Vec::new();
        for (url, title) in [(19, 20), (21, 22)] {
            if let Some(url) = row.get::<_, Option<String>>(url)? {
                extra_panes.push(StoredPane {
                    url,
                    title: row.get(title)?,
                });
            }
        }
        let column: String = row.get(10)?;
        let RowIcons {
            panes: [_, pane_icons @ ..],
            folder_color,
            split: split_icon,
        } = RowIcons::from_column(&column);
        let mut pane_icons = pane_icons.to_vec();
        while pane_icons.last().is_some_and(Option::is_none) {
            pane_icons.pop();
        }
        nodes.insert(
            id.clone(),
            Bookmark {
                id: LocalTabId::new(id).map_err(|_| Error::InvalidData)?,
                parent: parent
                    .map(LocalTabId::new)
                    .transpose()
                    .map_err(|_| Error::InvalidData)?,
                owner: tree_owner(profile, kind, row.get(5)?)?,
                folder: row.get::<_, i64>(2)? == 2,
                title: row.get(7)?,
                url: row.get(8)?,
                override_title: row.get(9)?,
                icon: row_icons::first(&column).into_owned(),
                folder_color,
                pane_icons,
                split_icon,
                secondary_url: row.get(11)?,
                secondary_title: row.get(12)?,
                layout: row.get(13)?,
                extra_panes,
                needs_metadata: row.get(14)?,
                last_seen_ms: seen_ms(row.get(15)?)?,
                images: held(&assets, &row.get::<_, String>(0)?),
                revision: row.get(18)?,
                source: row.get(23)?,
                created_ms: date_ms(row.get(24)?)?,
                updated_ms: date_ms(row.get(25)?)?,
            },
        );
    }
    for siblings in children.values_mut() {
        siblings.sort();
    }
    // A default alias belongs to its Profile; a Space alias counts while the
    // Space is visible.
    let mut query = db.prepare(
        "SELECT b.root_id,b.profile_id,b.space_ref_kind,b.space_ref_id FROM bookmark_roots b \
         WHERE b.space_ref_kind=0 OR EXISTS(SELECT 1 FROM spaces s WHERE s.local_id=b.space_ref_id AND s.visibility=0)",
    )?;
    let mut roots = query
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .map(|row| {
            let (root, profile, kind, space) = row?;
            let space = (kind == 1).then_some(space);
            Ok((tree_owner(profile, kind, space)?, root))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    roots.sort();
    let mut shown = Vec::with_capacity(nodes.len());
    for (_, root) in roots {
        // Depth first without recursion: a chain can be hundreds of rows deep.
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            let Some(node) = nodes.remove(&id) else {
                // A missing row, or a row that two parents claim.
                return Err(Error::InvalidData);
            };
            shown.push(node);
            if let Some(siblings) = children.get(&id) {
                stack.extend(siblings.iter().rev().map(|(_, child)| child.clone()));
            }
        }
    }
    Ok(shown)
}

/// A rule's `sort_order` is its index among the live rules of its target.
pub(in crate::data) fn rules(db: &Connection) -> Result<Vec<Rule>, Error> {
    let mut query = db.prepare(
        "SELECT local_id,host,path_prefix,target_kind,space_id,ask FROM url_rules \
         WHERE deleted_at IS NULL ORDER BY target_kind,space_id,sort_order,local_id",
    )?;
    let rows = query.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, bool>(5)?,
        ))
    })?;
    rows.map(|row| {
        let (id, host, path_prefix, kind, space, ask) = row?;
        Ok(Rule {
            id: LocalRuleId::new(id).map_err(|_| Error::InvalidData)?,
            host,
            path_prefix,
            target: match (kind, space) {
                (0, None) => RuleTarget::Default,
                (1, Some(space)) => {
                    RuleTarget::Space(LocalSpaceId::new(space).map_err(|_| Error::InvalidData)?)
                }
                (2, None) => RuleTarget::Kiosk,
                (3, None) => RuleTarget::Incognito,
                _ => return Err(Error::InvalidData),
            },
            ask,
        })
    })
    .collect()
}

/// What the Spaces, Pins, Bookmarks and Rules families show, read with the
/// queries of [`Store::read`] in one transaction of `db`: the read of an
/// import's target before a mount exists, for the comparison of what is
/// shown (`docs/import-as-shown.md`). The default Space role is not part of
/// it.
pub(crate) struct Shown {
    pub(crate) strip: Vec<Space>,
    pub(crate) scope: Scope,
    pub(crate) pins: Vec<Pin>,
    pub(crate) bookmarks: Vec<Bookmark>,
    pub(crate) rules: Vec<Rule>,
}

pub(crate) fn shown(db: &Connection) -> Result<Shown, Error> {
    let transaction = db.unchecked_transaction()?;
    shown_in(&transaction)
}

/// [`shown`] inside a transaction that the caller holds: the read of a
/// guest's store by its transfer.
pub(in crate::data) fn shown_in(db: &Connection) -> Result<Shown, Error> {
    let scope = pin_scope::current(db)?.actual;
    Ok(Shown {
        strip: strip(db)?,
        scope,
        pins: pins(db, scope)?,
        bookmarks: bookmarks(db)?,
        rules: rules(db)?,
    })
}

impl Store<'_, '_> {
    /// One family as a single read transaction sees it, with the view
    /// revision of that transaction.
    pub fn read(&self, token: MountToken, family: Family) -> Result<Snapshot, Error> {
        self.ready(token)?;
        // Every statement below runs on this connection, so all of them see
        // the state of this one deferred transaction. Dropping it ends the read.
        let transaction = self.db.unchecked_transaction()?;
        let (revision, _) = header(&transaction)?;
        let content = match family {
            Family::Profiles => Content::Profiles(profiles(&transaction)?),
            Family::Spaces => Content::Spaces {
                strip: strip(&transaction)?,
                default_space: self.current_default_space(token)?,
            },
            Family::Pins => {
                let state = pin_scope::current(&transaction)?;
                Content::Pins {
                    scope: state.actual,
                    generation: state.generation,
                    pending: state.pending.map(|pending| PendingScope {
                        transition: pending.operation,
                        target: pending.intent.target,
                        desired_revision: pending.revision,
                    }),
                    pins: pins(&transaction, state.actual)?,
                }
            }
            Family::Bookmarks => Content::Bookmarks(bookmarks(&transaction)?),
            Family::Rules => Content::Rules(rules(&transaction)?),
            Family::Settings => Content::Settings(
                settings::preferences(&transaction)?
                    .into_iter()
                    .map(|(key, value)| Setting { key, value })
                    .collect(),
            ),
        };
        Ok(Snapshot {
            store: token.store(),
            revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            content,
        })
    }
}

/// What each owner of a part of a round can change. Each is a superset: an
/// owner that wrote a row names its whole set. The witnesses of the steps of
/// rounds check them (`Store::round_step`).
/// The ordinary settings, the Pin scope and the default Space role land as
/// settings records.
pub(in crate::data) const SETTINGS_LANDING: Families =
    Families::of(&[Family::Settings, Family::Pins, Family::Spaces]);
/// Profile and Space metadata records.
pub(in crate::data) const METADATA_LANDING: Families =
    Families::of(&[Family::Profiles, Family::Spaces]);
/// Profiles that the account deleted, with what they owned.
pub(in crate::data) const PROFILE_TOMBSTONES: Families = Families::of(&[
    Family::Profiles,
    Family::Spaces,
    Family::Pins,
    Family::Bookmarks,
    Family::Rules,
]);
/// Spaces that the account deleted, with their trees, Pins and rules.
pub(in crate::data) const SPACE_TOMBSTONES: Families = Families::of(&SPACE_DELETION_FAMILIES);
/// The materialization of the Spaces that a pull brought: a new Space has
/// a bookmark root, and a Space that moves to another Profile takes the
/// owner of its Pins and of its tree with it.
pub(in crate::data) const SPACE_MATERIALIZATION: Families =
    Families::of(&[Family::Spaces, Family::Pins, Family::Bookmarks]);
/// Bookmarks share their rows with the Pins.
pub(in crate::data) const BOOKMARK_LANDING: Families =
    Families::of(&[Family::Bookmarks, Family::Pins]);
pub(in crate::data) const RULE_LANDING: Families = Families::of(&[Family::Rules]);
/// Pins, the Pin scope's input and converted copies of bookmarks.
pub(in crate::data) const PIN_LANDING: Families = Families::of(&[Family::Pins, Family::Bookmarks]);
/// The end of a round of the settings.
pub(in crate::data) const SETTINGS_ROUND: Families = Families::of(&[Family::Settings]);
/// The deletion of metadata that a pull completes.
pub(in crate::data) const METADATA_DELETION: Families = PROFILE_TOMBSTONES;
/// A store that follows the native Profile list (as the natives lane
/// announces it).
pub(in crate::data) const PROFILE_RECONCILE: Families =
    Families::of(&[Family::Profiles, Family::Spaces]);

/// What the outcomes of a commit of `kind` can change: the family of that
/// kind (the acceptance of a commit records the service's identity, and the
/// settings can carry the Pin scope and the default Space role).
pub(in crate::data) fn published(kind: phi_core::projection::Kind) -> Families {
    use phi_core::projection::Kind;
    match kind {
        Kind::Settings => SETTINGS_LANDING,
        Kind::Profile | Kind::Space => METADATA_LANDING,
        Kind::Bookmark => BOOKMARK_LANDING,
        Kind::Pin => PIN_LANDING,
        Kind::Rule => RULE_LANDING,
    }
}

/// Adds `families` to `declared`: an owner that knows that it changed them.
pub(in crate::data) fn declare(declared: &std::cell::Cell<Families>, families: Families) {
    let mut named = declared.get();
    named.insert(families);
    declared.set(named);
}

/// Runs `write` and adds `families` to `declared` when it changed a row:
/// the owner of a part of a step names the families that it can change, and
/// names none when it wrote nothing. A row that it rewrote with the same
/// values counts as changed.
pub(in crate::data) fn touched<T>(
    db: &Connection,
    declared: &std::cell::Cell<Families>,
    families: Families,
    write: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    let before = db.total_changes();
    let result = write()?;
    if db.total_changes() != before {
        declare(declared, families);
    }
    Ok(result)
}

/// The changes of the steps of rounds (precise announcements, M5 W5). A
/// step of a round is a call of the driver into the Store between the start
/// and the end of a round. Each of its commits adds the families that its
/// writers declared, or all six when they declare none, and the driver takes
/// the union when it announces what the round wrote.
impl Store<'_, '_> {
    /// Runs one step of a round and counts the families that its commits
    /// changed. A step inside a step counts with the outer one.
    pub(in crate::data) fn round_step<T>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.round_step.is_some() {
            return step(self);
        }
        #[cfg(test)]
        let before = self.witness_families();
        self.round_step = Some(Families::NONE);
        let result = step(self);
        let changed = self.round_step.take().unwrap_or(Families::ALL);
        self.round_changes.insert(changed);
        #[cfg(test)]
        self.witness_step(before, changed);
        result
    }

    /// A commit inside a step of a round changed `families`.
    pub(in crate::data) fn round_step_wrote(&mut self, families: Families) {
        if let Some(step) = &mut self.round_step {
            step.insert(families);
        }
    }

    /// The families that the steps of rounds changed since the last call,
    /// and forgets them. The driver names them when it announces a step.
    pub fn take_round_changes(&mut self, token: MountToken) -> Result<Families, Error> {
        self.ready(token)?;
        Ok(std::mem::take(&mut self.round_changes))
    }

    /// The host-visible content of every family, or `None` when the store
    /// cannot be read (the witness of a step then looks at nothing).
    #[cfg(test)]
    fn witness_families(&self) -> Option<Vec<Content>> {
        Family::ALL
            .into_iter()
            .map(|family| self.read(self.token, family).ok().map(|s| s.content))
            .collect()
    }

    /// The witness of every step of a round in the Store's tests: each
    /// family whose host-visible snapshot the step changed is among the
    /// families that it counted.
    #[cfg(test)]
    fn witness_step(&self, before: Option<Vec<Content>>, counted: Families) {
        let (Some(before), Some(after)) = (before, self.witness_families()) else {
            return;
        };
        for ((family, before), after) in Family::ALL.into_iter().zip(before).zip(after) {
            assert!(
                before == after || counted.contains(family),
                "a step of a round changed {family:?} and counted {:?}",
                counted.to_vec()
            );
        }
    }
}
