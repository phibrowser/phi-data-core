//! Witnesses of the guest's transfer (`docs/guest-transfer.md`): the rules of
//! section 3. The guests are made with the Store's own commands. What happens
//! at an interruption, a repeat, the finish and a setup is in `history`.
use super::first_rows::{captured, native};
use super::*;
use crate::activation::{self, NoLegacySource};
use crate::data::guest_transfer::{
    Fate, Finish, GuestStore, Kind, Mapping, Outcome as Transferred, Refusal, Report, Transfer,
};
use crate::data::read::{Content, Family};
use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, CreateFolder, ExtraPane, LocalAsset, SecondaryBookmark, UrlInput,
        },
        movement::{Destination, Owner, Parent},
    },
    commands::{
        CreateSpace, EditSpace, EditSpaceOpacity, EmptyTitle, InitializeAccount, PaletteHarmony,
        SetSpacePresentation, SetSpaceTheme, SpacePresentation, SpaceTheme, ThemePalette,
    },
    numeric::FiniteReal,
    pins::{self, Owner as PinOwner, Scope},
    rules::{self, Target},
};
use std::collections::{BTreeMap, BTreeSet};

#[path = "data_guest_transfer_history_tests.rs"]
pub(super) mod history;
#[path = "data_guest_transfer_limit_tests.rs"]
pub(super) mod limit;
#[path = "data_guest_transfer_measure_tests.rs"]
pub(super) mod measure;
#[path = "data_guest_transfer_reference_tests.rs"]
pub(super) mod reference;

pub(super) const FOLDER: &str = "From Guest Mode";

/// One activated store in a directory of its own.
pub(super) struct Side {
    pub(super) dir: PathBuf,
    pub(super) path: PathBuf,
    pub(super) identity: control::Identity,
    uuid: [u8; 16],
}
impl Side {
    pub(super) fn new(backend: &str, uuid: u8) -> Self {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-guest-transfer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("data.sqlite");
        let identity = control::Identity::new(backend.into(), format!("{backend}-user")).unwrap();
        let mut lock = locking::AccountLock::acquire(&dir).unwrap();
        activation::activate_empty_account(
            &mut lock,
            &identity,
            &path,
            [uuid; 16],
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
        )
        .unwrap();
        Self {
            dir,
            path,
            identity,
            uuid: [uuid; 16],
        }
    }
    /// Mounts the store for `f`.
    pub(super) fn run<R>(&self, f: impl FnOnce(&mut Store<'_, '_>) -> R) -> R {
        let mut lock = locking::AccountLock::acquire(&self.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &self.identity).unwrap();
        let mut store = Store::open(&mut control, &self.path).unwrap();
        f(&mut store)
    }
    fn at(&self) -> GuestStore {
        GuestStore {
            identity: self.identity.clone(),
            path: self.path.clone(),
        }
    }
    fn digest(&self) -> [u8; 32] {
        verification::scan(&self.path, &snapshot::Control::default(), |_| {})
            .unwrap()
            .digest()
    }
}
impl Drop for Side {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn profile(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}
pub(super) fn next_operation() -> OperationId {
    let mut id = [0x33; 16];
    id[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    OperationId::from_bytes(id)
}
pub(super) fn request(store: &Store<'_, '_>, command: Command) -> Request {
    Request {
        operation: next_operation(),
        store: store.token.store,
        expected_revision: None,
        command,
    }
}
pub(super) fn exec(store: &mut Store<'_, '_>, command: Command) -> Outcome {
    let request = request(store, command);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(
        !matches!(outcome, Outcome::Rejected { .. }),
        "{outcome:?} for {:?}",
        request.command
    );
    outcome
}
/// The first rows; the first Profile owns the default Space.
pub(super) fn first_rows(store: &mut Store<'_, '_>, profiles: &[&str]) {
    exec(
        store,
        Command::InitializeAccount(InitializeAccount {
            profiles: profiles
                .iter()
                // The name that the replica harness gives the Default Profile.
                .map(|id| native(id, if *id == "Default" { "Local" } else { id }))
                .collect(),
            owner: profile(profiles[0]),
            root_title: "Bookmarks".into(),
            preferences: captured(),
        }),
    );
}
pub(super) fn guest(profiles: &[&str]) -> Side {
    let side = Side::new("local", 0x60);
    side.run(|store| first_rows(store, profiles));
    side
}
pub(super) fn account(profiles: &[&str]) -> Side {
    let side = Side::new("staging", 0x70);
    side.run(|store| first_rows(store, profiles));
    side
}
pub(super) fn space(store: &mut Store<'_, '_>, owner: &str, name: &str) -> LocalSpaceId {
    match exec(
        store,
        Command::CreateSpace(CreateSpace {
            profile: profile(owner),
            name: name.into(),
            color_hex: "#123456".into(),
            icon_name: "work".into(),
            root_title: format!("{name} root"),
            after: None,
        }),
    ) {
        super::Outcome::SpaceCreated { id, .. } => id,
        other => panic!("{other:?}"),
    }
}
pub(super) fn default_space() -> LocalSpaceId {
    LocalSpaceId::new(InitializeAccount::SPACE_ID.into()).unwrap()
}
pub(super) fn in_default(owner: &str) -> Owner {
    Owner {
        profile: profile(owner),
        space: SpaceRef::Default,
    }
}
pub(super) fn in_space(owner: &str, id: &LocalSpaceId) -> Owner {
    Owner {
        profile: profile(owner),
        space: SpaceRef::Space(id.clone()),
    }
}
pub(super) fn created(outcome: Outcome) -> LocalTabId {
    match outcome {
        Outcome::Created { mut ids, .. } => ids.remove(0),
        other => panic!("{other:?}"),
    }
}
pub(super) fn folder(
    store: &mut Store<'_, '_>,
    owner: &Owner,
    parent: Option<&LocalTabId>,
    title: &str,
) -> LocalTabId {
    created(exec(
        store,
        Command::CreateFolder(CreateFolder {
            title: title.into(),
            destination: Destination {
                owner: owner.clone(),
                parent: parent.map_or(Parent::UseRoot, |id| Parent::Explicit(id.clone())),
            },
            index: None,
        }),
    ))
}
pub(super) fn url(name: &str) -> String {
    format!("https://{}.test/", name.replace(' ', "-"))
}
pub(super) fn plain(owner: &Owner, parent: Option<&LocalTabId>, title: &str) -> CreateBookmark {
    CreateBookmark {
        url: UrlInput::Serialized(url(title)),
        title: Some(title.into()),
        empty_title: EmptyTitle::Preserve,
        secondary: None,
        extra_panes: vec![],
        assets: [None, None],
        destination: Destination {
            owner: owner.clone(),
            parent: parent.map_or(Parent::UseRoot, |id| Parent::Explicit(id.clone())),
        },
        index: None,
    }
}
pub(super) fn bookmark(
    store: &mut Store<'_, '_>,
    owner: &Owner,
    parent: Option<&LocalTabId>,
    title: &str,
) -> LocalTabId {
    created(exec(
        store,
        Command::CreateBookmark(plain(owner, parent, title)),
    ))
}
pub(super) fn set_scope(store: &mut Store<'_, '_>, target: Scope) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    if state.actual == target {
        return;
    }
    let choice = request(
        store,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    );
    let chosen = store.execute_at(store.token(), &choice, date()).unwrap();
    exec(
        store,
        Command::ApplyPinScope(pins::scope::ApplyScope {
            transition: choice.operation,
            desired_revision: chosen.revision(),
        }),
    );
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!((state.actual, state.desired), (target, target));
}
/// A Pin, or a split of the named pages.
pub(super) fn pin(
    store: &mut Store<'_, '_>,
    owner: PinOwner,
    names: &[&str],
    layout: Option<&str>,
) -> Vec<LocalTabId> {
    let count = names.len();
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    match exec(
        store,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: generation,
            entries: names
                .iter()
                .enumerate()
                .map(|(i, name)| pins::NewPin {
                    title: (*name).into(),
                    url: UrlInput::Serialized(url(name)),
                    partner: (count == 2).then_some(1 - i.min(1)),
                    layout: layout.map(Into::into),
                    panes: if count > 2 {
                        (0..count).collect()
                    } else {
                        vec![]
                    },
                })
                .collect(),
            index: None,
        }),
    ) {
        Outcome::Created { ids, .. } => ids,
        other => panic!("{other:?}"),
    }
}
/// Many Pins without a split.
pub(super) fn pins_alone(store: &mut Store<'_, '_>, owner: PinOwner, names: &[&str]) {
    let generation = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation;
    exec(
        store,
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: generation,
            entries: names
                .iter()
                .map(|name| pins::NewPin {
                    title: (*name).into(),
                    url: UrlInput::Serialized(url(name)),
                    partner: None,
                    layout: None,
                    panes: vec![],
                })
                .collect(),
            index: None,
        }),
    );
}
/// Bookmarks as another browser's import makes them.
pub(super) fn import(owner: &Owner, parent: &LocalTabId, titles: &[String]) -> Command {
    use phi_core::bookmarks::import::{
        ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow,
    };
    Command::ImportBookmarks(ImportBookmarks {
        rows: titles
            .iter()
            .map(|title| ImportedRow {
                parent: None,
                members: ImportedMembers::Bookmark(ImportedBookmark {
                    url: UrlInput::Serialized(url(title)),
                    title: Some(title.clone()),
                    empty_title: EmptyTitle::Preserve,
                    secondary: None,
                }),
                source: 2,
            })
            .collect(),
        destination: Destination {
            owner: owner.clone(),
            parent: Parent::Explicit(parent.clone()),
        },
        index: None,
    })
}
pub(super) fn of_profile(id: &str) -> PinOwner {
    PinOwner::Profile(profile(id))
}
pub(super) fn of_space(owner: &str, id: &LocalSpaceId) -> PinOwner {
    PinOwner::Space {
        profile: profile(owner),
        space: if id.as_str() == InitializeAccount::SPACE_ID {
            SpaceRef::Default
        } else {
            SpaceRef::Space(id.clone())
        },
    }
}
pub(super) fn create_rule(target: Target, host: &str, path: Option<&str>, ask: bool) -> Command {
    Command::EditRules(rules::Request {
        creates: vec![rules::Create {
            content: rules::Content {
                host: host.into(),
                path: path.map(Into::into),
                ask,
            },
            target,
            index: None,
        }],
        ..Default::default()
    })
}
pub(super) fn rule(
    store: &mut Store<'_, '_>,
    target: Target,
    host: &str,
    path: Option<&str>,
    ask: bool,
) {
    exec(store, create_rule(target, host, path, ask));
}
pub(super) fn dress(store: &mut Store<'_, '_>, id: &LocalSpaceId, theme: &str, color: &str) {
    exec(
        store,
        Command::SetSpaceTheme(SetSpaceTheme {
            id: id.clone(),
            theme: SpaceTheme::Pinned {
                theme: theme.into(),
                resolved_color_hex: color.into(),
            },
            keep_palette: false,
        }),
    );
    let real = |v| FiniteReal::new(v).unwrap();
    exec(
        store,
        Command::EditSpaceOpacity(EditSpaceOpacity {
            id: id.clone(),
            light: phi_core::bookmarks::editing::Patch::Set(real(0.25)),
            dark: phi_core::bookmarks::editing::Patch::Set(real(0.5)),
        }),
    );
    for value in [
        SpacePresentation::PureThemeSlider(real(0.125)),
        SpacePresentation::OverlayLightSaturation(real(0.1)),
        SpacePresentation::OverlayDarkSaturation(real(0.2)),
        SpacePresentation::ThemePalette(ThemePalette {
            hue: real(0.3),
            saturation: real(0.5),
            brightness: real(0.6),
            harmony: PaletteHarmony::Analogous,
        }),
    ] {
        exec(
            store,
            Command::SetSpacePresentation(SetSpacePresentation {
                id: id.clone(),
                value,
            }),
        );
    }
}

pub(super) fn transfer(guest: &Side, id: u8) -> Transfer {
    Transfer {
        id: OperationId::from_bytes([id; 16]),
        guest: guest.at(),
        folder_title: FOLDER.into(),
    }
}
pub(super) fn start(store: &mut Store<'_, '_>, guest: &Side, id: u8) -> Result<Transferred, Error> {
    store.transfer_guest_at(
        store.token(),
        &transfer(guest, id),
        &snapshot::Control::default(),
        date(),
    )
}
/// A transfer that commits, and its report. The store mounts again after it.
pub(super) fn moved(account: &Side, guest: &Side, id: u8) -> Report {
    let before = guest.digest();
    let report = account.run(|store| match start(store, guest, id).unwrap() {
        Transferred::Committed(report) => report,
        other => panic!("{other:?}"),
    });
    assert_eq!(guest.digest(), before, "the guest is only read");
    account.run(|_| {});
    report
}
pub(super) fn mappings(account: &Side, id: u8) -> Vec<Mapping> {
    account.run(|store| {
        store
            .guest_transfer_mappings(
                store.token(),
                OperationId::from_bytes([id; 16]),
                0,
                usize::MAX,
            )
            .unwrap()
    })
}
pub(super) fn count(report: &Report, kind: Kind, fate: Fate) -> u64 {
    report
        .counts
        .iter()
        .find(|c| c.kind == kind && c.fate == fate)
        .map_or(0, |c| c.rows)
}

pub(super) fn strip(store: &Store<'_, '_>) -> Vec<read::Space> {
    match store.read(store.token(), Family::Spaces).unwrap().content {
        Content::Spaces { strip, .. } => strip,
        other => panic!("{other:?}"),
    }
}
/// "space|folders|title" of every shown bookmark and folder.
pub(super) fn tree(store: &Store<'_, '_>) -> Vec<String> {
    let names: BTreeMap<String, String> = strip(store)
        .into_iter()
        .map(|s| (s.id.as_str().to_owned(), s.name))
        .collect();
    let mut paths: BTreeMap<LocalTabId, String> = BTreeMap::new();
    bookmarks(store)
        .into_iter()
        .filter_map(|row| {
            let Some(parent) = &row.parent else {
                paths.insert(row.id, String::new());
                return None;
            };
            let space = match &row.owner.space {
                SpaceRef::Default => InitializeAccount::SPACE_ID,
                SpaceRef::Space(id) => id.as_str(),
            };
            let above = paths[parent].clone();
            if row.folder {
                paths.insert(row.id, format!("{above}/{}", row.title));
            }
            Some(format!(
                "{} {}|{above}|{}",
                row.owner.profile.as_str(),
                names[space],
                row.title
            ))
        })
        .collect()
}
pub(super) fn bookmarks(store: &Store<'_, '_>) -> Vec<read::Bookmark> {
    match store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    {
        Content::Bookmarks(rows) => rows,
        other => panic!("{other:?}"),
    }
}
pub(super) fn shown_pins(store: &Store<'_, '_>) -> Vec<read::Pin> {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins,
        other => panic!("{other:?}"),
    }
}
/// "owner|title" of every shown Pin in owner and grid order.
pub(super) fn grid(store: &Store<'_, '_>) -> Vec<String> {
    let names: BTreeMap<String, String> = strip(store)
        .into_iter()
        .map(|s| (s.id.as_str().to_owned(), s.name))
        .collect();
    shown_pins(store)
        .into_iter()
        .map(|pin| {
            let owner = match &pin.owner {
                PinOwner::App => "app".to_owned(),
                PinOwner::Profile(p) => p.as_str().to_owned(),
                PinOwner::Space { space, .. } => match space {
                    SpaceRef::Default => names[InitializeAccount::SPACE_ID].clone(),
                    SpaceRef::Space(id) => names[id.as_str()].clone(),
                },
            };
            format!("{owner}|{}", pin.title)
        })
        .collect()
}
pub(super) fn live_rules(store: &Store<'_, '_>) -> Vec<read::Rule> {
    match store.read(store.token(), Family::Rules).unwrap().content {
        Content::Rules(rules) => rules,
        other => panic!("{other:?}"),
    }
}
pub(super) fn number(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
pub(super) fn image(byte: u8) -> LocalAsset {
    LocalAsset::Encoded(vec![byte; 8])
}
pub(super) fn set_image(store: &mut Store<'_, '_>, row: &LocalTabId, pane: u32, byte: u8) {
    store
        .set_row_images_at(
            store.token(),
            &[images::ImageWrite {
                row: row.clone(),
                pane,
                image: Some(image(byte)),
                only_if_missing: false,
                expected_url: None,
            }],
            date(),
        )
        .unwrap();
}
/// Whether a Space holds edits that wait to be published.
pub(super) fn edited(store: &Store<'_, '_>, id: &LocalSpaceId) -> bool {
    store
        .db
        .query_row(
            "SELECT intent IS NOT NULL FROM space_local_state WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}
/// Sorted, for a comparison without an order.
pub(super) fn sorted(mut lines: Vec<String>) -> Vec<String> {
    lines.sort();
    lines
}
/// Deletes a Space as the user does.
pub(super) fn delete_space(store: &mut Store<'_, '_>, local: &LocalSpaceId) {
    use crate::data::space_deletion::{
        Observation, Outcome as Native,
        local::{Decision, Start},
    };
    let Start::Review(a) = store
        .request_local_space_deletion(store.token(), next_operation(), local.clone(), 0)
        .unwrap()
    else {
        panic!("new review")
    };
    let Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            Observation::Present {
                local: local.clone(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!("eligible")
    };
    store
        .finish_local_space_deletion(a, Native::Hidden, 0, date())
        .unwrap();
}
/// Tells a store what native Profiles the device has.
pub(super) fn reconcile(store: &mut Store<'_, '_>, profiles: &[(&str, bool)]) {
    let native: Vec<_> = profiles
        .iter()
        .map(|(id, device_only)| pairing_review::NativeProfile {
            id: profile(id),
            name: if *id == "Default" { "Local" } else { id }.into(),
            device_only: *device_only,
        })
        .collect();
    store
        .reconcile_native_profiles(store.token(), &native)
        .unwrap();
}

/// Whole trees move in their order with everything that a row holds, into a
/// store of another backend, and the rows are ordinary unpublished rows.
#[test]
fn trees_move_whole_with_their_splits_images_and_device_data() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let (wide, lone) = guest.run(|store| {
        let own = in_default("Default");
        let outer = folder(store, &own, None, "outer");
        let inner = folder(store, &own, Some(&outer), "inner");
        let lone = bookmark(store, &own, Some(&inner), "deep");
        let wide = created(exec(
            store,
            Command::CreateBookmark(CreateBookmark {
                secondary: Some(SecondaryBookmark {
                    url: UrlInput::Serialized(url("second")),
                    title: Some("second".into()),
                    layout: Some("horizontal".into()),
                }),
                extra_panes: vec![
                    ExtraPane {
                        url: UrlInput::Serialized(url("third")),
                        title: Some("third".into()),
                    },
                    ExtraPane {
                        url: UrlInput::Serialized(url("fourth")),
                        title: None,
                    },
                ],
                assets: [Some(image(1)), Some(image(2))],
                ..plain(&own, Some(&outer), "wide")
            }),
        ));
        bookmark(store, &own, None, "last");
        store.mark_seen(store.token(), &lone, 1_234_000).unwrap();
        let work = space(store, "Default", "Work");
        bookmark(store, &in_space("Default", &work), None, "work page");
        (wide, lone)
    });
    account.run(|store| {
        bookmark(store, &in_default("Default"), None, "own");
    });
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Folder, Fate::Moved), 2);
    assert_eq!(count(&report, Kind::Bookmark, Fate::Moved), 4);
    assert_eq!(count(&report, Kind::Space, Fate::Moved), 1);
    let maps = mappings(&account, 1);
    let to = |id: &LocalTabId| {
        maps.iter()
            .find_map(|m| match m {
                Mapping::Bookmark { from, to } if from == id => Some(to.clone()),
                _ => None,
            })
            .unwrap()
    };
    let before = guest.run(|store| bookmarks(store));
    account.run(|store| {
        let default = InitializeAccount::SPACE_NAME;
        assert_eq!(
            tree(store),
            [
                format!("Default {default}||own"),
                format!("Default {default}||{FOLDER}"),
                format!("Default {default}|/{FOLDER}|outer"),
                format!("Default {default}|/{FOLDER}/outer|inner"),
                format!("Default {default}|/{FOLDER}/outer/inner|deep"),
                format!("Default {default}|/{FOLDER}/outer|wide"),
                format!("Default {default}|/{FOLDER}|last"),
                "Default Work||work page".into(),
            ]
        );
        // Every member that a host reads, but the place and the dates.
        let after = bookmarks(store);
        for id in [&wide, &lone] {
            let same = |row: &read::Bookmark| {
                (
                    row.title.clone(),
                    row.url.clone(),
                    row.override_title.clone(),
                    row.icon.clone(),
                    row.secondary_url.clone(),
                    row.secondary_title.clone(),
                    (row.layout.clone(), row.extra_panes.clone()),
                    row.last_seen_ms,
                    row.images,
                )
            };
            let of = |rows: &[read::Bookmark], id: &LocalTabId| {
                same(rows.iter().find(|r| &r.id == id).unwrap())
            };
            assert_eq!(of(&before, id), of(&after, &to(id)));
        }
        for (pane, byte) in [(0, 1), (1, 2)] {
            assert_eq!(
                bookmark_cloning::asset(&store.db, to(&wide).as_str(), pane).unwrap(),
                Some(image(byte))
            );
        }
        // The same columns are set as in a row that the user made.
        let mut query = store
            .db
            .prepare("SELECT * FROM tab_rows WHERE title=?")
            .unwrap();
        let columns = query.column_count();
        let mut set = |title: &str| {
            query
                .query_row([title], |r| {
                    Ok((0..columns)
                        .map(|i| !matches!(r.get_ref(i).unwrap(), rusqlite::types::ValueRef::Null))
                        .collect::<Vec<_>>())
                })
                .unwrap()
        };
        assert_eq!(set("own"), set("last"));
        assert_eq!(
            number(store, "SELECT count(*) FROM entity_cursors WHERE server_id IS NOT NULL OR server_payload IS NOT NULL"),
            0
        );
    });
}

/// One new folder for each transfer, only when there is something to put in.
#[test]
fn each_transfer_makes_its_own_folder_and_none_for_nothing() {
    let account = account(&["Default"]);
    let first = guest(&["Default"]);
    first.run(|store| {
        bookmark(store, &in_default("Default"), None, "a");
    });
    moved(&account, &first, 1);
    let second = Side::new("local", 0x61);
    second.run(|store| {
        first_rows(store, &["Default"]);
        bookmark(store, &in_default("Default"), None, "a");
    });
    moved(&account, &second, 2);
    let third = Side::new("local", 0x62);
    third.run(|store| {
        first_rows(store, &["Default"]);
        space(store, "Default", "Only a Space");
    });
    moved(&account, &third, 3);
    account.run(|store| {
        let default = InitializeAccount::SPACE_NAME;
        let line = |above: &str, title: &str| format!("Default {default}|{above}|{title}");
        let inside = format!("/{FOLDER}");
        assert_eq!(
            tree(store),
            [
                line("", FOLDER),
                line(&inside, "a"),
                line("", FOLDER),
                line(&inside, "a"),
            ]
        );
    });
}

/// Of the guest's default Space the account's takes only what never leaves the
/// device, and only where it has nothing of its own: the theme, the slider,
/// the saturations together, the palette where neither a palette nor a
/// theme was chosen. The name, the colour, the icon and the opacities are the
/// account's, also while nobody ever edited them.
#[test]
fn the_guests_looks_fill_only_what_stays_on_the_device() {
    let guest = guest(&["Default"]);
    guest.run(|store| {
        exec(
            store,
            Command::EditSpace(EditSpace {
                id: default_space(),
                name: Some("Mine".into()),
                color_hex: None,
                icon_name: Some("star".into()),
            }),
        );
        dress(store, &default_space(), "ocean", "#0000ff");
    });
    let looks = |store: &Store<'_, '_>| {
        let space = strip(store).remove(0);
        assert_eq!(space.id, default_space());
        space
    };
    let guests = guest.run(|store| looks(store)).appearance;
    assert!(guests.palette.is_some() && guests.pure_theme_slider.is_some());
    let filled = read::Appearance {
        opacity_light: None,
        opacity_dark: None,
        ..guests.clone()
    };

    let fresh = account(&["Default"]);
    let own = fresh.run(|store| looks(store));
    let report = moved(&fresh, &guest, 1);
    assert_eq!(count(&report, Kind::Space, Fate::Merged), 1);
    fresh.run(|store| {
        assert_eq!(
            looks(store),
            read::Space {
                appearance: filled.clone(),
                ..own.clone()
            }
        );
        assert!(!edited(store, &default_space()), "no edit of the user");
    });

    // A second guest finds it filled and leaves it.
    let other = Side::new("local", 0x61);
    other.run(|store| {
        first_rows(store, &["Default"]);
        dress(store, &default_space(), "forest", "#00ff00");
        bookmark(store, &in_default("Default"), None, "a");
    });
    moved(&fresh, &other, 2);
    assert_eq!(fresh.run(|store| looks(store)).appearance, filled);

    // An account with a theme and one saturation of its own.
    let used = Side::new("staging", 0x71);
    let own = used.run(|store| {
        first_rows(store, &["Default"]);
        exec(
            store,
            Command::SetSpaceTheme(SetSpaceTheme {
                id: default_space(),
                theme: SpaceTheme::Pinned {
                    theme: "forest".into(),
                    resolved_color_hex: "#00ff00".into(),
                },
                keep_palette: false,
            }),
        );
        exec(
            store,
            Command::SetSpacePresentation(SetSpacePresentation {
                id: default_space(),
                value: SpacePresentation::OverlayLightSaturation(FiniteReal::new(0.75).unwrap()),
            }),
        );
        looks(store)
    });
    moved(&used, &guest, 1);
    assert_eq!(
        used.run(|store| looks(store)),
        read::Space {
            appearance: read::Appearance {
                theme: own.appearance.theme.clone(),
                overlay_light_saturation: own.appearance.overlay_light_saturation,
                overlay_dark_saturation: None,
                window_background_dark_saturation: None,
                palette: None,
                ..filled
            },
            ..own
        }
    );
}

/// The other Spaces are appended in their order with all their looks, and an
/// equal name stays twice.
#[test]
fn other_spaces_are_appended_with_their_whole_appearance() {
    let (guest, account) = (guest(&["Default", "Work"]), account(&["Default", "Work"]));
    account.run(|store| {
        space(store, "Default", "Same");
    });
    let guests = guest.run(|store| {
        let same = space(store, "Default", "Same");
        space(store, "Work", "Plain");
        dress(store, &same, "ocean", "#0000ff");
        exec(
            store,
            Command::ReorderSpaces(
                [2, 0, 1]
                    .map(|i| strip(store)[i].id.clone())
                    .into_iter()
                    .collect(),
            ),
        );
        strip(store)
    });
    assert_eq!(guests[0].name, "Plain");
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Space, Fate::Moved), 2);
    account.run(|store| {
        let after = strip(store);
        let names: Vec<_> = after.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            [InitializeAccount::SPACE_NAME, "Same", "Plain", "Same"]
        );
        for (from, to) in [(&guests[0], &after[2]), (&guests[2], &after[3])] {
            assert_ne!(from.id, to.id);
            assert_eq!(
                read::Space {
                    id: to.id.clone(),
                    ..from.clone()
                },
                *to
            );
        }
        assert!(after[3].appearance.palette.is_some());
        // They are edits of this account's user, so they will be published.
        for space in &after[2..] {
            assert!(edited(store, &space.id));
        }
        assert_eq!(
            bookmarks(store)
                .iter()
                .filter(|r| r.parent.is_none())
                .map(|r| r.title.as_str())
                .collect::<BTreeSet<_>>(),
            ["Bookmarks", "Same root", "Plain root"]
                .into_iter()
                .collect()
        );
    });
}

/// The guest's default Space belongs to another Profile than the account's:
/// its content goes to the account's default Space all the same.
#[test]
fn another_owner_of_the_default_space_changes_nothing() {
    let guest = guest(&["Work", "Default"]);
    guest.run(|store| {
        let inside = folder(store, &in_default("Work"), None, "f");
        bookmark(store, &in_default("Work"), Some(&inside), "a");
        set_scope(store, Scope::Space);
        pin(store, of_space("Work", &default_space()), &["p"], None);
        rule(store, Target::Default, "r.test", None, false);
    });
    for (scope, owner) in [
        (Scope::Space, InitializeAccount::SPACE_NAME),
        (Scope::Profile, "Default"),
        (Scope::App, "app"),
    ] {
        let account = account(&["Default", "Work"]);
        account.run(|store| set_scope(store, scope));
        moved(&account, &guest, 1);
        account.run(|store| {
            let default = InitializeAccount::SPACE_NAME;
            assert_eq!(
                tree(store),
                [
                    format!("Default {default}||{FOLDER}"),
                    format!("Default {default}|/{FOLDER}|f"),
                    format!("Default {default}|/{FOLDER}/f|a"),
                ]
            );
            assert_eq!(strip(store).len(), 1);
            assert_eq!(grid(store), [format!("{owner}|p")]);
            assert_eq!(live_rules(store)[0].target, Target::Default);
        });
    }
}

/// The account's Pin scope wins; a Pin of a wider scope comes to every owner
/// that the account shows, and those of a narrower one meet in one owner.
#[test]
fn pins_follow_the_accounts_scope() {
    let default = InitializeAccount::SPACE_NAME;
    let cases: [(Scope, Scope, &[&str]); 9] = [
        (Scope::App, Scope::App, &["app|x"]),
        (Scope::App, Scope::Profile, &["Default|x", "Work|x"]),
        (
            Scope::App,
            Scope::Space,
            &["Own|x", "Phi|x", "W1|x", "W2|x"],
        ),
        (
            Scope::Profile,
            Scope::App,
            &["app|default page", "app|work page"],
        ),
        (
            Scope::Profile,
            Scope::Profile,
            &["Default|default page", "Work|work page"],
        ),
        (
            Scope::Profile,
            Scope::Space,
            &[
                "Own|default page",
                "Phi|default page",
                "W1|work page",
                "W2|work page",
            ],
        ),
        (
            Scope::Space,
            Scope::App,
            &["app|one", "app|two", "app|zero"],
        ),
        (
            Scope::Space,
            Scope::Profile,
            &["Default|zero", "Work|one", "Work|two"],
        ),
        (
            Scope::Space,
            Scope::Space,
            &["Phi|zero", "W1|one", "W2|two"],
        ),
    ];
    for (from, to, expected) in cases {
        let guest = guest(&["Default", "Work"]);
        guest.run(|store| {
            let one = space(store, "Work", "W1");
            let two = space(store, "Work", "W2");
            set_scope(store, from);
            match from {
                Scope::App => {
                    pin(store, PinOwner::App, &["x"], None);
                }
                Scope::Profile => {
                    pin(store, of_profile("Default"), &["default page"], None);
                    pin(store, of_profile("Work"), &["work page"], None);
                }
                Scope::Space => {
                    pin(
                        store,
                        of_space("Default", &default_space()),
                        &["zero"],
                        None,
                    );
                    pin(store, of_space("Work", &one), &["one"], None);
                    pin(store, of_space("Work", &two), &["two"], None);
                }
            }
        });
        let account = account(&["Default", "Work"]);
        account.run(|store| {
            space(store, "Default", "Own");
            set_scope(store, to);
        });
        let report = moved(&account, &guest, 1);
        account.run(|store| {
            let expected = expected
                .iter()
                .map(|line| line.replace("Phi|", &format!("{default}|")))
                .collect();
            assert_eq!(sorted(grid(store)), sorted(expected), "{from:?} {to:?}");
            // The copies of one Pin share one new lineage.
            assert_eq!(
                number(
                    store,
                    "SELECT count(DISTINCT pin_lineage) FROM tab_rows WHERE row_kind=3"
                ),
                number(
                    store,
                    "SELECT count(DISTINCT title) FROM tab_rows WHERE row_kind=3"
                )
            );
        });
        let pins = match from {
            Scope::App => 1,
            Scope::Profile => 2,
            Scope::Space => 3,
        };
        assert_eq!(count(&report, Kind::Pin, Fate::Moved), pins);
    }
}

/// A Pin of the same content in the same owner takes the guest's place,
/// whatever the device data; another layout or other members are another Pin.
#[test]
fn an_equal_pin_of_the_owner_takes_the_guests_place() {
    let own = || of_profile("Default");
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let guests = guest.run(|store| {
        let solo = pin(store, own(), &["same"], None).remove(0);
        store
            .set_pin_icon(store.token(), &solo, Some("guest-icon"))
            .unwrap();
        store.mark_seen(store.token(), &solo, 9_000_000).unwrap();
        set_image(store, &solo, 0, 9);
        // The default layout has two spellings.
        let pair = pin(store, own(), &["l", "r"], Some("vertical"));
        let turned = pin(store, own(), &["t1", "t2"], Some("horizontal"));
        let wide = pin(store, own(), &["w1", "w2", "w3"], None);
        let other = pin(store, own(), &["w1", "w2", "w4"], None);
        [vec![solo], pair, turned, wide, other]
    });
    let accounts = account.run(|store| {
        let wide = pin(store, own(), &["w1", "w2", "w3"], None);
        // Stored the other way round.
        let pair = pin(store, own(), &["r", "l"], None);
        let turned = pin(store, own(), &["t1", "t2"], None);
        let solo = pin(store, own(), &["same"], None);
        store
            .set_pin_icon(store.token(), &solo[0], Some("account-icon"))
            .unwrap();
        [solo, pair, turned, wide]
    });
    let before = account.run(|store| shown_pins(store));
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Pin, Fate::Merged), 1 + 2 + 3);
    assert_eq!(count(&report, Kind::Pin, Fate::Moved), 2 + 3);
    account.run(|store| {
        let after = shown_pins(store);
        assert_eq!(after.len(), before.len() + 5);
        assert_eq!(after[..before.len()], before[..], "the account's stay");
        assert_eq!(
            number(store, "SELECT count(*) FROM tab_assets"),
            0,
            "an image is no other content"
        );
    });
    let maps = mappings(&account, 1);
    let to = |id: &LocalTabId| {
        maps.iter()
            .find_map(|m| match m {
                Mapping::Pin {
                    from,
                    to,
                    owner,
                    merged,
                    dormant,
                    panes,
                } if from == id => {
                    assert_eq!((owner, *dormant), (&own(), false));
                    Some((to.clone(), *merged, panes.clone()))
                }
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(to(&guests[0][0]), (accounts[0][0].clone(), true, vec![]));
    // Pane by pane: "l" is the second of the account's pair.
    assert_eq!(
        to(&guests[1][0]),
        (accounts[1][1].clone(), true, accounts[1].clone())
    );
    assert_eq!(
        to(&guests[1][1]),
        (accounts[1][0].clone(), true, accounts[1].clone())
    );
    for (from, to_id) in guests[3].iter().zip(&accounts[3]) {
        assert_eq!(to(from), (to_id.clone(), true, accounts[3].clone()));
    }
    for unit in [&guests[2], &guests[4]] {
        let (first, merged, panes) = to(&unit[0]);
        assert!(!merged && panes.len() == unit.len() && panes[0] == first);
    }
}

/// Equal Pins that a wider scope brings together become one, and the first
/// one's device data stays; different ones of one lineage stay apart.
#[test]
fn equal_copies_of_the_guest_become_one_in_a_wider_scope() {
    let guest = guest(&["Default", "Work"]);
    guest.run(|store| {
        let work = space(store, "Work", "W");
        // One Pin of the App scope becomes a copy of one lineage in each Space.
        set_scope(store, Scope::App);
        pin(store, PinOwner::App, &["both"], None);
        pin(store, PinOwner::App, &["renamed"], None);
        set_scope(store, Scope::Space);
        let copies: Vec<_> = shown_pins(store);
        assert_eq!(copies.len(), 4);
        for pin in &copies {
            let icon = match &pin.owner {
                PinOwner::Space {
                    space: SpaceRef::Default,
                    ..
                } => "first",
                _ => "second",
            };
            store
                .set_pin_icon(store.token(), &pin.id, Some(icon))
                .unwrap();
        }
        let other = copies
            .iter()
            .find(|p| p.title == "renamed" && p.owner == of_space("Work", &work))
            .unwrap();
        let generation = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .generation;
        exec(
            store,
            Command::EditPin(pins::Edit {
                id: other.id.clone(),
                owner: other.owner.clone(),
                scope_generation: generation,
                title: Some("renamed here".into()),
                url: None,
            }),
        );
    });
    let account = account(&["Default", "Work"]);
    account.run(|store| set_scope(store, Scope::App));
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Pin, Fate::Moved), 3);
    assert_eq!(count(&report, Kind::Pin, Fate::Merged), 1);
    account.run(|store| {
        assert_eq!(grid(store), ["app|both", "app|renamed", "app|renamed here"]);
        let icons: Vec<_> = shown_pins(store).into_iter().map(|p| p.icon).collect();
        assert_eq!(
            icons,
            ["first", "first", "second"].map(|icon| Some(icon.to_owned()))
        );
        assert_eq!(
            number(
                store,
                "SELECT count(DISTINCT pin_lineage) FROM tab_rows WHERE row_kind=3"
            ),
            3
        );
    });
}

/// A split of three keeps both of its orders: the panes, and the places of
/// its members in the grid. It is the owner's first Pin, before every other.
#[test]
fn a_split_of_three_keeps_its_grid_and_its_panes() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let orders = |store: &Store<'_, '_>| {
        let pins = shown_pins(store);
        let title = |id: &LocalTabId| pins.iter().find(|p| p.id == *id).unwrap().title.clone();
        let panes: Vec<Vec<String>> = pins
            .iter()
            .map(|p| p.panes.iter().map(title).collect())
            .collect();
        (grid(store), panes)
    };
    let before = guest.run(|store| {
        let generation = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .generation;
        exec(
            store,
            Command::CreatePins(pins::Create {
                owner: of_profile("Default"),
                scope_generation: generation,
                entries: ["a", "b", "c"]
                    .iter()
                    .map(|name| pins::NewPin {
                        title: (*name).into(),
                        url: UrlInput::Serialized(url(name)),
                        partner: None,
                        layout: Some("horizontal".into()),
                        panes: vec![2, 0, 1],
                    })
                    .collect(),
                index: None,
            }),
        );
        orders(store)
    });
    assert_eq!(before.0, ["Default|a", "Default|b", "Default|c"]);
    assert_eq!(before.1, vec![["c", "a", "b"]; 3]);
    moved(&account, &guest, 1);
    account.run(|store| assert_eq!(orders(store), before));
}

/// Splits whose panes are not beside each other in the grid, and Pins alone
/// around them: a split stands where its first member stands, whichever pane
/// that is.
#[test]
fn splits_keep_their_place_among_the_other_pins() {
    let guest = guest(&["Default"]);
    // The unit of each Pin is the first letter of its title.
    let cells = |store: &Store<'_, '_>| -> Vec<char> {
        let mut seen = vec![];
        for line in grid(store) {
            let cell = line.split_once('|').unwrap().1.chars().next().unwrap();
            if !seen.contains(&cell) {
                seen.push(cell);
            }
        }
        seen
    };
    guest.run(|store| {
        let generation = store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .generation;
        // `x` is a split of three and `y` one of four, each with its last
        // member as the first pane; the others are alone.
        let names = [
            "a", "x1", "b", "y1", "x2", "c", "y2", "y3", "x3", "d", "y4", "e",
        ];
        let panes = |name: &str| match &name[..1] {
            "x" => vec![8, 1, 4],
            "y" => vec![10, 6, 7, 3],
            _ => vec![],
        };
        exec(
            store,
            Command::CreatePins(pins::Create {
                owner: of_profile("Default"),
                scope_generation: generation,
                entries: names
                    .iter()
                    .map(|name| pins::NewPin {
                        title: (*name).into(),
                        url: UrlInput::Serialized(url(name)),
                        partner: None,
                        layout: (name.len() > 1).then(|| "horizontal".into()),
                        panes: panes(name),
                    })
                    .collect(),
                index: None,
            }),
        );
        assert_eq!(cells(store), ['a', 'x', 'b', 'y', 'c', 'd', 'e']);
    });
    for scope in [Scope::App, Scope::Profile, Scope::Space] {
        let account = account(&["Default"]);
        account.run(|store| {
            set_scope(store, scope);
            pins_alone(
                store,
                match scope {
                    Scope::App => PinOwner::App,
                    Scope::Profile => of_profile("Default"),
                    Scope::Space => of_space("Default", &default_space()),
                },
                &["own"],
            );
        });
        moved(&account, &guest, 1);
        account.run(|store| {
            assert_eq!(
                cells(store),
                ['o', 'a', 'x', 'b', 'y', 'c', 'd', 'e'],
                "{scope:?}"
            );
            let pins = shown_pins(store);
            let title = |id: &LocalTabId| pins.iter().find(|p| p.id == *id).unwrap().title.clone();
            for pin in pins.iter().filter(|p| p.title == "x1" || p.title == "y1") {
                let panes: Vec<_> = pin.panes.iter().map(title).collect();
                assert_eq!(
                    panes.join(" "),
                    if pin.title == "x1" {
                        "x3 x1 x2"
                    } else {
                        "y4 y2 y3 y1"
                    },
                    "{scope:?}"
                );
            }
        });
    }
}

/// The store admits a Pin of the default Space for another Profile than the
/// Space's. Both have to be able to move, and the Pin keeps its own Profile.
#[test]
fn a_pin_of_another_profile_than_its_spaces_asks_for_both() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Work {
        Shared,
        KeptByTheGuest,
        KeptByTheAccount,
        KeptByBoth,
        GoneInTheAccount,
    }
    for scope in [Scope::App, Scope::Profile, Scope::Space] {
        for work in [
            Work::Shared,
            Work::KeptByTheGuest,
            Work::KeptByTheAccount,
            Work::KeptByBoth,
            Work::GoneInTheAccount,
        ] {
            let case = format!("{scope:?} {work:?}");
            let guest = guest(&["Default", "Work"]);
            guest.run(|store| {
                set_scope(store, Scope::Space);
                pin(store, of_space("Work", &default_space()), &["work"], None);
                pin(store, of_space("Default", &default_space()), &["own"], None);
                let kept = matches!(work, Work::KeptByTheGuest | Work::KeptByBoth);
                reconcile(store, &[("Default", false), ("Work", kept)]);
            });
            let account = if matches!(work, Work::KeptByTheAccount | Work::KeptByBoth) {
                account(&["Default"])
            } else {
                account(&["Default", "Work"])
            };
            account.run(|store| {
                match work {
                    Work::KeptByTheAccount | Work::KeptByBoth => {
                        reconcile(store, &[("Default", false), ("Work", true)])
                    }
                    Work::GoneInTheAccount => reconcile(store, &[("Default", false)]),
                    _ => {}
                }
                set_scope(store, scope);
            });
            let report = moved(&account, &guest, 1);
            // A Pin of the default Space is sent with the Space, whatever its
            // Profile is; one of the App with everything. One of the Profile
            // stays with it.
            let fate = match work {
                Work::Shared => Fate::Moved,
                Work::KeptByTheGuest => Fate::DeviceOnly,
                Work::GoneInTheAccount => Fate::ProfileUnavailable,
                Work::KeptByTheAccount | Work::KeptByBoth if scope == Scope::Profile => Fate::Moved,
                Work::KeptByTheAccount | Work::KeptByBoth => Fate::DeviceOnly,
            };
            let moves = u64::from(fate == Fate::Moved);
            assert_eq!(count(&report, Kind::Pin, Fate::Moved), 1 + moves, "{case}");
            assert_eq!(count(&report, Kind::Pin, fate), 1 + moves, "{case}");
            account.run(|store| {
                let pins = shown_pins(store);
                assert_eq!(pins.len() as u64, 1 + moves, "{case}");
                let owner = |profile: &str| match scope {
                    Scope::App => PinOwner::App,
                    Scope::Profile => of_profile(profile),
                    Scope::Space => of_space(profile, &default_space()),
                };
                for pin in pins {
                    let profile = if pin.title == "work" {
                        "Work"
                    } else {
                        "Default"
                    };
                    assert_eq!(pin.owner, owner(profile), "{case} {}", pin.title);
                }
            });
        }
    }
}

/// A new Pin carries what the device knew of it, and a new lineage.
#[test]
fn a_moved_pin_keeps_its_device_data_and_gets_a_new_lineage() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let lineage = |store: &Store<'_, '_>| -> Vec<u8> {
        store
            .db
            .query_row(
                "SELECT pin_lineage FROM tab_rows WHERE row_kind=3",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let (before, old) = guest.run(|store| {
        let id = pin(store, of_profile("Default"), &["p"], None).remove(0);
        store
            .set_pin_icon(store.token(), &id, Some("picked"))
            .unwrap();
        store.mark_seen(store.token(), &id, 9_000_000).unwrap();
        set_image(store, &id, 0, 9);
        (shown_pins(store).remove(0), lineage(store))
    });
    moved(&account, &guest, 1);
    account.run(|store| {
        let after = shown_pins(store).remove(0);
        assert_ne!(after.id, before.id);
        assert_ne!(lineage(store), old);
        assert_eq!(after.icon.as_deref(), Some("picked"));
        assert_eq!(after.last_seen_ms, before.last_seen_ms);
        assert_eq!(after.images, [true, false]);
        assert_eq!(
            bookmark_cloning::asset(&store.db, after.id.as_str(), 0).unwrap(),
            Some(image(9))
        );
        let intent: Option<Vec<u8>> = store
            .db
            .query_row(
                "SELECT content_intent FROM tab_rows WHERE row_kind=3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            intent.is_some(),
            "an ordinary Pin that waits to be published"
        );
    });
}

/// The account's rule wins for its target, host and path; the others are
/// added in their order, each with a sync identity. Kiosk and Incognito are
/// targets that every store has.
#[test]
fn the_accounts_rule_wins_and_the_others_are_added() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    guest.run(|store| {
        let work = space(store, "Default", "Work");
        for target in [Target::Default, Target::Kiosk, Target::Incognito] {
            rule(store, target.clone(), "both.test", Some("/a"), true);
            rule(store, target.clone(), "z.test", None, true);
            rule(store, target.clone(), "both.test", Some("/b"), false);
            rule(store, target, "a.test", None, false);
        }
        rule(store, Target::Space(work), "both.test", Some("/a"), false);
    });
    account.run(|store| {
        for target in [Target::Default, Target::Kiosk, Target::Incognito] {
            rule(store, target, "both.test", Some("/a"), false);
        }
    });
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Rule, Fate::Merged), 3);
    assert_eq!(count(&report, Kind::Rule, Fate::Moved), 3 * 3 + 1);
    account.run(|store| {
        let work = strip(store)[1].id.clone();
        let of = |target: &Target| -> Vec<(String, Option<String>, bool)> {
            live_rules(store)
                .into_iter()
                .filter(|r| r.target == *target)
                .map(|r| (r.host, r.path_prefix, r.ask))
                .collect()
        };
        let line =
            |host: &str, path: Option<&str>, ask| (host.to_owned(), path.map(str::to_owned), ask);
        for target in [Target::Default, Target::Kiosk, Target::Incognito] {
            assert_eq!(
                of(&target),
                [
                    line("both.test", Some("/a"), false),
                    line("z.test", None, true),
                    line("both.test", Some("/b"), false),
                    line("a.test", None, false),
                ],
                "{target:?}"
            );
        }
        assert_eq!(
            of(&Target::Space(work)),
            [line("both.test", Some("/a"), false)]
        );
        assert_eq!(
            number(
                store,
                "SELECT count(*) FROM url_rules WHERE sync_uuid IS NULL"
            ),
            0
        );
    });
}

/// Writes rows that no command of the core makes, but an import can.
pub(super) fn edit(side: &Side, sql: &str) {
    let db = Connection::open(&side.path).unwrap();
    db.execute_batch(&format!(
        "PRAGMA foreign_keys=OFF; BEGIN; {sql}; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1; COMMIT"
    ))
    .unwrap();
}
/// Makes a Space one of a past Incognito session, which no strip has. It is
/// how a store names a Space that is not there: the store's own references
/// allow no ID without a row.
fn vanish(side: &Side, space: &LocalSpaceId) {
    let (id, gone) = (space.as_str(), "space.incognito.7");
    edit(
        side,
        &format!(
            "UPDATE spaces SET local_id='{gone}' WHERE local_id='{id}';
             UPDATE space_local_state SET local_id='{gone}' WHERE local_id='{id}';
             UPDATE bookmark_roots SET space_ref_id='{gone}' WHERE space_ref_id='{id}';
             UPDATE url_rules SET space_id='{gone}' WHERE space_id='{id}';
             UPDATE tab_rows SET pin_owner_id='{gone}' WHERE pin_owner_id='{id}';
             UPDATE tab_rows SET space_id='{gone}' WHERE space_id='{id}'"
        ),
    );
}

/// What the guest did not show stays behind with a number, and a row that
/// names a missing Space costs nothing but itself.
#[test]
fn what_the_guest_did_not_show_is_left_out_and_counted() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let gone = guest.run(|store| {
        let gone = space(store, "Default", "Gone");
        let held = space(store, "Default", "Held");
        let deleted = space(store, "Default", "Deleted");
        set_scope(store, Scope::Space);
        for (name, id) in [("orphan", &gone), ("held", &held)] {
            pin(store, of_space("Default", id), &[name], None);
            rule(
                store,
                Target::Space(id.clone()),
                &format!("{name}.test"),
                None,
                false,
            );
            let inside = folder(store, &in_space("Default", id), None, "f");
            bookmark(store, &in_space("Default", id), Some(&inside), "b");
        }
        pin(
            store,
            of_space("Default", &default_space()),
            &["kept"],
            None,
        );
        rule(store, Target::Default, "kept.test", None, false);
        delete_space(store, &deleted);
        gone
    });
    vanish(&guest, &gone);
    // An import can leave a hidden Space with its rows.
    edit(&guest, "UPDATE spaces SET visibility=1 WHERE name='Held'");
    let report = moved(&account, &guest, 1);
    account.run(|store| {
        assert_eq!(strip(store).len(), 1);
        assert_eq!(
            grid(store),
            [format!("{}|kept", InitializeAccount::SPACE_NAME)]
        );
        assert_eq!(live_rules(store).len(), 1);
        assert!(tree(store).is_empty());
    });
    for (kind, fate, rows) in [
        (Kind::Pin, Fate::SpaceMissing, 1),
        (Kind::Rule, Fate::SpaceMissing, 1),
        (Kind::Space, Fate::NotShown, 2),
        (Kind::Pin, Fate::NotShown, 1),
        (Kind::Rule, Fate::NotShown, 1),
        (Kind::Folder, Fate::NotShown, 2),
        (Kind::Bookmark, Fate::NotShown, 2),
        (Kind::Pin, Fate::Moved, 1),
        (Kind::Rule, Fate::Moved, 1),
        (Kind::Space, Fate::Merged, 1),
    ] {
        assert_eq!(count(&report, kind, fate), rows, "{kind:?} {fate:?}");
    }
    assert_eq!(report.counts.len(), 10);
}

/// A Pin of a scope that is not in use is not shown, whether its owner is
/// there or not, and never stops the rest.
#[test]
fn a_backup_of_another_scope_is_not_moved() {
    let guest = guest(&["Default"]);
    let gone = guest.run(|store| {
        pin(store, of_profile("Default"), &["shown"], None);
        pin(store, of_profile("Default"), &["beside"], None);
        space(store, "Default", "Gone")
    });
    // A backup row, as a store that changed its scope with a legacy client
    // holds it, here of a Space that is not there.
    edit(
        &guest,
        &format!(
            "UPDATE tab_rows SET space_ref_kind=1,space_id='{0}',pin_owner_kind=2,pin_owner_id='{0}' WHERE title='beside'",
            gone.as_str()
        ),
    );
    vanish(&guest, &gone);
    for scope in [Scope::App, Scope::Profile, Scope::Space] {
        let account = account(&["Default"]);
        account.run(|store| set_scope(store, scope));
        let report = moved(&account, &guest, 1);
        assert_eq!(count(&report, Kind::Pin, Fate::NotShown), 1);
        account.run(|store| assert_eq!(shown_pins(store).len(), 1));
    }
}

/// The Pins of a Profile without a Space: dormant in a guest of the Space
/// scope, shown in one of the Profile scope. An account of the Space scope
/// keeps both dormant, and they come back with its Profile scope.
#[test]
fn pins_of_a_profile_without_a_space_are_carried_dormant() {
    for dormant in [false, true] {
        let guest = guest(&["Default", "Work"]);
        guest.run(|store| {
            pin(store, of_profile("Work"), &["w1", "w2"], None);
            pin(store, of_profile("Work"), &["w3"], None);
            if dormant {
                set_scope(store, Scope::Space);
                assert!(shown_pins(store).is_empty());
            }
        });
        let account_store = account(&["Default", "Work"]);
        account_store.run(|store| set_scope(store, Scope::Space));
        let report = moved(&account_store, &guest, 1);
        assert_eq!(count(&report, Kind::Pin, Fate::Moved), 3);
        assert!(mappings(&account_store, 1).iter().any(
            |m| matches!(m, Mapping::Pin{dormant:true,owner,..} if *owner==of_profile("Work"))
        ));
        account_store.run(|store| {
            assert!(shown_pins(store).is_empty());
            assert_eq!(
                number(
                    store,
                    "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_dormant=1"
                ),
                3
            );
            set_scope(store, Scope::Profile);
            assert_eq!(grid(store), ["Work|w1", "Work|w2", "Work|w3"]);
        });
        // An account of the Profile scope takes what the guest showed.
        let other = account(&["Default", "Work"]);
        if dormant {
            let Transferred::NothingToTransfer(report) =
                other.run(|store| start(store, &guest, 1).unwrap())
            else {
                panic!()
            };
            assert_eq!(count(&report, Kind::Pin, Fate::NotShown), 3);
        } else {
            moved(&other, &guest, 1);
            other.run(|store| assert_eq!(grid(store).len(), 3));
        }
    }
}

/// A Profile that is not on the device keeps its rows out of the account,
/// and the rest moves.
#[test]
fn the_rows_of_an_unavailable_profile_are_left_out() {
    let (guest, account) = (guest(&["Default", "Gone"]), account(&["Default"]));
    guest.run(|store| {
        let gone = space(store, "Gone", "G");
        bookmark(store, &in_space("Gone", &gone), None, "b");
        pin(store, of_profile("Gone"), &["p"], None);
        rule(store, Target::Space(gone), "g.test", None, false);
        bookmark(store, &in_default("Default"), None, "kept");
        reconcile(store, &[("Default", false)]);
    });
    let report = moved(&account, &guest, 1);
    for kind in [Kind::Space, Kind::Bookmark, Kind::Pin, Kind::Rule] {
        assert_eq!(
            count(&report, kind, Fate::ProfileUnavailable),
            1,
            "{kind:?}"
        );
    }
    assert_eq!(count(&report, Kind::Bookmark, Fate::Moved), 1);
    account.run(|store| {
        assert_eq!(strip(store).len(), 1);
        assert_eq!(tree(store).len(), 2);
    });
    assert!(
        !mappings(&account, 1)
            .iter()
            .any(|m| matches!(m, Mapping::Profile { from, .. } if from.as_str() == "Gone"))
    );
}

/// A rule of the default Space names no Profile. It moves although the
/// Profile of the guest's default Space is not on the device any more, as long
/// as no side kept that Profile on the device
/// (`what_a_missing_device_only_profile_left_is_never_published`).
#[test]
fn a_rule_of_the_default_space_outlives_an_ordinary_profile() {
    let (guest, account) = (guest(&["Gone", "Default"]), account(&["Default"]));
    guest.run(|store| {
        bookmark(store, &in_default("Gone"), None, "b");
        rule(store, Target::Default, "r.test", None, false);
        reconcile(store, &[("Default", false)]);
    });
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Space, Fate::ProfileUnavailable), 1);
    assert_eq!(count(&report, Kind::Bookmark, Fate::ProfileUnavailable), 1);
    assert_eq!(count(&report, Kind::Rule, Fate::Moved), 1);
    account.run(|store| assert_eq!(live_rules(store).len(), 1));
}

/// The Spaces of a Profile that stays on the device go to the same Profile.
/// Its Pins never reach another owner, and no Pin of the account's reaches it.
#[test]
fn a_device_only_profile_keeps_its_rows_to_itself() {
    let (guest, account) = (guest(&["Default", "Agent"]), account(&["Default", "Agent"]));
    guest.run(|store| {
        let agent = space(store, "Agent", "A");
        bookmark(store, &in_space("Agent", &agent), None, "b");
        pin(store, of_profile("Agent"), &["agent page"], None);
        pin(store, of_profile("Default"), &["page"], None);
        reconcile(store, &[("Default", false), ("Agent", true)]);
    });
    account.run(|store| {
        set_scope(store, Scope::App);
        reconcile(store, &[("Default", false), ("Agent", true)]);
    });
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Pin, Fate::DeviceOnly), 1);
    account.run(|store| {
        assert_eq!(grid(store), ["app|page"]);
        assert_eq!(tree(store), ["Agent A||b"]);
        assert!(device_only::profile(&store.db, "Agent").unwrap());
    });
}

/// The default Space of a Profile that stays on the device does not go into
/// the account's when another Profile owns that one.
#[test]
fn a_device_only_default_space_stays_out_of_another_profiles() {
    let guest = guest(&["Agent", "Default"]);
    guest.run(|store| {
        bookmark(store, &in_default("Agent"), None, "b");
        rule(store, Target::Default, "r.test", None, false);
        rule(store, Target::Kiosk, "k.test", None, false);
    });
    let other = account(&["Default", "Agent"]);
    other.run(|store| reconcile(store, &[("Default", false), ("Agent", true)]));
    let report = moved(&other, &guest, 1);
    assert_eq!(count(&report, Kind::Space, Fate::DeviceOnly), 1);
    assert_eq!(count(&report, Kind::Bookmark, Fate::DeviceOnly), 1);
    assert_eq!(count(&report, Kind::Rule, Fate::DeviceOnly), 1);
    other.run(|store| {
        assert!(tree(store).is_empty());
        assert_eq!(live_rules(store).len(), 1);
    });
}

/// What the guest kept on this device does not get into the same Profile of
/// an account that syncs it: the default Space included, also when that
/// Profile owns the account's default Space.
#[test]
fn a_profile_that_only_the_guest_keeps_on_the_device_moves_nothing() {
    let guest = guest(&["Agent", "Default"]);
    guest.run(|store| {
        dress(store, &default_space(), "ocean", "#123456");
        let row = bookmark(store, &in_default("Agent"), None, "secret");
        set_image(store, &row, 0, 7);
        rule(store, Target::Default, "secret.test", None, false);
        pin(store, of_profile("Agent"), &["secret pin"], None);
        pin(store, of_profile("Default"), &["page"], None);
        let work = space(store, "Default", "Work");
        bookmark(store, &in_space("Default", &work), None, "kept");
        reconcile(store, &[("Default", false), ("Agent", true)]);
    });
    let account = account(&["Agent", "Default"]);
    let before = account.run(|store| strip(store).remove(0));
    let report = moved(&account, &guest, 1);
    for kind in [Kind::Space, Kind::Bookmark, Kind::Rule, Kind::Pin] {
        assert_eq!(count(&report, kind, Fate::DeviceOnly), 1, "{kind:?}");
    }
    let agent = profile("Agent");
    assert!(
        !mappings(&account, 1)
            .iter()
            .any(|m| matches!(m, Mapping::Profile { from, .. } if *from == agent))
    );
    account.run(|store| {
        assert_eq!(tree(store), ["Default Work||kept"]);
        assert_eq!(strip(store).remove(0).appearance, before.appearance);
        assert_eq!(strip(store).remove(0).color_hex, before.color_hex);
        assert!(live_rules(store).is_empty());
        assert_eq!(number(store, "SELECT count(*) FROM tab_assets"), 0);
        assert_eq!(shown_pins(store).len(), 1);
    });
}

/// The other way round nothing is published: the rows of a Profile that the
/// account keeps on the device go to it and stay on the device.
#[test]
fn a_profile_that_only_the_account_keeps_on_the_device_takes_its_rows() {
    let (guest, account) = (guest(&["Default", "Agent"]), account(&["Default", "Agent"]));
    guest.run(|store| {
        let agent = space(store, "Agent", "A");
        bookmark(store, &in_space("Agent", &agent), None, "b");
        rule(store, Target::Space(agent), "a.test", None, false);
        pin(store, of_profile("Agent"), &["agent page"], None);
    });
    account.run(|store| reconcile(store, &[("Default", false), ("Agent", true)]));
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Space, Fate::Moved), 1);
    account.run(|store| {
        assert_eq!(tree(store), ["Agent A||b"]);
        assert_eq!(live_rules(store).len(), 1);
        assert_eq!(shown_pins(store).len(), 1);
        assert!(device_only::profile(&store.db, "Agent").unwrap());
    });
}

/// The default Space showed the bookmarks of the Profile that owned it. What
/// another Profile has under its own default root was not shown.
#[test]
fn the_default_root_of_another_profile_was_not_shown() {
    let (guest, account) = (guest(&["Default", "Work"]), account(&["Default", "Work"]));
    guest.run(|store| {
        let other = space(store, "Work", "Other");
        let top = folder(store, &in_space("Work", &other), None, "f");
        bookmark(store, &in_space("Work", &other), Some(&top), "hidden");
        bookmark(store, &in_default("Default"), None, "shown");
    });
    // An import can leave such a root; here it takes the tree of the Space.
    edit(
        &guest,
        "UPDATE tab_rows SET space_ref_kind=0,space_id=NULL WHERE profile_id='Work' AND row_kind IN (1,2);
         UPDATE bookmark_roots SET space_ref_kind=0,space_ref_id='' WHERE profile_id='Work'",
    );
    let report = moved(&account, &guest, 1);
    assert_eq!(count(&report, Kind::Folder, Fate::NotShown), 1);
    assert_eq!(count(&report, Kind::Bookmark, Fate::NotShown), 1);
    assert_eq!(count(&report, Kind::Bookmark, Fate::Moved), 1);
    account.run(|store| {
        let tree = tree(store);
        assert_eq!(tree.len(), 2, "{tree:?}");
        assert!(tree.iter().all(|line| !line.contains("hidden")));
    });
}

/// A native Profile that the account did not take in yet holds the transfer,
/// so that its rows are not left behind; one that it knows as gone does not.
#[test]
fn a_profile_that_the_account_does_not_know_yet_is_waited_for() {
    let (guest, account) = (guest(&["Default", "Work"]), account(&["Default"]));
    guest.run(|store| {
        pin(store, of_profile("Work"), &["p"], None);
    });
    let refused = Transferred::Refused(Refusal::TargetNotReady);
    assert_eq!(
        account.run(|store| start(store, &guest, 1).unwrap()),
        refused
    );
    account.run(|store| reconcile(store, &[("Default", false), ("Work", false)]));
    moved(&account, &guest, 1);

    let late = Side::new("staging", 0x71);
    late.run(|store| {
        first_rows(store, &["Default", "Work"]);
        reconcile(store, &[("Default", false)]);
    });
    let Transferred::NothingToTransfer(report) = late.run(|store| start(store, &guest, 1).unwrap())
    else {
        panic!()
    };
    assert_eq!(count(&report, Kind::Pin, Fate::ProfileUnavailable), 1);
}

/// An account whose user deleted the default Space.
fn without_default(profiles: &[&str]) -> Side {
    let side = account(profiles);
    side.run(|store| {
        space(store, "Default", "Home");
        delete_space(store, &default_space());
        assert_eq!(strip(store).len(), 1);
    });
    side
}

/// The account has first rows and no default Space: the guest's is appended
/// like any other Space, with its looks and its own tree, and what hangs on it
/// goes along. No folder is made in either place.
#[test]
fn a_default_space_that_the_account_lacks_is_appended() {
    // Its owner is not the Profile that the account's had.
    let guest = guest(&["Work", "Default"]);
    let (theirs, root) = guest.run(|store| {
        let own = in_default("Work");
        let top = folder(store, &own, None, "f");
        bookmark(store, &own, Some(&top), "a");
        dress(store, &default_space(), "ocean", "#0000ff");
        rule(store, Target::Default, "r.test", None, false);
        set_scope(store, Scope::Space);
        pin(store, of_space("Work", &default_space()), &["p"], None);
        let other = space(store, "Default", "Other");
        bookmark(store, &in_space("Default", &other), None, "b");
        let root = bookmarks(store)
            .into_iter()
            .find(|r| r.parent.is_none() && r.owner == in_default("Work"))
            .unwrap();
        (strip(store).remove(0), root.id)
    });
    for scope in [Scope::Space, Scope::Profile, Scope::App] {
        let account = without_default(&["Default", "Work"]);
        account.run(|store| set_scope(store, scope));
        let report = moved(&account, &guest, 1);
        assert_eq!(count(&report, Kind::Space, Fate::Moved), 2);
        assert_eq!(count(&report, Kind::Space, Fate::Merged), 0);
        account.run(|store| {
            let default = InitializeAccount::SPACE_NAME;
            let after = strip(store);
            let names: Vec<_> = after.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(names, ["Home", default, "Other"]);
            let new = &after[1];
            assert_ne!(new.id, default_space());
            assert_eq!(
                read::Space {
                    id: new.id.clone(),
                    ..theirs.clone()
                },
                *new
            );
            assert!(new.appearance.palette.is_some());
            assert!(edited(store, &new.id));
            assert_eq!(
                sorted(tree(store)),
                sorted(vec![
                    format!("Work {default}||f"),
                    format!("Work {default}|/f|a"),
                    "Default Other||b".to_owned(),
                ])
            );
            let owner = match scope {
                Scope::Space => default,
                Scope::Profile => "Work",
                Scope::App => "app",
            };
            assert_eq!(grid(store), [format!("{owner}|p")]);
            let [rule] = &live_rules(store)[..] else {
                panic!()
            };
            assert_eq!(rule.target, Target::Space(new.id.clone()));
            let new_root = bookmarks(store)
                .into_iter()
                .find(|r| r.parent.is_none() && r.owner == in_space("Work", &new.id))
                .unwrap();
            assert!(mapped(
                store,
                &Mapping::Space {
                    from: default_space(),
                    to: new.id.clone(),
                }
            ));
            assert!(mapped(
                store,
                &Mapping::Bookmark {
                    from: root.clone(),
                    to: new_root.id,
                }
            ));
        });
    }
}
fn mapped(store: &Store<'_, '_>, mapping: &Mapping) -> bool {
    store
        .guest_transfer_mappings(store.token(), history::id(1), 0, usize::MAX)
        .unwrap()
        .contains(mapping)
}

/// An import can leave a root of the default Space in another Profile than the
/// one that owns the Space. The new Space takes the tree of its owner.
#[test]
fn the_appended_default_space_has_the_root_of_its_owner() {
    for (owner, other) in [("Default", "Work"), ("Work", "Default")] {
        let guest = guest(&[owner, other]);
        guest.run(|store| {
            let space = space(store, other, "Other");
            bookmark(store, &in_space(other, &space), None, "hidden");
            bookmark(store, &in_default(owner), None, "shown");
        });
        edit(
            &guest,
            &format!(
                "UPDATE tab_rows SET space_ref_kind=0,space_id=NULL WHERE profile_id='{other}' AND row_kind IN (1,2);
                 UPDATE bookmark_roots SET space_ref_kind=0,space_ref_id='' WHERE profile_id='{other}'"
            ),
        );
        let root = guest.run(|store| {
            bookmarks(store)
                .into_iter()
                .find(|r| r.parent.is_none() && r.owner == in_default(owner))
                .unwrap()
                .id
        });
        let account = without_default(&["Default", "Work"]);
        let report = moved(&account, &guest, 1);
        assert_eq!(count(&report, Kind::Bookmark, Fate::NotShown), 1);
        assert_eq!(count(&report, Kind::Bookmark, Fate::Moved), 1);
        assert!(
            mappings(&account, 1)
                .iter()
                .any(|m| matches!(m, Mapping::Bookmark { from, .. } if *from == root))
        );
        account.run(|store| {
            assert_eq!(
                tree(store),
                [format!("{owner} {}||shown", InitializeAccount::SPACE_NAME)]
            );
        });
    }
}

/// A guest as its first launch made it adds no Space there. Its looks alone
/// are something to keep.
#[test]
fn an_empty_guest_adds_no_space_where_the_default_one_is_missing() {
    let (guest, account) = (guest(&["Default"]), without_default(&["Default"]));
    assert!(matches!(
        account.run(|store| start(store, &guest, 1).unwrap()),
        Transferred::NothingToTransfer(_)
    ));
    let home = account.run(|store| {
        assert_eq!(strip(store).len(), 1);
        strip(store).remove(0).id
    });
    // Its open windows have a place.
    assert!(mappings(&account, 1).contains(&Mapping::Space {
        from: default_space(),
        to: home,
    }));
    guest.run(|store| dress(store, &default_space(), "ocean", "#0000ff"));
    moved(&account, &guest, 2);
    account.run(|store| assert_eq!(strip(store).len(), 2));
}

/// The reasons that keep a Space of the guest behind hold for the appended
/// default Space as well, and its rule stays with it.
#[test]
fn a_default_space_that_the_account_lacks_stays_behind_with_its_profile() {
    for (native, fate) in [
        (&[("Default", false)][..], Fate::ProfileUnavailable),
        (&[("Default", false), ("Work", true)], Fate::DeviceOnly),
    ] {
        let guest = guest(&["Work", "Default"]);
        guest.run(|store| {
            bookmark(store, &in_default("Work"), None, "secret");
            rule(store, Target::Default, "secret.test", None, false);
            let other = space(store, "Default", "Other");
            bookmark(store, &in_space("Default", &other), None, "b");
            reconcile(store, native);
        });
        let account = without_default(&["Default", "Work"]);
        let report = moved(&account, &guest, 1);
        for kind in [Kind::Space, Kind::Bookmark, Kind::Rule] {
            assert_eq!(count(&report, kind, fate), 1, "{fate:?} {kind:?}");
        }
        account.run(|store| {
            assert_eq!(tree(store), ["Default Other||b"]);
            assert!(live_rules(store).is_empty());
            assert_eq!(strip(store).len(), 2);
        });
    }
}

/// More rows than one part takes, with a folder whose children are in two
/// parts, keep their order.
#[test]
fn a_tree_larger_than_one_part_keeps_its_order() {
    let (guest, account) = (guest(&["Default"]), account(&["Default"]));
    let titles: Vec<String> = (0..1_300).map(|i| format!("b{i}")).collect();
    guest.run(|store| {
        let own = in_default("Default");
        let inside = folder(store, &own, None, "f");
        for chunk in titles.chunks(500) {
            exec(store, import(&own, &inside, chunk));
        }
        // Pins in two parts as well, and the split on the border is whole.
        set_scope(store, Scope::App);
        let names: Vec<&str> = titles[..999].iter().map(String::as_str).collect();
        for chunk in names.chunks(500) {
            pins_alone(store, PinOwner::App, chunk);
        }
        pin(store, PinOwner::App, &["left", "right"], None);
    });
    account.run(|store| set_scope(store, Scope::App));
    moved(&account, &guest, 1);
    account.run(|store| {
        let lines = tree(store);
        assert_eq!(lines.len(), 1_302);
        for (line, title) in lines[2..].iter().zip(&titles) {
            assert!(line.ends_with(&format!("/{FOLDER}/f|{title}")), "{line}");
        }
        let sources = "SELECT count(*) FROM tab_rows WHERE row_kind=1 AND source=2";
        assert_eq!(number(store, sources), 1_300);
        let pins = shown_pins(store);
        assert_eq!(pins.len(), 1_001);
        for (pin, title) in pins.iter().zip(&titles[..999]) {
            assert_eq!(&pin.title, title);
        }
        assert_eq!(pins[999].partner.as_ref(), Some(&pins[1_000].id));
        assert_eq!(pins[1_000].partner.as_ref(), Some(&pins[999].id));
    });
}
