//! The core's side of the comparison of what is shown
//! (`docs/import-as-shown.md`, "Comparison of what is shown"): what a store
//! shows, as the neutral value [`phi_core::legacy_shown::Shown`], read
//! through the reads that a host's queries use, so that a wrong read path is
//! found as well as a wrong import.
//!
//! [`of_store`] reads a mounted store with [`Store::read`] and
//! [`Store::read_row_images`]. [`of_target`] reads an import's target before
//! a mount exists, with the same queries (`data::read::shown`,
//! `data::images::pane_image`), for the verification of the import.
//!
//! The host's rules after its read are applied as the Mac host applies them:
//! a window of a strip Space shows the tree of that Space's owner (the default
//! tree for the default Space), the root's children at the top; a Pin
//! collection is grouped into the grid's cells from its links; a primary
//! image is drawn only when it is encoded and not too large; a rule's target
//! is named by the host's target ID.
use crate::data::{
    self, MountToken, Store,
    images::{MAX_IMAGE_ROWS, PaneImage, RowImages},
    read::{self, Content, Family},
};
use phi_core::{
    bookmarks::creation::LocalAsset,
    commands::SpaceRef,
    ids::LocalTabId,
    legacy_shown::{
        Cell, DEFAULT_SPACE, GridPin, INCOGNITO_PREFIX, Item, KIOSK_TARGET, Layout, Node, Pin,
        PinOwner, PinScope, Rule, RuleGroup, Shown, Space, SplitPanes, Tree, cells,
        displayed_title, image_digest, pin_owners, rule_target_live,
    },
    pins::{Owner, Scope},
    rules::Target,
};
use rusqlite::Connection;
use std::collections::{BTreeMap, HashMap};

#[cfg(test)]
#[path = "migration_shown_tests.rs"]
mod tests;

/// What the mounted `store` shows.
pub fn of_store(store: &Store, token: MountToken) -> Result<Shown, data::Error> {
    let read = |family| store.read(token, family).map(|s| s.content);
    let Content::Spaces { strip, .. } = read(Family::Spaces)? else {
        return Err(data::Error::InvalidData);
    };
    let Content::Pins { scope, pins, .. } = read(Family::Pins)? else {
        return Err(data::Error::InvalidData);
    };
    let Content::Bookmarks(bookmarks) = read(Family::Bookmarks)? else {
        return Err(data::Error::InvalidData);
    };
    let Content::Rules(rules) = read(Family::Rules)? else {
        return Err(data::Error::InvalidData);
    };
    let families = read::Shown {
        strip,
        scope,
        pins,
        bookmarks,
        rules,
    };
    assemble(families, |ids| {
        let mut images = Vec::with_capacity(ids.len());
        while images.len() < ids.len() {
            let end = ids.len().min(images.len() + MAX_IMAGE_ROWS);
            let answer = store.read_row_images(token, &ids[images.len()..end])?;
            if answer.rows.is_empty() {
                return Err(data::Error::InvalidData);
            }
            images.extend(answer.rows.into_iter().map(|row| match row {
                RowImages::Found {
                    panes: [primary, _],
                    ..
                } => primary,
                RowImages::NotFound => PaneImage::Absent,
            }));
        }
        Ok(images)
    })
}

/// What the store in `db` shows once mounted: the target of an import,
/// before its activation.
pub fn of_target(db: &Connection) -> Result<Shown, data::Error> {
    assemble(read::shown(db)?, |ids| {
        ids.iter()
            .map(|id| data::images::pane_image(db, id.as_str(), 0))
            .collect()
    })
}

/// The image that the host draws from a primary pane: encoded bytes only.
fn drawn(image: &PaneImage) -> Option<[u8; 32]> {
    match image {
        PaneImage::Image(LocalAsset::Encoded(bytes)) => image_digest(Some(bytes)),
        _ => None,
    }
}

fn assemble(
    families: read::Shown,
    images: impl FnOnce(&[LocalTabId]) -> Result<Vec<PaneImage>, data::Error>,
) -> Result<Shown, data::Error> {
    let read::Shown {
        strip,
        scope,
        pins,
        bookmarks,
        rules,
    } = families;
    // The primary images of the rows that hold one, in one batch.
    let wanted: Vec<LocalTabId> = bookmarks
        .iter()
        .filter(|b| !b.folder && b.images[0])
        .map(|b| b.id.clone())
        .chain(pins.iter().filter(|p| p.images[0]).map(|p| p.id.clone()))
        .collect();
    let answered = if wanted.is_empty() {
        Vec::new()
    } else {
        images(&wanted)?
    };
    if answered.len() != wanted.len() {
        return Err(data::Error::InvalidData);
    }
    let favicons: HashMap<&str, Option<[u8; 32]>> = wanted
        .iter()
        .map(LocalTabId::as_str)
        .zip(answered.iter().map(drawn))
        .collect();
    let favicon = |id: &LocalTabId| favicons.get(id.as_str()).copied().flatten();

    let spaces: Vec<Space> = strip
        .iter()
        .map(|s| Space {
            id: s.id.as_str().to_owned(),
            profile: s.profile.as_str().to_owned(),
            name: s.name.clone(),
            color_hex: s.color_hex.clone(),
            icon_name: s.icon_name.clone(),
        })
        .collect();

    // The rows listed after each parent, in the read's order, and the root
    // of each owner.
    let mut children: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut roots: Vec<usize> = Vec::new();
    for (index, row) in bookmarks.iter().enumerate() {
        match &row.parent {
            Some(parent) => children.entry(parent.as_str()).or_default().push(index),
            None => roots.push(index),
        }
    }
    let mut trees = BTreeMap::new();
    for space in &spaces {
        let root = roots.iter().copied().find(|&r| {
            let owner = &bookmarks[r].owner;
            owner.profile.as_str() == space.profile
                && match &owner.space {
                    SpaceRef::Default => space.id == DEFAULT_SPACE,
                    SpaceRef::Space(id) => id.as_str() == space.id,
                }
        });
        let mut tree = Tree::default();
        if let Some(root) = root {
            let mut stack: Vec<(usize, Option<usize>)> = children
                .get(bookmarks[root].id.as_str())
                .map(|kids| kids.iter().rev().map(|&k| (k, None)).collect())
                .unwrap_or_default();
            while let Some((row, parent)) = stack.pop() {
                let b = &bookmarks[row];
                let title = displayed_title(&b.title, b.override_title.as_deref());
                let item = if b.folder {
                    Item::Folder {
                        title,
                        icon: b.icon.clone(),
                    }
                } else {
                    Item::Bookmark {
                        title,
                        url: b.url.clone(),
                        favicon: favicon(&b.id),
                        split: b
                            .secondary_url
                            .as_ref()
                            .filter(|u| !u.is_empty())
                            .map(|url| SplitPanes {
                                second_url: url.clone(),
                                second_title: b.secondary_title.clone(),
                                extra: b
                                    .extra_panes
                                    .iter()
                                    .map(|p| (p.url.clone(), p.title.clone()))
                                    .collect(),
                                layout: Layout::shown(b.layout.as_deref()),
                            }),
                    }
                };
                let node = tree.nodes.len();
                tree.nodes.push(Node {
                    handle: b.id.as_str().to_owned(),
                    item,
                    children: Vec::new(),
                });
                match parent {
                    Some(p) => tree.nodes[p].children.push(node),
                    None => tree.top.push(node),
                }
                if b.folder
                    && let Some(kids) = children.get(b.id.as_str())
                {
                    stack.extend(kids.iter().rev().map(|&k| (k, Some(node))));
                }
            }
        }
        trees.insert(space.id.clone(), tree);
    }

    let pin_scope = match scope {
        Scope::App => PinScope::App,
        Scope::Profile => PinScope::Profile,
        Scope::Space => PinScope::Space,
    };
    let mut collections: BTreeMap<PinOwner, Vec<GridPin>> = BTreeMap::new();
    for pin in &pins {
        let owner = match &pin.owner {
            Owner::App => PinOwner::App,
            Owner::Profile(profile) => PinOwner::Profile(profile.as_str().to_owned()),
            Owner::Space { profile, space } => PinOwner::Space {
                profile: profile.as_str().to_owned(),
                space: match space {
                    SpaceRef::Default => DEFAULT_SPACE.to_owned(),
                    SpaceRef::Space(id) => id.as_str().to_owned(),
                },
            },
        };
        collections.entry(owner).or_default().push(GridPin {
            id: pin.id.as_str().to_owned(),
            partner: pin.partner.as_ref().map(|p| p.as_str().to_owned()),
            listed: pin.panes.iter().map(|p| p.as_str().to_owned()).collect(),
            layout: pin.layout.clone(),
            pin: Pin {
                handle: pin.id.as_str().to_owned(),
                title: pin.title.clone(),
                url: pin.url.clone(),
                icon: pin.icon.clone(),
                favicon: favicon(&pin.id),
            },
        });
    }
    let shown_pins: BTreeMap<PinOwner, Vec<Cell>> = pin_owners(pin_scope, &spaces)
        .into_iter()
        .map(|owner| {
            let collection = collections.remove(&owner).unwrap_or_default();
            (owner, cells(collection))
        })
        .collect();

    let mut groups: BTreeMap<String, RuleGroup> = BTreeMap::new();
    for rule in &rules {
        let target = match &rule.target {
            Target::Default => DEFAULT_SPACE.to_owned(),
            Target::Space(id) => id.as_str().to_owned(),
            Target::Kiosk => KIOSK_TARGET.to_owned(),
            Target::Incognito => INCOGNITO_PREFIX.to_owned(),
        };
        let group = groups.entry(target.clone()).or_insert_with(|| RuleGroup {
            enabled: rule_target_live(&target, &spaces),
            rules: Vec::new(),
        });
        group.rules.push(Rule {
            handle: rule.id.as_str().to_owned(),
            host: rule.host.clone(),
            path_prefix: rule.path_prefix.clone(),
            ask: rule.ask,
        });
    }

    Ok(Shown {
        spaces,
        trees,
        pin_scope,
        pins: shown_pins,
        rules: groups,
    })
}
