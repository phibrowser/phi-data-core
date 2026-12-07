//! Whole-component local pairing without deleting or re-identifying any pin.
use super::*;
use crate::bookmarks::editing::Patch;
use std::collections::BTreeMap;

/// The desired split of `id`: unsplit (no `partner`, no `panes`), a pair
/// (`partner`), or a split of three or four panes (`panes`, the members in
/// pane order, `id` included). A pair has exactly one encoding, the partner
/// form: a `panes` list of two is refused, as are a list with `partner`, a
/// list of one or more than four, a duplicate and a list without `id`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetPinSplit {
    pub id: LocalTabId,
    pub owner: Owner,
    pub scope_generation: crate::ids::Generation,
    pub partner: Option<LocalTabId>,
    pub layout: Patch<String>,
    pub panes: Vec<LocalTabId>,
}

/// Where a binding's local layout comes from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BindingLayout {
    /// A solo: the layout is cleared.
    Cleared,
    /// A pair member under `Patch::Keep`: the row keeps its own layout.
    Own,
    /// A member of a wider split under `Patch::Keep`: every member takes the
    /// current layout of the command's own row, so the members stay equal.
    Of(LocalTabId),
    Set(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitBinding {
    pub id: LocalTabId,
    pub partner: Option<LocalTabId>,
    /// Membership in the requested split of three or four panes.
    pub unit: Option<(LocalTabId, u8)>,
    pub layout: BindingLayout,
}

/// Collects the complete current units (pairs and wider splits) of every
/// named row, dissolves them all, then binds the requested shape; every other
/// collected row becomes a solo. Includes unchanged bindings so the executor
/// can compare local layouts. Every row/asset/identity is retained; the caller
/// stamps only changed wire fields.
pub fn plan_split(
    snapshot: &Snapshot<'_>,
    command: &SetPinSplit,
) -> Result<Vec<SplitBinding>, Error> {
    if command.partner.as_ref() == Some(&command.id)
        || (command.partner.is_none()
            && command.panes.is_empty()
            && matches!(command.layout, Patch::Set(_)))
    {
        return Err(Error::InvalidEdit);
    }
    if !command.panes.is_empty() {
        let members: BTreeSet<_> = command.panes.iter().collect();
        if command.partner.is_some()
            || !(3..=4).contains(&command.panes.len())
            || members.len() != command.panes.len()
            || !members.contains(&command.id)
        {
            return Err(Error::InvalidEdit);
        }
    }
    let collection = snapshot.collection(&command.owner)?;
    let mut bindings = BTreeMap::new();
    for named in std::iter::once(&command.id)
        .chain(command.partner.iter())
        .chain(command.panes.iter())
    {
        for row in snapshot.unit(&collection, named, None, false)? {
            bindings.insert(row.id.clone(), (None, None, BindingLayout::Cleared));
        }
    }
    if let Some(partner) = &command.partner {
        let layout = match &command.layout {
            // M5 slice S6j5 (the implementer's correction under the
            // coordinator's ruling): both halves of the pair take the current
            // layout of its anchor (`split_wire::anchors_pair`, the half whose
            // layout decides the pair on receipt), so a new pair never holds
            // two layouts. The Mac's own command always states a layout
            // (`LocalStore.updatePinnedSplit(guids:layout:)` writes it to
            // every member), so it never forms such a pair either.
            Patch::Keep => {
                let lineage = |id: &LocalTabId| {
                    collection
                        .iter()
                        .find(|r| &r.id == id)
                        .map(|r| r.lineage.as_str().to_owned())
                        .ok_or(Error::SourceNotFound)
                };
                if crate::split_wire::anchors_pair(&lineage(&command.id)?, &lineage(partner)?) {
                    BindingLayout::Of(command.id.clone())
                } else {
                    BindingLayout::Of(partner.clone())
                }
            }
            Patch::Clear => BindingLayout::Cleared,
            Patch::Set(layout) => BindingLayout::Set(layout.clone()),
        };
        bindings.insert(
            command.id.clone(),
            (Some(partner.clone()), None, layout.clone()),
        );
        bindings.insert(partner.clone(), (Some(command.id.clone()), None, layout));
    }
    if let Some(anchor) = command.panes.first() {
        let layout = match &command.layout {
            Patch::Keep => BindingLayout::Of(command.id.clone()),
            Patch::Clear => BindingLayout::Cleared,
            Patch::Set(layout) => BindingLayout::Set(layout.clone()),
        };
        for (member, slot) in command.panes.iter().zip(0_u8..) {
            bindings.insert(
                member.clone(),
                (None, Some((anchor.clone(), slot)), layout.clone()),
            );
        }
    }
    Ok(bindings
        .into_iter()
        .map(|(id, (partner, unit, layout))| SplitBinding {
            id,
            partner,
            unit,
            layout,
        })
        .collect())
}
