//! Local-delete cancellation needs actual reconstruction before clearing intent.
use super::*;

/// Native A9 uses physical descendants of remote deaths in this page, including
/// traversal through unsigned folders. Local pending deletes are not this set.
pub(super) fn descendants(
    rows: &[materialization::Row],
    deaths: &BTreeSet<BookmarkUuid>,
) -> BTreeSet<BookmarkUuid> {
    let mut children = BTreeMap::<&LocalTabId, Vec<&materialization::Row>>::new();
    for row in rows {
        if let Some(parent) = &row.tree.parent {
            children.entry(parent).or_default().push(row);
        }
    }
    let mut stack: Vec<_> = rows
        .iter()
        .filter(|row| row.identity.as_ref().is_some_and(|id| deaths.contains(id)))
        .map(|row| &row.tree.id)
        .collect();
    let mut seen = BTreeSet::new();
    let mut out = BTreeSet::new();
    while let Some(parent) = stack.pop() {
        if !seen.insert(parent) {
            continue;
        }
        for child in children.get(parent).into_iter().flatten() {
            if let Some(id) = &child.identity {
                out.insert(id.clone());
            }
            stack.push(&child.tree.id);
        }
    }
    out
}

/// An arrival equal to the baseline cancels a deletion whose decision is older
/// than the entity. The logical plan then holds no step and no new baseline for
/// it, although its row has to be made again: the baseline itself is landed.
pub(super) fn land_equal_baselines(
    plan: &mut landing::Plan,
    cursors: &BTreeMap<BookmarkUuid, state::Cursor>,
) -> Result<(), Error> {
    let stepped: BTreeSet<_> = plan.steps.iter().map(|step| &step.identity).collect();
    for id in &plan.cancelled_deletes {
        if stepped.contains(id) || plan.rebaselined.contains_key(id) {
            continue;
        }
        let baseline = cursors.get(id).and_then(|c| c.baseline.clone());
        plan.rebaselined
            .insert(id.clone(), baseline.ok_or(Error::InvalidData)?);
    }
    Ok(())
}

/// A missing parent override means use the merged payload's parent. Native A9
/// only tests an explicit override; the Store must also test that effective
/// destination before granting cancellation inside this page's deleted subtree.
pub(super) fn enforce_deleted_destination(
    plan: &mut landing::Plan,
    subtree: &BTreeSet<BookmarkUuid>,
) -> Result<(), Error> {
    let mut destinations = BTreeMap::new();
    for step in &plan.steps {
        match &step.action {
            landing::Action::Claim {
                payload, parent, ..
            }
            | landing::Action::Create {
                payload, parent, ..
            }
            | landing::Action::Move {
                payload, parent, ..
            } => {
                destinations.insert(&step.identity, (payload, parent.as_deref()));
            }
            landing::Action::Update { payload } => {
                destinations
                    .entry(&step.identity)
                    .or_insert((payload, None));
            }
            landing::Action::Delete => {}
        }
    }
    for (id, payload) in &plan.rebaselined {
        destinations.entry(id).or_insert((payload, None));
    }
    let mut blocked = BTreeSet::new();
    for id in &plan.cancelled_deletes {
        let (payload, parent) = destinations.get(id).ok_or(Error::InvalidData)?;
        let b = decoded(payload, id)?;
        let parent = parent.unwrap_or_else(|| value(&b.parent_uuid).str());
        if subtree.contains(id)
            || BookmarkUuid::new(parent.into()).is_ok_and(|p| subtree.contains(&p))
        {
            blocked.insert(id.clone());
        }
    }
    plan.steps.retain(|step| !blocked.contains(&step.identity));
    for id in blocked {
        plan.cancelled_deletes.remove(&id);
        plan.rebaselined.remove(&id);
        plan.lifted.remove(&id);
        plan.must_republish.remove(&id);
        plan.superseded_by_delete.insert(id);
    }
    Ok(())
}

/// The native logical plan can rebaseline equal visible values without a row
/// operation. A cancelled local delete has no row: the common Store must create
/// it before allowing that baseline or clearing its pending deletion.
pub(super) fn recreate_timestamp_only(
    plan: &mut landing::Plan,
    cursors: &BTreeMap<BookmarkUuid, state::Cursor>,
) -> Result<(), Error> {
    let stepped: BTreeSet<_> = plan
        .steps
        .iter()
        .map(|step| step.identity.clone())
        .collect();
    for id in &plan.cancelled_deletes {
        if cursors.get(id).ok_or(Error::InvalidData)?.local.is_some() || stepped.contains(id) {
            continue;
        }
        let payload = plan.rebaselined.remove(id).ok_or(Error::InvalidData)?;
        let rank = value(&decoded(&payload, id)?.rank).str().to_owned();
        plan.steps.push(landing::Step {
            identity: id.clone(),
            action: landing::Action::Create {
                payload,
                rank,
                parent: None,
            },
        });
    }
    Ok(())
}
