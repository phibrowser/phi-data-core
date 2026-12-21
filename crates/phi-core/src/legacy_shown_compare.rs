//! The comparison of two [`Shown`] values: counts of differences by surface
//! and kind, with no content.
//!
//! Each ordered list (the strip, the siblings of a folder, a Pin grid, the
//! rules of a target) is aligned in four passes. Items with equal content
//! pair first, in order; then items that agree on a weaker key (a bookmark's
//! address, a folder's title, a Space's ID, a rule's host and path) pair as
//! changed content. The pairs that keep their relative order are the longest
//! increasing subsequence of their new places; every other pair counts as a
//! changed place, so one moved item counts once and does not shift the
//! rest. Last, in the gap between two pairs that stayed in place, unpaired
//! items of one class (folder or bookmark, single Pin or split) pair in order
//! as changed content. What is left is missing (only in the old value) or
//! extra (only in the new one).
//!
//! A bookmark tree is compared level by level. What a level leaves unpaired
//! is then matched across the whole tree, so a bookmark that moved into
//! another folder counts as one changed place; an item that matches nothing
//! counts once and its children are matched again on their own.
//!
//! Every pass is a hash lookup or the subsequence search, O(n log n) in the
//! items of a list, so a comparison of two values is bounded by their size.
use super::*;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;

/// A surface of the comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Surface {
    Space,
    Bookmark,
    Pin,
    /// A cell of the Pin grid that holds a split.
    Split,
    Rule,
}

impl Surface {
    pub const ALL: [Self; 5] = [
        Self::Space,
        Self::Bookmark,
        Self::Pin,
        Self::Split,
        Self::Rule,
    ];
    /// The host schema's `MigrationShownSurface` value.
    pub fn code(self) -> u64 {
        self as u64 + 1
    }
}

/// A kind of difference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Kind {
    /// Shown before, not after.
    Missing,
    /// Shown after, not before.
    Extra,
    /// Shown in both, with other content.
    Content,
    /// Shown in both, at another place or in another order.
    Place,
}

impl Kind {
    pub const ALL: [Self; 4] = [Self::Missing, Self::Extra, Self::Content, Self::Place];
    /// The host schema's `MigrationShownDifferenceKind` value.
    pub fn code(self) -> u64 {
        self as u64 + 1
    }
}

/// The number of differences of each surface and kind.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Differences {
    counts: [[u64; 4]; 5],
}

impl Differences {
    pub fn count(&self, surface: Surface, kind: Kind) -> u64 {
        self.counts[surface as usize][kind as usize]
    }
    pub fn total(&self) -> u64 {
        self.counts
            .iter()
            .flatten()
            .fold(0u64, |sum, n| sum.saturating_add(*n))
    }
    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }
    /// The counts that are not zero, in surface and kind order.
    pub fn nonzero(&self) -> Vec<(Surface, Kind, u64)> {
        Surface::ALL
            .into_iter()
            .flat_map(|s| Kind::ALL.into_iter().map(move |k| (s, k)))
            .map(|(s, k)| (s, k, self.count(s, k)))
            .filter(|(_, _, n)| *n > 0)
            .collect()
    }
    fn add(&mut self, surface: Surface, kind: Kind) {
        let slot = &mut self.counts[surface as usize][kind as usize];
        *slot = slot.saturating_add(1);
    }
}

/// The differences between what `old` showed and what `new` shows.
pub fn compare(old: &Shown, new: &Shown) -> Differences {
    let mut sink = Sink {
        counts: Differences::default(),
        names: None,
    };
    run(old, new, &mut sink);
    sink.counts
}

/// For tests and debugging only: the differences, and one line naming each
/// counted item by its handle and title (at most `limit` lines). The lines
/// hold user content: they are never logged or returned to a host.
#[doc(hidden)]
pub fn explain(old: &Shown, new: &Shown, limit: usize) -> (Differences, Vec<String>) {
    let mut sink = Sink {
        counts: Differences::default(),
        names: Some((limit, Vec::new())),
    };
    run(old, new, &mut sink);
    (sink.counts, sink.names.map(|(_, n)| n).unwrap_or_default())
}

struct Sink {
    counts: Differences,
    names: Option<(usize, Vec<String>)>,
}

impl Sink {
    fn note(&mut self, surface: Surface, kind: Kind, name: impl FnOnce() -> String) {
        self.counts.add(surface, kind);
        if let Some((limit, names)) = &mut self.names
            && names.len() < *limit
        {
            names.push(format!("{surface:?} {kind:?}: {}", name()));
        }
    }
}

fn run(old: &Shown, new: &Shown, sink: &mut Sink) {
    spaces(&old.spaces, &new.spaces, sink);
    let ids: BTreeSet<&String> = old.trees.keys().chain(new.trees.keys()).collect();
    let empty = Tree::default();
    for id in ids {
        trees(
            old.trees.get(id).unwrap_or(&empty),
            new.trees.get(id).unwrap_or(&empty),
            sink,
        );
    }
    if old.pin_scope != new.pin_scope {
        sink.note(Surface::Pin, Kind::Content, || {
            format!("scope {:?} -> {:?}", old.pin_scope, new.pin_scope)
        });
    }
    let owners: BTreeSet<&PinOwner> = old.pins.keys().chain(new.pins.keys()).collect();
    for owner in owners {
        grid(
            old.pins.get(owner).map_or(&[][..], Vec::as_slice),
            new.pins.get(owner).map_or(&[][..], Vec::as_slice),
            sink,
        );
    }
    let targets: BTreeSet<&String> = old.rules.keys().chain(new.rules.keys()).collect();
    let none = RuleGroup::default();
    for target in targets {
        let (a, b) = (
            old.rules.get(target).unwrap_or(&none),
            new.rules.get(target).unwrap_or(&none),
        );
        if old.rules.contains_key(target)
            && new.rules.contains_key(target)
            && a.enabled != b.enabled
        {
            sink.note(Surface::Rule, Kind::Content, || {
                format!("target {target} enabled")
            });
        }
        rules(&a.rules, &b.rules, sink);
    }
}

/// The keys of one item of a list.
struct Keys<K, W> {
    exact: K,
    weak: Option<W>,
    class: u8,
}

struct Pair {
    old: usize,
    new: usize,
    same: bool,
    moved: bool,
}

#[derive(Default)]
struct Aligned {
    pairs: Vec<Pair>,
    missing: Vec<usize>,
    extra: Vec<usize>,
}

fn align<K: Hash + Eq, W: Hash + Eq>(
    old: &[Keys<K, W>],
    new: &[Keys<K, W>],
    gaps: bool,
) -> Aligned {
    let mut partner_of_old: Vec<Option<(usize, bool)>> = vec![None; old.len()];
    let mut taken = vec![false; new.len()];
    let mut exact: HashMap<&K, VecDeque<usize>> = HashMap::new();
    for (j, keys) in new.iter().enumerate() {
        exact.entry(&keys.exact).or_default().push_back(j);
    }
    for (i, keys) in old.iter().enumerate() {
        if let Some(j) = exact.get_mut(&keys.exact).and_then(VecDeque::pop_front) {
            partner_of_old[i] = Some((j, true));
            taken[j] = true;
        }
    }
    let mut weak: HashMap<&W, VecDeque<usize>> = HashMap::new();
    for (j, keys) in new.iter().enumerate() {
        if let (false, Some(w)) = (taken[j], &keys.weak) {
            weak.entry(w).or_default().push_back(j);
        }
    }
    for (i, keys) in old.iter().enumerate() {
        if partner_of_old[i].is_none()
            && let Some(j) = keys
                .weak
                .as_ref()
                .and_then(|w| weak.get_mut(w))
                .and_then(VecDeque::pop_front)
        {
            partner_of_old[i] = Some((j, false));
            taken[j] = true;
        }
    }
    let paired: Vec<(usize, usize, bool)> = partner_of_old
        .iter()
        .enumerate()
        .filter_map(|(i, p)| p.map(|(j, same)| (i, j, same)))
        .collect();
    let kept = increasing(&paired.iter().map(|p| p.1).collect::<Vec<_>>());
    let mut out = Aligned::default();
    for (n, &(i, j, same)) in paired.iter().enumerate() {
        out.pairs.push(Pair {
            old: i,
            new: j,
            same,
            moved: !kept[n],
        });
    }
    if gaps {
        // The gap of an unpaired item: the number of pairs in place before it.
        let anchors: Vec<(usize, usize)> = paired
            .iter()
            .zip(&kept)
            .filter(|(_, k)| **k)
            .map(|(p, _)| (p.0, p.1))
            .collect();
        let gap_old = |i: usize| anchors.partition_point(|a| a.0 < i);
        let gap_new = |j: usize| anchors.partition_point(|a| a.1 < j);
        let mut waiting: HashMap<(usize, u8), VecDeque<usize>> = HashMap::new();
        for (j, keys) in new.iter().enumerate() {
            if !taken[j] {
                waiting
                    .entry((gap_new(j), keys.class))
                    .or_default()
                    .push_back(j);
            }
        }
        for (i, keys) in old.iter().enumerate() {
            if partner_of_old[i].is_none()
                && let Some(j) = waiting
                    .get_mut(&(gap_old(i), keys.class))
                    .and_then(VecDeque::pop_front)
            {
                partner_of_old[i] = Some((j, false));
                taken[j] = true;
                out.pairs.push(Pair {
                    old: i,
                    new: j,
                    same: false,
                    moved: false,
                });
            }
        }
    }
    out.missing = (0..old.len())
        .filter(|&i| partner_of_old[i].is_none())
        .collect();
    out.extra = (0..new.len()).filter(|&j| !taken[j]).collect();
    out
}

/// Which members of `values` are on one longest strictly increasing
/// subsequence (patience sorting, O(n log n)).
fn increasing(values: &[usize]) -> Vec<bool> {
    let mut tails: Vec<usize> = Vec::new();
    let mut previous: Vec<Option<usize>> = vec![None; values.len()];
    for (n, &v) in values.iter().enumerate() {
        let at = tails.partition_point(|&t| values[t] < v);
        if at > 0 {
            previous[n] = Some(tails[at - 1]);
        }
        if at == tails.len() {
            tails.push(n);
        } else {
            tails[at] = n;
        }
    }
    let mut kept = vec![false; values.len()];
    let mut at = tails.last().copied();
    while let Some(n) = at {
        kept[n] = true;
        at = previous[n];
    }
    kept
}

fn spaces(old: &[Space], new: &[Space], sink: &mut Sink) {
    let keys = |list: &[Space]| -> Vec<Keys<String, ()>> {
        list.iter()
            .map(|s| Keys {
                exact: s.id.clone(),
                weak: None,
                class: 0,
            })
            .collect()
    };
    let aligned = align(&keys(old), &keys(new), false);
    for pair in &aligned.pairs {
        let (a, b) = (&old[pair.old], &new[pair.new]);
        if (&a.profile, &a.name, &a.color_hex, &a.icon_name)
            != (&b.profile, &b.name, &b.color_hex, &b.icon_name)
        {
            sink.note(Surface::Space, Kind::Content, || {
                format!("{} {}", a.id, a.name)
            });
        }
        if pair.moved {
            sink.note(Surface::Space, Kind::Place, || {
                format!("{} {}", a.id, a.name)
            });
        }
    }
    for &i in &aligned.missing {
        sink.note(Surface::Space, Kind::Missing, || {
            format!("{} {}", old[i].id, old[i].name)
        });
    }
    for &j in &aligned.extra {
        sink.note(Surface::Space, Kind::Extra, || {
            format!("{} {}", new[j].id, new[j].name)
        });
    }
}

fn node_keys<'t>(tree: &'t Tree, nodes: &[usize]) -> Vec<Keys<&'t Item, (bool, &'t str)>> {
    nodes
        .iter()
        .map(|&n| {
            let item = &tree.nodes[n].item;
            let weak = match item {
                Item::Folder { title, .. } => (true, title.as_str()),
                Item::Bookmark { url, .. } => (false, url.as_str()),
            };
            Keys {
                exact: item,
                weak: Some(weak),
                class: u8::from(item.is_folder()),
            }
        })
        .collect()
}

fn node_name(tree: &Tree, n: usize) -> String {
    let node = &tree.nodes[n];
    match &node.item {
        Item::Folder { title, .. } => format!("{} folder {title}", node.handle),
        Item::Bookmark { title, url, .. } => format!("{} {title} <{url}>", node.handle),
    }
}

fn trees(old: &Tree, new: &Tree, sink: &mut Sink) {
    let mut stack: Vec<(Vec<usize>, Vec<usize>)> = vec![(old.top.clone(), new.top.clone())];
    let mut left_old: Vec<usize> = Vec::new();
    let mut left_new: Vec<usize> = Vec::new();
    loop {
        while let Some((a, b)) = stack.pop() {
            let aligned = align(&node_keys(old, &a), &node_keys(new, &b), true);
            for pair in &aligned.pairs {
                let (i, j) = (a[pair.old], b[pair.new]);
                if !pair.same {
                    sink.note(Surface::Bookmark, Kind::Content, || node_name(old, i));
                }
                if pair.moved {
                    sink.note(Surface::Bookmark, Kind::Place, || node_name(old, i));
                }
                stack.push((old.nodes[i].children.clone(), new.nodes[j].children.clone()));
            }
            left_old.extend(aligned.missing.iter().map(|&x| a[x]));
            left_new.extend(aligned.extra.iter().map(|&x| b[x]));
        }
        if left_old.is_empty() && left_new.is_empty() {
            break;
        }
        // Across the tree: what a level left unpaired moved elsewhere.
        let aligned = align(
            &node_keys(old, &left_old),
            &node_keys(new, &left_new),
            false,
        );
        if aligned.pairs.is_empty() {
            // Nothing pairs: an unpaired folder is counted, and its children
            // are matched on their own. Once no unpaired item has children,
            // the rest is counted.
            let expandable = left_old.iter().any(|&i| !old.nodes[i].children.is_empty())
                || left_new.iter().any(|&j| !new.nodes[j].children.is_empty());
            let mut next_old = Vec::new();
            for &i in &left_old {
                if expandable && old.nodes[i].children.is_empty() {
                    next_old.push(i);
                    continue;
                }
                sink.note(Surface::Bookmark, Kind::Missing, || node_name(old, i));
                next_old.extend_from_slice(&old.nodes[i].children);
            }
            let mut next_new = Vec::new();
            for &j in &left_new {
                if expandable && new.nodes[j].children.is_empty() {
                    next_new.push(j);
                    continue;
                }
                sink.note(Surface::Bookmark, Kind::Extra, || node_name(new, j));
                next_new.extend_from_slice(&new.nodes[j].children);
            }
            left_old = next_old;
            left_new = next_new;
            continue;
        }
        for pair in &aligned.pairs {
            let (i, j) = (left_old[pair.old], left_new[pair.new]);
            if !pair.same {
                sink.note(Surface::Bookmark, Kind::Content, || node_name(old, i));
            }
            sink.note(Surface::Bookmark, Kind::Place, || node_name(old, i));
            stack.push((old.nodes[i].children.clone(), new.nodes[j].children.clone()));
        }
        left_old = aligned.missing.iter().map(|&x| left_old[x]).collect();
        left_new = aligned.extra.iter().map(|&x| left_new[x]).collect();
    }
}

type PinContent<'c> = (&'c str, &'c str, Option<&'c str>, Option<&'c [u8; 32]>);
/// A cell's exact key (its members' content and its layout) and weak key
/// (its members' addresses).
type CellKeys<'c> = Keys<(Vec<PinContent<'c>>, Option<Layout>), Vec<&'c str>>;

fn cell_keys(cells: &[Cell]) -> Vec<CellKeys<'_>> {
    cells
        .iter()
        .map(|cell| match cell {
            Cell::Single(pin) => Keys {
                exact: (vec![pin.content()], None),
                weak: Some(vec![pin.url.as_str()]),
                class: 0,
            },
            Cell::Split { members, layout } => {
                let mut urls: Vec<&str> = members.iter().map(|m| m.url.as_str()).collect();
                urls.sort_unstable();
                Keys {
                    exact: (members.iter().map(Pin::content).collect(), Some(*layout)),
                    weak: Some(urls),
                    class: 1,
                }
            }
        })
        .collect()
}

fn cell_surface(cell: &Cell) -> Surface {
    if cell.is_split() {
        Surface::Split
    } else {
        Surface::Pin
    }
}

fn cell_name(cell: &Cell) -> String {
    match cell {
        Cell::Single(pin) => format!("{} {} <{}>", pin.handle, pin.title, pin.url),
        Cell::Split { members, .. } => members
            .iter()
            .map(|m| format!("{} {}", m.handle, m.title))
            .collect::<Vec<_>>()
            .join(" | "),
    }
}

fn grid(old: &[Cell], new: &[Cell], sink: &mut Sink) {
    let aligned = align(&cell_keys(old), &cell_keys(new), true);
    for pair in &aligned.pairs {
        let cell = &old[pair.old];
        if !pair.same {
            sink.note(cell_surface(cell), Kind::Content, || cell_name(cell));
        }
        if pair.moved {
            sink.note(cell_surface(cell), Kind::Place, || cell_name(cell));
        }
    }
    for &i in &aligned.missing {
        sink.note(cell_surface(&old[i]), Kind::Missing, || cell_name(&old[i]));
    }
    for &j in &aligned.extra {
        sink.note(cell_surface(&new[j]), Kind::Extra, || cell_name(&new[j]));
    }
}

fn rules(old: &[Rule], new: &[Rule], sink: &mut Sink) {
    type RuleKeys = Keys<(String, Option<String>, bool), (String, Option<String>)>;
    let keys = |list: &[Rule]| -> Vec<RuleKeys> {
        list.iter()
            .map(|r| Keys {
                exact: (r.host.clone(), r.path_prefix.clone(), r.ask),
                weak: Some((r.host.clone(), r.path_prefix.clone())),
                class: 0,
            })
            .collect()
    };
    let name = |r: &Rule| {
        format!(
            "{} {}{}",
            r.handle,
            r.host,
            r.path_prefix.as_deref().unwrap_or("")
        )
    };
    let aligned = align(&keys(old), &keys(new), true);
    for pair in &aligned.pairs {
        if !pair.same {
            sink.note(Surface::Rule, Kind::Content, || name(&old[pair.old]));
        }
        if pair.moved {
            sink.note(Surface::Rule, Kind::Place, || name(&old[pair.old]));
        }
    }
    for &i in &aligned.missing {
        sink.note(Surface::Rule, Kind::Missing, || name(&old[i]));
    }
    for &j in &aligned.extra {
        sink.note(Surface::Rule, Kind::Extra, || name(&new[j]));
    }
}
