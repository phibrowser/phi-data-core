//! Typed conversions between bookmarks and Pins (M5, 2026-11-17). Each is one
//! transaction: a creation in one family and a deletion in the other, as the
//! pinned Mac Library path makes it. The Store plans both halves with the
//! planners of the single commands.
use super::Owner;
use crate::{
    bookmarks::movement::{self, Destination},
    ids::{Generation, LocalTabId},
};

/// The most bookmarks of one `BookmarksToPins`. `CreatePins` has no bound to
/// take over; the bound of `CreateFolderWithBookmarks` is used, for the same
/// reason: an append ranks after the last sibling, so ranks grow with the
/// number of new Pins (at most four for each bookmark since the wider splits).
pub const MAX_CONVERTED_BOOKMARKS: usize = 1_000;

/// The most Pins that one `BookmarksToPins` creates (`pin_count`), the
/// coordinator's decision with the host schema of the wider splits (ABI
/// 1.35). With panes 3 and 4, 1,000 bookmarks could create 4,000 Pins; the
/// bound keeps the appended ranks and the transaction no larger than 1,000
/// split pairs made them. More is refused with the rejection of the bookmark
/// bound, from the request alone, before anything is read.
pub const MAX_CONVERTED_PINS: usize = 2_000;

/// A bookmark to convert, whether the host knows it to have a second pane,
/// and how many panes after the second it knows it to have (0 to 2; wider
/// splits, changed after M4 by the owner's decision of 2026-11-18). The
/// request alone then fixes the IDs of the new Pins: a split bookmark becomes
/// two Pins, one with panes 3 and 4 three or four. A bookmark whose panes are
/// not as stated is refused, and so are panes after the second without a
/// second pane or more than two of them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FromBookmark {
    pub id: LocalTabId,
    pub split: bool,
    pub extra_panes: u8,
}

/// Bookmarks of one owner become Pins of `target`, in the order given, at
/// `index` among the target's Pins (absence appends), and the bookmarks are
/// deleted. Each bookmark becomes the Pins that `CreatePins` creates for it:
/// one, a split pair for a bookmark with a second pane, or a split of three or
/// four panes for a bookmark with panes 3 and 4.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookmarksToPins {
    pub bookmarks: Vec<FromBookmark>,
    pub source: movement::Owner,
    pub target: Owner,
    pub scope_generation: Generation,
    pub index: Option<i64>,
}
impl BookmarksToPins {
    /// How many Pins the conversion creates: one for each bookmark, one more
    /// for each split bookmark and one for each stated pane after the second.
    pub fn pin_count(&self) -> usize {
        self.bookmarks
            .iter()
            .map(|b| 1 + usize::from(b.split) + usize::from(b.extra_panes))
            .sum()
    }
}

/// The Pin `pin` of `owner`, with its split partner or the other members of
/// its split of three or four panes, becomes one bookmark at `destination`
/// and `index` (absence appends), as `CreateBookmark` places it, and the Pins
/// are deleted as `DeletePin` deletes the unit. The unit's Pins in grid order
/// (index, then ID) are the bookmark's panes in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinToBookmark {
    pub pin: LocalTabId,
    pub owner: Owner,
    pub scope_generation: Generation,
    pub destination: Destination,
    pub index: Option<i64>,
}
