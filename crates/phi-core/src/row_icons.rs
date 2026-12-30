//! The icons that a row's local `icon` column holds: the icon the user picked
//! for the row, a folder's color, and the icons of a split. All of them are
//! device-local and never enter sync.
//!
//! A row with nothing but an icon of its own holds that icon's storage value,
//! as it always did, and `"default"` for none. Any other row holds the value
//! that [`RowIcons::to_column`] writes: U+001F before each of its six
//! members, which no valid icon contains. They share one column because the
//! row images of the Pin evidence are frozen: a new column would change every
//! image, while this value goes wherever the row goes.
use std::borrow::Cow;

/// The column value of a row without an icon.
pub const NO_ICON: &str = "default";
/// The longest icon value, in UTF-8 bytes.
pub const MAX_ICON_BYTES: usize = 256;
/// The most pages of a split.
pub const MAX_PANES: usize = 4;
const SEPARATOR: char = '\u{1f}';

/// Whether `icon` is a value that a host may set: non-empty, at most
/// [`MAX_ICON_BYTES`], not the no-icon marker, and without control characters.
pub fn valid_icon(icon: &str) -> bool {
    !icon.is_empty()
        && icon.len() <= MAX_ICON_BYTES
        && icon != NO_ICON
        && !icon.chars().any(char::is_control)
}

/// Whether `color` is a folder color, `#RRGGBB`.
pub fn valid_color(color: &str) -> bool {
    color.strip_prefix('#').is_some_and(|digits| {
        digits.len() == 6 && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
    })
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RowIcons {
    /// The icon of a folder, a Pin or each page of a bookmark, in pane order.
    /// Only a bookmark has more than the first.
    pub panes: [Option<String>; MAX_PANES],
    /// The color of a folder.
    pub folder_color: Option<String>,
    /// Shown for a whole split in place of its pages. Each member of a pinned
    /// split carries it.
    pub split: Option<String>,
}

impl RowIcons {
    pub fn from_column(column: &str) -> Self {
        let some = |value: &str| (!value.is_empty() && value != NO_ICON).then(|| value.to_owned());
        let members: Vec<&str> = column.split(SEPARATOR).collect();
        let ["", first, color, split, second, third, fourth] = members[..] else {
            return Self {
                panes: [some(column), None, None, None],
                ..Self::default()
            };
        };
        Self {
            panes: [some(first), some(second), some(third), some(fourth)],
            folder_color: some(color),
            split: some(split),
        }
    }

    pub fn to_column(&self) -> String {
        let [first, pages @ ..] = &self.panes;
        if self.folder_color.is_none() && self.split.is_none() && pages.iter().all(Option::is_none)
        {
            return first.clone().unwrap_or_else(|| NO_ICON.into());
        }
        [first, &self.folder_color, &self.split]
            .into_iter()
            .chain(pages)
            .fold(String::new(), |mut column, member| {
                column.push(SEPARATOR);
                column.push_str(member.as_deref().unwrap_or_default());
                column
            })
    }

    /// The icons after the pages of a bookmark changed from `old` to `new`:
    /// each icon goes with its page when `new` holds the same pages in
    /// another order, and stays in its place otherwise. A page that is gone
    /// takes its icon along, and one page alone has no split icon.
    pub fn following(mut self, old: &[&str], new: &[&str]) -> Self {
        let sorted = |pages: &[&str]| {
            let mut pages: Vec<String> = pages.iter().map(|&page| page.to_owned()).collect();
            pages.sort();
            pages
        };
        if old != new && old.len() <= MAX_PANES && sorted(old) == sorted(new) {
            let mut left: Vec<usize> = (0..old.len()).collect();
            let icons = std::mem::take(&mut self.panes);
            for (place, page) in new.iter().enumerate() {
                if let Some(found) = left.iter().position(|&from| old[from] == *page) {
                    self.panes[place] = icons[left.remove(found)].clone();
                }
            }
        }
        for icon in self.panes.iter_mut().skip(new.len()) {
            *icon = None;
        }
        if new.len() < 2 {
            self.split = None;
        }
        self
    }
}

/// The icon of the row itself, or of a bookmark's first page, as the column of
/// a row with nothing else holds it.
pub fn first(column: &str) -> Cow<'_, str> {
    if !column.contains(SEPARATOR) {
        return Cow::Borrowed(column);
    }
    let [first, ..] = RowIcons::from_column(column).panes;
    first.map_or(Cow::Borrowed(NO_ICON), Cow::Owned)
}

/// The column with another icon of the row itself, or of a bookmark's first
/// page; its other members stay.
pub fn with_first<'a>(column: &str, icon: &'a str) -> Cow<'a, str> {
    if !column.contains(SEPARATOR) {
        return Cow::Borrowed(icon);
    }
    let mut icons = RowIcons::from_column(column);
    icons.panes[0] = Some(icon.to_owned()).filter(|icon| !icon.is_empty() && icon != NO_ICON);
    Cow::Owned(icons.to_column())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icon(value: &str) -> Option<String> {
        Some(value.into())
    }

    #[test]
    fn a_row_with_only_its_own_icon_keeps_the_plain_value() {
        for column in ["default", "phi:star", "emoji:1F680"] {
            assert_eq!(RowIcons::from_column(column).to_column(), column);
        }
        assert_eq!(RowIcons::from_column(""), RowIcons::default());
        assert_eq!(
            RowIcons::from_column("phi:star").panes[0].as_deref(),
            Some("phi:star")
        );
    }

    #[test]
    fn every_member_survives_the_column() {
        let icons = RowIcons {
            panes: [None, icon("emoji:2"), None, icon("emoji:4")],
            folder_color: icon("#A1B2C3"),
            split: icon("phi:split"),
        };
        assert_eq!(RowIcons::from_column(&icons.to_column()), icons);
        assert!(!valid_icon(&icons.to_column()));
    }

    #[test]
    fn another_icon_of_the_row_keeps_the_other_members() {
        let folder = RowIcons {
            folder_color: icon("#A1B2C3"),
            ..RowIcons::default()
        };
        let column = with_first(&folder.to_column(), "phi:star").into_owned();
        let changed = RowIcons::from_column(&column);
        assert_eq!(changed.panes[0], icon("phi:star"));
        assert_eq!(changed.folder_color, folder.folder_color);
        assert_eq!(with_first(&column, NO_ICON), folder.to_column());
        assert_eq!(with_first("phi:old", "phi:star"), "phi:star");
    }

    #[test]
    fn icons_follow_reordered_pages_and_leave_with_removed_ones() {
        let icons = RowIcons {
            panes: [icon("1"), icon("2"), None, None],
            folder_color: None,
            split: icon("s"),
        };
        let swapped = icons.clone().following(&["a", "b"], &["b", "a"]);
        assert_eq!(swapped.panes, [icon("2"), icon("1"), None, None]);
        assert_eq!(swapped.split, icon("s"));
        // Two panes of one page keep their order.
        let same = icons.clone().following(&["a", "a", "b"], &["b", "a", "a"]);
        assert_eq!(same.panes, [None, icon("1"), icon("2"), None]);
        let replaced = icons.clone().following(&["a", "b"], &["c", "b"]);
        assert_eq!(replaced, icons);
        let alone = icons.following(&["a", "b"], &["a"]);
        assert_eq!(alone.panes, [icon("1"), None, None, None]);
        assert_eq!(alone.split, None);
    }

    #[test]
    fn a_color_is_six_hexadecimal_digits() {
        assert!(valid_color("#A1B2c3"));
        for bad in ["", "A1B2C3", "#A1B2C", "#A1B2C3D", "#GGGGGG", "#+1B2C3"] {
            assert!(!valid_color(bad), "{bad}");
        }
    }
}
