//! The custom icon of a Pin (M5, ABI 1.37; docs/local-transactions.md,
//! "Device-local Pin icon"). The Mac development line (`91740002`) lets the
//! user give a Pin an icon from the icon picker, kept in the row's local
//! `icon` column, and never syncs it.
//!
//! The value is the host's storage value of the icon picker (the Mac's
//! `IconPickerSelection.storageValue`, for example `phi:<asset>` or
//! `emoji:<id>`); the core keeps it as text and does not read it. `"default"`
//! in the column means no custom icon, as on the Mac, and a reset writes it.
//!
//! Like the last-seen mark it is device-local: it reserves no logical stamp,
//! changes no pending bytes and no publication, keeps no receipt and takes
//! no operation. A value equal to the stored one commits nothing. A change
//! moves the row and view revisions and the raw `updated_at`, as the Mac's
//! `updatePinnedTabIcon` sets `updatedDate`. Each row has its own icon, also a
//! member of a split. A transfer, a scope conversion and a repair carry the
//! column as they carry every local column, and a conversion with a bookmark
//! carries the icon over (ABI 1.74); a creation, a landing and an import
//! write none. The column also holds the icon of the Pin's split
//! (`row_icons`), which a write of the Pin's own icon keeps.
use super::*;
use phi_core::row_icons::RowIcons;
/// The longest icon value, in UTF-8 bytes. A storage value is a short prefix
/// and a catalog ID (an asset name, or an emoji's code points joined by
/// dashes; the longest emoji sequences are well under 100 bytes). The bound
/// keeps the row image and the read model small and refuses arbitrary text.
pub use phi_core::row_icons::{
    MAX_ICON_BYTES as MAX_PIN_ICON_BYTES, NO_ICON as NO_PIN_ICON, valid_icon as valid_pin_icon,
};

/// What a write of a Pin's icon did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PinIcon {
    /// The Pin has the new icon (or none); the view moved to this revision.
    Set(StoreRevision),
    /// The Pin has that icon already. Nothing was written.
    Unchanged(StoreRevision),
    /// No Pin of that ID (a bookmark or a folder is none), or a gate of the
    /// Pins refused it. Nothing was written.
    Refused(StoreRevision, Rejection),
}

impl Store<'_, '_> {
    /// Sets the custom icon of one Pin, `None` to reset it. The gates are
    /// those of the last-seen mark of a Pin: a Pin under a pending Pin
    /// repair, a pending scope choice, a Pin that is not materialized in the
    /// actual scope, and an unavailable owner. A value that
    /// [`valid_pin_icon`] refuses is `InvalidData`.
    pub fn set_pin_icon(
        &mut self,
        token: MountToken,
        row: &phi_core::ids::LocalTabId,
        icon: Option<&str>,
    ) -> Result<PinIcon, Error> {
        self.ready(token)?;
        if icon.is_some_and(|icon| !valid_pin_icon(icon)) {
            return Err(Error::InvalidData);
        }
        let (view, sequence) = header(&self.db)?;
        let revision = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
        let target: Option<(i64, String)> = self
            .db
            .query_row(
                "SELECT row_kind,icon FROM tab_rows WHERE local_id=?",
                [row.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let refused = |rejection| Ok(PinIcon::Refused(revision, rejection));
        let Some((3, stored)) = target else {
            return refused(Rejection::NotFound);
        };
        if let Some(case) = repairs::load(&self.db, view)?.protecting(row.as_str()) {
            return refused(Rejection::PinIdentityRepairRequired(case));
        }
        if let Err(rejection) = pins::seen_gate(&self.db, row.as_str())? {
            return refused(rejection);
        }
        // A stored empty value (rows written before the column was read)
        // also means no custom icon.
        if RowIcons::from_column(&stored).panes[0].as_deref() == icon {
            return Ok(PinIcon::Unchanged(revision));
        }
        let value = phi_core::row_icons::with_first(&stored, icon.unwrap_or(NO_PIN_ICON));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
            now.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let next = revision.next().map_err(|_| Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let write = (|| {
            if header(&tx)? != (view, sequence - 1) {
                return Err(Error::RecoveryRequired);
            }
            let changed = tx.execute(
                "UPDATE tab_rows SET icon=?,updated_at=?,revision=? WHERE local_id=? AND row_kind=3",
                params![value, TimestampValue(date), next.get(), row.as_str()],
            )?;
            if changed != 1 {
                return Err(Error::InvalidData);
            }
            tx.execute(
                "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
                params![next.get(), sequence],
            )?;
            Ok(())
        })();
        if let Err(error) = write {
            if tx.rollback().is_err() {
                self.fenced = true;
                return Err(Error::CommitOutcomeUnknown);
            }
            return Err(error);
        }
        if tx.commit().is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(PinIcon::Set(next))
    }
}
