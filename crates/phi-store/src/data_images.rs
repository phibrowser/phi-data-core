//! The device-local images of bookmarks and Pins (docs/local-transactions.md,
//! "Device-local images"). Added in M5 beside the accepted commands.
//!
//! An image is a local asset of a row's pane: never sync content, no logical
//! stamp, no pending bytes, no publication and no receipt. A batch of writes
//! is device-local, not an all-or-nothing command: each write has its own
//! outcome, a refused or mismatched write does not undo the others, and the
//! writes that change something commit together in one transaction that moves
//! each changed row's revision, its raw `updated_at` and the view revision
//! once. A batch that changes nothing commits nothing.
//!
//! The read answers the bytes of rows' panes, bounded so that every answer
//! fits one host message whatever the Store holds.
use super::*;
use phi_core::{bookmarks::creation::LocalAsset, ids::LocalTabId};
use std::collections::BTreeMap;

/// The most bytes of one written image (a 256x256 BGRA image).
pub const MAX_WRITTEN_IMAGE_BYTES: usize = 262_144;
/// The most writes of one batch.
pub const MAX_IMAGE_WRITES: usize = 100;
/// The most rows of one read.
pub const MAX_IMAGE_ROWS: usize = 100;
/// The most bytes of one image that a read sends; a larger one is answered
/// as present and too large.
pub const MAX_SENT_IMAGE_BYTES: usize = 1 << 20;
/// The most image bytes of one read's answer.
pub const MAX_ANSWER_IMAGE_BYTES: usize = 8 << 20;

/// One write of a batch: the image of one pane of a bookmark or a Pin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageWrite {
    pub row: LocalTabId,
    /// 0 the primary pane, 1 a bookmark's second pane.
    pub pane: u32,
    /// The new image, or `None` to clear the pane.
    pub image: Option<LocalAsset>,
    /// Write only into a pane that holds no image.
    pub only_if_missing: bool,
    /// Write only while the row's URL is exactly this one, as the host read
    /// it from the core.
    pub expected_url: Option<String>,
}

/// What one write did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImageOutcome {
    /// The pane holds the new image, or is cleared.
    Changed,
    /// The pane already held that image, held none to clear, or held one and
    /// the write was only for a missing image. Nothing was written for it.
    Unchanged,
    /// The row's URL is not the expected one. Nothing was written for it.
    UrlMismatch,
    /// The write was refused. Nothing was written for it.
    Refused(Rejection),
}

/// What a batch did: the view revision after it, each write's outcome in
/// order, and the families whose rows changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImagesWritten {
    pub revision: StoreRevision,
    pub outcomes: Vec<ImageOutcome>,
    pub bookmarks: bool,
    pub pins: bool,
}

/// One pane in a read's answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaneImage {
    Absent,
    Image(LocalAsset),
    /// The pane holds an image larger than `MAX_SENT_IMAGE_BYTES`.
    TooLarge,
}

/// One requested row in a read's answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RowImages {
    /// No bookmark or Pin of that ID.
    NotFound,
    /// The row's revision, which is its image tag, and its two panes.
    Found {
        revision: i64,
        panes: [PaneImage; 2],
    },
}

/// A read's answer: the requested rows' longest prefix whose sent image
/// bytes total at most `MAX_ANSWER_IMAGE_BYTES`, in request order, and
/// whether that is every requested row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImagesRead {
    pub revision: StoreRevision,
    pub rows: Vec<RowImages>,
    pub complete: bool,
}

fn stored(db: &Connection, id: &str, pane: u32) -> Result<Option<LocalAsset>, Error> {
    db.query_row(
        "SELECT format,bytes,width,height FROM tab_assets WHERE tab_id=? AND pane=?",
        params![id, pane],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        },
    )
    .optional()?
    .map(
        |(format, bytes, width, height)| match (format, width, height) {
            (0, None, None) => Ok(LocalAsset::Encoded(bytes)),
            (1, Some(width), Some(height)) => Ok(LocalAsset::Bgra {
                bytes,
                width: u32::try_from(width).map_err(|_| Error::InvalidData)?,
                height: u32::try_from(height).map_err(|_| Error::InvalidData)?,
            }),
            _ => Err(Error::InvalidData),
        },
    )
    .transpose()
}

/// One pane of a row as `read_row_images` answers it. The comparison of an
/// import's target reads it the same way before a mount exists
/// (`crate::migration_shown`).
pub(crate) fn pane_image(db: &Connection, id: &str, pane: u32) -> Result<PaneImage, Error> {
    Ok(match stored(db, id, pane)? {
        None => PaneImage::Absent,
        Some(image) if size(&image) > MAX_SENT_IMAGE_BYTES => PaneImage::TooLarge,
        Some(image) => PaneImage::Image(image),
    })
}

fn size(asset: &LocalAsset) -> usize {
    match asset {
        LocalAsset::Encoded(bytes) | LocalAsset::Bgra { bytes, .. } => bytes.len(),
    }
}

impl Store<'_, '_> {
    /// Writes a batch of images at the current wall time.
    pub fn set_row_images(
        &mut self,
        token: MountToken,
        writes: &[ImageWrite],
    ) -> Result<ImagesWritten, Error> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
            duration.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        self.set_row_images_at(token, writes, date)
    }

    /// Writes a batch of images, with `date` as the changed rows' raw
    /// `updated_at`. The gates of each write are those of a local-only edit
    /// of its row's family, as for the last seen. An empty batch or one of
    /// more than `MAX_IMAGE_WRITES` writes is `UnsupportedState`; the host
    /// boundary refuses it before.
    pub fn set_row_images_at(
        &mut self,
        token: MountToken,
        writes: &[ImageWrite],
        date: LocalTimestamp,
    ) -> Result<ImagesWritten, Error> {
        self.ready(token)?;
        if writes.is_empty() || writes.len() > MAX_IMAGE_WRITES {
            return Err(Error::UnsupportedState);
        }
        let (view, sequence) = header(&self.db)?;
        let revision = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
        let gates = repairs::load(&self.db, view)?;
        // The panes as the batch leaves them, so that a write sees the ones
        // before it; and the families of the changed rows.
        let mut panes: BTreeMap<(String, u32), Option<LocalAsset>> = BTreeMap::new();
        let mut changed_rows: BTreeMap<String, bool> = BTreeMap::new();
        let mut outcomes = Vec::with_capacity(writes.len());
        for write in writes {
            let id = write.row.as_str();
            let row: Option<(i64, String)> = self
                .db
                .query_row(
                    "SELECT row_kind,url FROM tab_rows WHERE local_id=?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let refused = |rejection| ImageOutcome::Refused(rejection);
            let Some((kind, url)) = row else {
                outcomes.push(refused(Rejection::NotFound));
                continue;
            };
            let pin = match kind {
                1 => false,
                3 => true,
                _ => {
                    outcomes.push(refused(Rejection::NotFound));
                    continue;
                }
            };
            if write.pane > 1 || (pin && write.pane == 1) {
                outcomes.push(refused(Rejection::InvalidState));
                continue;
            }
            if let Some(image) = &write.image
                && (size(image) > MAX_WRITTEN_IMAGE_BYTES || image.validate().is_err())
            {
                outcomes.push(refused(Rejection::InvalidAsset));
                continue;
            }
            if let Some(case) = gates.protecting(id) {
                outcomes.push(refused(Rejection::PinIdentityRepairRequired(case)));
                continue;
            }
            if pin {
                if let Err(rejection) = pins::seen_gate(&self.db, id)? {
                    outcomes.push(refused(rejection));
                    continue;
                }
            } else {
                let bookmark = read_bookmark(&self.db, id)?.ok_or(Error::InvalidData)?;
                if !writable_owner(&self.db, &bookmark.profile, &bookmark.space)? {
                    outcomes.push(refused(Rejection::UnavailableOwner));
                    continue;
                }
            }
            if write
                .expected_url
                .as_ref()
                .is_some_and(|expected| *expected != url)
            {
                outcomes.push(ImageOutcome::UrlMismatch);
                continue;
            }
            let key = (id.to_owned(), write.pane);
            let current = match panes.get(&key) {
                Some(current) => current.clone(),
                None => stored(&self.db, id, write.pane)?,
            };
            if (write.only_if_missing && current.is_some()) || current == write.image {
                outcomes.push(ImageOutcome::Unchanged);
                continue;
            }
            panes.insert(key, write.image.clone());
            changed_rows.insert(id.to_owned(), pin);
            outcomes.push(ImageOutcome::Changed);
        }
        let bookmarks = changed_rows.values().any(|pin| !pin);
        let pins = changed_rows.values().any(|pin| *pin);
        if changed_rows.is_empty() {
            return Ok(ImagesWritten {
                revision,
                outcomes,
                bookmarks,
                pins,
            });
        }
        let next = revision.next().map_err(|_| Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        #[cfg(test)]
        let failure = self.failure;
        let write = (|| {
            if header(&tx)? != (view, sequence - 1) {
                return Err(Error::RecoveryRequired);
            }
            for (((id, pane), image), _position) in panes.iter().zip(0_usize..) {
                creation::replace_asset(&tx, id, *pane as usize, image.as_ref())?;
                #[cfg(test)]
                tests::fail(failure, tests::Failure::Asset(_position))?;
            }
            for id in changed_rows.keys() {
                let changed = tx.execute(
                    "UPDATE tab_rows SET updated_at=?,revision=? WHERE local_id=?",
                    params![TimestampValue(date), next.get(), id],
                )?;
                if changed != 1 {
                    return Err(Error::InvalidData);
                }
            }
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Row)?;
            tx.execute(
                "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
                params![next.get(), sequence],
            )?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Sequence)?;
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
        Ok(ImagesWritten {
            revision: next,
            outcomes,
            bookmarks,
            pins,
        })
    }

    /// The images of up to `MAX_IMAGE_ROWS` rows, in request order. An image
    /// over `MAX_SENT_IMAGE_BYTES` is answered as too large without bytes. The
    /// answer holds the longest prefix of the rows whose sent bytes total at
    /// most `MAX_ANSWER_IMAGE_BYTES`; a row sends at most two images of at most
    /// 1 MiB, so the prefix is never empty. An empty request or one of more
    /// than `MAX_IMAGE_ROWS` rows is `UnsupportedState`; the host boundary
    /// refuses it before.
    pub fn read_row_images(
        &self,
        token: MountToken,
        rows: &[LocalTabId],
    ) -> Result<ImagesRead, Error> {
        self.ready(token)?;
        if rows.is_empty() || rows.len() > MAX_IMAGE_ROWS {
            return Err(Error::UnsupportedState);
        }
        let transaction = self.db.unchecked_transaction()?;
        let (view, _) = header(&transaction)?;
        let mut answered = Vec::with_capacity(rows.len());
        let mut sent = 0;
        for row in rows {
            let found: Option<(i64, i64)> = transaction
                .query_row(
                    "SELECT row_kind,revision FROM tab_rows WHERE local_id=?",
                    [row.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let answer = match found {
                Some((1 | 3, revision)) => {
                    let mut bytes = 0;
                    let mut pane = |pane| -> Result<PaneImage, Error> {
                        let image = pane_image(&transaction, row.as_str(), pane)?;
                        if let PaneImage::Image(image) = &image {
                            bytes += size(image);
                        }
                        Ok(image)
                    };
                    let panes = [pane(0)?, pane(1)?];
                    if sent + bytes > MAX_ANSWER_IMAGE_BYTES {
                        break;
                    }
                    sent += bytes;
                    RowImages::Found { revision, panes }
                }
                _ => RowImages::NotFound,
            };
            answered.push(answer);
        }
        Ok(ImagesRead {
            revision: StoreRevision::new(view).map_err(|_| Error::InvalidData)?,
            complete: answered.len() == rows.len(),
            rows: answered,
        })
    }
}
