use super::*;
use crate::{
    control,
    migration::{
        AuthorityKind, BlockedReason, Source,
        tests::{Account, FIRST, SECOND, identity, legacy, mac, quiescing},
    },
};
use phi_core::legacy_export::{
    Body, ChunkEntry, DefaultEntry, DefaultValue, DefaultsDomain, FileEntry, FileKind, FilePart,
    MacDataSettings, MacSpace, Record, RecordKind, default_handle, file_part_handle,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
};

/// A stand-in for the host boundary's codec: the bytes of a value are its
/// `Debug` text, and decoding looks them up. The real codec and its round
/// trip are tested at the host boundary.
#[derive(Default)]
struct Codec {
    manifests: RefCell<HashMap<Vec<u8>, Manifest>>,
    chunks: RefCell<HashMap<Vec<u8>, Chunk>>,
}
impl Codec {
    fn manifest_bytes(&self, manifest: &Manifest) -> Vec<u8> {
        let bytes = format!("{manifest:?}").into_bytes();
        self.manifests
            .borrow_mut()
            .insert(bytes.clone(), manifest.clone());
        bytes
    }
    fn chunk_bytes(&self, chunk: &Chunk) -> Vec<u8> {
        let bytes = format!("{chunk:?}").into_bytes();
        self.chunks
            .borrow_mut()
            .insert(bytes.clone(), chunk.clone());
        bytes
    }
}
impl Decoder for Codec {
    fn manifest(&self, bytes: &[u8]) -> Result<Manifest, Invalid> {
        self.manifests
            .borrow()
            .get(bytes)
            .cloned()
            .ok_or(Invalid::Encoding)
    }
    fn chunk(&self, bytes: &[u8]) -> Result<Chunk, Invalid> {
        self.chunks
            .borrow()
            .get(bytes)
            .cloned()
            .ok_or(Invalid::Encoding)
    }
}

struct Export {
    manifest: Vec<u8>,
    digest: [u8; 32],
    chunks: Vec<Vec<u8>>,
}

fn space(handle: &[u8]) -> Record {
    Record {
        handle: handle.to_vec(),
        body: Body::MacSpace(MacSpace {
            space_id: format!("S-{}", handle[0]),
            profile_id: "P".into(),
            name: "Home".into(),
            color_hex: "#ffffff".into(),
            icon_name: "house".into(),
            sort_order: 0,
            created_date: 0x41c6_0000_0000_0000,
            updated_date: 0x41c6_0000_0000_0001,
            bookmark_root: Some(b"root".to_vec()),
        }),
        extensions: Vec::new(),
    }
}

/// Three chunks: two Spaces; the Pin scope state; a `sync/` file and an
/// entry of the account's defaults. `change` may alter the chunks before the
/// manifest is computed from them, and `change_manifest` the manifest after.
fn build(
    codec: &Codec,
    migration: [u8; 16],
    source: Source,
    change: impl FnOnce(&mut Vec<Chunk>),
    change_manifest: impl FnOnce(&mut Manifest),
) -> Export {
    let marker = b"{\"marker\":null}".to_vec();
    let value = b"bplist00 synthetic".to_vec();
    let mut chunks = vec![
        Chunk {
            migration,
            index: 0,
            records: vec![space(b"a"), space(b"b")],
        },
        Chunk {
            migration,
            index: 1,
            records: vec![Record {
                handle: b"settings".to_vec(),
                body: Body::MacDataSettings(MacDataSettings {
                    id: "settings".into(),
                    pinned_tab_scope: "space".into(),
                }),
                extensions: Vec::new(),
            }],
        },
        Chunk {
            migration,
            index: 2,
            records: vec![
                Record {
                    handle: file_part_handle(FileKind::MacSync, "marker.json", 0),
                    body: Body::FilePart(FilePart {
                        kind: FileKind::MacSync,
                        name: "marker.json".into(),
                        offset: 0,
                        content: marker.clone(),
                    }),
                    extensions: Vec::new(),
                },
                Record {
                    handle: default_handle(DefaultsDomain::Account, "sync.phiSpaces"),
                    body: Body::Default(DefaultValue {
                        domain: DefaultsDomain::Account,
                        key: "sync.phiSpaces".into(),
                        value: value.clone(),
                    }),
                    extensions: Vec::new(),
                },
            ],
        },
    ];
    change(&mut chunks);
    let bytes: Vec<Vec<u8>> = chunks.iter().map(|c| codec.chunk_bytes(c)).collect();
    let mut manifest = Manifest {
        format: format::FORMAT,
        migration,
        source_kind: format::SourceKind::Mac,
        source_schema: source.schema_version,
        source_digest: source.digest,
        chunks: chunks
            .iter()
            .zip(&bytes)
            .map(|(chunk, bytes)| ChunkEntry {
                digest: sha256(bytes),
                records: chunk.records.len() as u32,
                size: bytes.len() as u64,
            })
            .collect(),
        counts: vec![
            (RecordKind::MacSpace, 2),
            (RecordKind::MacDataSettings, 1),
            (RecordKind::FilePart, 1),
            (RecordKind::Default, 1),
        ],
        files: vec![FileEntry {
            kind: FileKind::MacSync,
            name: "marker.json".into(),
            size: marker.len() as u64,
            digest: sha256(&marker),
        }],
        defaults: vec![DefaultEntry {
            domain: DefaultsDomain::Account,
            key: "sync.phiSpaces".into(),
            digest: sha256(&value),
        }],
    };
    change_manifest(&mut manifest);
    let manifest = codec.manifest_bytes(&manifest);
    Export {
        digest: sha256(&manifest),
        manifest,
        chunks: bytes,
    }
}

fn plain(codec: &Codec, migration: [u8; 16], source: Source) -> Export {
    build(codec, migration, source, |_| {}, |_| {})
}

impl Account {
    fn manifest(&self, migration: [u8; 16], bytes: &[u8], codec: &Codec) -> Result<Status, Error> {
        submit_manifest(&mut self.lock(), &identity(), migration, bytes, codec)
    }
    fn chunk(
        &self,
        migration: [u8; 16],
        digest: [u8; 32],
        index: u32,
        bytes: &[u8],
        codec: &Codec,
    ) -> Result<Status, Error> {
        submit_chunk(
            &mut self.lock(),
            &identity(),
            migration,
            digest,
            index,
            bytes,
            codec,
        )
    }
    fn export_directory(&self, migration: [u8; 16]) -> PathBuf {
        self.control_directory()
            .join("migrations")
            .join(hex(migration))
            .join("export")
    }
    /// SHA-256 of each staged file of `migration`, by name.
    fn staged(&self, migration: [u8; 16]) -> BTreeMap<String, [u8; 32]> {
        let Ok(entries) = fs::read_dir(self.export_directory(migration)) else {
            return BTreeMap::new();
        };
        entries
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    sha256(&fs::read(path).unwrap()),
                )
            })
            .collect()
    }
    /// Control, its journal and the staged files.
    fn everything(&self) -> (String, Vec<Attempt>, BTreeMap<String, [u8; 32]>) {
        let mut lock = self.lock();
        let control = ControlStore::open(&mut lock, &identity()).unwrap();
        (
            format!("{:?}", control.state().unwrap()),
            control.attempts().unwrap(),
            self.staged(FIRST),
        )
    }
}

fn sealed(digest: [u8; 32]) -> Attempt {
    Attempt {
        stage: Stage::Sealed,
        export_digest: Some(digest),
        ..quiescing(FIRST, 1, mac(1))
    }
}

fn progress_of(staged: &[u32], complete: bool) -> Option<ExportProgress> {
    Some(ExportProgress {
        staged: staged.to_vec(),
        complete,
    })
}

#[test]
fn a_sealed_manifest_and_its_chunks_stage_exactly_the_submitted_bytes() {
    let account = Account::new();
    let codec = Codec::default();
    let legacy_before = account.legacy_digests();
    account.begin(FIRST, mac(1)).unwrap();
    let export = plain(&codec, FIRST, mac(1));
    let sequence = account.state().0.control_sequence;
    let status = account.manifest(FIRST, &export.manifest, &codec).unwrap();
    assert_eq!(
        status,
        Status {
            export: progress_of(&[], false),
            ..legacy(Some(sealed(export.digest)))
        }
    );
    assert_eq!(account.state().0.control_sequence, sequence + 1);
    // Out of order; the status names what is staged after each.
    for (index, staged) in [(2, vec![2]), (0, vec![0, 2])] {
        let status = account
            .chunk(
                FIRST,
                export.digest,
                index,
                &export.chunks[index as usize],
                &codec,
            )
            .unwrap();
        assert_eq!(status.export, progress_of(&staged, false));
    }
    let status = account
        .chunk(FIRST, export.digest, 1, &export.chunks[1], &codec)
        .unwrap();
    assert_eq!(status.export, progress_of(&[0, 1, 2], true));
    // Reopened: each staged file's digest is the submitted bytes' digest.
    let mut expected: BTreeMap<String, [u8; 32]> = export
        .chunks
        .iter()
        .enumerate()
        .map(|(i, bytes)| (chunk_name(i as u32), sha256(bytes)))
        .collect();
    expected.insert(MANIFEST.into(), export.digest);
    expected.insert(COMPLETE.into(), sha256(&[]));
    assert_eq!(account.staged(FIRST), expected);
    // Each staged chunk decodes, and the manifest's counts are its records'.
    let manifest = codec.manifest(&export.manifest).unwrap();
    let mut counts: BTreeMap<RecordKind, u64> = BTreeMap::new();
    for (i, bytes) in export.chunks.iter().enumerate() {
        let staged = fs::read(account.export_directory(FIRST).join(chunk_name(i as u32))).unwrap();
        assert_eq!(&staged, bytes);
        for record in codec.chunk(&staged).unwrap().records {
            *counts.entry(record.body.kind()).or_default() += 1;
        }
    }
    assert_eq!(counts, manifest.counts.iter().copied().collect());
    // Nothing is imported: no target, the legacy source as it was, and the
    // status after a reopen is the same.
    assert!(account.no_target());
    assert_eq!(account.legacy_digests(), legacy_before);
    assert_eq!(account.status(), status);
}

#[test]
fn refused_manifests_and_chunks_change_nothing() {
    let account = Account::new();
    let codec = Codec::default();
    account.begin(FIRST, mac(1)).unwrap();
    let export = plain(&codec, FIRST, mac(1));
    let refused = |result: Result<Status, Error>, expected: Error| {
        let before = account.everything();
        assert_eq!(result.err(), Some(expected));
        assert_eq!(account.everything(), before);
    };
    // Before the manifest: no chunk.
    refused(
        account.chunk(FIRST, export.digest, 0, &export.chunks[0], &codec),
        Error::Refused(Refusal::WrongStage),
    );
    // A manifest of another source digest, or another schema.
    for source in [
        mac(2),
        Source {
            schema_version: 13,
            ..mac(1)
        },
    ] {
        let other = plain(&codec, FIRST, source);
        refused(
            account.manifest(FIRST, &other.manifest, &codec),
            Error::Refused(Refusal::SourceMismatch),
        );
    }
    // A manifest of another attempt, one with a secret, one that is not a
    // manifest at all, and a UUID that names no attempt.
    let other = plain(&codec, SECOND, mac(1));
    refused(
        account.manifest(FIRST, &other.manifest, &codec),
        Error::InvalidExport(Invalid::Entry),
    );
    let secret = build(
        &codec,
        FIRST,
        mac(1),
        |_| {},
        |m| m.defaults[0].key = "phi.sync.pendingDeviceRegistration.D".into(),
    );
    refused(
        account.manifest(FIRST, &secret.manifest, &codec),
        Error::InvalidExport(Invalid::Secret),
    );
    refused(
        account.manifest(FIRST, b"not a manifest", &codec),
        Error::InvalidExport(Invalid::Encoding),
    );
    refused(
        account.manifest(SECOND, &export.manifest, &codec),
        Error::Refused(Refusal::Stale),
    );

    account.manifest(FIRST, &export.manifest, &codec).unwrap();
    account
        .chunk(FIRST, export.digest, 0, &export.chunks[0], &codec)
        .unwrap();
    // The same manifest again is the same answer; another is refused.
    let before = account.everything();
    account.manifest(FIRST, &export.manifest, &codec).unwrap();
    assert_eq!(account.everything(), before);
    let changed = build(
        &codec,
        FIRST,
        mac(1),
        |c| c[1].records[0].handle = b"t".to_vec(),
        |_| {},
    );
    refused(
        account.manifest(FIRST, &changed.manifest, &codec),
        Error::Refused(Refusal::ExportMismatch),
    );
    // A wrong index: past the end, or another entry's bytes.
    refused(
        account.chunk(FIRST, export.digest, 3, &export.chunks[0], &codec),
        Error::InvalidExport(Invalid::Entry),
    );
    refused(
        account.chunk(FIRST, export.digest, 1, &export.chunks[0], &codec),
        Error::InvalidExport(Invalid::Digest),
    );
    // A wrong digest: other bytes for an entry, also for a staged chunk.
    for index in [0, 1] {
        let mut bytes = export.chunks[index as usize].clone();
        bytes.push(b' ');
        refused(
            account.chunk(FIRST, export.digest, index, &bytes, &codec),
            Error::InvalidExport(Invalid::Digest),
        );
    }
    // The same chunk twice is staged once.
    let before = account.everything();
    let status = account
        .chunk(FIRST, export.digest, 0, &export.chunks[0], &codec)
        .unwrap();
    assert_eq!(status.export, progress_of(&[0], false));
    assert_eq!(account.everything(), before);
    // Another export digest, and a UUID that names no attempt.
    refused(
        account.chunk(FIRST, changed.digest, 1, &export.chunks[1], &codec),
        Error::Refused(Refusal::ExportMismatch),
    );
    refused(
        account.chunk(SECOND, export.digest, 1, &export.chunks[1], &codec),
        Error::Refused(Refusal::Stale),
    );
}

#[test]
fn a_chunk_of_another_attempt_or_an_incomplete_whole_is_refused() {
    let account = Account::new();
    let codec = Codec::default();
    account.begin(FIRST, mac(1)).unwrap();
    // A chunk that the manifest lists, whose own UUID is another attempt's.
    let export = build(&codec, FIRST, mac(1), |c| c[1].migration = SECOND, |_| {});
    account.manifest(FIRST, &export.manifest, &codec).unwrap();
    let before = account.everything();
    assert_eq!(
        account.chunk(FIRST, export.digest, 1, &export.chunks[1], &codec),
        Err(Error::InvalidExport(Invalid::Entry))
    );
    assert_eq!(account.everything(), before);

    // A file whose parts do not hash to its digest: every chunk passes its
    // own checks, and the last one is refused by the check of the whole.
    let account = Account::new();
    account.begin(FIRST, mac(1)).unwrap();
    let export = build(
        &codec,
        FIRST,
        mac(1),
        |_| {},
        |m| m.files[0].digest = [0; 32],
    );
    account.manifest(FIRST, &export.manifest, &codec).unwrap();
    for index in [0, 2] {
        account
            .chunk(
                FIRST,
                export.digest,
                index,
                &export.chunks[index as usize],
                &codec,
            )
            .unwrap();
    }
    let before = account.everything();
    assert_eq!(
        account.chunk(FIRST, export.digest, 1, &export.chunks[1], &codec),
        Err(Error::InvalidExport(Invalid::Files))
    );
    assert_eq!(account.everything(), before);
    assert_eq!(account.status().export, progress_of(&[0, 2], false));
}

#[test]
fn every_interruption_of_a_submission_resumes_to_one_staged_export() {
    let codec = Codec::default();
    for step in [
        Step::Manifest,
        Step::Sealed,
        Step::ChunkWritten,
        Step::ChunkStaged,
    ] {
        let account = Account::new();
        account.begin(FIRST, mac(1)).unwrap();
        let export = plain(&codec, FIRST, mac(1));
        let manifest = |halt| {
            run_submit_manifest(
                &mut account.lock(),
                &identity(),
                FIRST,
                &export.manifest,
                &codec,
                halt,
            )
        };
        let chunk = |index: u32, halt| {
            run_submit_chunk(
                &mut account.lock(),
                &identity(),
                FIRST,
                export.digest,
                index,
                &export.chunks[index as usize],
                &codec,
                halt,
            )
        };
        let halted = Err(Error::Halted);
        match step {
            Step::Manifest => {
                assert_eq!(manifest(Some(step)), halted);
                // Staged, not sealed: the status shows no export yet.
                assert_eq!(account.status(), legacy(Some(quiescing(FIRST, 1, mac(1)))));
                manifest(None).unwrap();
            }
            Step::Sealed => {
                assert_eq!(manifest(Some(step)), halted);
                assert_eq!(account.status().attempt, Some(sealed(export.digest)));
                manifest(None).unwrap();
            }
            Step::ChunkWritten => {
                manifest(None).unwrap();
                assert_eq!(chunk(0, Some(step)), halted);
                // A temporary file is not a staged chunk.
                assert_eq!(account.status().export, progress_of(&[], false));
                chunk(0, None).unwrap();
            }
            _ => {
                manifest(None).unwrap();
                chunk(0, None).unwrap();
                chunk(1, None).unwrap();
                assert_eq!(chunk(2, Some(step)), halted);
                assert_eq!(account.status().export, progress_of(&[0, 1, 2], false));
                // Any staged chunk again records the completion.
                chunk(1, None).unwrap();
            }
        }
        // The host sends what the status says is missing.
        let staged = account.status().export.unwrap().staged;
        for index in (0..3).filter(|i| !staged.contains(i)) {
            chunk(index, None).unwrap();
        }
        let status = account.status();
        assert_eq!(status.attempt, Some(sealed(export.digest)), "{step:?}");
        assert_eq!(status.export, progress_of(&[0, 1, 2], true), "{step:?}");
        let names: Vec<String> = account.staged(FIRST).into_keys().collect();
        let whole = [
            "chunk-00000.bin",
            "chunk-00001.bin",
            "chunk-00002.bin",
            "complete",
            "manifest.bin",
        ];
        assert!(
            whole.iter().all(|n| names.contains(&(*n).to_owned())),
            "{step:?}"
        );
    }
}

#[test]
fn an_abort_removes_the_staged_export_and_nothing_else() {
    for interrupted in [false, true] {
        let account = Account::new();
        let codec = Codec::default();
        let legacy_before = account.legacy_digests();
        account.begin(FIRST, mac(1)).unwrap();
        let export = plain(&codec, FIRST, mac(1));
        account.manifest(FIRST, &export.manifest, &codec).unwrap();
        account
            .chunk(FIRST, export.digest, 1, &export.chunks[1], &codec)
            .unwrap();
        let (before, digest_before) = account.state();
        if interrupted {
            assert_eq!(
                migration::run_abort(
                    &mut account.lock(),
                    &identity(),
                    &account.data(),
                    FIRST,
                    Some(Step::Abandoned)
                ),
                Err(Error::Halted)
            );
            // Abandoned, its export staged until the abort is repeated.
            assert_eq!(account.staged(FIRST).len(), 2);
        }
        let status = account.abort(FIRST).unwrap();
        let blocked = Attempt {
            stage: Stage::Blocked,
            prior_stage: Some(Stage::Sealed),
            blocked: Some(BlockedReason::Cancelled),
            abandoned: true,
            ..sealed(export.digest)
        };
        assert_eq!(status, legacy(Some(blocked)));
        assert!(
            !account
                .control_directory()
                .join("migrations")
                .join(hex(FIRST))
                .exists()
        );
        assert_eq!(account.legacy_digests(), legacy_before);
        assert!(account.no_target());
        // Control as an abort of M6-1 leaves it: only the journal moved.
        let (after, digest_after) = account.state();
        assert_eq!(digest_after, digest_before);
        assert_eq!(after.authority, before.authority);
        assert_eq!(
            (after.high_water, after.wall_offset, after.mount_generation),
            (
                before.high_water,
                before.wall_offset,
                before.mount_generation
            )
        );
        assert_eq!(after.control_sequence, before.control_sequence + 1);
        assert_eq!(status.authority, Some(AuthorityKind::Legacy));
        // An abandoned attempt takes no manifest or chunk.
        assert_eq!(
            account.chunk(FIRST, export.digest, 0, &export.chunks[0], &codec),
            Err(Error::Refused(Refusal::Stale))
        );
        assert_eq!(
            account.manifest(FIRST, &export.manifest, &codec),
            Err(Error::Refused(Refusal::Stale))
        );
    }
}

#[test]
fn the_journal_itself_seals_only_at_quiescing_for_the_recorded_source() {
    let account = Account::new();
    account.begin(FIRST, mac(1)).unwrap();
    let mut lock = account.lock();
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    assert_eq!(
        control.seal_attempt(FIRST, &[2; 32], &[5; 32]),
        Err(control::Error::JournalConflict)
    );
    control.seal_attempt(FIRST, &[1; 32], &[5; 32]).unwrap();
    assert_eq!(
        control.seal_attempt(FIRST, &[1; 32], &[6; 32]),
        Err(control::Error::JournalConflict)
    );
    assert_eq!(control.attempts().unwrap(), vec![sealed([5; 32])]);
}
