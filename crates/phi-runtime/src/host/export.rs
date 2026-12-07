//! The legacy export's codec at the host boundary (M6-2).
//!
//! A host submits the bytes of `LegacyExportManifest` and
//! `LegacyExportChunk` (`include/phi_host.proto`); the Store stages those
//! bytes as they are and decodes them through [`Codec`], here and again when
//! it reads a staged chunk back. The codec refuses any byte form but the
//! canonical one: it decodes with the strict host codec and encodes the
//! result again, and different bytes are [`Invalid::Encoding`]. So one
//! export's values have one byte sequence and one digest.
#[cfg(test)]
#[path = "export_tests.rs"]
pub(crate) mod tests;
use super::{schema as pb, wire::Message};
use phi_core::legacy_export::{
    Body, Chunk, ChunkEntry, Decoder, DefaultEntry, DefaultValue, DefaultsDomain, Extension,
    ExtensionClass, FileEntry, FileKind, FilePart, Invalid, MacDataSettings, MacProfile, MacSpace,
    MacTab, MacUrlRule, Manifest, Record, RecordKind, SourceKind,
};

/// The decoder of format 1 that the worker gives the Store.
pub struct Codec;

impl Decoder for Codec {
    fn manifest(&self, bytes: &[u8]) -> Result<Manifest, Invalid> {
        manifest(canonical(bytes)?)
    }
    fn chunk(&self, bytes: &[u8]) -> Result<Chunk, Invalid> {
        chunk(canonical(bytes)?)
    }
}

fn canonical<T: Message>(bytes: &[u8]) -> Result<T, Invalid> {
    let message = T::decode(bytes).map_err(|_| Invalid::Encoding)?;
    if message.encode() != bytes {
        return Err(Invalid::Encoding);
    }
    Ok(message)
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Invalid> {
    bytes.try_into().map_err(|_| Invalid::Format)
}

fn record_kind(kind: pb::LegacyExportRecordKind) -> Result<RecordKind, Invalid> {
    use pb::LegacyExportRecordKind as K;
    Ok(match kind {
        K::MacProfile => RecordKind::MacProfile,
        K::MacSpace => RecordKind::MacSpace,
        K::MacTab => RecordKind::MacTab,
        K::MacUrlRule => RecordKind::MacUrlRule,
        K::MacDataSettings => RecordKind::MacDataSettings,
        K::FilePart => RecordKind::FilePart,
        K::Default => RecordKind::Default,
        K::Unspecified => return Err(Invalid::Format),
    })
}

fn file_kind(kind: pb::LegacyExportFileKind) -> Result<FileKind, Invalid> {
    match kind {
        pb::LegacyExportFileKind::MacSync => Ok(FileKind::MacSync),
        pb::LegacyExportFileKind::Unspecified => Err(Invalid::Format),
    }
}

fn domain(domain: pb::LegacyExportDefaultsDomain) -> Result<DefaultsDomain, Invalid> {
    match domain {
        pb::LegacyExportDefaultsDomain::Account => Ok(DefaultsDomain::Account),
        pb::LegacyExportDefaultsDomain::Device => Ok(DefaultsDomain::Device),
        pb::LegacyExportDefaultsDomain::Unspecified => Err(Invalid::Format),
    }
}

fn manifest(message: pb::LegacyExportManifest) -> Result<Manifest, Invalid> {
    let source = message.source.ok_or(Invalid::Format)?;
    Ok(Manifest {
        format: message.format,
        migration: fixed(&message.migration)?,
        source_kind: match source.kind {
            pb::MigrationSourceKind::Mac => SourceKind::Mac,
            pb::MigrationSourceKind::Windows => SourceKind::Windows,
            pb::MigrationSourceKind::Unspecified => return Err(Invalid::Format),
        },
        source_schema: source.schema_version,
        source_digest: fixed(&source.digest)?,
        chunks: message
            .chunks
            .into_iter()
            .map(|entry| {
                Ok(ChunkEntry {
                    digest: fixed(&entry.digest)?,
                    records: entry.records,
                    size: entry.size,
                })
            })
            .collect::<Result<_, Invalid>>()?,
        counts: message
            .counts
            .into_iter()
            .map(|count| Ok((record_kind(count.kind)?, count.count)))
            .collect::<Result<_, Invalid>>()?,
        files: message
            .files
            .into_iter()
            .map(|file| {
                Ok(FileEntry {
                    kind: file_kind(file.kind)?,
                    name: file.name,
                    size: file.size,
                    digest: fixed(&file.digest)?,
                })
            })
            .collect::<Result<_, Invalid>>()?,
        defaults: message
            .defaults
            .into_iter()
            .map(|entry| {
                Ok(DefaultEntry {
                    domain: domain(entry.domain)?,
                    key: entry.key,
                    digest: fixed(&entry.digest)?,
                })
            })
            .collect::<Result<_, Invalid>>()?,
    })
}

fn chunk(message: pb::LegacyExportChunk) -> Result<Chunk, Invalid> {
    Ok(Chunk {
        migration: fixed(&message.migration)?,
        index: message.index,
        records: message
            .records
            .into_iter()
            .map(record)
            .collect::<Result<_, Invalid>>()?,
    })
}

fn record(message: pb::LegacyExportRecord) -> Result<Record, Invalid> {
    use pb::LegacyExportRecordBody as B;
    let body = match message.body.ok_or(Invalid::Format)? {
        B::MacProfile(p) => {
            let p = *p;
            Body::MacProfile(MacProfile {
                guid: p.guid,
                profile_id: p.profile_id,
                display_name: p.display_name,
                sync_id: p.sync_id,
                created_date: p.created_date,
                tabs: p.tabs,
                bookmark_root: p.bookmark_root,
            })
        }
        B::MacSpace(s) => {
            let s = *s;
            Body::MacSpace(MacSpace {
                space_id: s.space_id,
                profile_id: s.profile_id,
                name: s.name,
                color_hex: s.color_hex,
                icon_name: s.icon_name,
                sort_order: s.sort_order,
                created_date: s.created_date,
                updated_date: s.updated_date,
                bookmark_root: s.bookmark_root,
            })
        }
        B::MacTab(t) => {
            let t = *t;
            Body::MacTab(Box::new(MacTab {
                guid: t.guid,
                title: t.title,
                index: t.index,
                url: t.url,
                favicon: t.favicon,
                created_date: t.created_date,
                updated_date: t.updated_date,
                kind: t.kind,
                override_title: t.override_title,
                is_openned: t.is_openned,
                is_created_by_chromium: t.is_created_by_chromium,
                need_update_meta_data: t.need_update_meta_data,
                space_id: t.space_id,
                profile_id: t.profile_id,
                source: t.source,
                secondary_url: t.secondary_url,
                secondary_title: t.secondary_title,
                split_extra_panes: t.split_extra_panes,
                split_partner_guid: t.split_partner_guid,
                split_pane_guids: t.split_pane_guids,
                layout: t.layout,
                last_seen: t.last_seen,
                icon: t.icon,
                pin_lineage_id: t.pin_lineage_id,
                is_pinned_tab_dormant: t.is_pinned_tab_dormant,
                sync_id: t.sync_id,
                content_updated_date: t.content_updated_date,
                location_updated_date: t.location_updated_date,
                parent: t.parent,
                children: t.children,
                profile: t.profile,
            }))
        }
        B::MacUrlRule(r) => {
            let r = *r;
            Body::MacUrlRule(MacUrlRule {
                id: r.id,
                space_id: r.space_id,
                host: r.host,
                path_prefix: r.path_prefix,
                ask_before_routing: r.ask_before_routing,
                sort_order: r.sort_order,
                created_date: r.created_date,
                sync_id: r.sync_id,
                content_updated_date: r.content_updated_date,
                target_updated_date: r.target_updated_date,
                deleted_date: r.deleted_date,
                pending_local_edit: r.pending_local_edit,
                merge_partner_sync_id: r.merge_partner_sync_id,
            })
        }
        B::MacDataSettings(d) => Body::MacDataSettings(MacDataSettings {
            id: d.id,
            pinned_tab_scope: d.pinned_tab_scope,
        }),
        B::FilePart(f) => {
            let f = *f;
            Body::FilePart(FilePart {
                kind: file_kind(f.kind)?,
                name: f.name,
                offset: f.offset,
                content: f.content,
            })
        }
        B::DefaultValue(d) => {
            let d = *d;
            Body::Default(DefaultValue {
                domain: domain(d.domain)?,
                key: d.key,
                value: d.value,
            })
        }
    };
    Ok(Record {
        handle: message.handle,
        body,
        extensions: message
            .extensions
            .into_iter()
            .map(|e| {
                Ok(Extension {
                    field: e.field,
                    class: match e.class {
                        pb::LegacyExtensionClass::LocalOnly => ExtensionClass::LocalOnly,
                        pb::LegacyExtensionClass::Unclassified => ExtensionClass::Unclassified,
                        pb::LegacyExtensionClass::Unspecified => return Err(Invalid::Format),
                    },
                    value: e.value,
                })
            })
            .collect::<Result<_, Invalid>>()?,
    })
}
