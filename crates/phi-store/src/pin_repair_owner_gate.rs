//! Repair staging cannot acquire rows or destination identities already fenced
//! by a native Profile effect. Replayed immutable cases are handled before here.
use super::*;

pub(crate) fn require_available(db: &Connection, records: &[Record]) -> Result<(), Error> {
    let mut rows = BTreeSet::new();
    let mut keys = Vec::new();
    for record in records {
        let c = record.component();
        for source in &c.sources {
            rows.insert(&source.row);
            keys.push(&source.identity);
        }
        for binding in &c.bindings {
            rows.extend(&binding.sources);
        }
        for reference in &c.external {
            rows.insert(&reference.target);
        }
        for pin in &c.pins {
            let a = &pin.allocation;
            rows.extend([&a.row, &a.source_row]);
            keys.extend([&a.base, &a.target, &a.source_identity]);
            for member in &a.members {
                rows.extend([&member.row, &member.source_row]);
                keys.extend([&member.base, &member.source_identity]);
            }
            keys.extend(pin.arrivals.iter().map(|a| &a.key));
        }
    }
    for row in rows {
        if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN profiles p ON p.local_id=t.profile_id WHERE t.local_id=? AND p.availability<>0)",[row.as_str()],|r|r.get::<_,bool>(0))? {
            return Err(Error::StaleEvidence);
        }
    }
    for key in keys {
        let blocked=match key.owner() {
            phi_core::wire::PinOwner::App => false,
            phi_core::wire::PinOwner::Profile(id) => db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.global_uuid=? AND p.availability<>0)",[id.as_bytes()],|r|r.get::<_,bool>(0))?,
            phi_core::wire::PinOwner::Space(id) => db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings m JOIN spaces s ON m.local_ref_kind=1 AND s.local_id=m.local_ref_id JOIN profiles p ON p.local_id=s.profile_id WHERE m.global_uuid=? AND p.availability<>0)",[id.as_bytes()],|r|r.get::<_,bool>(0))?,
        };
        if blocked {
            return Err(Error::StaleEvidence);
        }
    }
    Ok(())
}
