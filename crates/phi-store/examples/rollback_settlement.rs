//! Synthetic closed-copy validator; does not mount, write, or dispatch sync.
use rusqlite::{Connection, OpenFlags};
use std::path::PathBuf;
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 {
        eprintln!("usage: rollback_settlement CLOSED_SYNTHETIC_COPY");
        std::process::exit(2);
    }
    let root = PathBuf::from(&args[1]);
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let control = Connection::open_with_flags(
            root.join("control.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let (account, security, high_water): (String, i64, i64) = control.query_row("SELECT account_storage_id,security_generation,high_water FROM control_meta WHERE singleton=1", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        if account != "synthetic|user" {
            return Err("synthetic account required".into());
        }
        let (observed, effects, retained_reads) =
            phi_store::data::rollback::verify_copy(&root.join("data.sqlite"), security)
                .map_err(|e| format!("settlement: {e:?}"))?;
        if high_water < observed {
            return Err("clock floor below observed data".into());
        }
        println!(
            "{}",
            serde_json::json!({"typed_settlement_verified":true,"native_records":effects,"retained_resolved_key_reads":retained_reads,"high_water":high_water.to_string(),"online_rejoin_allowed":false})
        );
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
