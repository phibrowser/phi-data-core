//! Offline guest-only staging probe. Never activates a store or starts sync.
use phi_store::{control::Identity, windows_export, windows_legacy, windows_plan};
use std::path::PathBuf;
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 {
        eprintln!("usage: windows_stage <closed-guest-LocalStore.sqlite> <new-staging-directory>");
        std::process::exit(2)
    }
    let source = PathBuf::from(&args[1]);
    let dir = PathBuf::from(&args[2]);
    // Only synthetic guest fixtures: no credential reads, network, source
    // mutation or production authority. Fixed IDs deliberately identify a probe.
    let result = (|| -> Result<(), String> {
        std::fs::create_dir(&dir).map_err(|e| format!("new staging directory: {e}"))?;
        let src = windows_legacy::capture(&source, 13).map_err(|e| format!("capture: {e:?}"))?;
        let export = dir.join("export.sqlite");
        let target = dir.join("target.building");
        let identity =
            Identity::new("guest".into(), "default-account-id".into()).map_err(|_| "identity")?;
        windows_export::seal(&src, &export, identity.storage(), &[21; 16])
            .map_err(|e| format!("export: {e:?}"))?;
        windows_plan::build_local_target(&src, &export, &target, &identity, [21; 16], [22; 16])
            .map_err(|e| format!("target: {e:?}"))?;
        println!(
            "PASS closed legacy source -> sealed export -> independently verified PREPARED target; no activation or sync"
        );
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
