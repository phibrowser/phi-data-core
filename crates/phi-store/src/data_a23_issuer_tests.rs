//! A23: every effect issuer refuses with `UnsupportedState` while a SQLite
//! transaction is open, before any session, permit, journal or clock change.
//!
//! An effect issuer is any public `Store` method whose success value carries a
//! host or service attempt or a stream handle at any nesting (see [`scan`];
//! widened by the m4-fix-rg43 commit from the bare `…Attempt`/`…Work` return
//! types). The issuer list is derived from the crate source, so a new issuer
//! that is missing from `ISSUERS` below, or whose first statement is not
//! `self.a23_dispatch_guard()?;`, fails this test.
use super::pairing_preview_tests::setup;
use super::*;
use crate::data::{
    pairing_review::{ChoiceHandle, InventoryResult},
    profile_deletion::{CheckAttempt, Observation, remote::Review},
    space_deletion,
    sync::{
        profile_backfill, profile_maintenance,
        profiles::{self, register},
        publish::Prepared,
        startup,
    },
};
use phi_core::ids::EffectId;
use std::collections::BTreeSet;

const GUARD: &str = "self.a23_dispatch_guard()?;";

/// Every effect issuer declared in the non-test sources of this crate, with
/// its file and whether its first body statement is the A23 guard.
fn declared_issuers() -> Vec<(String, String, bool)> {
    scan::Source::read().issuers()
}

/// A small source reader for the issuer rule. A public method of an
/// `impl Store` block is an issuer when its success type (the `T` of
/// `Result<T, _>`, or the whole return type) names, at any nesting, a type
/// whose name ends in `Attempt`, `Work` or `StreamHandle`, or a crate type
/// whose definition (struct fields, enum variants) does so recursively. Type
/// names are resolved per module like rustc does for this crate's shapes:
/// the file's own definitions, its explicit `use` imports, then its glob
/// imports (`use super::*`, `use path::*`); modules come from `#[path]` and
/// `mod` declarations. Names that do not resolve to this crate (std,
/// `phi_core`, generics) carry nothing.
mod scan {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    type Import = (Vec<String>, String, String);

    pub(super) struct Source {
        text: BTreeMap<String, String>,
        children: BTreeMap<String, BTreeMap<String, String>>,
        parent: BTreeMap<String, String>,
        defs: BTreeMap<String, BTreeMap<String, String>>,
        uses: BTreeMap<String, Vec<String>>,
    }

    fn balance(s: &str) -> i64 {
        let mut d = 0;
        for c in s.chars() {
            match c {
                '{' | '(' => d += 1,
                '}' | ')' => d -= 1,
                _ => {}
            }
        }
        d
    }
    fn is_ident(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }
    /// Every `a::b::Type` path in `s` whose last segment starts uppercase.
    pub(super) fn type_paths(s: &str) -> Vec<String> {
        let chars: Vec<char> = s.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            if !is_ident(chars[i]) || (i > 0 && is_ident(chars[i - 1])) {
                i += 1;
                continue;
            }
            let start = i;
            let mut last = i;
            loop {
                while i < chars.len() && is_ident(chars[i]) {
                    i += 1;
                }
                if i + 2 < chars.len()
                    && chars[i] == ':'
                    && chars[i + 1] == ':'
                    && is_ident(chars[i + 2])
                {
                    i += 2;
                    last = i;
                } else {
                    break;
                }
            }
            if chars[last].is_ascii_uppercase() {
                out.push(chars[start..i].iter().collect());
            }
        }
        out
    }
    fn carrier(name: &str) -> bool {
        name.ends_with("Attempt") || name.ends_with("Work") || name.ends_with("StreamHandle")
    }
    /// The `T` of `Result<T, _>`, else the whole type.
    fn success(ret: &str) -> &str {
        let Some(inner) = ret.strip_prefix("Result<") else {
            return ret;
        };
        let mut d = 0;
        for (at, c) in inner.char_indices() {
            match c {
                '<' | '(' | '[' => d += 1,
                '>' | ')' | ']' => d -= 1,
                ',' if d == 0 => return &inner[..at],
                _ => {}
            }
        }
        inner
    }
    /// The imports of one `use` tree: (module path, name or `*`, alias).
    fn expand(tree: &str, out: &mut Vec<Import>) {
        if let Some(open) = tree.find("::{")
            && tree.ends_with('}')
        {
            let base = &tree[..open];
            let inner = &tree[open + 3..tree.len() - 1];
            let mut d = 0;
            let mut part = String::new();
            let mut parts = Vec::new();
            for c in inner.chars() {
                match c {
                    '{' => d += 1,
                    '}' => d -= 1,
                    ',' if d == 0 => {
                        parts.push(std::mem::take(&mut part));
                        continue;
                    }
                    _ => {}
                }
                part.push(c);
            }
            parts.push(part);
            for p in parts.into_iter().filter(|p| !p.is_empty()) {
                if p == "self" {
                    let mut segs: Vec<String> = base.split("::").map(str::to_owned).collect();
                    let name = segs.pop().unwrap();
                    out.push((segs, name.clone(), name));
                } else {
                    expand(&format!("{base}::{p}"), out);
                }
            }
            return;
        }
        let (path, alias) = match tree.split_once(" as ") {
            Some((p, a)) => (p, Some(a)),
            None => (tree, None),
        };
        let mut segs: Vec<String> = path.split("::").map(str::to_owned).collect();
        if segs.len() < 2 {
            return;
        }
        let name = segs.pop().unwrap();
        let alias = alias.map_or_else(|| name.clone(), str::to_owned);
        out.push((segs, name, alias));
    }

    impl Source {
        pub(super) fn read() -> Self {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
            let mut text = BTreeMap::new();
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
                    let mut body = fs::read_to_string(&path).unwrap();
                    if let Some(at) = body.find("#[cfg(test)]\nmod tests") {
                        body.truncate(at);
                    }
                    text.insert(name, body);
                }
            }
            let mut source = Self {
                text,
                children: BTreeMap::new(),
                parent: BTreeMap::new(),
                defs: BTreeMap::new(),
                uses: BTreeMap::new(),
            };
            source.index();
            source
        }
        fn index(&mut self) {
            for (file, body) in &self.text {
                let lines: Vec<String> = body
                    .lines()
                    .map(|l| l.split("//").next().unwrap().to_owned())
                    .collect();
                let mut defs = BTreeMap::new();
                let mut uses = Vec::new();
                let mut i = 0;
                while i < lines.len() {
                    let line = lines[i].as_str();
                    let item = line
                        .strip_prefix("pub ")
                        .or_else(|| {
                            line.strip_prefix("pub(")
                                .and_then(|r| r.split_once(") ").map(|(_, r)| r))
                        })
                        .unwrap_or(line);
                    if let Some(m) = item.strip_prefix("mod ")
                        && let Some(name) = m.strip_suffix(';')
                    {
                        let child = i
                            .checked_sub(1)
                            .and_then(|p| lines[p].trim().strip_prefix("#[path = \""))
                            .and_then(|p| p.strip_suffix("\"]"))
                            .map(str::to_owned)
                            .or_else(|| (file == "lib.rs").then(|| format!("{name}.rs")));
                        if let Some(child) = child.filter(|c| self.text.contains_key(c)) {
                            self.children
                                .entry(file.clone())
                                .or_default()
                                .insert(name.to_owned(), child.clone());
                            self.parent.insert(child, file.clone());
                        }
                    }
                    for kind in ["struct ", "enum "] {
                        if let Some(rest) = item.strip_prefix(kind) {
                            let name: String = rest.chars().take_while(|c| is_ident(*c)).collect();
                            let mut def = rest[name.len()..].to_owned();
                            let mut depth = balance(&def);
                            while depth > 0 && i + 1 < lines.len() {
                                i += 1;
                                def.push_str(&lines[i]);
                                depth += balance(&lines[i]);
                            }
                            defs.insert(name, def);
                        }
                    }
                    if let Some(rest) = item.strip_prefix("use ") {
                        let mut tree = rest.to_owned();
                        while !tree.trim_end().ends_with(';') && i + 1 < lines.len() {
                            i += 1;
                            tree.push_str(lines[i].trim());
                        }
                        let tree: String = tree
                            .trim_end()
                            .trim_end_matches(';')
                            .replace(" as ", "\u{1}")
                            .split_whitespace()
                            .collect::<String>()
                            .replace('\u{1}', " as ");
                        uses.push(tree);
                    }
                    i += 1;
                }
                self.defs.insert(file.clone(), defs);
                self.uses.insert(file.clone(), uses);
            }
        }
        fn imports(&self, file: &str) -> Vec<Import> {
            let mut out = Vec::new();
            for tree in self.uses.get(file).into_iter().flatten() {
                expand(tree, &mut out);
            }
            out
        }
        fn module_of(
            &self,
            file: &str,
            segs: &[String],
            active: &mut BTreeSet<(String, Vec<String>)>,
        ) -> Option<String> {
            if !active.insert((file.to_owned(), segs.to_vec())) {
                return None;
            }
            let mut cur = file.to_owned();
            let mut found = Some(());
            for (k, seg) in segs.iter().enumerate() {
                let next = match seg.as_str() {
                    "crate" => Some("lib.rs".to_owned()),
                    "super" => self.parent.get(&cur).cloned(),
                    "self" => Some(cur.clone()),
                    _ => self
                        .children
                        .get(&cur)
                        .and_then(|c| c.get(seg))
                        .cloned()
                        .or_else(|| {
                            (k == 0)
                                .then(|| self.module_named(file, seg, active))
                                .flatten()
                        }),
                };
                match next {
                    Some(n) => cur = n,
                    None => {
                        found = None;
                        break;
                    }
                }
            }
            active.remove(&(file.to_owned(), segs.to_vec()));
            found.map(|()| cur)
        }
        /// A module name visible in `file` through its imports.
        fn module_named(
            &self,
            file: &str,
            name: &str,
            active: &mut BTreeSet<(String, Vec<String>)>,
        ) -> Option<String> {
            for (segs, item, alias) in self.imports(file) {
                if item == "*" {
                    if let Some(target) = self.module_of(file, &segs, active)
                        && let Some(child) = self.children.get(&target).and_then(|c| c.get(name))
                    {
                        return Some(child.clone());
                    }
                } else if alias == name
                    && let Some(target) = self.module_of(file, &segs, active)
                    && let Some(child) = self.children.get(&target).and_then(|c| c.get(&item))
                {
                    return Some(child.clone());
                }
            }
            None
        }
        fn resolve(
            &self,
            file: &str,
            name: &str,
            seen: &mut BTreeSet<(String, String)>,
        ) -> Option<(String, String)> {
            if !seen.insert((file.to_owned(), name.to_owned())) {
                return None;
            }
            if self.defs.get(file).is_some_and(|d| d.contains_key(name)) {
                return Some((file.to_owned(), name.to_owned()));
            }
            let imports = self.imports(file);
            let mut active = BTreeSet::new();
            for (segs, item, alias) in &imports {
                if item != "*"
                    && alias == name
                    && let Some(target) = self.module_of(file, segs, &mut active)
                {
                    return self.resolve(&target, item, seen);
                }
            }
            for (segs, item, _) in &imports {
                if item == "*"
                    && let Some(target) = self.module_of(file, segs, &mut active)
                    && let Some(found) = self.resolve(&target, name, seen)
                {
                    return Some(found);
                }
            }
            None
        }
        fn carries(&self, file: &str, path: &str, seen: &mut BTreeSet<(String, String)>) -> bool {
            let segs: Vec<String> = path.split("::").map(str::to_owned).collect();
            let name = segs.last().unwrap();
            if carrier(name) {
                return true;
            }
            let target = if segs.len() > 1 {
                self.module_of(file, &segs[..segs.len() - 1], &mut BTreeSet::new())
            } else {
                Some(file.to_owned())
            };
            let Some(found) = target.and_then(|t| self.resolve(&t, name, &mut BTreeSet::new()))
            else {
                return false;
            };
            if !seen.insert(found.clone()) {
                return false;
            }
            let def = self.defs[&found.0][&found.1].clone();
            type_paths(&def)
                .iter()
                .any(|p| self.carries(&found.0, p, seen))
        }
        pub(super) fn issuers(&self) -> Vec<(String, String, bool)> {
            let mut found = Vec::new();
            for (file, body) in &self.text {
                let lines: Vec<&str> = body.lines().collect();
                let mut in_store = false;
                let mut i = 0;
                while i < lines.len() {
                    let line = lines[i];
                    if line.starts_with("impl") {
                        in_store = line.contains("Store<");
                    } else if line == "}" {
                        in_store = false;
                    }
                    let Some(rest) = line.strip_prefix("    pub fn ").filter(|_| in_store) else {
                        i += 1;
                        continue;
                    };
                    let name: String = rest.chars().take_while(|c| is_ident(*c)).collect();
                    let mut signature = String::new();
                    while !lines[i].trim_end().ends_with('{') {
                        signature.push_str(lines[i].trim());
                        i += 1;
                    }
                    signature.push_str(lines[i].trim());
                    let signature: String = signature.split_whitespace().collect();
                    if let Some((_, ret)) = signature.rsplit_once(")->") {
                        let ret = ret.trim_end_matches('{');
                        let mut seen = BTreeSet::new();
                        if type_paths(success(ret))
                            .iter()
                            .any(|p| self.carries(file, p, &mut seen))
                        {
                            let first = lines.get(i + 1).map_or("", |l| l.trim());
                            found.push((name, file.clone(), first == GUARD));
                        }
                    }
                    i += 1;
                }
            }
            found
        }
    }
}

struct Inputs {
    token: MountToken,
    operation: OperationId,
    private: phi_core::keys::DevicePrivateKey,
    proof: registration::DeviceAuthorization,
    preview: pairing_preview::Handle,
    /// A real maintenance inventory attempt and timer (their fields are
    /// owned by `phi-core` policy types, so no probe constructor exists).
    maintenance: profile_maintenance::InventoryAttempt,
    timer: profile_maintenance::Timer,
}

type Call = fn(&mut Store<'_, '_>, &Inputs) -> Result<(), Error>;

macro_rules! issuers {
    ($($name:ident => |$s:ident, $i:ident| $call:expr;)*) => {
        &[$((stringify!($name), {
            fn call($s: &mut Store<'_, '_>, $i: &Inputs) -> Result<(), Error> {
                $call.map(drop)
            }
            call as Call
        })),*]
    };
}

const ISSUERS: &[(&str, Call)] = issuers! {
    issue_account_key_removal => |s, i| s.issue_account_key_removal(i.token, i.operation);
    issue_approval_operation => |s, i| s.issue_approval_operation(i.token, i.operation);
    issue_approval_list => |s, i| s.issue_approval_list(i.token, i.operation);
    issue_approval_create => |s, i| s.issue_approval_create(i.token, i.operation);
    issue_approval_withdrawal => |s, i| s.issue_approval_withdrawal(i.token, i.operation);
    issue_approval_poll => |s, i| s.issue_approval_poll(i.token, i.operation);
    issue_cleanup_status => |s, i| s.issue_cleanup_status(i.token, i.operation);
    issue_cleanup_revoke => |s, i| s.issue_cleanup_revoke(i.token, i.operation);
    issue_cleanup_reset => |s, i| s.issue_cleanup_reset(i.token, i.operation);
    issue_cleanup_artifact_lookup => |s, i| s.issue_cleanup_artifact_lookup(i.token, i.operation);
    issue_cleanup_artifact_removal => |s, i| s.issue_cleanup_artifact_removal(i.token, i.operation);
    issue_cleanup_quiescence => |s, i| s.issue_cleanup_quiescence(i.token, i.operation);
    issue_bootstrap_create => |s, i| s.issue_bootstrap_create(i.token, i.operation);
    issue_bootstrap_lookup => |s, i| s.issue_bootstrap_lookup(i.token, i.operation);
    issue_start_over_put => |s, i| s.issue_start_over_put(i.token, i.operation);
    issue_key_read => |s, i| s.issue_key_read(i.token, i.operation, &i.proof);
    issue_key_write => |s, i| s.issue_key_write(i.token, i.operation, &i.proof);
    retry_cancelled_key_create => |s, i| s.retry_cancelled_key_create(i.token, i.operation, &i.proof);
    lookup_local_space_deletion => |s, i| s.lookup_local_space_deletion(i.token, i.operation, 0);
    issue_pairing_profile_list => |s, i| s.issue_pairing_profile_list(i.token, &i.preview, 0);
    issue_pairing_profile_key => |s, i| s.issue_pairing_profile_key(i.token, &i.preview, 0, 0);
    issue_pairing_page => |s, i| s.issue_pairing_page(i.token, &i.preview, 0);
    issue_pairing_profile_names => |s, i| s.issue_pairing_profile_names(i.token, i.operation, 0, "Profile");
    issue_pairing_profile_create => |s, i| s.issue_pairing_profile_create(i.token, EffectId::from_bytes([0xA2; 16]));
    issue_pairing_profile_lookup => |s, i| s.issue_pairing_profile_lookup(i.token, EffectId::from_bytes([0xA2; 16]));
    issue_pairing_review => |s, i| s.issue_pairing_review(i.token, &i.preview, 0);
    issue_pairing_confirmation => |s, i| s.issue_pairing_confirmation(i.token, &ChoiceHandle::a23_probe(i.token), &i.preview, 0);
    issue_profile_creation => |s, i| s.issue_profile_creation(i.token, i.operation);
    lookup_profile_creation => |s, i| s.lookup_profile_creation(i.token, i.operation);
    issue_profile_deletion => |s, i| s.issue_profile_deletion(i.token, i.operation, 0);
    finish_profile_deletion_check => |s, i| s.finish_profile_deletion_check(CheckAttempt::a23_probe(i.token), Observation::Unavailable, 0);
    finish_sync_profile_deletion_review => |s, i| s.finish_sync_profile_deletion_review(Review::a23_probe(i.token), Observation::Unavailable, 0, 0);
    finish_sync_profile_deletion_followed => |s, i| s.finish_sync_profile_deletion_followed(Review::a23_probe(i.token), 0, 0);
    issue_profile_rename => |s, i| s.issue_profile_rename(i.token, i.operation);
    lookup_profile_rename => |s, i| s.lookup_profile_rename(i.token, i.operation);
    issue_device_status => |s, i| s.issue_device_status(i.token, i.operation);
    issue_device_registration => |s, i| s.issue_device_registration(i.token, i.operation);
    issue_device_envelope => |s, i| s.issue_device_envelope(i.token, i.operation);
    issue_recovery_account => |s, i| s.issue_recovery_account(i.token, i.operation, &i.private.public_key().unwrap(), "device", "mac");
    issue_rotation_lookup => |s, i| s.issue_rotation_lookup(i.token, i.operation);
    issue_rotation_stage => |s, i| s.issue_rotation_stage(i.token, i.operation);
    issue_rotation_activation => |s, i| s.issue_rotation_activation(i.token, i.operation);
    issue_rotation_retirement => |s, i| s.issue_rotation_retirement(i.token, i.operation);
    lookup_sync_space_hide => |s, i| s.lookup_sync_space_hide(i.token, i.operation, 0);
    begin_sync_round => |s, i| s.begin_sync_round(i.token, i.operation, &i.proof, &i.private, 0);
    issue_sync_pull => |s, i| s.issue_sync_pull(i.token, &sync::Handle::a23_probe(i.token));
    issue_sync_profile_name => |s, i| s.issue_sync_profile_name(i.token, &sync::Handle::a23_probe(i.token), i.operation);
    lookup_sync_profile_name => |s, i| s.lookup_sync_profile_name(i.token, i.operation);
    begin_profile_default_backfill => |s, i| s.begin_profile_default_backfill(i.token, i.operation, &i.proof, &i.private);
    next_profile_default_backfill => |s, i| s.next_profile_default_backfill(i.token, &profile_backfill::Handle::a23_probe(i.token), i.operation, &i.private);
    issue_profile_claim_completion => |s, i| s.issue_profile_claim_completion(i.token, &profiles::Handle::a23_probe(i.token), i.operation, &i.private, 0);
    issue_profile_claim_names => |s, i| s.issue_profile_claim_names(&profiles::Handle::a23_probe(i.token), i.operation, "Profile", &i.private, 0);
    issue_profile_claim_create => |s, i| s.issue_profile_claim_create(&profiles::Handle::a23_probe(i.token), i.operation, &i.private, 0);
    lookup_profile_claim_create => |s, i| s.lookup_profile_claim_create(i.token, i.operation);
    issue_profile_claim_retention => |s, i| s.issue_profile_claim_retention(i.token, i.operation);
    begin_profile_maintenance => |s, i| s.begin_profile_maintenance(i.token, i.operation, &i.proof, &i.private, 0);
    advance_profile_maintenance => |s, i| s.advance_profile_maintenance(i.token, &profile_maintenance::Handle::a23_probe(i.token), &i.private, 0);
    begin_profile_registration_review => |s, i| s.begin_profile_registration_review(i.token, i.operation, &i.proof, &i.private, 0);
    finish_profile_registration_inventory => |s, i| s.finish_profile_registration_inventory(register::InventoryAttempt::a23_probe(i.token), InventoryResult::Unavailable, 0);
    next_profile_registration_review => |s, i| s.next_profile_registration_review(i.token, &profiles::Handle::a23_probe(i.token), 0);
    issue_profile_registration_completion => |s, i| s.issue_profile_registration_completion(i.token, &profiles::Handle::a23_probe(i.token), i.operation, &i.private, 0);
    begin_profile_discovery => |s, i| s.begin_profile_discovery(i.token, i.operation, &i.proof, &i.private, 0);
    finish_profile_discovery_inventory => |s, i| s.finish_profile_discovery_inventory(profiles::InventoryAttempt::a23_probe(i.token), InventoryResult::Unavailable, 0);
    next_profile_discovery => |s, i| s.next_profile_discovery(i.token, &profiles::Handle::a23_probe(i.token), 0);
    issue_sync_commit => |s, i| s.issue_sync_commit(i.token, Prepared::a23_probe(i.token), &i.private);
    advance_sync_startup => |s, i| s.advance_sync_startup(i.token, &startup::Handle::a23_probe(i.token), &i.private, 0);
    finish_local_space_deletion_review => |s, i| s.finish_local_space_deletion_review(space_deletion::local::Review::a23_probe(i.token), space_deletion::Observation::Unavailable, 0);
    finish_sync_space_hide_review => |s, i| s.finish_sync_space_hide_review(space_deletion::Review::a23_probe(i.token), space_deletion::Observation::Unavailable, 0, 0);
    request_local_profile_deletion => |s, i| s.request_local_profile_deletion(i.token, i.operation, &LocalProfileId::new("Default".into()).unwrap(), 0);
    prepare_sync_profile_convergence => |s, i| s.prepare_sync_profile_convergence(i.token, &sync::Handle::a23_probe(i.token), i.operation);
    prepare_sync_profile_reclaim => |s, i| s.prepare_sync_profile_reclaim(i.token, &sync::Handle::a23_probe(i.token), i.operation);
    finish_sync_profile_reclaim_check => |s, i| s.finish_sync_profile_reclaim_check(sync::metadata::names::reclaim::Check::a23_probe(i.token), None);
    profile_maintenance_update => |s, i| s.profile_maintenance_update(i.token, &profile_maintenance::Handle::a23_probe(i.token), 0);
    finish_profile_maintenance_inventory => |s, i| s.finish_profile_maintenance_inventory(i.maintenance.clone(), InventoryResult::Unavailable, 0);
    fire_profile_maintenance_timer => |s, i| s.fire_profile_maintenance_timer(i.timer.clone(), 0);
    kick_profile_maintenance => |s, i| s.kick_profile_maintenance(i.token, &profile_maintenance::Handle::a23_probe(i.token), 0);
    prepare_sync_settings => |s, i| s.prepare_sync_settings(i.token, &sync::Handle::a23_probe(i.token), i.operation, &i.private);
    prepare_sync_next => |s, i| s.prepare_sync_next(i.token, &sync::Handle::a23_probe(i.token), i.operation, &i.private);
    begin_sync_stream => |s, i| s.begin_sync_stream(i.token, &i.proof, 0);
};

#[test]
fn a23_issuer_list_is_derived_from_the_source_and_every_issuer_starts_with_the_guard() {
    let declared = declared_issuers();
    let names: BTreeSet<_> = declared.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(
        names.len(),
        declared.len(),
        "duplicate issuer names: {declared:?}"
    );
    let unguarded: Vec<_> = declared.iter().filter(|d| !d.2).collect();
    assert!(
        unguarded.is_empty(),
        "issuers without the A23 guard first: {unguarded:?}"
    );
    let listed: BTreeSet<_> = ISSUERS.iter().map(|(n, _)| *n).collect();
    assert_eq!(listed.len(), ISSUERS.len(), "duplicate ISSUERS entries");
    assert_eq!(
        listed, names,
        "ISSUERS must list exactly the declared issuers"
    );
}

#[test]
fn a23_every_issuer_refuses_with_a_transaction_open_and_changes_nothing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, proof, _) = setup(&mut store);
    let domain = OperationId::from_bytes([21; 16]);
    // A paired second Store supplies the maintenance attempt and timer.
    let (maintenance, timer) = {
        let g = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&g.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &g.identity).unwrap();
        let mut other = Store::open(&mut control, &g.path).unwrap();
        let (private, proof) = super::sync_tests::paired(&mut other);
        let attempt = other
            .begin_profile_maintenance(other.token(), domain, &proof, &private, 0)
            .unwrap();
        let update = other
            .finish_profile_maintenance_inventory(attempt.clone(), InventoryResult::Unavailable, 0)
            .unwrap();
        (attempt, update.timers[0].clone())
    };
    let preview = store
        .start_pairing_preview(store.token(), domain, &proof, 0)
        .unwrap();
    let inputs = Inputs {
        token: store.token(),
        operation: domain,
        private,
        proof,
        preview,
        maintenance,
        timer,
    };
    let before = f.scan();
    for (name, call) in ISSUERS {
        store.db.execute_batch("BEGIN").unwrap();
        let result = call(&mut store, &inputs);
        assert!(
            matches!(result, Err(Error::UnsupportedState)),
            "{name} with a transaction open: {result:?}"
        );
        assert!(!store.db.is_autocommit(), "{name} closed the transaction");
        store.db.execute_batch("ROLLBACK").unwrap();
        assert!(f.scan() == before, "{name} changed durable state");
    }
    // No permit or session was retired: the pairing preview the refusals
    // were handed still dispatches, and so does a key read.
    store
        .issue_pairing_profile_list(inputs.token, &inputs.preview, 0)
        .unwrap();
    store
        .issue_key_read(inputs.token, domain, &inputs.proof)
        .unwrap();
}
