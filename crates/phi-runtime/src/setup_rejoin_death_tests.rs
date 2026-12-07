//! Finding V11 of the run in the virtual machine (2026-11-25): a Pin that
//! the account deleted while this device was removed from its sync.
use super::*;

impl Host {
    /// Deletes the Pin titled `title` (with its whole split, unless
    /// `only_this_pane`).
    fn deletes_pin(&mut self, title: &str, only_this_pane: bool) {
        let (owner, generation) = self.pin_owner();
        let id = self.pin_id(title);
        self.next_operation += 1;
        let deleted = self.commands(
            self.next_operation,
            Command::DeletePin(pins::Delete {
                id,
                owner,
                scope_generation: generation,
                only_this_pane,
            }),
        );
        assert!(!matches!(deleted, Outcome::Rejected { .. }), "{deleted:?}");
    }

    /// The deleted Pins that the sync service holds (tombstones).
    fn service_tombstones(&self) -> usize {
        self.sync
            .rows
            .values()
            .filter(|row| row.kind == phi_core::wire::commits::Kind::Pin && row.deleted)
            .count()
    }
}

/// A device that joins the account after the others, with nothing of its
/// own: the Pins it pulls.
fn joins_later(from: &mut Host, code: &str) -> Vec<String> {
    let mut c = Host::with_profiles(&[("Default", "Me")]);
    c.key = [113; 32];
    from.hands_over(&mut c);
    assert_eq!(c.joins(code).1, Join::Joined);
    assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
    c.views();
    assert_eq!(c.pairs(None).1, Pairing::Paired);
    c.unlocks();
    let pins = c.pin_family().2;
    assert!(c.repair_cases().is_empty());
    c.hands_over(from);
    pins
}

/// B deletes `titles[0]` (with its split) while A is removed, and with
/// `remake` makes the same Pins again; with `rename`, A renames its kept
/// `titles[0]`. A merges and syncs: each round ends, the second pulls only.
fn deleted_while_removed(
    titles: &[&str],
    layout: Option<&str>,
    remake: bool,
    rename: bool,
) -> (Host, Host, String) {
    let (mut a, mut b, code) = removed_with_own_pins(titles, layout);
    a.hands_over(&mut b);
    b.deletes_pin(titles[0], false);
    if remake {
        b.makes_pins(titles, layout);
    }
    b.syncs();
    b.hands_over(&mut a);
    if rename {
        a.renames_pin(titles[0], "RenamedOnA");
    }
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    a.hands_over(&mut b);
    b.syncs();
    b.hands_over(&mut a);
    (a, b, code)
}

/// The plain flow (by the implementer's inference it reaches finding V11
/// too): a Pin that only the other device changed, by deleting it, while
/// this device was removed. The deletion stands on both devices and on a
/// device that joins later; nothing is published again.
#[test]
fn a_pin_deleted_on_the_other_device_while_removed_stays_deleted() {
    let (mut a, mut b, code) = deleted_while_removed(&["Kept"], None, false, false);
    assert!(a.pin_family().2.is_empty());
    assert!(a.service_pins().is_empty());
    assert_eq!(a.service_tombstones(), 1);
    a.hands_over(&mut b);
    assert!(b.pin_family().2.is_empty());
    assert!(joins_later(&mut b, &code).is_empty());
}

/// The same for a split pair, judged whole: both halves go.
#[test]
fn a_pair_deleted_on_the_other_device_while_removed_stays_deleted() {
    let (mut a, mut b, code) =
        deleted_while_removed(&["Left", "Right"], Some("vertical"), false, false);
    assert!(a.pin_family().2.is_empty());
    assert!(a.service_pins().is_empty());
    a.hands_over(&mut b);
    assert!(b.pin_family().2.is_empty());
    assert!(joins_later(&mut b, &code).is_empty());
}

/// The flow of the device run (finding V11): the other device deleted the
/// pinned pair and made it again with the same content under new
/// identities. A ends with the account's new pair only, linked, as B and a
/// device that joins later do; the kept pair is gone.
#[test]
fn a_pair_made_again_on_the_other_device_while_removed_is_one_pair() {
    let (mut a, mut b, code) =
        deleted_while_removed(&["Left", "Right"], Some("vertical"), true, false);
    let rows = a.pin_rows().2;
    assert_eq!(a.pin_family().2, ["Left", "Right"], "{rows:?}");
    assert!(rows.iter().all(|r| r.2.is_some()), "{rows:?}");
    assert_eq!(a.service_pins().len(), 2);
    a.hands_over(&mut b);
    assert_eq!(b.pin_family().2, ["Left", "Right"]);
    assert_eq!(joins_later(&mut b, &code), ["Left", "Right"]);
}

/// A renamed its kept Pin while removed, and B deleted it: A's edit is kept
/// as a Pin of its own under a new identity, published once, on every
/// device; the dead identity stays dead. A second removal and merge keeps
/// the same Pin in the same row and publishes nothing.
#[test]
fn a_pin_renamed_here_and_deleted_on_the_other_device_is_kept_as_a_new_pin() {
    let (mut a, mut b, code) = deleted_while_removed(&["Kept"], None, false, true);
    assert_eq!(a.pin_family().2, ["RenamedOnA"]);
    let service = a.service_pins();
    assert_eq!(service.len(), 1);
    // The dead identity is not published again: its tombstone stands.
    assert_eq!(a.service_tombstones(), 1);
    a.hands_over(&mut b);
    assert_eq!(b.pin_family().2, ["RenamedOnA"]);
    assert_eq!(joins_later(&mut b, &code), ["RenamedOnA"]);
    b.hands_over(&mut a);
    let rows = a.pin_rows().2;
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_rows().2, rows, "the same Pin in the same row");
    assert!(a.repair_cases().is_empty());
    assert_eq!(a.service_pins(), service, "nothing new on the service");
}

/// A residual of slice S6k: the other device deleted one pane of the pair
/// while A was removed. The surviving half's copy (now a solo) meets A's
/// kept pair as a case that stays open (S4 does not settle a half whose
/// partner has no copy); the deleted half's death stays held behind it, and
/// S6k leaves a pair that the account changed only in part as it is.
#[test]
fn a_pair_of_which_the_other_device_deleted_one_pane_stays_an_open_case() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
    a.hands_over(&mut b);
    b.deletes_pin("Left", true);
    b.syncs();
    assert_eq!(b.pin_family().2, ["Right"]);
    b.hands_over(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert_eq!(a.pin_family().2, ["Left", "Right"]);
    assert_eq!(a.repair_cases(), [(true, 2)]);
    a.syncs();
    assert_eq!(a.pin_family().2, ["Left", "Right"]);
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["Right"]);
}

/// The deaths arrive on later pages than the merge's first (one entity per
/// page): the pair goes all the same once both deaths are held.
#[test]
fn a_pair_deleted_while_removed_stays_deleted_when_its_deaths_come_on_later_pages() {
    let (mut a, mut b, code) = removed_with_own_pins(&["Left", "Right"], Some("vertical"));
    a.hands_over(&mut b);
    b.deletes_pin("Left", false);
    b.syncs();
    b.hands_over(&mut a);
    a.pull_limit = 1;
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert!(a.pin_family().2.is_empty());
    assert!(a.repair_cases().is_empty());
    assert!(a.service_pins().is_empty());
}

/// The first device run of S6k (2026-11-25) did not heal device B: B had
/// changed the Pin scope there and back earlier, so it kept rows of the other
/// scope with the same lineages as its Pins. A's kept pair here meets the
/// same: A changes the scope to Space and back to Profile (rows of the Space
/// scope stay as backups with the pair's lineages), then is removed; B deletes
/// the pair and makes it again; A merges and ends with the account's pair
/// only, as on a device without such backups.
#[test]
fn a_pair_made_again_while_removed_is_one_pair_beside_backups_of_another_scope() {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_pins(&["Left", "Right"], Some("vertical"));
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    b.hands_over(&mut a);
    a.changes_scope_to(pins::Scope::Space);
    a.changes_scope_to(pins::Scope::Profile);
    a.hands_over(&mut b);
    for _ in 0..3 {
        b.rounds_noting_scope();
    }
    assert_eq!(b.pin_scope_state().0, pins::Scope::Profile);
    assert_eq!(b.pin_family().2, ["Left", "Right"]);
    b.hands_over(&mut a);
    removed(&mut a);
    a.hands_over(&mut b);
    b.deletes_pin("Left", false);
    b.makes_pins(&["Left", "Right"], Some("vertical"));
    b.syncs();
    b.hands_over(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_setup(&mut a);
    assert!(a.repair_cases().is_empty());
    let rows = a.pin_rows().2;
    assert_eq!(a.pin_family().2, ["Left", "Right"], "{rows:?}");
    assert!(rows.iter().all(|r| r.2.is_some()), "{rows:?}");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.pin_family().2, ["Left", "Right"]);
}

impl Host {
    /// Runs rounds until one publishes nothing, at most ten.
    fn publishes_all(&mut self) {
        for _ in 0..10 {
            if !self
                .rounds_noting_scope()
                .0
                .iter()
                .any(|c| c.starts_with("commit"))
            {
                return;
            }
        }
        panic!("the device kept publishing");
    }

    /// Runs rounds until the Pin scope is `scope`, then publishes.
    fn follows_scope(&mut self, scope: pins::Scope) {
        for _ in 0..6 {
            self.publishes_all();
            if self.pin_family().0 == scope {
                self.publishes_all();
                return;
            }
        }
        panic!("the device did not follow the scope");
    }
}

/// The account's live Pins: tag, version, specifics.
type ServicePins = Vec<(String, u64, Vec<u8>)>;

/// The flow of the device run: the scope to Space on A, B follows; back to
/// Profile on B, A follows; A removed and merged again (its Space copies stay
/// as backups without a sync identity); `edits` on B in the Profile scope;
/// B changes the scope to Space again; A pulls the choice and follows.
/// Returns A, B and the account's live Pins after B's change.
fn kept_backups_flow(edits: impl FnOnce(&mut Host)) -> (Host, Host, ServicePins) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_space("Work");
    a.makes_pins(&["One", "Two"], None);
    a.makes_pins(&["GoneL", "GoneR"], Some("vertical"));
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    b.hands_over(&mut a);
    a.changes_scope_to(pins::Scope::Space);
    a.publishes_all();
    a.hands_over(&mut b);
    b.follows_scope(pins::Scope::Space);
    b.changes_scope_to(pins::Scope::Profile);
    b.publishes_all();
    b.hands_over(&mut a);
    a.follows_scope(pins::Scope::Profile);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    a.unlocks_any();
    a.publishes_all();
    assert_eq!(a.pin_family().2, ["GoneL", "GoneR", "One", "Two"]);
    a.hands_over(&mut b);
    b.publishes_all();
    edits(&mut b);
    b.publishes_all();
    b.changes_scope_to(pins::Scope::Space);
    b.publishes_all();
    let on_the_account = b.service_pins();
    b.hands_over(&mut a);
    reports();
    a.publishes_all();
    (a, b, on_the_account)
}

impl Host {
    /// A applied B's choice and ends as B: the Space scope at generation 3,
    /// nothing pending, no case, B's Pins; nothing doubled on the account;
    /// every round since the hand-over finished; an edit still publishes.
    fn ends_as(&mut self, b: &mut Host, on_the_account: &[(String, u64, Vec<u8>)]) {
        let (scope, generation, pending) = self.pin_scope_state();
        assert_eq!(
            (scope, generation.get(), pending),
            (pins::Scope::Space, 3, None)
        );
        assert!(self.repair_cases().is_empty(), "{:?}", self.repair_cases());
        assert_eq!(self.pin_family().2, b.pin_family().2);
        assert_eq!(self.service_pins(), on_the_account);
        for report in reports() {
            assert_eq!(
                (report.problem, report.failed_rounds),
                (None, 0),
                "{report:?}"
            );
        }
        // The round that the edit asks for publishes it, once, and nothing
        // else is published. (Until 2026-12-01 the exact list of one round
        // that the user asked for. Without a healthy stream, which this host
        // does not keep, the scheduler also polls every 60 s; under load the
        // witness runs longer than that from the unlock, and a poll that
        // falls into this step adds a round that only pulls.)
        self.makes_bookmark(SpaceRef::Default, "AfterTheChange");
        let commands = self.settles();
        assert_eq!(commands.first().map(String::as_str), Some("pull"));
        assert_eq!(
            commands
                .iter()
                .filter(|command| command.as_str() != "pull")
                .collect::<Vec<_>>(),
            ["commit Bookmark 1"],
            "{commands:?}"
        );
        let family = b.pin_family().2;
        self.hands_over(b);
        b.publishes_all();
        assert_eq!(b.pin_family().2, family);
        assert_eq!(b.service_pins(), on_the_account);
    }
}

/// Finding of the device run of 2026-11-30 (the coordinator's observation:
/// device B's rounds failed every time after device C changed the Pin scope
/// to Space). B deletes a pair before its change: the page brings the deaths
/// of the pair's Space copies. Before `4366d6d` A's page identified each
/// death by the split reference of the held input and recorded a deleted
/// cursor at the identity of A's backup row, which the whole-store validation
/// refused, and the page rolled back on every round; since then the death
/// stays held and the page lands. Before the kept-backup rule (2026-11-30)
/// the landed choice then waited on `LocalRecovery`; now the follower meets
/// the backups with the account's copies (equal content: claimed) and with
/// the held deaths (unchanged since their seeds: the backups go), the choice
/// applies, and A ends as B.
#[test]
fn a_death_of_a_pair_whose_backup_has_no_identity_lands_and_does_not_fail_the_page() {
    let (mut a, mut b, on_the_account) = kept_backups_flow(|b| b.deletes_pin("GoneL", false));
    assert_eq!(b.pin_family().2, ["One", "One", "Two", "Two"]);
    a.ends_as(&mut b, &on_the_account);
}

/// A kept backup that only the account changed since its seed (B renamed the
/// Pin before its change, so the account's Space copies carry the new title):
/// the backup goes, and the account's copy lands, one Pin with the account's
/// version ("合成一个"); the other backups claim their copies.
#[test]
fn a_kept_backup_that_only_the_account_changed_takes_the_accounts_version() {
    let (mut a, mut b, on_the_account) = kept_backups_flow(|b| b.renames_pin("Two", "TwoOnB"));
    assert_eq!(
        b.pin_family().2,
        [
            "GoneL", "GoneL", "GoneR", "GoneR", "One", "One", "TwoOnB", "TwoOnB"
        ]
    );
    a.ends_as(&mut b, &on_the_account);
}

/// The shape of device B in the device run of 2026-11-30/12-01. A makes, in
/// the Profile scope of two Spaces, single Pins, one pair and one split of
/// three panes; the scope goes to Space (B follows) and back to Profile (A
/// follows). In the Profile scope B deletes the pair and one Pin (and, with
/// `unit_deleted`, the split of three panes), renames one and adds three. A
/// is removed and merges again: its Space copies stay as backups without a
/// sync identity. B then changes the scope to Space: on the account the Space
/// copies of the deleted Pins die (six deaths, twelve with the split), the
/// renamed one changes, and the added ones get Space copies at fresh tags
/// (six). (A device that joined in the Profile scope and never held the Space
/// copies as rows deletes none of them by such a change; the device's deaths
/// come from one that did.) A pulls the choice and ends as B. Returns A, B,
/// the account's live Pins and A's Space rows of the first Space period
/// (local ID and title), which became its backups.
fn device_shape_flow(
    unit_deleted: bool,
) -> (
    Host,
    Host,
    ServicePins,
    BTreeMap<phi_core::ids::LocalTabId, String>,
) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_space("Work");
    a.makes_pins(&["One", "Two", "Three"], None);
    a.makes_pins(&["PairL", "PairR"], Some("vertical"));
    a.makes_unit(&["U1", "U2", "U3"], "grid");
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    b.hands_over(&mut a);
    a.changes_scope_to(pins::Scope::Space);
    a.publishes_all();
    let backups: BTreeMap<_, _> = a
        .pin_rows()
        .2
        .into_iter()
        .map(|row| (row.0, row.1))
        .collect();
    a.hands_over(&mut b);
    b.follows_scope(pins::Scope::Space);
    b.changes_scope_to(pins::Scope::Profile);
    b.publishes_all();
    b.hands_over(&mut a);
    a.follows_scope(pins::Scope::Profile);
    // B, which held the Space copies as rows, edits in the Profile scope.
    a.hands_over(&mut b);
    b.publishes_all();
    b.deletes_pin("PairL", false);
    b.deletes_pin("Three", false);
    if unit_deleted {
        b.deletes_pin("U1", false);
    }
    b.renames_pin("Two", "TwoOnB");
    b.makes_pins(&["Added1", "Added2", "Added3"], None);
    b.publishes_all();
    // A is removed and merges again.
    b.hands_over(&mut a);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    a.unlocks_any();
    a.publishes_all();
    // In the stable Profile scope A's kept rows meet the account's: the split
    // that B deleted goes whole (slice S6k's rule for a split of three panes).
    let expected: &[&str] = if unit_deleted {
        &["Added1", "Added2", "Added3", "One", "TwoOnB"]
    } else {
        &[
            "Added1", "Added2", "Added3", "One", "TwoOnB", "U1", "U2", "U3",
        ]
    };
    assert_eq!(a.pin_family().2, expected);
    a.hands_over(&mut b);
    b.publishes_all();
    let before = b.service_pins();
    b.changes_scope_to(pins::Scope::Space);
    b.publishes_all();
    let on_the_account = b.service_pins();
    let live = |pins: &[(String, u64, Vec<u8>)]| {
        pins.iter()
            .map(|(tag, _, _)| tag.clone())
            .collect::<BTreeSet<_>>()
    };
    // B's shape on the account: Space copies died, six came at fresh tags.
    assert_eq!(
        live(&before).difference(&live(&on_the_account)).count(),
        if unit_deleted { 12 } else { 6 }
    );
    assert_eq!(live(&on_the_account).difference(&live(&before)).count(), 6);
    b.hands_over(&mut a);
    reports();
    a.publishes_all();
    (a, b, on_the_account, backups)
}

/// The device's shape: A's backups meet the account's copies (the single Pin
/// and the split of three panes, equal: claimed, in A's rows of before), the
/// held deaths of the pair and of a single Pin (unchanged since their seeds:
/// gone, as slice S6k's rule) and the renamed copy (only the account changed:
/// gone, the copy lands in a new row); A's converted Profile rows meet the
/// six fresh copies, one Pin each. A ends as B.
#[test]
fn a_device_with_kept_backups_of_every_shape_follows_the_other_devices_change() {
    let (mut a, mut b, on_the_account, backups) = device_shape_flow(false);
    assert_eq!(
        b.pin_family().2,
        [
            "Added1", "Added1", "Added2", "Added2", "Added3", "Added3", "One", "One", "TwoOnB",
            "TwoOnB", "U1", "U1", "U2", "U2", "U3", "U3"
        ]
    );
    assert_eq!(a.units(), b.units());
    for (id, title, _, _) in &a.pin_rows().2 {
        let kept = backups.get(id).map(String::as_str);
        match title.as_str() {
            "One" | "U1" | "U2" | "U3" => assert_eq!(kept, Some(title.as_str()), "{title}"),
            _ => assert_eq!(kept, None, "{title}"),
        }
    }
    a.ends_as(&mut b, &on_the_account);
}

/// The same with the split of three panes deleted on B before its change: A's
/// three backup members meet held deaths and are judged whole, unchanged
/// since their seeds: all three go, and each death becomes the deleted cursor
/// of its identity (slice S6k's rule for a split of three or four panes).
#[test]
fn a_split_of_three_panes_whose_copies_the_account_deleted_goes_whole() {
    let (mut a, mut b, on_the_account, _) = device_shape_flow(true);
    assert_eq!(
        b.pin_family().2,
        [
            "Added1", "Added1", "Added2", "Added2", "Added3", "Added3", "One", "One", "TwoOnB",
            "TwoOnB"
        ]
    );
    assert!(a.units().is_empty());
    a.ends_as(&mut b, &on_the_account);
}

/// Copies every file of the directory `from` into the new directory `to`.
fn copy_store(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// A measurement tool, not a witness (2026-12-01, the coordinator's task on
/// the slow mounts of device B; `scripts/measure_mount.sh` runs it in the
/// release profile that the Mac library is built with). Leaves synthetic
/// stores under the directory that `PHI_MOUNT_STORES` names: `fresh` (an
/// empty account, closed), `shape` (A of the device-shape flow, closed),
/// `unclean` (the same copied while mounted, with its WAL) and `history`
/// (B of that flow after `PHI_MOUNT_EDITS` more local edits, 2,000 by
/// default, with a round after each hundred, closed).
#[test]
#[ignore = "a measurement tool: scripts/measure_mount.sh"]
fn mount_measurement_stores() {
    let out = std::path::PathBuf::from(std::env::var("PHI_MOUNT_STORES").unwrap());
    let edits: usize = std::env::var("PHI_MOUNT_EDITS")
        .map(|n| n.parse().unwrap())
        .unwrap_or(2_000);
    {
        let account = Account::new();
        let runtime = Runtime::new();
        let handle = runtime.open(account.fresh()).unwrap();
        ready(&runtime, handle);
        assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
        copy_store(&account.directory, &out.join("fresh"));
    }
    let (a, mut b, _, _) = device_shape_flow(false);
    copy_store(&a.account.directory, &out.join("unclean"));
    assert_eq!(close(&a.runtime, a.handle).report, CloseReport::Clean);
    copy_store(&a.account.directory, &out.join("shape"));
    // Each edit under an operation of its own (the host's helpers number
    // operations with one byte).
    b.makes_pins(&["Edited"], None);
    let (owner, generation) = b.pin_owner();
    let id = b.pin_id("Edited");
    for n in 0..edits {
        let mut operation = [0x6e; 16];
        operation[8..].copy_from_slice(&(n as u64).to_be_bytes());
        let ticket = b
            .runtime
            .submit(
                b.handle,
                Work::Execute(Box::new(Request {
                    operation: OperationId::from_bytes(operation),
                    store: b.store,
                    expected_revision: None,
                    command: Command::EditPin(pins::Edit {
                        id: id.clone(),
                        owner: owner.clone(),
                        scope_generation: generation,
                        title: Some(if n % 2 == 0 { "EditedAgain" } else { "Edited" }.into()),
                        url: None,
                    }),
                })),
            )
            .unwrap();
        loop {
            match next(&b.runtime, b.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Outcome(outcome),
                } if answered == ticket => {
                    assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
                    break;
                }
                Event::Effect { token, effect } => {
                    b.does(token, effect);
                }
                _ => {}
            }
        }
        if n % 100 == 99 {
            b.settles();
        }
    }
    b.settles();
    assert_eq!(close(&b.runtime, b.handle).report, CloseReport::Clean);
    copy_store(&b.account.directory, &out.join("history"));
}

/// The measurement itself (see `mount_measurement_stores`): for each store
/// that `PHI_MOUNT_STORES` holds, `PHI_MOUNT_REPEATS` times (10 by default)
/// on a fresh copy, the time from the runtime's open to the mounted answer,
/// and from there to the answers of the six first reads (one snapshot of
/// each family). Prints one line per mount, `MOUNT <store> <revision>
/// <ready ms> <reads ms>`.
#[test]
#[ignore = "a measurement tool: scripts/measure_mount.sh"]
fn mount_measurement() {
    let stores = std::path::PathBuf::from(std::env::var("PHI_MOUNT_STORES").unwrap());
    let repeats: usize = std::env::var("PHI_MOUNT_REPEATS")
        .map(|n| n.parse().unwrap())
        .unwrap_or(10);
    for name in ["fresh", "shape", "unclean", "history"] {
        let source = stores.join(name);
        if !source.exists() {
            continue;
        }
        for _ in 0..repeats {
            let account = Account::new();
            std::fs::remove_dir(&account.directory).unwrap();
            copy_store(&source, &account.directory);
            let runtime = Runtime::new();
            let start = std::time::Instant::now();
            let handle = runtime.open(account.config()).unwrap();
            let revision = loop {
                match next(&runtime, handle) {
                    Event::Mount(MountStatus::Ready { revision, .. }) => break revision.get(),
                    Event::Mount(MountStatus::Retrying { .. }) => {}
                    other => panic!("{other:?}"),
                }
            };
            let ready_at = start.elapsed();
            for family in Family::ALL {
                let ticket = runtime.submit(handle, Work::Read(family)).unwrap();
                loop {
                    match next(&runtime, handle) {
                        Event::Completed {
                            ticket: answered,
                            completion: Completion::Snapshot(_),
                        } if answered == ticket => break,
                        Event::Completed { .. } => panic!("another answer"),
                        _ => {}
                    }
                }
            }
            let read_at = start.elapsed();
            println!(
                "MOUNT {name} {revision} {:.1} {:.1}",
                ready_at.as_secs_f64() * 1000.0,
                (read_at - ready_at).as_secs_f64() * 1000.0
            );
            assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
        }
    }
}

impl Host {
    /// Measurement: does everything the worker asks for until it rests and
    /// describes each event: `changed <revision> <families>`, the effect's
    /// name, a status, an answer.
    fn tells_until_rest(&mut self, label: &str) -> Vec<String> {
        let start = std::time::Instant::now();
        let mut seen = Vec::new();
        let mut rest = Rest::default();
        while let Some(event) = rest.next(&self.runtime, self.handle, self.store) {
            let at = format!("{:7.1} ms ", start.elapsed().as_secs_f64() * 1000.0);
            match event {
                Event::Changed { revision, families } => {
                    seen.push(format!("{at}changed {} {families:?}", revision.get()))
                }
                Event::Effect { token, effect } => {
                    let shown = format!("{effect:?}");
                    let name = self.does(token, effect);
                    seen.push(format!(
                        "{at}effect {}",
                        name.unwrap_or_else(|| shown.chars().take(60).collect())
                    ));
                }
                Event::Sync(status) => seen.push(format!("{at}status {status:?}")),
                Event::Completed { completion, .. } => seen.push(
                    format!("answer {:?}", completion)
                        .chars()
                        .take(80)
                        .collect(),
                ),
                other => seen.push(format!("{other:?}").chars().take(80).collect()),
            }
        }
        for line in &seen {
            println!("REVISIONS {label} {line}");
        }
        for report in reports() {
            println!("REVISIONS {label} report {report:?}");
        }
        println!(
            "REVISIONS {label} took {:.1} ms to the rest",
            start.elapsed().as_secs_f64() * 1000.0
        );
        seen
    }

    /// Measurement: opens the account again (after a close or a copy) and
    /// answers the mount's native list, as an app does. Returns the revision
    /// of the mounted answer.
    fn mounts_answering_the_list(&mut self, label: &str) -> i64 {
        // The native lists of the mounts before stay unanswered.
        let _ = mount_lists();
        self.handle = self.runtime.open(self.account.config()).unwrap();
        let revision = loop {
            if let Event::Mount(MountStatus::Ready { store, revision }) =
                next(&self.runtime, self.handle)
            {
                self.store = store;
                break revision.get();
            }
        };
        println!("REVISIONS {label} mounted at {revision}");
        for token in mount_lists() {
            self.does(token, Effect::ObserveProfiles);
        }
        revision
    }

    /// Measurement: one launch of an app with nothing new: the mount, the
    /// unlock (its startup and the round it starts), a host's request for a
    /// round, and two more rounds that the user asks for.
    fn launches_with_nothing_new(&mut self, label: &str) {
        let mounted = self.mounts_answering_the_list(label);
        let _ = self.tells_until_rest(&format!("{label}/mount"));
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        let _ = ticket;
        let _ = self.tells_until_rest(&format!("{label}/unlock"));
        let rounds: usize = std::env::var("PHI_ACCOUNTING_ROUNDS")
            .map(|n| n.parse().unwrap())
            .unwrap_or(3);
        for n in 0..rounds {
            let _ = self
                .runtime
                .submit(
                    self.handle,
                    Work::Sync {
                        store: self.store,
                        demand: SyncDemand::User,
                    },
                )
                .unwrap();
            let _ = self.tells_until_rest(&format!("{label}/round{n}"));
        }
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Settings))
            .unwrap();
        let revision = loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => break snapshot.revision.get(),
                _ => {}
            }
        };
        println!("REVISIONS {label} revisions {mounted} -> {revision}");
    }
}

/// A measurement tool, not a witness (2026-12-01, the coordinator's task on
/// the revisions that a launch with nothing new costs): device B of the
/// device-shape flow is launched twice after a clean close and twice after
/// an unclean one (its files copied while mounted), each launch a mount, an
/// unlock and three rounds that the user asks for. Prints `REVISIONS` lines; `PHI_ACCOUNTING_ROUNDS` sets the rounds of each launch (3).
#[test]
#[ignore = "a measurement tool: run with --ignored --nocapture"]
fn revision_accounting() {
    // The flow ends with A holding the services.
    let (mut b, _other, _, _) = device_shape_flow(false);
    let _ = b.tells_until_rest("flow-end");
    for n in 0..2 {
        assert_eq!(close(&b.runtime, b.handle).report, CloseReport::Clean);
        b.launches_with_nothing_new(&format!("clean{n}"));
    }
    for n in 0..2 {
        let copy = b.account.directory.with_extension("oz");
        let _ = std::fs::remove_dir_all(&copy);
        copy_store(&b.account.directory, &copy);
        assert_eq!(close(&b.runtime, b.handle).report, CloseReport::Clean);
        std::fs::remove_dir_all(&b.account.directory).unwrap();
        copy_store(&copy, &b.account.directory);
        std::fs::remove_dir_all(&copy).unwrap();
        b.launches_with_nothing_new(&format!("unclean{n}"));
    }
}
