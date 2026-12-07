use phi_core::{
    commands::{Command, Outcome, Rejection, Request},
    ids::*,
    pins::{
        Scope,
        scope::{ApplyScope, CancelScope, ChangeScope},
    },
};
fn intent() -> ChangeScope {
    ChangeScope {
        source: Scope::App,
        target: Scope::Space,
        generation: Generation::new(7).unwrap(),
        preferred_profile: Some(LocalProfileId::new("Profile\0ǅ".into()).unwrap()),
        preferred_space: Some(LocalSpaceId::new("Space:e\u{301}".into()).unwrap()),
    }
}
#[test]
fn scope_application_digest_and_blocked_receipt_have_distinct_stable_tags() {
    let apply = ApplyScope {
        transition: OperationId::from_bytes([8; 16]),
        desired_revision: StoreRevision::new(9).unwrap(),
    };
    let baseline = request(Command::ApplyPinScope(apply.clone()));
    // Independently framed with Python hashlib/struct, including command tag 27.
    assert_eq!(
        baseline
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "2c5ba79644ca5071ab9c16d6d7f7007ba43e8f349d540fedaffafb999cb3659a"
    );
    assert_ne!(
        baseline.digest(),
        request(Command::CancelPinScope(CancelScope {
            transition: apply.transition,
            desired_revision: apply.desired_revision,
        }))
        .digest()
    );
    let mut changed = apply.clone();
    changed.desired_revision = StoreRevision::new(10).unwrap();
    assert_ne!(
        baseline.digest(),
        request(Command::ApplyPinScope(changed)).digest()
    );
    let mut changed = apply;
    changed.transition = OperationId::from_bytes([9; 16]);
    assert_ne!(
        baseline.digest(),
        request(Command::ApplyPinScope(changed)).digest()
    );
    let outcome = Outcome::Rejected {
        revision: StoreRevision::new(9).unwrap(),
        reason: Rejection::ScopeApplicationBlocked,
    };
    let expected = [1, 2, 0, 0, 0, 0, 0, 0, 0, 9, 0, 22];
    assert_eq!(outcome.encode(), expected);
    assert_eq!(Outcome::decode(&expected).unwrap(), outcome);
    for end in 0..expected.len() {
        assert!(Outcome::decode(&expected[..end]).is_err());
    }
}
fn request(command: Command) -> Request {
    Request {
        operation: OperationId::from_bytes([2; 16]),
        store: StoreId::from_bytes([1; 16]),
        expected_revision: None,
        command,
    }
}
#[test]
fn scope_command_digest_binds_source_target_generation_and_both_preferences() {
    let baseline = request(Command::ChangePinScope(intent()));
    // Independently encoded with Python hashlib/struct, including exact UTF-8.
    let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(baseline.digest()),
        "bbb0205fee89cb38b237c445a4fbb81dfee39de6f31748404a2ac7886762da25"
    );
    for which in 0..7 {
        let mut changed = intent();
        match which {
            0 => changed.source = Scope::Profile,
            1 => changed.target = Scope::Profile,
            2 => changed.generation = Generation::new(8).unwrap(),
            3 => changed.preferred_profile = None,
            4 => changed.preferred_space = None,
            5 => changed.preferred_profile = Some(LocalProfileId::new("other".into()).unwrap()),
            _ => changed.preferred_space = Some(LocalSpaceId::new("other".into()).unwrap()),
        };
        assert_ne!(
            baseline.digest(),
            request(Command::ChangePinScope(changed)).digest()
        );
    }
    let cancel = CancelScope {
        transition: OperationId::from_bytes([8; 16]),
        desired_revision: StoreRevision::new(9).unwrap(),
    };
    let a = request(Command::CancelPinScope(cancel.clone()));
    assert_eq!(
        hex(a.digest()),
        "7214f1b60f4e6eca3cb7255593b53978620a36378c1a62d18ce04293f54db272"
    );
    let mut b = cancel.clone();
    b.desired_revision = StoreRevision::new(10).unwrap();
    assert_ne!(a.digest(), request(Command::CancelPinScope(b)).digest());
    let mut b = cancel;
    b.transition = OperationId::from_bytes([9; 16]);
    assert_ne!(a.digest(), request(Command::CancelPinScope(b)).digest());
    assert_ne!(a.digest(), baseline.digest());
}
#[test]
fn pending_scope_receipt_preserves_exact_intent_and_refuses_truncation_or_invalid_shape() {
    let outcome = Outcome::PinScopeRequested {
        revision: StoreRevision::new(9).unwrap(),
        intent: intent(),
    };
    let bytes = outcome.encode();
    assert_eq!(&bytes[..12], &[1, 8, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2]);
    assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
    for end in 0..bytes.len() {
        assert!(Outcome::decode(&bytes[..end]).is_err(), "{end}");
    }
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(Outcome::decode(&bad).is_err());
    for index in [10, 11, 20] {
        let mut bad = bytes.clone();
        bad[index] = 99;
        assert!(Outcome::decode(&bad).is_err());
    }
    let mut bad = bytes.clone();
    bad[11] = bad[10];
    assert!(Outcome::decode(&bad).is_err());
    let mut bad = bytes;
    bad[12..20].copy_from_slice(&(-1i64).to_be_bytes());
    assert!(Outcome::decode(&bad).is_err());
}
