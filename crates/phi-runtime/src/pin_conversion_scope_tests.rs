//! A Pin made by a conversion takes part in a later scope conversion as any
//! Pin does.
use super::*;
use crate::tests::pin_conversion::{bookmark, to_pins};

#[test]
fn a_converted_pin_moves_with_the_others_when_the_scope_changes() {
    let mut f = Follow::new();
    let Outcome::Created { ids, .. } = f.execute(bookmark("Seen", "https://seen.test/", None))
    else {
        panic!()
    };
    let converted = f.execute(to_pins(
        &[(ids[0].clone(), false)],
        Owner::Profile(default_profile()),
        0,
    ));
    assert!(
        matches!(converted, Outcome::Created { .. }),
        "{converted:?}"
    );
    f.choose_space();
    f.followed();
    f.applied();
    f.advance(0);
    assert_eq!(f.scope().0, Scope::Space);
    let ticket = f.submit(Work::Read(Family::Pins));
    let Completion::Snapshot(snapshot) = f.completion(ticket) else {
        panic!()
    };
    let Content::Pins { pins: shown, .. } = snapshot.content else {
        panic!()
    };
    // Both the Pin of `CreatePins` and the converted one are Pins of the
    // Space scope now, in their order.
    assert_eq!(
        shown
            .iter()
            .map(|p| (p.title.as_str(), p.owner.scope()))
            .collect::<Vec<_>>(),
        [("A", Scope::Space), ("Seen", Scope::Space)]
    );
}
