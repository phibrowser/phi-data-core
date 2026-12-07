use phi_core::rank::{self, RankedItem};
use std::time::Instant;

#[test]
fn unranked_strip_has_exact_order_and_is_stable_after_initial_assignment() {
    let mut order: Vec<_> = (0..4096)
        .map(|i| RankedItem {
            uuid: format!("space-{i:05}"),
            rank: None,
        })
        .collect();
    let started = Instant::now();
    let assigned = rank::assign(&order).unwrap();
    eprintln!("4096 unranked: {:?}", started.elapsed());
    assert_eq!(assigned.len(), order.len());
    for row in &mut order {
        let value = assigned[&row.uuid].clone();
        assert!(rank::is_legal(&value));
        row.rank = Some(value);
    }
    assert!(order.windows(2).all(|w| w[0].rank < w[1].rank));
    assert!(rank::assign(&order).unwrap().is_empty());
}

#[test]
fn large_mixed_strip_preserves_every_anchor_and_assigns_only_gaps() {
    let mut order = Vec::new();
    // Fixed-width base-62 anchors bound output size independently of row count.
    let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for i in 0..40_000usize {
        let mut value = String::new();
        for divisor in [62 * 62, 62, 1] {
            value.push(char::from(alphabet[i / divisor % 62]));
        }
        value.push('V');
        order.push(RankedItem {
            uuid: format!("anchor-{i:05}"),
            rank: Some(value),
        });
        order.push(RankedItem {
            uuid: format!("gap-{i:05}"),
            rank: None,
        });
    }
    let started = Instant::now();
    let assigned = rank::assign(&order).unwrap();
    eprintln!("80000 mixed: {:?}", started.elapsed());
    assert_eq!(assigned.len(), 40_000);
    let final_ranks: Vec<_> = order
        .iter()
        .map(|r| {
            if let Some(rank) = &r.rank {
                assert!(!assigned.contains_key(&r.uuid));
                rank
            } else {
                &assigned[&r.uuid]
            }
        })
        .collect();
    assert!(final_ranks.iter().all(|r| rank::is_legal(r)));
    assert!(final_ranks.windows(2).all(|w| w[0] < w[1]));
}
