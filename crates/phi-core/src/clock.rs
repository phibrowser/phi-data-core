//! Wire-compatible hybrid logical clock. These timestamps are not retention time.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HybridClock {
    max_seen: i64,
}

impl HybridClock {
    pub const fn new(max_seen: i64) -> Self {
        Self { max_seen }
    }

    pub const fn max_seen(&self) -> i64 {
        self.max_seen
    }

    pub fn observe(&mut self, stamp: i64) {
        self.max_seen = self.max_seen.max(stamp);
    }

    pub fn stamp(&mut self, wall_ms: i64) -> i64 {
        let issued = edit_stamp(wall_ms, self.max_seen);
        self.observe(issued);
        issued
    }
}

pub fn edit_stamp(wall_ms: i64, overwritten: i64) -> i64 {
    wall_ms.max(overwritten.saturating_add(1))
}

pub fn wall_clock_correction(server_ms: i64, local_ms: i64) -> i64 {
    // Preserve the existing server-sign overflow rule, including server == 0.
    // It deliberately differs from saturating_sub for (0, i64::MIN).
    let Some(offset) = server_ms.checked_sub(local_ms) else {
        return if server_ms > 0 { i64::MAX } else { i64::MIN };
    };
    if !(-300_000..=300_000).contains(&offset) {
        offset
    } else {
        0
    }
}

pub fn corrected(wall_ms: i64, offset_ms: i64) -> i64 {
    wall_ms.saturating_add(offset_ms)
}
