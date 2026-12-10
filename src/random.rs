//! All of the crate's randomness comes from here, so there is one place to
//! audit or change. Bytes come from the operating system's secure random
//! source (via the `getrandom` crate), not from the clock.

/// `count` random bytes from the OS. Used for keys and IVs.
pub(crate) fn random_bytes(count: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; count];
    getrandom::fill(&mut bytes).expect("the operating system's random source failed");
    bytes
}

/// A uniformly random integer in `min..=max`.
pub(crate) fn random_u32(min: u32, max: u32) -> u32 {
    assert!(
        min <= max,
        "random_u32: min ({min}) is greater than max ({max})"
    );
    let span = u64::from(max - min) + 1; // 1..=2^32, so it never overflows

    // `x % span` alone would make small results slightly more likely when
    // 2^32 isn't a multiple of span, so redraw any x past the last full
    // multiple of span (rejection sampling).
    let limit = (1u64 << 32) - (1u64 << 32) % span;
    loop {
        let bytes: [u8; 4] = random_bytes(4).try_into().unwrap();
        let x = u64::from(u32::from_le_bytes(bytes));
        if x < limit {
            return min + (x % span) as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{random_bytes, random_u32};

    #[test]
    fn stays_in_range_and_hits_both_ends() {
        let draws: Vec<u32> = (0..2000).map(|_| random_u32(3, 7)).collect();
        assert!(draws.iter().all(|&n| (3..=7).contains(&n)));
        assert!(draws.contains(&3) && draws.contains(&7));
    }

    #[test]
    fn full_range_and_single_value_work() {
        random_u32(0, u32::MAX);
        assert_eq!(random_u32(5, 5), 5);
    }

    #[test]
    fn back_to_back_calls_are_not_repeats() {
        // The old clock-seeded version could return the same value for calls
        // made within one clock tick, giving keys like "7777777777".
        // Ten identical digits by chance has odds of 1 in 10^9.
        let key: Vec<u32> = (0..10).map(|_| random_u32(0, 9)).collect();
        assert!(key.iter().any(|&d| d != key[0]));
        assert_ne!(random_bytes(16), random_bytes(16));
    }
}
