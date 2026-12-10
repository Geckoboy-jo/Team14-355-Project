use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn random_u32(min: u32, max: u32) -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the Unix epoch")
        .as_nanos();

    let mut seed = (nanos as u64) ^ 0xA076_1D65_7A6B_F5AF;
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;

    min + (seed as u32 % (max - min + 1))
}
