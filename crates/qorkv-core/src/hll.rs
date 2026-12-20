/// Fixed-memory HyperLogLog cardinality estimator (16,384 registers = 16 KiB RAM)
/// capable of estimating millions of unique elements with ~0.81% standard error.
const HLL_P: u32 = 14;
const HLL_M: usize = 1 << HLL_P; // 16,384 registers

#[derive(Debug, Clone)]
pub struct HyperLogLog {
    registers: Box<[u8]>,
}

impl Default for HyperLogLog {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperLogLog {
    pub fn new() -> Self {
        Self {
            registers: vec![0u8; HLL_M].into_boxed_slice(),
        }
    }

    /// Adds an item. Returns true if at least one register was updated.
    pub fn add(&mut self, item: &[u8]) -> bool {
        let hash = splitmix64(fnv1a_64(item));
        let idx = (hash >> (64 - HLL_P)) as usize;
        let w = (hash << HLL_P) | (1u64 << (HLL_P - 1));
        let rho = (w.leading_zeros() as u8) + 1;
        if rho > self.registers[idx] {
            self.registers[idx] = rho;
            return true;
        }
        false
    }

    pub fn count(&self) -> u64 {
        let m = HLL_M as f64;
        let alpha_m = 0.7213 / (1.0 + 1.079 / m);
        let mut sum = 0.0f64;
        let mut zeros = 0usize;

        for &r in self.registers.iter() {
            sum += 2.0f64.powi(-(r as i32));
            if r == 0 {
                zeros += 1;
            }
        }

        let mut estimate = alpha_m * m * m / sum;
        if estimate <= 2.5 * m && zeros > 0 {
            // Linear counting correction for small cardinalities
            estimate = m * (m / (zeros as f64)).ln();
        }
        estimate.round() as u64
    }

    pub fn ram_bytes(&self) -> usize {
        self.registers.len() + std::mem::size_of::<Self>()
    }
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyperloglog_estimates_10k_unique_items_in_16kb() {
        let mut hll = HyperLogLog::new();
        for i in 0..10_000 {
            hll.add(format!("visitor:{i}").as_bytes());
        }
        // Adding duplicates should not inflate estimate
        for i in 0..5_000 {
            hll.add(format!("visitor:{i}").as_bytes());
        }
        let est = hll.count();
        assert!(
            (9_500..=10_500).contains(&est),
            "HLL estimate {est} outside expected 5% bound of 10000"
        );
        assert!(hll.ram_bytes() <= 17_000);
    }
}
