/// Compact, zero-unsafe, double-hashed Bloom Filter for cache penetration protection
/// (e.g. non-existent IDs, unknown keys) using only a few KB of RAM.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    bits: Vec<u64>,
    bit_count: usize,
    hash_count: u32,
    items: u64,
}

impl BloomFilter {
    pub fn with_capacity(expected_items: usize, fp_rate: f64) -> Self {
        let n = expected_items.max(64) as f64;
        let p = fp_rate.clamp(0.0001, 0.5);
        let m = (-(n * p.ln()) / (std::f64::consts::LN_2 * std::f64::consts::LN_2)).ceil() as usize;
        let bit_count = m.max(64);
        let words = bit_count.div_ceil(64);
        let k = ((bit_count as f64 / n) * std::f64::consts::LN_2)
            .round()
            .clamp(1.0, 16.0) as u32;

        Self {
            bits: vec![0u64; words],
            bit_count,
            hash_count: k,
            items: 0,
        }
    }

    pub fn insert(&mut self, item: &[u8]) -> bool {
        let (h1, h2) = double_hash(item);
        let mut newly_added = false;
        for i in 0..self.hash_count {
            let idx = (h1.wrapping_add((i as u64).wrapping_mul(h2)) as usize) % self.bit_count;
            let word = idx / 64;
            let mask = 1u64 << (idx % 64);
            if (self.bits[word] & mask) == 0 {
                self.bits[word] |= mask;
                newly_added = true;
            }
        }
        if newly_added {
            self.items += 1;
        }
        newly_added
    }

    pub fn contains(&self, item: &[u8]) -> bool {
        let (h1, h2) = double_hash(item);
        for i in 0..self.hash_count {
            let idx = (h1.wrapping_add((i as u64).wrapping_mul(h2)) as usize) % self.bit_count;
            let word = idx / 64;
            let mask = 1u64 << (idx % 64);
            if (self.bits[word] & mask) == 0 {
                return false;
            }
        }
        true
    }

    pub fn ram_bytes(&self) -> usize {
        self.bits.len() * std::mem::size_of::<u64>() + std::mem::size_of::<Self>()
    }

    pub fn item_count(&self) -> u64 {
        self.items
    }
}

fn double_hash(data: &[u8]) -> (u64, u64) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in data {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(31).wrapping_add(b as u64 + 7);
    }
    (h1, h2 | 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_filter_zero_false_negatives_and_low_fp() {
        let mut bf = BloomFilter::with_capacity(1000, 0.01);
        for i in 0..1000 {
            bf.insert(format!("ITEM-{i}").as_bytes());
        }
        for i in 0..1000 {
            assert!(bf.contains(format!("ITEM-{i}").as_bytes()));
        }
        let mut fps = 0;
        for i in 1000..2000 {
            if bf.contains(format!("ITEM-{i}").as_bytes()) {
                fps += 1;
            }
        }
        assert!(
            fps < 30,
            "unexpectedly high false positive rate: {fps}/1000"
        );
        assert!(bf.ram_bytes() < 4096);
    }
}
