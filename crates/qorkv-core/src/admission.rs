/// W-TinyLFU 4-bit Count-Min Sketch (ACM TOS 2017 — Einziger et al., used in Caffeine & Ristretto).
/// Uses only 4 KiB of RAM per tenant (4 rows × 2048 4-bit counters = 4096 bytes)
/// with periodic halving (aging) to estimate recent key popularity in O(1).
const ROWS: usize = 4;
const COLS: usize = 2048; // 2 counters per byte -> 1024 bytes per row -> 4 KiB total
const AGING_INTERVAL: u32 = 16_384;

pub struct TinyLfuSketch {
    table: [[u8; COLS / 2]; ROWS],
    additions: u32,
}

impl Default for TinyLfuSketch {
    fn default() -> Self {
        Self::new()
    }
}

impl TinyLfuSketch {
    pub fn new() -> Self {
        Self {
            table: [[0u8; COLS / 2]; ROWS],
            additions: 0,
        }
    }

    /// Increments frequency estimate (capped at 15) and halves all counters periodically.
    pub fn increment(&mut self, key: &str) {
        let (h1, h2) = dual_hash(key.as_bytes());
        for row in 0..ROWS {
            let col = (h1.wrapping_add((row as u64).wrapping_mul(h2)) as usize) % COLS;
            let byte_idx = col / 2;
            let is_high = (col & 1) == 1;
            let cur = self.get_nibble(row, byte_idx, is_high);
            if cur < 15 {
                self.set_nibble(row, byte_idx, is_high, cur + 1);
            }
        }
        self.additions += 1;
        if self.additions >= AGING_INTERVAL {
            self.halve();
            self.additions = 0;
        }
    }

    /// Returns the Count-Min frequency estimate (0..=15) in O(1).
    pub fn estimate(&self, key: &str) -> u8 {
        let (h1, h2) = dual_hash(key.as_bytes());
        let mut min_val = 15u8;
        for row in 0..ROWS {
            let col = (h1.wrapping_add((row as u64).wrapping_mul(h2)) as usize) % COLS;
            let val = self.get_nibble(row, col / 2, (col & 1) == 1);
            if val < min_val {
                min_val = val;
            }
        }
        min_val
    }

    pub fn ram_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }

    fn get_nibble(&self, row: usize, byte_idx: usize, is_high: bool) -> u8 {
        let b = self.table[row][byte_idx];
        if is_high {
            (b >> 4) & 0x0F
        } else {
            b & 0x0F
        }
    }

    fn set_nibble(&mut self, row: usize, byte_idx: usize, is_high: bool, val: u8) {
        let v = val & 0x0F;
        let b = &mut self.table[row][byte_idx];
        if is_high {
            *b = (*b & 0x0F) | (v << 4);
        } else {
            *b = (*b & 0xF0) | v;
        }
    }

    fn halve(&mut self) {
        for row in &mut self.table {
            for b in row.iter_mut() {
                let lo = (*b & 0x0F) >> 1;
                let hi = ((*b >> 4) & 0x0F) >> 1;
                *b = (hi << 4) | lo;
            }
        }
    }
}

fn dual_hash(data: &[u8]) -> (u64, u64) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
    for &b in data {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(131).wrapping_add(b as u64 + 11);
    }
    (h1, h2 | 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tinylfu_distinguishes_hot_keys_from_cold_scans_in_4kb() {
        let mut sketch = TinyLfuSketch::new();
        for _ in 0..10 {
            sketch.increment("hot:session");
        }
        sketch.increment("cold:one_hit");

        assert!(sketch.estimate("hot:session") >= 10);
        assert!(sketch.estimate("cold:one_hit") <= 2);
        assert!(sketch.ram_bytes() <= 4200);
    }
}
