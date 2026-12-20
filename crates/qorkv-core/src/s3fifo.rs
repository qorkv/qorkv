use hashbrown::HashSet;
use std::collections::VecDeque;

/// S3-FIFO (ACM SOSP 2023 — "FIFO Queues are All You Need for Cache Eviction")
/// Three static FIFO queues per tenant:
/// - Small (10%): filters one-hit wonders via quick demotion
/// - Main  (90%): retains frequently accessed items via lazy promotion (freq 0..=3)
/// - Ghost (90% metadata-only u64 hashes): rescues prematurely demoted keys directly into Main
pub struct S3Fifo {
    small_cap: usize,
    ghost_cap: usize,
    small: VecDeque<Box<str>>,
    main: VecDeque<Box<str>>,
    ghost_queue: VecDeque<u64>,
    ghost_set: HashSet<u64>,
}

impl S3Fifo {
    pub fn with_capacity(total_items: usize) -> Self {
        let cap = total_items.max(20);
        let small_cap = (cap / 10).max(2);
        let main_cap = cap.saturating_sub(small_cap).max(8);
        Self {
            small_cap,
            ghost_cap: main_cap,
            small: VecDeque::with_capacity(small_cap),
            main: VecDeque::with_capacity(main_cap),
            ghost_queue: VecDeque::with_capacity(main_cap),
            ghost_set: HashSet::with_capacity(main_cap),
        }
    }

    /// Admits a newly inserted key. If its hash is in Ghost, bypasses Small -> Main directly.
    pub fn on_insert(&mut self, key: Box<str>) {
        let h = hash_key(&key);
        if self.ghost_set.remove(&h) {
            self.main.push_back(key);
        } else {
            self.small.push_back(key);
        }
    }

    /// Selects the next cold victim key in O(1) amortized time using S3-FIFO rules.
    /// `freq_fn` reads and optionally decrements/resets the entry's 2-bit hit counter:
    /// - For Small queue: if freq > 0 -> promote to Main (reset freq to 0); else evict/spill & add to Ghost.
    /// - For Main queue:  if freq > 0 -> decrement freq & reinsert at Main tail; else evict/spill.
    pub fn select_victim<F>(&mut self, mut read_and_step_freq: F) -> Option<Box<str>>
    where
        F: FnMut(&str, bool) -> Option<u8>,
    {
        // Prefer demoting from Small when it exceeds its 10% budget (quick demotion of one-hit wonders)
        let mut steps = 0usize;
        let max_steps = (self.small.len() + self.main.len()).min(256) + 4;

        while steps < max_steps {
            steps += 1;
            if self.small.len() > self.small_cap || (self.main.is_empty() && !self.small.is_empty())
            {
                let Some(k) = self.small.pop_front() else {
                    break;
                };
                match read_and_step_freq(&k, true) {
                    None => continue, // Key already deleted or already on disk
                    Some(freq) if freq > 0 => {
                        self.main.push_back(k);
                    }
                    Some(_) => {
                        self.insert_ghost(hash_key(&k));
                        return Some(k);
                    }
                }
            } else if let Some(k) = self.main.pop_front() {
                match read_and_step_freq(&k, false) {
                    None => continue,
                    Some(freq) if freq > 0 => {
                        self.main.push_back(k);
                    }
                    Some(_) => {
                        return Some(k);
                    }
                }
            } else {
                break;
            }
        }

        // Fallback: drain remaining small if main was empty
        while let Some(k) = self.small.pop_front() {
            if read_and_step_freq(&k, true).is_some() {
                self.insert_ghost(hash_key(&k));
                return Some(k);
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.small.clear();
        self.main.clear();
        self.ghost_queue.clear();
        self.ghost_set.clear();
    }

    pub fn queue_lens(&self) -> (usize, usize, usize) {
        (self.small.len(), self.main.len(), self.ghost_set.len())
    }

    fn insert_ghost(&mut self, h: u64) {
        if self.ghost_set.insert(h) {
            self.ghost_queue.push_back(h);
            while self.ghost_queue.len() > self.ghost_cap {
                if let Some(old) = self.ghost_queue.pop_front() {
                    self.ghost_set.remove(&old);
                }
            }
        }
    }
}

fn hash_key(k: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in k.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashbrown::HashMap;

    #[test]
    fn s3fifo_quick_demotes_one_hit_wonders_and_promotes_hot_keys() {
        let mut fifo = S3Fifo::with_capacity(20);
        let mut freqs: HashMap<String, u8> = HashMap::new();

        // Insert hot key + one-hit wonders
        fifo.on_insert("hot:1".into());
        freqs.insert("hot:1".into(), 2); // Accessed twice -> must be promoted to Main

        for i in 0..5 {
            let k = format!("scan:{i}");
            fifo.on_insert(k.clone().into());
            freqs.insert(k, 0); // One-hit wonder -> must be quickly demoted
        }

        let victim = fifo
            .select_victim(|k, is_small| {
                let f = freqs.get_mut(k)?;
                let cur = *f;
                if is_small {
                    *f = 0;
                } else if *f > 0 {
                    *f -= 1;
                }
                Some(cur)
            })
            .unwrap();

        // Victim must be scan:0 (one-hit wonder), NOT hot:1!
        assert_eq!(victim.as_ref(), "scan:0");
        let (_, main_len, ghost_len) = fifo.queue_lens();
        assert_eq!(main_len, 1); // hot:1 promoted to Main
        assert_eq!(ghost_len, 1); // scan:0 recorded in Ghost

        // Re-inserting scan:0 must hit Ghost and bypass Small directly into Main
        fifo.on_insert("scan:0".into());
        let (_, main_len2, _) = fifo.queue_lens();
        assert_eq!(main_len2, 2);
    }
}
