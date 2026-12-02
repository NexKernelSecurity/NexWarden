// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! A hash map with a hard size limit (FIFO eviction), so no cache can grow
//! without bound however the event stream behaves.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
};

/// Bounded map; inserting into a full map evicts the oldest inserted key.
pub struct BoundedMap<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
    cap: usize,
}

impl<K: Hash + Eq + Clone, V> BoundedMap<K, V> {
    /// Empty map holding at most `cap` (>= 1) entries.
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            map: HashMap::with_capacity(cap.min(4096)),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Looks up a key.
    pub fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k)
    }

    /// Inserts or replaces; may evict the oldest entry.
    pub fn insert(&mut self, k: K, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
            while self.map.len() > self.cap {
                match self.order.pop_front() {
                    Some(old) => {
                        self.map.remove(&old);
                    }
                    None => break,
                }
            }
        }
        // Removed keys leave stale entries in `order`; compact before it doubles.
        if self.order.len() > self.cap * 2 {
            let map = &self.map;
            self.order.retain(|k| map.contains_key(k));
        }
    }

    /// Removes a key.
    pub fn remove(&mut self, k: &K) -> Option<V> {
        self.map.remove(k)
    }

    /// Number of live entries.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_oldest_and_stays_bounded() {
        let mut m = BoundedMap::new(3);
        for i in 0..10 {
            m.insert(i, i * 10);
        }
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(&9), Some(&90));
        assert!(m.get(&6).is_none());
    }

    #[test]
    fn removals_do_not_leak_order_entries() {
        let mut m = BoundedMap::new(4);
        for i in 0..100_000 {
            m.insert(i, ());
            m.remove(&i);
        }
        assert_eq!(m.len(), 0);
        assert!(m.order.len() <= 8);
    }

    #[test]
    fn replacing_keeps_size() {
        let mut m = BoundedMap::new(2);
        m.insert("a", 1);
        m.insert("a", 2);
        m.insert("b", 3);
        assert_eq!((m.len(), m.get(&"a")), (2, Some(&2)));
    }
}
