//! Address-range registry of loaded modules.
//!
//! Entries never overlap: inserting a range displaces every entry it overlaps
//! (a different image mapped at the same or an overlapping address means the
//! old one was unloaded). Lookups are `O(log n)`.
//!
//! The registry is not synchronized; callers wrap it in a lock.

// Only the PDB backend (Windows + `symbol-finder`) consumes this module outside tests.
#![cfg_attr(not(all(windows, feature = "symbol-finder")), allow(dead_code))]

use std::collections::BTreeMap;
use std::sync::Arc;

struct Entry<T> {
    /// Exclusive end address of the mapping.
    end: u64,
    /// Raw timestamp of the event that announced the mapping.
    stamp: i64,
    value: Arc<T>,
}

/// A mapping that was removed from the registry.
pub struct Removed<T> {
    pub base: u64,
    /// Exclusive end address.
    pub end: u64,
    pub value: Arc<T>,
}

impl<T> Removed<T> {
    pub fn range(&self) -> (u64, u64) {
        (self.base, self.end)
    }
}

pub struct ModuleRegistry<T> {
    /// Keyed by base address.
    entries: BTreeMap<u64, Entry<T>>,
}

impl<T> Default for ModuleRegistry<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<T> ModuleRegistry<T> {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// The entry mapped at exactly `base`, as `(size, value)`.
    pub fn exact(&self, base: u64) -> Option<(u64, &Arc<T>)> {
        self.entries
            .get(&base)
            .map(|entry| (entry.end - base, &entry.value))
    }

    /// Map `[base, base + size)` to `value`, displacing every overlapping entry.
    ///
    /// `stamp` is the raw event timestamp used by `remove_stamped_before`.
    /// Returns the displaced entries, or an error for an empty/overflowing range.
    pub fn insert(
        &mut self,
        base: u64,
        size: u64,
        stamp: i64,
        value: T,
    ) -> Result<Vec<Removed<T>>, &'static str> {
        let end = base
            .checked_add(size)
            .ok_or("module range overflows the address space")?;
        if size == 0 {
            return Err("module range is empty");
        }

        // Entries are disjoint and sorted by base, so their ends are sorted too:
        // walking backwards from the last entry starting below `end`, the first
        // entry that ends at or before `base` stops the scan.
        let overlapping: Vec<u64> = self
            .entries
            .range(..end)
            .rev()
            .take_while(|(_, entry)| entry.end > base)
            .map(|(start, _)| *start)
            .collect();

        let removed = overlapping
            .into_iter()
            .filter_map(|start| {
                self.entries.remove(&start).map(|entry| Removed {
                    base: start,
                    end: entry.end,
                    value: entry.value,
                })
            })
            .collect();

        self.entries.insert(
            base,
            Entry {
                end,
                stamp,
                value: Arc::new(value),
            },
        );
        Ok(removed)
    }

    /// Remove the entry mapped at exactly `base`.
    pub fn remove_base(&mut self, base: u64) -> Option<Removed<T>> {
        self.entries.remove(&base).map(|entry| Removed {
            base,
            end: entry.end,
            value: entry.value,
        })
    }

    /// Remove every entry whose stamp is strictly below `threshold`.
    pub fn remove_stamped_before(&mut self, threshold: i64) -> Vec<Removed<T>> {
        let stale: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.stamp < threshold)
            .map(|(base, _)| *base)
            .collect();

        stale
            .into_iter()
            .filter_map(|base| self.remove_base(base))
            .collect()
    }

    /// The entry whose range contains `address`, as `(base, value)`.
    pub fn lookup(&self, address: u64) -> Option<(u64, &Arc<T>)> {
        let (base, entry) = self.entries.range(..=address).next_back()?;
        (address < entry.end).then_some((*base, &entry.value))
    }

    /// All entries in ascending base order, as `(base, size, value)`.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64, &Arc<T>)> {
        self.entries
            .iter()
            .map(|(base, entry)| (*base, entry.end - *base, &entry.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_at(registry: &ModuleRegistry<&'static str>, address: u64) -> Option<&'static str> {
        registry.lookup(address).map(|(_, value)| **value)
    }

    #[test]
    fn lookup_respects_range_boundaries() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x1000, 0, "a").unwrap();
        registry.insert(0x3000, 0x500, 0, "b").unwrap();

        assert_eq!(name_at(&registry, 0xFFF), None);
        assert_eq!(name_at(&registry, 0x1000), Some("a"));
        assert_eq!(name_at(&registry, 0x1FFF), Some("a"));
        assert_eq!(name_at(&registry, 0x2000), None, "end is exclusive");
        assert_eq!(name_at(&registry, 0x2FFF), None);
        assert_eq!(name_at(&registry, 0x3000), Some("b"));
        assert_eq!(name_at(&registry, 0x34FF), Some("b"));
        assert_eq!(name_at(&registry, 0x3500), None);
        assert_eq!(name_at(&registry, u64::MAX), None);
        assert_eq!(registry.lookup(0x1800).map(|(base, _)| base), Some(0x1000));
    }

    #[test]
    fn adjacent_ranges_do_not_displace_each_other() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x1000, 0, "a").unwrap();
        let removed = registry.insert(0x2000, 0x1000, 0, "b").unwrap();

        assert!(removed.is_empty());
        assert_eq!(registry.len(), 2);
        assert_eq!(name_at(&registry, 0x1FFF), Some("a"));
        assert_eq!(name_at(&registry, 0x2000), Some("b"));
    }

    #[test]
    fn insert_rejects_empty_and_overflowing_ranges() {
        let mut registry: ModuleRegistry<&str> = ModuleRegistry::new();
        assert!(registry.insert(0x1000, 0, 0, "a").is_err());
        assert!(registry.insert(u64::MAX - 0x10, 0x100, 0, "a").is_err());
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn same_base_insert_replaces_old_entry() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x2000, 0, "old").unwrap();
        let removed = registry.insert(0x1000, 0x800, 1, "new").unwrap();

        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].range(), (0x1000, 0x3000));
        assert_eq!(registry.len(), 1);
        assert_eq!(name_at(&registry, 0x1000), Some("new"));
        assert_eq!(
            name_at(&registry, 0x1800),
            None,
            "old tail is no longer mapped"
        );
        assert_eq!(registry.exact(0x1000).map(|(size, _)| size), Some(0x800));
        assert_eq!(*removed[0].value, "old");
    }

    #[test]
    fn overlapping_insert_displaces_all_overlapped_entries() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x1000, 0, "a").unwrap();
        registry.insert(0x2000, 0x1000, 0, "b").unwrap();
        registry.insert(0x3000, 0x1000, 0, "c").unwrap();
        registry.insert(0x8000, 0x1000, 0, "far").unwrap();

        // Starts inside "a", ends inside "c": displaces a, b and c.
        let removed = registry.insert(0x1800, 0x2000, 5, "new").unwrap();
        let mut ranges: Vec<_> = removed.iter().map(Removed::range).collect();
        ranges.sort_unstable();
        assert_eq!(
            ranges,
            vec![(0x1000, 0x2000), (0x2000, 0x3000), (0x3000, 0x4000)]
        );

        assert_eq!(registry.len(), 2);
        assert_eq!(name_at(&registry, 0x1000), None);
        assert_eq!(name_at(&registry, 0x1800), Some("new"));
        assert_eq!(name_at(&registry, 0x37FF), Some("new"));
        assert_eq!(name_at(&registry, 0x3800), None);
        assert_eq!(name_at(&registry, 0x8000), Some("far"));
    }

    #[test]
    fn insert_inside_larger_entry_displaces_it() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x4000, 0, "big").unwrap();
        let removed = registry.insert(0x2000, 0x100, 1, "small").unwrap();

        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].range(), (0x1000, 0x5000));
        assert_eq!(name_at(&registry, 0x2000), Some("small"));
        assert_eq!(name_at(&registry, 0x1000), None);
        assert_eq!(name_at(&registry, 0x4000), None);
    }

    #[test]
    fn remove_base_unloads_only_exact_base() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x1000, 0, "a").unwrap();
        registry.insert(0x4000, 0x1000, 0, "b").unwrap();

        assert!(registry.remove_base(0x1800).is_none(), "not a base address");
        assert!(registry.remove_base(0x3000).is_none());
        assert_eq!(registry.len(), 2);

        let removed = registry.remove_base(0x1000).expect("exact base");
        assert_eq!(removed.range(), (0x1000, 0x2000));
        assert_eq!(name_at(&registry, 0x1500), None);
        assert_eq!(name_at(&registry, 0x4000), Some("b"));
        assert!(registry.remove_base(0x1000).is_none(), "already removed");
    }

    #[test]
    fn reload_at_same_base_after_unload() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x7000, 0x1000, 0, "first").unwrap();
        registry.remove_base(0x7000).unwrap();
        let removed = registry.insert(0x7000, 0x2000, 1, "second").unwrap();

        assert!(removed.is_empty());
        assert_eq!(name_at(&registry, 0x8800), Some("second"));
    }

    #[test]
    fn remove_stamped_before_keeps_newer_and_equal_stamps() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x1000, 0x1000, 10, "old").unwrap();
        registry.insert(0x3000, 0x1000, 20, "edge").unwrap();
        registry.insert(0x5000, 0x1000, 30, "new").unwrap();

        let removed = registry.remove_stamped_before(20);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].range(), (0x1000, 0x2000));
        assert_eq!(name_at(&registry, 0x1000), None);
        assert_eq!(name_at(&registry, 0x3000), Some("edge"));
        assert_eq!(name_at(&registry, 0x5000), Some("new"));

        let removed = registry.remove_stamped_before(i64::MAX);
        assert_eq!(removed.len(), 2);
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn iter_is_sorted_by_base_with_sizes() {
        let mut registry = ModuleRegistry::new();
        registry.insert(0x5000, 0x10, 0, "c").unwrap();
        registry.insert(0x1000, 0x20, 0, "a").unwrap();
        registry.insert(0x3000, 0x30, 0, "b").unwrap();

        let listed: Vec<_> = registry
            .iter()
            .map(|(base, size, value)| (base, size, **value))
            .collect();
        assert_eq!(
            listed,
            vec![
                (0x1000, 0x20, "a"),
                (0x3000, 0x30, "b"),
                (0x5000, 0x10, "c")
            ]
        );
    }
}
