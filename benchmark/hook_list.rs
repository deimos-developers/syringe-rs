//! Benchmarks for the hook-list merge that runs before the debug loop starts.
//!
//! `find_dlls` collects one [`HookBuffer`] per hook DLL, then sorts every hook
//! by address and groups the hooks that share one (`BTreeMap<usize, Vec<Hook>>`).
//! A large mod can contribute several thousand hooks, so this benchmark models
//! that pass with plain records instead of the platform-only hook structs.
//!
//! Run with `cargo bench --bench hook_list`.

mod harness;

use std::collections::BTreeMap;
use std::hint::black_box;

use syringe_rs::crc32::Crc32;

/// The harness takes 3059 hooks on a real Yuri's Revenge installation.
const HOOK_COUNT: usize = 3059;

/// The real `Hook` is a name pair plus the parsed fields, about 528 bytes, so
/// the model keeps the same footprint: the merge moves and clones this size.
#[derive(Clone, Copy)]
struct HookRecord {
    address: usize,
    overridden: u32,
    _lib: [u8; 256],
    _proc: [u8; 256],
}

/// Hooks arrive in per-DLL declaration order, which is roughly (but not always)
/// ascending, exactly like the parsed `.syhks00` tables.
fn hook_records() -> Vec<HookRecord> {
    (0..HOOK_COUNT)
        .map(|index| {
            let bucket = (index * 7919) % 1000;
            HookRecord {
                address: 0x0040_0000 + bucket * 0x10,
                overridden: (index % 6) as u32,
                _lib: [index as u8; 256],
                _proc: [(index >> 3) as u8; 256],
            }
        })
        .collect()
}

fn main() {
    if harness::skip_in_debug() {
        return;
    }

    let records = hook_records();
    let iterations = harness::iterations(200);

    // Sorting dominates the merge.
    let merge = harness::sample(3, iterations, || {
        let mut sorted = records.clone();
        sorted.sort_by_key(|record| record.address);

        let mut grouped: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        for record in &sorted {
            grouped
                .entry(record.address)
                .or_default()
                .push(record.overridden);
        }

        black_box(grouped.len())
    });
    harness::report_per_iteration("find_dlls merge model (3059 hooks)", merge, iterations);

    // The buffer also feeds every hook into the startup checksum.
    let checksum = harness::sample(3, iterations, || {
        let mut crc = Crc32::new();
        for record in &records {
            crc.compute(&(record.address as u32).to_le_bytes());
            crc.compute(&record.overridden.to_le_bytes());
        }
        black_box(crc.value())
    });
    harness::report_per_iteration("hook checksum (3059 hooks)", checksum, iterations);
}
