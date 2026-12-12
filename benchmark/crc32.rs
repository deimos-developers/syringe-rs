//! Benchmarks for the CRC-32 used to hash the game executable.
//!
//! Run with `cargo bench --bench crc32`. Debug builds exit immediately so
//! `cargo test --all-targets` stays fast; set `SYRINGE_BENCH_FORCE=1` to run
//! one in debug anyway.

mod harness;

use std::hint::black_box;

use syringe_rs::crc32::Crc32;

/// Deterministic, non-repeating input; the exact bytes do not matter because
/// the CRC mixes every byte in equally.
fn sample_data(length: usize) -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut data = Vec::with_capacity(length);

    for _ in 0..length {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        data.push((state >> 33) as u8);
    }

    data
}

fn main() {
    if harness::skip_in_debug() {
        return;
    }

    // The size of the shipped Yuri's Revenge executable, hashed on every start.
    let data = sample_data(5_286_208);
    let iterations = harness::iterations(64);

    let one_shot = harness::sample(3, iterations, || {
        let mut crc = Crc32::new();
        crc.compute(black_box(&data))
    });
    harness::report_throughput("crc32 5.29 MiB, one pass", one_shot, iterations, data.len());

    let chunked = harness::sample(3, iterations, || {
        let mut crc = Crc32::new();
        for chunk in data.chunks(0x1_0000) {
            crc.compute(chunk);
        }
        crc.value()
    });
    harness::report_throughput(
        "crc32 5.29 MiB, 64 KiB chunks",
        chunked,
        iterations,
        data.len(),
    );

    // The first 4 KiB are also hashed by the handshake checksum path.
    let small = &data[..0x1000];
    let iterations = harness::iterations(100_000);

    let small_run = harness::sample(3, iterations, || {
        let mut crc = Crc32::new();
        crc.compute(black_box(small))
    });
    harness::report_throughput("crc32 4 KiB", small_run, iterations, small.len());
}
