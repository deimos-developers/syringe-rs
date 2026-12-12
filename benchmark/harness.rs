//! Small timing harness shared by the benchmark targets.
//!
//! Benchmarks use `harness = false` so they run the same on every platform and
//! `cargo test --all-targets` does not run a micro-benchmark suite in a debug
//! build: [`skip_in_debug`] makes each target exit immediately unless it is a
//! release build or `SYRINGE_BENCH_FORCE=1` is set.

#![allow(dead_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

/// Returns `true` when the benchmark should do nothing.
///
/// `cargo test` builds every target in the debug profile, and the CI runs it
/// on a shared machine, so debug builds only print a notice.
pub fn skip_in_debug() -> bool {
    if cfg!(debug_assertions) && std::env::var_os("SYRINGE_BENCH_FORCE").is_none() {
        println!("skipped: debug build (run `cargo bench` for release timings)");
        return true;
    }

    false
}

/// Number of iterations for one sample.
///
/// `SYRINGE_BENCH_ITERATIONS` overrides the default so a quick smoke run is a
/// single environment variable away.
pub fn iterations(default: u32) -> u32 {
    std::env::var("SYRINGE_BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&value| value > 0)
        .unwrap_or(default)
}

/// Runs `body` `samples` times with `iterations` iterations each and returns the
/// fastest run.
pub fn sample<T>(samples: u32, iterations: u32, mut body: impl FnMut() -> T) -> Duration {
    let mut best = Duration::MAX;

    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(body());
        }
        let elapsed = start.elapsed();
        if elapsed < best {
            best = elapsed;
        }
    }

    best
}

/// Prints one throughput line: iterations per second and MiB per second.
pub fn report_throughput(label: &str, elapsed: Duration, iterations: u32, bytes: usize) {
    let seconds = elapsed.as_secs_f64();
    let per_second = f64::from(iterations) / seconds;
    let mib_per_second = per_second * bytes as f64 / (1024.0 * 1024.0);

    println!(
        "{label}: {:.3} us/iteration, {:>9.0} op/s, {:>9.1} MiB/s ({iterations} iterations)",
        seconds * 1e6 / f64::from(iterations),
        per_second,
        mib_per_second,
    );
}

/// Prints one latency line for a micro-benchmark.
pub fn report_per_iteration(label: &str, elapsed: Duration, iterations: u32) {
    let per_iteration = elapsed / iterations.max(1);
    println!(
        "{label}: {per_iteration:?}/iteration ({} iterations)",
        iterations.max(1)
    );
}
