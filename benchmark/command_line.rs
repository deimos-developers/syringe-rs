//! Benchmarks for the command-line parser.
//!
//! `parse_command_line` runs once per start, but the loader wants it to be
//! cheap enough that its cost never shows up next to process creation. Run
//! with `cargo bench --bench command_line`.

mod harness;

use std::hint::black_box;

use syringe_rs::support::parse_command_line;

fn main() {
    if harness::skip_in_debug() {
        return;
    }

    let minimum = vec!["game.exe".to_string()];
    let typical = vec![
        "--detach".to_string(),
        "-i=hook.dll".to_string(),
        "gamemd.exe".to_string(),
        "--args=-speedcontrol".to_string(),
        "extra".to_string(),
    ];
    let long: Vec<String> = std::iter::once("gamemd.exe".to_string())
        .chain((0..32).map(|index| format!("-i=hook{index}.dll")))
        .collect();

    let iterations = harness::iterations(1_000_000);

    let elapsed = harness::sample(3, iterations, || {
        black_box(parse_command_line(black_box(&minimum)).ok())
    });
    harness::report_per_iteration("parse_command_line, executable only", elapsed, iterations);

    let elapsed = harness::sample(3, iterations, || {
        black_box(parse_command_line(black_box(&typical)).ok())
    });
    harness::report_per_iteration("parse_command_line, typical 5 args", elapsed, iterations);

    let iterations = harness::iterations(100_000);

    let elapsed = harness::sample(3, iterations, || {
        black_box(parse_command_line(black_box(&long)).ok())
    });
    harness::report_per_iteration("parse_command_line, 33 args", elapsed, iterations);
}
