# syringe-rs

`syringe-rs` is a Rust reimplementation of [SyringeEx](https://github.com/Phobos-developers/SyringeEx),
a 32-bit Windows DLL injector and runtime hook loader for Command & Conquer: Yuri's Revenge.

It starts a target executable under the Windows debugging API, loads one or more hook DLLs into the
new process, and installs code hooks declared by those DLLs. The command-line interface, hook file
formats, handshake protocol, feature flags, and C++ hook ABI remain compatible with SyringeEx.

The package also exposes a small library (`syringe_rs`): the hook ABI, command-line parsing and
CRC32 run on any host, while the debug loop, PE parser and handle/log helpers are Windows-only. The
executable is still `syringe.exe`.

## Unofficial project and EA notice

This is an unofficial community project. It is not affiliated with, endorsed by, or supported by
Electronic Arts Inc.

Command & Conquer, Yuri's Revenge, and all related names, marks, and assets are the property of
Electronic Arts Inc. or their respective owners. Electronic Arts has not endorsed and does not
support this product. Use it only with legally obtained copies of the game and in accordance with
Electronic Arts' modding guidelines.

## License

This port is distributed under the **GNU General Public License, version 3 only**
(`GPL-3.0-only`). See [`LICENSE.md`](LICENSE.md).

The original SyringeEx code is licensed under the GNU Lesser General Public License, version 3.
SyringeEx in turn is based on the original Syringe project by Patrick "pd" Dinklage, with
contributions from Jan Newger and the Ares project.

## Background

Syringe was originally written as an injector for Yuri's Revenge mods. It loads extension DLLs into
the game process, redirects selected instructions to hook functions, and provides a small API for
reading and modifying the game's registers and memory.

SyringeEx modernized that codebase, added multithreaded hook support and feature negotiation, and
kept the original hook ABI. `syringe-rs` translates that implementation to Rust while preserving the
parts that hook DLLs depend on.

## Related project

[`deimos`](https://github.com/deimos-developers/deimos) is the companion hook host: it emits the
`.syhks00`/`.syexe00` records and implements the handshake that this loader
parses. Its ABI module and this crate's `syringe_api` module are kept
byte-for-byte identical, so the declarations, register accessors, macros and
handshake types are the same on both sides. Change one copy and apply the same
change to the other, then run both test suites.

## Requirements

- Windows x86 for running the injector and the target game.
- Rust 1.85 or newer.
- A 32-bit Windows target installed through `rustup`:
  - `i686-pc-windows-msvc` with Visual Studio Build Tools and the Windows SDK, or
  - `i686-pc-windows-gnu` with MinGW-w64.
- A C/C++ toolchain and CMake at build time. The `zydis` crate compiles its bundled C sources with
  CMake.

Cross-compiling from Linux to `i686-pc-windows-gnu` is supported.

## Building

MSVC:

```powershell
rustup target add i686-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc
```

MinGW-w64:

```bash
rustup target add i686-pc-windows-gnu
CC_i686_pc_windows_gnu=i686-w64-mingw32-gcc \
CXX_i686_pc_windows_gnu=i686-w64-mingw32-g++ \
AR_i686_pc_windows_gnu=i686-w64-mingw32-ar \
CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER=i686-w64-mingw32-gcc \
cargo build --release --target i686-pc-windows-gnu
```

The executable is written to `target/<target>/release/syringe.exe`.

## Performance

`syringe-rs` is measurably faster than the C++ SyringeEx build it replaces. The measurements below
were taken under Wine 12 on Linux against a real Yuri's Revenge installation: 7 hook DLLs, 3,059
hooks, a 5.29 MiB game executable, warm file cache, `--detach --nowait`. The shipped C++ executable
only logs with one-second resolution, so its `retrieve_info` figure comes from a line-by-line
replica of the original PE parser and CRC32 routine built with `mingw-w64 -O2`; the other C++
phases come from polling its log while it runs.

| Phase | SyringeEx (C++) | syringe-rs before | syringe-rs now |
| --- | --- | --- | --- |
| `retrieve_info` (parse + CRC of 5.29 MiB) | 4.8–5.2 ms | 9.9–11.7 ms | 2.2–2.3 ms |
| `find_dlls` (7 DLLs, 3,059 hooks) | 35–46 ms | 25–32 ms | 19.5–24 ms |
| startup until the injector exits (`--detach --nowait`) | 5.81–6.07 s | 1.41–1.65 s | 1.38–1.59 s |

The hook count, the feature-flag count, and the 20 instructions that fall back to byte copies are
identical between the two implementations, so none of the speedups change the generated code.

The startup row is dominated by how each build interacts with Wine's debug-event emulation: the
shipped C++ build takes ~3 s longer than `syringe-rs` to see the game's first exception, which is not
parser work. Prefer the `retrieve_info`/`find_dlls` rows when comparing the algorithms, and re-run the
startup row on native Windows for a WOW64 number.

What made the difference:

- **Memory-mapped PE parsing.** The parser used to read whole files into a `Vec`; it now maps them
  with `CreateFileMappingW`/`MapViewOfFile`. Pages are faulted on demand, so scanning a DLL only
  touches its headers, section table, `.syhks00`/`.syexe00`, and the `.rdata` strings that hook names
  point to. The executable is hashed out of the same view, so `retrieve_info` no longer reads the
  game executable twice.
- **Lazy import table.** Only `retrieve_info` needs the import table of the target executable; the
  DLL scan never parses imports, and parsing them for the executable is deferred behind a `OnceCell`.
- **SIMD CRC-32.** Hashing moved to the `crc32fast` crate, which uses PCLMULQDQ/SSE4.2 when the CPU
  provides them: 5.29 MiB hash in ~0.9–1.0 ms instead of ~3.0 ms with the byte-at-a-time table loop.
  The output is unchanged; the host tests compare it against a bit-by-bit reference implementation
  for every length and alignment.
- **Batched patch writes.** Hook installation used to issue one `WriteProcessMemory` per patch block
  (163 calls, each re-protecting a page). It now changes page protection once per memory region and
  writes with `NtWriteVirtualMemory`: ~5–6 ms instead of ~44 ms.
- **Flat hook buffer.** Hooks are collected in a flat vector and sorted once instead of allocating a
  `BTreeMap` node per address while parsing; hook records are borrowed during installation instead of
  cloned.
- **Cheap timing switch.** `SYRINGE_TIMING=1` phase timers are still available, but the environment
  probe is cached in a `OnceLock`, so the check costs a relaxed load (~0 ns) instead of a Win32
  environment query (~6 µs per call under Wine).

## Command-line usage

### Executable selection

The first argument that does not begin with `-` is the target executable:

```text
syringe.exe game.exe
```

The injector creates the process suspended, attaches as its debugger, and resumes it after the
initial breakpoint is reached.

### Passing arguments to the target

Use `--args="..."` to pass a command line to the target:

```text
syringe.exe game.exe --args="-CD. -SPAWN"
```

The text after `--args=` is forwarded as-is.

### DLL injection

By default, `syringe-rs` scans the current directory for files matching `*.dll` and considers each
one as a hook host. A DLL is loaded only if it is recognized as compatible (see below).

To load specific DLLs, use one or more `-i=` options:

```text
syringe.exe game.exe -i=ExtensionA.dll -i=ExtensionB.dll
```

A recognized DLL with an empty hook section is not loaded, matching SyringeEx: only DLLs that supply
at least one hook end up in the loader's library list.

### Debugger lifetime

- `--detach` — detach after hook installation instead of staying attached.
- `--nodetach` — keep the debugger attached (default).
- `--nowait` — do not wait for the target process to exit.
- `--handshakes` — call `SyringeHandshake` in candidate DLLs and let them accept or reject the host.

Examples:

```text
syringe.exe game.exe --detach
syringe.exe game.exe --detach --nowait
```

## Hook DLL format

A hook DLL can declare hooks in a `.syhks00` section. Each declaration contains the hook address,
the number of overwritten bytes, and a preferred-image-base pointer to the hook name; the layout
matches the `HookDecl` record of the SyringeEx hook API.

With the SyringeEx hook API header included, a C++ hook host declares a hook like this:

```cpp
DEFINE_HOOK(0x004F4583, ExampleHook, 6)
{
    // The proc receives the saved x86 registers; return 0 to continue.
    return 0;
}
```

A Rust hook host with the same ABI uses the macros this crate exports:

```rust
use syringe_rs::define_hook;

define_hook!(0x004F4583, ExampleHook, 6, |registers| {
    // `registers` is *mut syringe_rs::syringe_api::Registers.
    0
});
```

`declhook!` declares an existing proc, `declhook_again!` repeats a declaration for a second address,
and `declhost!` writes a `.syexe00` host record. The raw types (`HookDecl`, `HostDecl`, `Registers`,
`SyringeHandshakeInfo`) live in `syringe_rs::syringe_api`; `examples/hook.rs` builds a complete hook
host, and `examples/declarations.rs` inspects the records by hand.

For compatibility with older tooling, a DLL without a `.syhks00` section may instead be accompanied
by a text file named `<dllname>.inj`. Each non-comment line has the form:

```text
0x00401000 = ExampleHook, 5
```

A DLL that exports `SyringeHandshake` can inspect the host and accept or reject it; the record it
receives and the answer it writes back are shown in `examples/handshake.rs`. A DLL can also provide a
`.syexe00` section with `declhost` entries to restrict which executables it accepts.

## Library API

The `syringe_rs` library makes the loader's pure pieces reusable and testable without Windows:

| Module | Contents |
| --- | --- |
| `syringe_api` | `Registers` and its accessors, `HookDecl`, `HostDecl`, `SyringeHandshakeInfo`, `HookProc`, section names, feature-flag exports, the `declhook!`/`declhook_again!`/`declhost!`/`define_hook!` macros, and layout assertions. |
| `support` | `CommandLine`, `parse_command_line`, `trim`, `replace`, printable helpers. |
| `crc32` | CRC32 used by handshakes and hook checksums (SIMD-accelerated through `crc32fast`). |
| `debugger` | Windows-only debug loop, DLL discovery, hook installation, export resolution. |
| `portable_executable` | Windows-only memory-mapped 32-bit PE parser with lazy imports and section helpers. |
| `handle`, `find_file`, `log` | Windows-only RAII and platform helpers. |

Examples:

```bash
cargo run --example hook
cargo run --example declarations
cargo run --example handshake
cargo run --example features
cargo run --example registers
cargo run --example crc32
cargo run --example command_line -- game.exe --detach --args="-SPAWN"
cargo run --example command_line            # built-in demo cases
```

`examples/hook.rs` declares a hook host and its proc with the ABI macros; `examples/declarations.rs`
inspects the ABI types and the two declaration sections without a game; `examples/handshake.rs`
simulates the optional `SyringeHandshake` export and the answer it returns; `examples/features.rs`
prints the optional feature-flag exports a DLL can provide; `examples/registers.rs` reads and writes
the register file through the accessors; `examples/crc32.rs` hashes data one shot and in chunks;
`examples/command_line.rs` demonstrates how the loader separates its flags from game arguments and
walks a few fixed command lines when run without arguments.

## Feature Flags API

Feature flags let a DLL detect whether the running injector supports optional behavior. A DLL should
assume `false` for every flag and check the flag before relying on the corresponding feature.

### How it works

When a compatible DLL is loaded, `syringe-rs` looks up exported boolean variables in the
`SyringeFeatures` namespace and writes `true` into each supported flag. Older injectors leave the
variables at their default `false`.

### Using feature flags

With the SyringeEx hook API header included:

```cpp
if (SyringeFeatures::ZFPreservation)
{
    // Zero Flag preservation is available.
}
else
{
    // Fall back, or refuse to install the hook.
}
```

### Current feature flags

| Flag | Meaning |
| --- | --- |
| `ESPModification` | Hook code may change ESP across the hook boundary. |
| `ZFPreservation` | The Zero Flag is preserved after hook execution. |
| `ReladdrInstructionFixup` | Relative JMP/CALL/Jcc instructions in overwritten code are relocated into trampolines. |

All new injector capabilities beyond the original Syringe should be exposed as feature flags.

### Adding a feature flag

1. Add an exported boolean to the `SyringeFeatures` namespace in the public API header.
2. Add the symbol name to `FEATURE_FLAGS` in `src/debugger/mod.rs`.
3. Document the flag and its compatibility contract here.

## Logging

`syringe-rs` writes `syringe.log` in the current working directory. Each line has the form:

```text
[HH:MM:SS:mmm] Debug: <rust_function>: <message>
```

The log records command-line parsing, DLL discovery, PE information, hook installation, debugger
events, and the target's exit code.

## Benchmarks

The `benchmark/` folder holds standalone benchmark targets that time the work the loader repeats on
every start. They use no benchmark harness crate, so plain `cargo bench` runs them:

```bash
cargo bench --offline --bench crc32
cargo bench --offline --bench command_line
cargo bench --offline --bench hook_list
```

| Target | What it measures |
| --- | --- |
| `crc32` | Hashing a 5.29 MiB executable one shot, in 64 KiB chunks (the loader's read pattern), and the 4 KiB handshake slice. |
| `command_line` | `parse_command_line` for a minimal, a typical and a 33-argument command line. |
| `hook_list` | `find_dlls`' hook bookkeeping: rebuilding the per-address group lists for 3,059 hooks and computing the handshake checksum. |

Each target takes a few seconds and prints ns/µs/ms per iteration plus throughput where it applies.
On the development machine (release, warm cache): `crc32` hashes 5.29 MiB in ~0.56 ms (~9.0 GiB/s)
and 4 KiB in ~0.42 µs, `hook_list` rebuilds the 3,059-hook groups in ~2.05 ms and computes the
handshake checksum in ~26 µs, and `command_line` parses the minimal, typical and 33-argument lines in
~67 ns, ~0.14 µs and ~1.76 µs.

Bench targets exit immediately in debug builds (the CI host job runs `cargo test --all-targets`,
which executes every target's `main`): set `SYRINGE_BENCH_FORCE=1` to run them anyway, and
`SYRINGE_BENCH_ITERATIONS=<n>` to change the iteration count.

## Project layout

| Path | Purpose |
| --- | --- |
| `src/lib.rs` | Library roots and platform/feature gating. |
| `src/main.rs` | Windows entry point, command line, error reporting, log setup. |
| `src/syringe_api.rs` | C++-compatible ABI: register file, hook/host declarations, hook macros and handshake. |
| `src/debugger/mod.rs` | Debug loop, breakpoints, hook creation, loader calls, batched patch writes. |
| `src/debugger/discovery.rs` | `.syhks00` / `.syexe00` / `.inj` parsing and handshake. |
| `src/debugger/tests.rs` | Windows-only tests for discovery, hook bookkeeping and breakpoints. |
| `src/portable_executable.rs` | Memory-mapped 32-bit PE parser with lazy imports and section helpers. |
| `src/log.rs` | `Debug: <function>: ...` logging. |
| `src/crc32.rs` | Hook checksum used by the handshake ABI. |
| `src/handle.rs` | RAII wrappers for Win32 handles and remote memory. |
| `src/find_file.rs` | `FindFirstFileA` / `FindNextFileA` wrapper. |
| `src/support.rs` | Command-line parsing and string/error helpers. |
| `src/rebuild_instructions_tests.rs` | Tests for relative-instruction rewriting. |
| `src/test_pe.rs` | Test-only hand-built PE fixtures for the parser tests. |
| `examples/` | Host-runnable ABI, hashing, register and command-line examples. |
| `benchmark/` | Standalone benchmark targets: CRC32, command-line parsing and hook-list bookkeeping. |
| `tests/` | Integration tests for the ABI records, register file and declaration macros. |
| `.github/workflows/ci.yml` | Linux formatting/lint/host tests and Windows x86 tests/build. |

## Testing

Pure modules (`syringe_api`, `support`, `crc32`) and the examples run on any host:

```bash
cargo test --all-targets
```

On the development machine this produces **39** host tests (the library unit tests plus the ABI
integration tests in `tests/abi.rs`). The complete Windows x86 suite covers the PE parser,
relative-instruction rewriting, ABI sizes, command-line parsing, and CRC32; it can be run natively on
Windows:

```powershell
rustup target add i686-pc-windows-msvc
cargo test --target i686-pc-windows-msvc
```

or from Linux with Wine and the GNU target:

```bash
CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine \
cargo test --target i686-pc-windows-gnu
```

That run currently reports **96** tests.

The CI workflow runs formatting, strict clippy (`-D warnings`), and host tests on Linux, then runs
the x86 test suite and a release build on Windows. The workflow is in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Robustness notes

The translation intentionally keeps the C++ behavior where hook DLLs depend on it, but several
crash/UB paths were hardened:

- The ABI module matches the companion hook host exactly; the 16-byte record layouts and the
  register offsets are asserted at compile time.
- Hook records are collected in a flat vector sorted once before merging, so parsing does not
  allocate a map node per address; a hook whose name pointer falls outside the image is skipped
  instead of being added with an empty name.
- `set_bp` reads the original opcode before inserting the breakpoint; `read_mem` checks the exact
  byte count.
- The PE parser maps images read-only, rejects section counts outside `1..=96`, returns `Option` from
  `find_section`/`imports`, and bounds every string read by the mapping length and the original
  0x100-byte cap.
- NUL bytes in DLL/library names no longer panic; trailing partial hook records are treated as
  padding.
- Host matching uses the executable's base name rather than the full path.
- `replace` uses standard string replacement instead of the original parser's pathological loop.

## Compatibility and limitations

- 32-bit only. The injector, target process, and hook DLLs must all be x86.
- Windows is required at runtime. Cross-compilation from Linux is supported for the GNU target.
- The PE parser follows the original 32-bit parser; malformed or unsupported executables are rejected
  instead of being partially loaded.
- The loader does not verify the target executable against a known checksum. Hook addresses remain
  the responsibility of the hook DLL.
