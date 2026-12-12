//! Hash data incrementally the way the loader hashes the executable.
//!
//! The loader reads a file in 64 KiB chunks and feeds every chunk to [`Crc32`];
//! `compute` returns the finalized value after each chunk and `value` reads the
//! running value without hashing anything.

use syringe_rs::crc32::Crc32;

fn main() {
    let data = b"Syringe-compatible hook loader example data";

    // One shot.
    let mut one_shot = Crc32::new();
    let expected = one_shot.compute(data);

    // The same bytes, 8 at a time (the slicing-by-8 loop boundary).
    let mut chunked = Crc32::new();
    for chunk in data.chunks(8) {
        chunked.compute(chunk);
    }

    println!("one shot:  0x{expected:08X}");
    println!("chunked:   0x{:08X}", chunked.value());
    assert_eq!(chunked.value(), expected);

    // Reuse the same object for another stream.
    chunked.reset();
    println!(
        "after reset, next chunk: 0x{:08X}",
        chunked.compute(b"123456789")
    );
}
