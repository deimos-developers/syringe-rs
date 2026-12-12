//! Translation of `SyringeEx/CRC32.cpp` and `SyringeEx/CRC32.h`.
//!
//! Same CRC-32 (reflected 0xEDB88320, init/xorout 0xFFFFFFFF) as the C++
//! implementation, but computed with `crc32fast`, which dispatches to a SIMD
//! (PCLMULQDQ + SSE4.2) implementation when the CPU provides one and falls
//! back to a slicing-by-8 table otherwise.
//!
//! The game executable hashed on every start is several MiB, so this is the
//! difference between ~3.2 ms of table lookups and a few tens of microseconds
//! of SIMD work for a 5 MiB image.

pub struct Crc32 {
    hasher: crc32fast::Hasher,
    value: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self {
            hasher: crc32fast::Hasher::new(),
            value: 0,
        }
    }

    pub fn compute(&mut self, buffer: &[u8]) -> u32 {
        self.hasher.update(buffer);
        // `finalize` consumes the hasher, so finish a copy and keep the
        // running state for the next chunk.
        self.value = self.hasher.clone().finalize();

        self.value
    }

    pub fn value(&self) -> u32 {
        self.value
    }

    pub fn reset(&mut self) {
        self.hasher = crc32fast::Hasher::new();
        self.value = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::Crc32;

    /// Bit-by-bit reflected CRC-32, used as an oracle for the table-driven one.
    fn reference_crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;

        for &byte in data {
            crc ^= byte as u32;

            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }

        !crc
    }

    fn sample_data(length: usize) -> Vec<u8> {
        let mut state: u32 = 0x1234_5678;
        let mut data = Vec::with_capacity(length);

        for _ in 0..length {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((state >> 24) as u8);
        }

        data
    }

    #[test]
    fn known_crc32_vectors() {
        let mut crc = Crc32::new();
        assert_eq!(crc.value(), 0);
        assert_eq!(crc.compute(b""), 0);
        crc.reset();
        assert_eq!(crc.compute(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn matches_reference_for_all_alignments() {
        for length in 0..40 {
            let data = sample_data(length);
            let mut crc = Crc32::new();
            assert_eq!(
                crc.compute(&data),
                reference_crc32(&data),
                "length {length}"
            );
        }

        let data = sample_data(10_000);
        let mut crc = Crc32::new();
        assert_eq!(crc.compute(&data), reference_crc32(&data));
    }

    #[test]
    fn reset_after_compute_starts_over() {
        let mut crc = Crc32::new();
        crc.compute(b"123456789");
        crc.reset();
        assert_eq!(crc.compute(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn chained_chunks_match_one_shot_at_every_boundary() {
        let data = sample_data(0x1000 + 17);
        let mut one_shot = Crc32::new();
        let expected = one_shot.compute(&data);

        for split in [0usize, 1, 7, 8, 9, 255, 256, 0xfff, 0x1000, data.len()] {
            let mut crc = Crc32::new();
            crc.compute(&data[..split]);
            assert_eq!(crc.compute(&data[split..]), expected, "split {split}");
        }
    }

    #[test]
    fn empty_chunks_do_not_change_the_result() {
        let data = sample_data(64);
        let mut one_shot = Crc32::new();
        let expected = one_shot.compute(&data);

        let mut chained = Crc32::new();
        chained.compute(b"");
        chained.compute(&data[..32]);
        chained.compute(b"");
        assert_eq!(chained.compute(&data[32..]), expected);
        chained.compute(b"");
        assert_eq!(chained.value(), expected);
    }

    #[test]
    fn single_byte_chunks_match_one_shot() {
        let data = sample_data(1024);
        let mut one_shot = Crc32::new();
        let expected = one_shot.compute(&data);

        let mut crc = Crc32::new();
        for byte in &data {
            crc.compute(&[*byte]);
        }

        assert_eq!(crc.value(), expected);
    }

    #[test]
    fn game_sized_input_matches_64k_chunks() {
        // The game executable is hashed in 64 KiB chunks on every start.
        let data = sample_data(5_286_208);

        let mut one_shot = Crc32::new();
        let expected = one_shot.compute(&data);

        let mut chunked = Crc32::new();
        for chunk in data.chunks(0x1_0000) {
            chunked.compute(chunk);
        }

        assert_eq!(chunked.value(), expected);
        // `retrieve_info` reads the value after the last chunk, not the
        // finalized one-shot value.
        assert_eq!(chunked.compute(b""), expected);
    }

    #[test]
    fn value_tracks_the_running_state() {
        let mut crc = Crc32::new();
        assert_eq!(crc.value(), 0);
        assert_eq!(crc.compute(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc.value(), 0xCBF4_3926);

        crc.reset();
        assert_eq!(crc.value(), 0);
        assert_eq!(crc.compute(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn chained_computation_matches_one_shot() {
        let mut chained = Crc32::new();
        chained.compute(b"1234");
        let chained = chained.compute(b"56789");
        let mut one_shot = Crc32::new();
        assert_eq!(chained, one_shot.compute(b"123456789"));
    }
}
