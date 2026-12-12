//! Synthetic PE32 images shared by the Windows unit tests.
//!
//! Every offset below is spelled out so a test can patch one header field and
//! reproduce one malformed-input edge case, without needing a real executable.

#![cfg(all(test, windows))]

use std::ffi::c_void;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::portable_executable::PortableExecutable;

pub const E_LFANEW_OFFSET: usize = 0x3c;
pub const E_LFANEW: usize = 0x80;
pub const PE_SIGNATURE: usize = E_LFANEW;
pub const FILE_HEADER: usize = 0x84;
pub const NUMBER_OF_SECTIONS_OFFSET: usize = FILE_HEADER + 2;
pub const SIZE_OF_OPTIONAL_HEADER_OFFSET: usize = FILE_HEADER + 16;
pub const OPTIONAL_HEADER: usize = 0x98;
pub const DATA_DIRECTORY: usize = OPTIONAL_HEADER + 0x60;
pub const IMPORT_DIRECTORY: usize = DATA_DIRECTORY + 2 * 4;
pub const SECTION_TABLE: usize = OPTIONAL_HEADER + 0xe0;
pub const IMAGE_BASE: u32 = 0x0040_0000;

/// Raw offset of the `.syhks00` section data.
pub const HOOKS_RAW: u32 = 0xc00;
/// Raw offset of the string shared by the hook declarations.
pub const HOOK_NAME_RAW: u32 = 0x800;
pub const HOOK_NAME_RVA: u32 = 0x2200;
/// Size of one `HookDecl` record, including its 16-byte alignment padding.
pub const HOOK_RECORD: usize = 16;
pub const HOOKS_SECTION_SIZE: u32 = 3 * HOOK_RECORD as u32 + 8;

pub fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn put_bytes(bytes: &mut [u8], offset: usize, data: &[u8]) {
    bytes[offset..offset + data.len()].copy_from_slice(data);
}

fn section_bytes(index: usize) -> Range<usize> {
    let start = SECTION_TABLE + index * 40;
    start..start + 40
}

fn put_section(
    bytes: &mut [u8],
    index: usize,
    name: &str,
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_pointer: u32,
) {
    let range = section_bytes(index);
    let section = &mut bytes[range];
    section[..name.len()].copy_from_slice(name.as_bytes());
    put32(section, 8, virtual_size);
    put32(section, 12, virtual_address);
    put32(section, 16, raw_size);
    put32(section, 20, raw_pointer);
}

fn put_hook(bytes: &mut [u8], index: usize, address: u32, size: u32, name_pointer: u32) {
    let offset = HOOKS_RAW as usize + index * HOOK_RECORD;
    put32(bytes, offset, address);
    put32(bytes, offset + 4, size);
    put32(bytes, offset + 8, name_pointer);
}

/// A valid PE32 image with one import table and three hook declarations
/// (two with a name, one with a null name pointer).
pub fn minimal_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0xd00];

    put_bytes(&mut bytes, 0, b"MZ");
    put32(&mut bytes, E_LFANEW_OFFSET, E_LFANEW as u32);

    put_bytes(&mut bytes, PE_SIGNATURE, b"PE\0\0");
    put16(&mut bytes, FILE_HEADER, 0x014c); // IMAGE_FILE_MACHINE_I386
    put16(&mut bytes, NUMBER_OF_SECTIONS_OFFSET, 3);
    put16(&mut bytes, SIZE_OF_OPTIONAL_HEADER_OFFSET, 0xe0);

    put16(&mut bytes, OPTIONAL_HEADER, 0x10b); // IMAGE_NT_OPTIONAL_HDR32_MAGIC
    put32(&mut bytes, OPTIONAL_HEADER + 16, 0x1000); // AddressOfEntryPoint
    put32(&mut bytes, OPTIONAL_HEADER + 28, IMAGE_BASE);
    put32(&mut bytes, OPTIONAL_HEADER + 32, 0x1000); // SectionAlignment
    put32(&mut bytes, OPTIONAL_HEADER + 36, 0x200); // FileAlignment
    put32(&mut bytes, OPTIONAL_HEADER + 56, 0x4000); // SizeOfImage
    put32(&mut bytes, OPTIONAL_HEADER + 60, 0x400); // SizeOfHeaders
    put16(&mut bytes, OPTIONAL_HEADER + 68, 2); // Subsystem
    put32(&mut bytes, OPTIONAL_HEADER + 92, 16); // NumberOfRvaAndSizes

    put32(&mut bytes, IMPORT_DIRECTORY, 0x2000); // import directory RVA
    put32(&mut bytes, IMPORT_DIRECTORY + 4, 0x14); // one descriptor

    put_section(&mut bytes, 0, ".text", 0x1000, 0x100, 0x200, 0x400);
    put_section(&mut bytes, 1, ".rdata", 0x2000, 0x400, 0x600, 0x600);
    put_section(
        &mut bytes,
        2,
        ".syhks00",
        0x3000,
        HOOKS_SECTION_SIZE,
        HOOKS_SECTION_SIZE,
        HOOKS_RAW,
    );

    // Import descriptor at raw 0x600.
    put32(&mut bytes, 0x600, 0x2100); // OriginalFirstThunk
    put32(&mut bytes, 0x60c, 0x2080); // Name
    put32(&mut bytes, 0x610, 0x2140); // FirstThunk
    put_bytes(&mut bytes, 0x680, b"KERNEL32.dll\0");

    // FirstThunk array at raw 0x740: one import-by-name and one import-by-ordinal.
    put32(&mut bytes, 0x740, 0x2180);
    put32(&mut bytes, 0x744, 0x8000_0005);

    // IMAGE_IMPORT_BY_NAME at raw 0x780.
    put16(&mut bytes, 0x780, 0);
    put_bytes(&mut bytes, 0x782, b"LoadLibraryA\0");

    // Hook declarations at raw 0xC00.
    put_hook(&mut bytes, 0, 0x0040_1000, 5, IMAGE_BASE + HOOK_NAME_RVA);
    put_hook(&mut bytes, 1, 0x0040_2000, 6, 0);
    put_hook(&mut bytes, 2, 0x0040_3000, 7, IMAGE_BASE + HOOK_NAME_RVA);

    put_bytes(&mut bytes, HOOK_NAME_RAW as usize, b"HookOne\0");

    bytes
}

/// Temporary file that keeps a synthetic image on disk for the PE parser.
pub struct TempPe {
    path: PathBuf,
}

impl TempPe {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn path_string(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempPe {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn write_temp(bytes: &[u8]) -> TempPe {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "syringe-rs-test-{}-{serial}.pe",
        std::process::id()
    ));

    std::fs::write(&path, bytes).expect("write test image");
    TempPe { path }
}

/// Writes the image under a caller-chosen file name (used when a test needs a
/// specific executable name, for example `can_host_dll`).
pub fn write_named(bytes: &[u8], name: &str) -> TempPe {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "syringe-rs-test-{}-{serial}-{name}",
        std::process::id()
    ));

    std::fs::write(&path, bytes).expect("write test image");
    TempPe { path }
}

/// Writes the image and parses it with `PortableExecutable`.
pub fn parse(bytes: &[u8]) -> (TempPe, PortableExecutable) {
    let temp = write_temp(bytes);
    let pe = PortableExecutable::new(&temp.path_string()).expect("parse synthetic PE");
    (temp, pe)
}

/// Address of the first hook declaration, as stored in the image.
pub fn hook_address(bytes: &[u8], index: usize) -> *mut c_void {
    let offset = HOOKS_RAW as usize + index * HOOK_RECORD;
    let value = u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("hook address"));
    value as usize as *mut c_void
}
