//! Boundary-condition tests for the hook discovery helpers and the C ABI glue.
//!
//! The debugger module is Windows-only, so these run for the Windows targets
//! only (the CI runs them through Wine for the 32-bit MSVC-compatible build).

use std::ffi::c_void;
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_SECTION_HEADER;

use super::{
    Hook, HookBuffer, MAX_NAME_LENGTH, SyringeDebugger, apply_patch, c_array_to_str,
    copy_name_bytes, parse_hex_prefix,
};
use crate::crc32::Crc32;
use crate::test_pe;

fn test_debugger(flags: &[&str]) -> SyringeDebugger {
    let exe = std::env::current_exe().expect("test executable path");
    SyringeDebugger::new(
        exe.to_str().expect("UTF-8 test executable path"),
        flags.iter().map(|flag| flag.to_string()).collect(),
    )
    .expect("the test executable is a valid 32-bit PE image")
}

fn current_exe_copy(name: &str) -> test_pe::TempPe {
    let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    test_pe::write_named(&bytes, name)
}

fn hook_buffer(input: &[u8], lib: &str) -> (HookBuffer, bool) {
    let mut buffer = HookBuffer::new();
    let parsed = SyringeDebugger::parse_inj_reader(Cursor::new(input.to_vec()), lib, &mut buffer);
    (buffer, parsed)
}

#[test]
fn parse_hex_prefix_follows_sscanf_x() {
    for (text, expected) in [
        ("0x10", Some(0x10)),
        ("0X10", Some(0x10)),
        ("10", Some(0x10)),
        ("10xyz", Some(0x10)),
        ("0x10xyz", Some(0x10)),
        ("  ff", Some(0xff)),
        ("FFFFFFFF", Some(u32::MAX)),
        ("0xFFFFFFFF", Some(u32::MAX)),
    ] {
        assert_eq!(parse_hex_prefix(text), expected, "input {text:?}");
    }

    for text in ["", "   ", "0x", "0xg", "zzz", "-5", "100000000"] {
        assert_eq!(parse_hex_prefix(text), None, "input {text:?}");
    }
}

#[test]
fn c_array_to_str_stops_at_the_first_nul() {
    assert_eq!(c_array_to_str(b"abc\0zzz"), "abc");
    assert_eq!(c_array_to_str(b"abc"), "abc");
    assert_eq!(c_array_to_str(b""), "");
    assert_eq!(c_array_to_str(b"\0abc"), "");
    // Invalid UTF-8 is replaced, never rejected.
    assert_eq!(c_array_to_str(&[0xff, b'a']), "\u{fffd}a");
}

#[test]
fn copy_name_bytes_truncates_and_terminates() {
    let mut destination = [0u8; MAX_NAME_LENGTH];
    copy_name_bytes(&mut destination, b"");
    assert_eq!(destination[0], 0);
    assert!(destination[1..].iter().all(|&byte| byte == 0));

    copy_name_bytes(&mut destination, b"a");
    assert_eq!(destination[0], b'a');
    assert_eq!(destination[1], 0);

    let name = vec![b'x'; MAX_NAME_LENGTH - 1];
    copy_name_bytes(&mut destination, &name);
    assert!(
        destination[..MAX_NAME_LENGTH - 1]
            .iter()
            .all(|&b| b == b'x')
    );
    assert_eq!(destination[MAX_NAME_LENGTH - 1], 0);

    let name = vec![b'y'; MAX_NAME_LENGTH * 2];
    copy_name_bytes(&mut destination, &name);
    assert!(
        destination[..MAX_NAME_LENGTH - 1]
            .iter()
            .all(|&b| b == b'y')
    );
    assert_eq!(destination[MAX_NAME_LENGTH - 1], 0);
}

#[test]
fn hook_names_stop_at_the_first_nul() {
    let mut hook = Hook::default();
    hook.lib[..3].copy_from_slice(b"abc");
    assert_eq!(hook.lib_bytes(), b"abc");

    hook.lib = [b'z'; MAX_NAME_LENGTH];
    assert_eq!(hook.lib_bytes().len(), MAX_NAME_LENGTH);
}

#[test]
fn relative_offset_wraps_like_the_cpp_helper() {
    let from = 0xffff_fff0u32 as usize as *const c_void;
    let to = 0x10u32 as usize as *const c_void;
    assert_eq!(SyringeDebugger::relative_offset(from, to), 0x20);
    assert_eq!(
        SyringeDebugger::relative_offset(ptr::null(), ptr::null()),
        0
    );
}

#[test]
fn apply_patch_writes_native_endian_values() {
    let mut bytes = [0u8; 8];
    apply_patch(bytes.as_mut_ptr(), 0x1234_5678u32);
    assert_eq!(&bytes[..4], &0x1234_5678u32.to_le_bytes());

    apply_patch(bytes.as_mut_ptr(), 0xddu8);
    assert_eq!(bytes[0], 0xdd);
}

#[test]
fn hook_buffer_checksums_addresses_and_overridden_sizes() {
    let mut buffer = HookBuffer::new();
    assert_eq!(buffer.count, 0);

    buffer.add_named(
        0x0040_1000u32 as usize as *mut c_void,
        b"lib.dll",
        b"Proc",
        5,
    );
    buffer.add_named(
        0x0040_2000u32 as usize as *mut c_void,
        b"lib.dll",
        b"Proc2",
        7,
    );

    assert_eq!(buffer.count, 2);
    assert_eq!(buffer.hooks.len(), 2);
    assert_eq!(buffer.hooks[0].0, 0x0040_1000);
    assert_eq!(buffer.hooks[1].0, 0x0040_2000);
    assert_eq!(buffer.hooks[0].1.proc_name(), "Proc");
    assert_eq!(buffer.hooks[0].1.num_overridden, 5);
    assert_eq!(buffer.hooks[1].1.proc_name(), "Proc2");
    assert_eq!(buffer.hooks[1].1.num_overridden, 7);

    let mut expected = Crc32::new();
    for (address, overridden) in [(0x0040_1000u32, 5u32), (0x0040_2000, 7)] {
        expected.compute(&address.to_le_bytes());
        expected.compute(&overridden.to_le_bytes());
    }
    assert_eq!(buffer.checksum.value(), expected.value());
}

#[test]
fn inj_reader_parses_hooks() {
    let input = b"; a comment\n\n00401000 = Func\n00402000=Func2 , 5\n0x00403000 = Func3,0X10\n";
    let (buffer, parsed) = hook_buffer(input, "hooks.dll");

    assert!(parsed);
    assert_eq!(buffer.count, 3);
    assert_eq!(buffer.hooks[0].0, 0x0040_1000);
    assert_eq!(buffer.hooks[0].1.lib_bytes(), b"hooks.dll");
    assert_eq!(buffer.hooks[0].1.proc_name(), "Func");
    assert_eq!(buffer.hooks[0].1.num_overridden, 0);
    assert_eq!(buffer.hooks[1].0, 0x0040_2000);
    assert_eq!(buffer.hooks[1].1.proc_name(), "Func2");
    assert_eq!(buffer.hooks[1].1.num_overridden, 5);
    assert_eq!(buffer.hooks[2].0, 0x0040_3000);
    assert_eq!(buffer.hooks[2].1.num_overridden, 0x10);
}

#[test]
fn inj_reader_skips_malformed_lines() {
    let input = b"not a hook\n= EmptyAddress\n00401000 =\nzz = Func\n00401000 = , 5\n";
    let (buffer, parsed) = hook_buffer(input, "hooks.dll");

    assert!(parsed);
    assert_eq!(buffer.count, 0);
}

#[test]
fn inj_reader_truncates_long_lines_but_keeps_the_parsed_prefix() {
    let mut input = b"00401000 = ".to_vec();
    input.extend(std::iter::repeat_n(b'A', 300));
    input.push(b'\n');

    let (buffer, parsed) = hook_buffer(&input, "hooks.dll");

    assert!(parsed);
    assert_eq!(buffer.count, 1);
    // The reader keeps the first 0xFF bytes of the line.
    assert_eq!(buffer.hooks[0].1.proc_name().len(), 244);
    assert!(
        buffer.hooks[0]
            .1
            .proc_name()
            .bytes()
            .all(|byte| byte == b'A')
    );
}

#[test]
fn inj_reader_treats_reader_errors_as_end_of_file() {
    struct BrokenReader;

    impl Read for BrokenReader {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("broken reader"))
        }
    }

    let mut buffer = HookBuffer::new();
    assert!(SyringeDebugger::parse_inj_reader(
        BrokenReader,
        "hooks.dll",
        &mut buffer
    ));
    assert_eq!(buffer.count, 0);
}

#[test]
fn inj_reader_accepts_empty_input() {
    let (buffer, parsed) = hook_buffer(b"", "hooks.dll");
    assert!(parsed);
    assert_eq!(buffer.count, 0);
}

#[test]
fn inj_file_hooks_returns_false_for_a_missing_file() {
    let mut buffer = HookBuffer::new();
    assert!(!SyringeDebugger::parse_inj_file_hooks(
        "definitely_missing_hook_library",
        &mut buffer
    ));
    assert_eq!(buffer.count, 0);
}

#[test]
fn hooks_section_parses_declarations_and_skips_null_names() {
    let bytes = test_pe::minimal_pe();
    let (_temp, mut dll) = test_pe::parse(&bytes);
    let section: IMAGE_SECTION_HEADER = *dll.find_section(".syhks00").expect(".syhks00");

    let debugger = test_debugger(&[]);
    let mut buffer = HookBuffer::new();
    assert!(debugger.parse_hooks_section(&mut dll, &section, &mut buffer));

    // The third declaration has a null name pointer and is skipped.
    assert_eq!(buffer.count, 2);
    assert_eq!(buffer.hooks[0].0, 0x0040_1000);
    assert_eq!(buffer.hooks[0].1.proc_name(), "HookOne");
    assert_eq!(buffer.hooks[0].1.num_overridden, 5);
    assert_eq!(buffer.hooks[1].0, 0x0040_3000);
    assert_eq!(buffer.hooks[1].1.num_overridden, 7);
    // The hook library name is the parsed DLL's own file name.
    assert_eq!(buffer.hooks[0].1.lib_bytes(), dll.filename().as_bytes());
}

#[test]
fn hooks_section_ignores_short_trailing_padding() {
    let bytes = test_pe::minimal_pe();
    // One full record is 16 bytes; the fixture section ends with 8 pad bytes.
    let (_temp, mut dll) = test_pe::parse(&bytes);
    let section: IMAGE_SECTION_HEADER = *dll.find_section(".syhks00").expect(".syhks00");
    assert_eq!(section.SizeOfRawData % 16, 8);

    let debugger = test_debugger(&[]);
    let mut buffer = HookBuffer::new();
    assert!(debugger.parse_hooks_section(&mut dll, &section, &mut buffer));
    assert_eq!(buffer.count, 2);

    // Shrinking the section to a single record leaves no trailing padding.
    let mut bytes = test_pe::minimal_pe();
    test_pe::put32(&mut bytes, test_pe::SECTION_TABLE + 2 * 40 + 16, 16);
    let (_temp, mut dll) = test_pe::parse(&bytes);
    let section: IMAGE_SECTION_HEADER = *dll.find_section(".syhks00").expect(".syhks00");
    let mut buffer = HookBuffer::new();
    assert!(debugger.parse_hooks_section(&mut dll, &section, &mut buffer));
    assert_eq!(buffer.count, 1);
}

#[test]
fn hooks_section_reports_read_failures() {
    let mut bytes = test_pe::minimal_pe();
    // Move the section past the end of the file.
    test_pe::put32(&mut bytes, test_pe::SECTION_TABLE + 2 * 40 + 20, 0x0d00);
    let (_temp, mut dll) = test_pe::parse(&bytes);
    let section: IMAGE_SECTION_HEADER = *dll.find_section(".syhks00").expect(".syhks00");

    let debugger = test_debugger(&[]);
    let mut buffer = HookBuffer::new();
    assert!(!debugger.parse_hooks_section(&mut dll, &section, &mut buffer));
    assert_eq!(buffer.count, 0);
}

#[test]
fn can_host_dll_matches_only_the_running_executable_name() {
    let temp = current_exe_copy("can_host_test.exe");
    let exe = temp.path_string();
    let stem = Path::new(&exe)
        .file_name()
        .and_then(|name| name.to_str())
        .expect("executable file name")
        .trim_end_matches(".exe")
        .to_string();

    let debugger = SyringeDebugger::new(&exe, Vec::new()).expect("copy is a valid PE image");

    let mut bytes = test_pe::minimal_pe();
    // Clear the hook declarations, then write one host declaration whose name
    // is the executable's file stem.
    for offset in (test_pe::HOOKS_RAW as usize
        ..test_pe::HOOKS_RAW as usize + test_pe::HOOKS_SECTION_SIZE as usize)
        .step_by(4)
    {
        test_pe::put32(&mut bytes, offset, 0);
    }
    test_pe::put_bytes(&mut bytes, test_pe::HOOK_NAME_RAW as usize, stem.as_bytes());
    test_pe::put_bytes(
        &mut bytes,
        test_pe::HOOK_NAME_RAW as usize + stem.len(),
        b"\0",
    );
    test_pe::put32(&mut bytes, test_pe::HOOKS_RAW as usize, 0);
    test_pe::put32(
        &mut bytes,
        test_pe::HOOKS_RAW as usize + 4,
        test_pe::IMAGE_BASE + test_pe::HOOK_NAME_RVA,
    );

    let (_temp_pe, mut dll) = test_pe::parse(&bytes);
    let section: IMAGE_SECTION_HEADER = *dll.find_section(".syhks00").expect(".syhks00");
    assert!(debugger.can_host_dll(&mut dll, &section));

    // A different host name does not match.
    test_pe::put_bytes(
        &mut bytes,
        test_pe::HOOK_NAME_RAW as usize,
        b"other_host.exe\0",
    );
    let (_temp_pe, mut dll) = test_pe::parse(&bytes);
    let section: IMAGE_SECTION_HEADER = *dll.find_section(".syhks00").expect(".syhks00");
    assert!(!debugger.can_host_dll(&mut dll, &section));
}

#[test]
fn flags_default_to_any_dll() {
    let debugger = test_debugger(&[]);
    assert_eq!(debugger.dlls, vec!["*.dll".to_string()]);
    assert!(!debugger.b_detach_when_done);
    assert!(debugger.b_wait_for_process_end);
    assert!(!debugger.b_handshakes);
}

#[test]
fn flags_override_the_defaults() {
    let debugger = test_debugger(&[
        "-i=hook_a.dll",
        "--detach",
        "--nodetach",
        "--nowait",
        "--handshakes",
        "-i=hook_b*.dll",
        "--unknown-flag",
    ]);

    assert_eq!(
        debugger.dlls,
        vec!["hook_a.dll".to_string(), "hook_b*.dll".to_string()]
    );
    // `--nodetach` was applied after `--detach`.
    assert!(!debugger.b_detach_when_done);
    assert!(!debugger.b_wait_for_process_end);
    assert!(debugger.b_handshakes);
}

#[test]
fn new_rejects_a_missing_executable() {
    let exe = std::env::temp_dir().join("syringe-rs-definitely-missing.exe");
    let error = SyringeDebugger::new(exe.to_str().unwrap(), Vec::new());
    assert!(error.is_err());
}

#[test]
fn handshake_is_skipped_without_the_flag() {
    let debugger = test_debugger(&[]);
    assert_eq!(debugger.handshake("missing_hook_lib.dll", 0, 0), None);
}

#[test]
fn handshake_returns_none_for_a_missing_library() {
    let debugger = test_debugger(&["--handshakes"]);
    assert_eq!(debugger.handshake("missing_hook_lib.dll", 0, 0), None);
}

#[test]
fn remove_bp_of_an_unset_address_is_a_no_op() {
    let mut debugger = test_debugger(&[]);
    assert!(
        debugger
            .remove_bp(0x0040_1000u32 as usize as *mut c_void, true)
            .is_ok()
    );
}

#[test]
fn set_bp_fails_without_a_debuggee() {
    let mut debugger = test_debugger(&[]);
    assert!(!debugger.set_bp(ptr::null_mut()));
}
