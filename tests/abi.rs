//! Host-side checks of the public C ABI surface.
//!
//! `src/syringe_api.rs` is kept byte-for-byte identical to the `deimos` copy,
//! so its own tests live there; this integration test exercises the same
//! surface from outside the crate, the way a hook DLL would.

use std::ffi::{CStr, c_char};
use std::mem::{align_of, offset_of, size_of};

use syringe_rs::syringe_api::{
    ESPModification, HOOKS_SECTION, HOSTS_SECTION, HookDecl, HookProc, HostDecl, Registers,
    ReladdrInstructionFixup, SyringeHandshakeInfo, ZFPreservation,
};

#[test]
fn section_names_match_the_loader() {
    assert_eq!(HOOKS_SECTION, ".syhks00");
    assert_eq!(HOSTS_SECTION, ".syexe00");
}

#[test]
fn hook_decl_is_a_16_byte_record() {
    assert_eq!(size_of::<HookDecl>(), 16);
    assert_eq!(align_of::<HookDecl>(), 16);
    assert_eq!(offset_of!(HookDecl, hook_addr), 0);
    assert_eq!(offset_of!(HookDecl, hook_size), 4);
    assert_eq!(offset_of!(HookDecl, hook_name), 8);
}

#[test]
fn host_decl_is_a_16_byte_record() {
    assert_eq!(size_of::<HostDecl>(), 16);
    assert_eq!(align_of::<HostDecl>(), 16);
    assert_eq!(offset_of!(HostDecl, host_checksum), 0);
    // The loader steps through the section by `size_of::<HostDecl>()`.
    let expected = if cfg!(target_pointer_width = "32") {
        4
    } else {
        8
    };
    assert_eq!(offset_of!(HostDecl, host_name), expected);
}

#[test]
fn registers_are_the_loader_stack_image() {
    // The fields stay private so hook code goes through the accessors, which
    // is why the unit tests inside the crate can check their offsets. Here we
    // check the size and the accessor round trip instead.
    assert_eq!(size_of::<Registers>(), 40);

    let mut registers = Registers::new();
    registers.set_eax(0x1111_2222);
    registers.set_ecx(0x3333_4444);
    registers.set_origin(0x004F_4583);
    assert_eq!(registers.eax(), 0x1111_2222);
    assert_eq!(registers.ecx(), 0x3333_4444);
    assert_eq!(registers.origin(), 0x004F_4583);
}

#[test]
fn handshake_info_layout_matches_the_cpp_record() {
    let expected_size = if cfg!(target_pointer_width = "32") {
        32
    } else {
        40
    };
    assert_eq!(size_of::<SyringeHandshakeInfo>(), expected_size);
    assert_eq!(offset_of!(SyringeHandshakeInfo, cb_size), 0);
    assert_eq!(offset_of!(SyringeHandshakeInfo, num_hooks), 4);
    assert_eq!(offset_of!(SyringeHandshakeInfo, checksum), 8);
    assert_eq!(offset_of!(SyringeHandshakeInfo, exe_filesize), 12);
    assert_eq!(offset_of!(SyringeHandshakeInfo, exe_timestamp), 16);
    assert_eq!(offset_of!(SyringeHandshakeInfo, exe_crc), 20);
    assert_eq!(offset_of!(SyringeHandshakeInfo, cch_message), 24);
    let message_offset = if cfg!(target_pointer_width = "32") {
        28
    } else {
        32
    };
    assert_eq!(offset_of!(SyringeHandshakeInfo, message), message_offset);
}

#[test]
fn constructors_store_the_fields() {
    let hook_name = b"ExampleHook\0";
    let host_name = b"gamemd\0";

    let hook = HookDecl::new(0x004F_4583, 6, hook_name.as_ptr().cast::<c_char>());
    assert_eq!(hook.hook_addr, 0x004F_4583);
    assert_eq!(hook.hook_size, 6);
    // SAFETY: the pointer refers to a NUL-terminated literal.
    assert_eq!(
        unsafe { CStr::from_ptr(hook.hook_name) }.to_str().unwrap(),
        "ExampleHook"
    );

    let host = HostDecl::new(7, host_name.as_ptr().cast::<c_char>());
    assert_eq!(host.host_checksum, 7);
    // SAFETY: the pointer refers to a NUL-terminated literal.
    assert_eq!(
        unsafe { CStr::from_ptr(host.host_name) }.to_str().unwrap(),
        "gamemd"
    );
}

#[test]
fn feature_flags_start_disabled() {
    // SAFETY: no test writes to these exports.
    unsafe {
        assert!(!ESPModification);
        assert!(!ZFPreservation);
        assert!(!ReladdrInstructionFixup);
    }
}

mod hook_abi {
    use super::HookProc;
    use super::Registers;
    use syringe_rs::define_hook;

    define_hook!(0x0041_2345, AbiExampleHook, 5, |_registers| { 0 });

    #[test]
    fn define_hook_exports_a_c_proc() {
        let proc: HookProc = AbiExampleHook;
        let mut registers = Registers::new();
        registers.set_eax(0x1234_5678);

        // SAFETY: the proc only inspects the register file passed to it.
        assert_eq!(unsafe { proc(&mut registers) }, 0);
        assert_eq!(registers.eax(), 0x1234_5678);
    }
}
