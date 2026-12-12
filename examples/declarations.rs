//! Build and inspect Syringe hook/host declarations without a game.
//!
//! The loader reads `.syhks00` (hook declarations) and `.syexe00` (host
//! declarations) from every matching DLL. `declhook!` / `declhook_again!` and
//! `declhost!` put a single record into those sections; the records below are
//! the same bytes, built by hand.

use core::ffi::{CStr, c_char};
use core::mem::{align_of, size_of};

use syringe_rs::syringe_api::{HOOKS_SECTION, HOSTS_SECTION, HookDecl, HostDecl};

fn main() {
    let hook_name = b"ExampleHook\0";
    let host_name = b"gamemd\0";

    let hook = HookDecl::new(0x004F_4583, 6, hook_name.as_ptr().cast::<c_char>());
    let host = HostDecl::new(0, host_name.as_ptr().cast::<c_char>());

    println!("hooks section: {HOOKS_SECTION}");
    println!("hosts section: {HOSTS_SECTION}");
    println!(
        "hook record: {} bytes, align {}, addr=0x{:08X}, size={}, name={:?}",
        size_of::<HookDecl>(),
        align_of::<HookDecl>(),
        hook.hook_addr,
        hook.hook_size,
        unsafe { CStr::from_ptr(hook.hook_name) },
    );
    println!(
        "host record: {} bytes, align {}, checksum=0x{:08X}, name={:?}",
        size_of::<HostDecl>(),
        align_of::<HostDecl>(),
        host.host_checksum,
        unsafe { CStr::from_ptr(host.host_name) },
    );

    // The loader steps through both sections by the record size and stops at
    // a record whose fields are zero, so a table of records is built the same
    // way the exporter macros do it.
    let table = [
        HookDecl::new(0x004F_4583, 6, hook_name.as_ptr().cast::<c_char>()),
        HookDecl::new(0x004F_4590, 5, hook_name.as_ptr().cast::<c_char>()),
    ];
    for (index, entry) in table.iter().enumerate() {
        println!(
            "hook[{index}]: 0x{:08X} ({} bytes) -> {:?}",
            entry.hook_addr,
            entry.hook_size,
            unsafe { CStr::from_ptr(entry.hook_name) },
        );
    }

    assert!(!hook.hook_name.is_null() && !host.host_name.is_null());
}
