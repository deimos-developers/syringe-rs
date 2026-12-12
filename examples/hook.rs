//! Declare a hook host from Rust: the `.syhks00`/`.syexe00` records normally
//! produced by the C++ `DEFINE_HOOK` and `declhost` macros.
//!
//! For a real extension, build this as a `cdylib` for `i686-pc-windows-gnu` (or
//! `i686-pc-windows-msvc`) and put the resulting DLL next to the game. The
//! loader finds the declarations in the section, resolves the exported proc by
//! name, and patches the hook addresses.

use syringe_rs::declhook;
use syringe_rs::declhost;
use syringe_rs::define_hook;
use syringe_rs::syringe_api::Registers;

// C++ `DEFINE_HOOK`: declare the address and export the `cdecl` proc the loader
// calls. Returning 0 resumes at the hook address; any other value becomes EIP.
define_hook!(0x004F_4583, ExampleHook, 6, |_registers| {
    // Returning 0 continues at the hooked address.
    0
});

/// C++ `DEFINE_HOOK_AGAIN` style declaration for an existing proc: `declhook!`
/// only emits the record, so the proc keeps its own signature and body.
///
/// # Safety
///
/// The loader calls this proc with a pointer to the saved x86 register file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ExampleHookLog(registers: *mut Registers) -> u32 {
    // SAFETY: the loader passes a pointer to the saved register file.
    let registers = unsafe { &mut *registers };
    println!(
        "ExampleHookLog at 0x{:08X}: eax=0x{:08X}",
        registers.origin(),
        registers.eax(),
    );
    0
}

declhook!(0x004F_4590, ExampleHookLog, 6);

// C++ `declhost`: only accept a matching executable name; the loader appends
// `.exe` before comparing it with the running process.
declhost!(gamemd, 0);

fn main() {
    // Call the procs directly to show the signatures they export. On a real
    // run the loader calls them with the live register values.
    let mut registers = Registers::new();
    registers.set_origin(0x004F_4583);
    registers.set_eax(0x1234_5678);

    assert_eq!(ExampleHook(&mut registers as *mut Registers), 0);
    // SAFETY: `registers` is a live, correctly laid out register file.
    unsafe { ExampleHookLog(&mut registers as *mut Registers) };
}
