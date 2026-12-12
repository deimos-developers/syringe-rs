//! Read and write the register file a hook receives.
//!
//! The loader builds one `Registers` per hook invocation; the fields are
//! private so access goes through the accessors, which treat the values as
//! 32-bit images with little-endian sub-registers (`ax`/`ah`/`al`, ...).

use syringe_rs::syringe_api::Registers;

fn main() {
    let mut registers = Registers::new();

    registers.set_origin(0x004F_4583);
    registers.set_eax(0x1234_5678);
    registers.set_edi(0xDEAD_BEEF);
    registers.set_esp(0x0019_F000);

    println!("origin: 0x{:08X}", registers.origin());
    println!("eax: 0x{:08X}", registers.eax());
    println!("edi: 0x{:08X}", registers.edi());
    println!(
        "ax=0x{:04X} ah=0x{:02X} al=0x{:02X}",
        registers.ax(),
        registers.ah(),
        registers.al(),
    );

    // Writing a sub-register only replaces its bytes, like the C++ shortcuts.
    registers.set_al(0x7F);
    println!("after set_al(0x7F): eax=0x{:08X}", registers.eax());

    // The generic accessors convert between the raw DWORD and Rust types.
    registers.set_ecx_as(0x8000_0000u32);
    println!("ecx as i32: {}", registers.ecx_as::<i32>());

    // `lea_stack` is the safe [esp + offset] calculation; reading memory at
    // that address still needs an unsafe `stack`/`set_stack` call.
    println!("[esp + 4] = 0x{:08X}", registers.lea_stack_u32(4));
}
