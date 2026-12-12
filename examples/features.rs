//! Inspect the optional feature-flag exports the loader looks up.
//!
//! A hook DLL that wants a behaviour switch exports a `static mut bool` with
//! the matching name and `#[unsafe(no_mangle)]`; the loader writes `1` into the
//! exports it finds before the debug loop starts. Missing exports simply stay
//! missing, so the macro users ship only the flags they need.

use syringe_rs::syringe_api::{ESPModification, ReladdrInstructionFixup, ZFPreservation};

fn main() {
    // SAFETY: this example never writes the statics; the loader does, and only
    // after a DLL exported them. The values are copied into locals because
    // formatting a `static mut` would take a shared reference to it.
    let (esp_modification, zf_preservation, reladdr_instruction_fixup) =
        unsafe { (ESPModification, ZFPreservation, ReladdrInstructionFixup) };
    println!("ESPModification: {esp_modification}");
    println!("ZFPreservation: {zf_preservation}");
    println!("ReladdrInstructionFixup: {reladdr_instruction_fixup}");

    println!(
        "The loader writes 1 into every exported flag, so all three above are the \
         default (false) until the game starts."
    );
}
