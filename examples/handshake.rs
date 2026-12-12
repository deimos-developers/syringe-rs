//! Simulate the optional `SyringeHandshake` export a hook DLL can provide.
//!
//! A hook DLL may export `SyringeHandshake`; the loader runs with
//! `--handshakes`, calls it once before installing hooks and logs the answer,
//! where `0` (`S_OK`) means the DLL accepts the game build.
//!
//! This example calls the export locally with the same record the loader
//! builds, so it runs on any host.

use core::ffi::CStr;
use core::mem::size_of;

use syringe_rs::syringe_api::SyringeHandshakeInfo;

const MESSAGE_CAPACITY: usize = 0x100;

/// The export the loader looks up with `GetProcAddress`.
///
/// A real DLL would use `#[unsafe(no_mangle)] pub extern "C" fn ...`; the
/// function pointer type is `SyringeHandshakeFunc`.
unsafe extern "C" fn syringe_handshake(info: *mut SyringeHandshakeInfo) -> i32 {
    // SAFETY: the loader passes a valid, writable record.
    let info = unsafe { &mut *info };

    println!(
        "handshake: {} hooks, checksum=0x{:08X}, exe={} bytes @ 0x{:08X}, crc=0x{:08X}",
        info.num_hooks, info.checksum, info.exe_filesize, info.exe_timestamp, info.exe_crc,
    );

    // SAFETY: the loader provides a writable message buffer; `write_message`
    // truncates to `cch_message` and always terminates with a NUL.
    unsafe { info.write_message("example hook DLL accepted") };

    0 // S_OK
}

fn main() {
    let mut message = [0u8; MESSAGE_CAPACITY];
    let mut info = SyringeHandshakeInfo {
        cb_size: size_of::<SyringeHandshakeInfo>() as i32,
        num_hooks: 3,
        checksum: 0x1234_5678,
        exe_filesize: 5_286_208,
        exe_timestamp: 0x5F37_0000,
        exe_crc: 0x1234_5678,
        cch_message: MESSAGE_CAPACITY as i32,
        message: message.as_mut_ptr().cast(),
    };

    // SAFETY: `info` and its message buffer outlive the call.
    let status = unsafe { syringe_handshake(&mut info) };

    // SAFETY: `write_message` terminated the buffer with a NUL.
    let answer = unsafe { CStr::from_ptr(info.message) };
    println!("answer: 0x{status:X}, message: {answer:?}");
    assert_eq!(status, 0);
}
