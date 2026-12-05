#![no_std]
#![no_main]

use core::panic::PanicInfo;

use sas::linux::env::Env;
use sas::linux::log::{self, Level};
use sas::linux::sys;

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "xor ebp, ebp",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {entry}",
    "ud2",
    entry = sym entry,
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "mov x0, sp",
    "bl {entry}",
    "brk #0",
    entry = sym entry,
);

extern "C" fn entry(sp: *const usize) -> ! {
    // SAFETY: called only from `_start` with the untouched initial stack pointer.
    let env = unsafe { Env::from_initial_stack(sp) };
    sas::linux::run(env)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    log::emit(Level::Error, "panic — exiting, DROP stays in place", &[]);
    sys::exit(101)
}
