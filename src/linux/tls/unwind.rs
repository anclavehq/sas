//! The precompiled `alloc` crate is built with unwinding landing pads, so it references
//! these two symbols even though this binary is `panic = "abort"` and never unwinds.
//! They exist to satisfy the linker; reaching either one is a bug.

use crate::linux::sys;

const UNREACHABLE_UNWIND_EXIT_CODE: i32 = 102;

#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() -> ! {
    sys::exit(UNREACHABLE_UNWIND_EXIT_CODE)
}

#[unsafe(no_mangle)]
extern "C" fn _Unwind_Resume() -> ! {
    sys::exit(UNREACHABLE_UNWIND_EXIT_CODE)
}
