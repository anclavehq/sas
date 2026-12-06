//! getrandom 0.2 (pulled by ring) calls libc's `syscall(SYS_getrandom, ...)` and reads
//! errno. This binary has no libc, so both symbols are provided here.

use core::cell::UnsafeCell;

struct Errno(UnsafeCell<i32>);

// SAFETY: the process is single-threaded.
unsafe impl Sync for Errno {}

static ERRNO: Errno = Errno(UnsafeCell::new(0));

#[unsafe(no_mangle)]
extern "C" fn __errno_location() -> *mut i32 {
    ERRNO.0.get()
}

#[unsafe(no_mangle)]
extern "C" fn syscall(
    number: isize,
    a: isize,
    b: isize,
    c: isize,
    d: isize,
    e: isize,
    f: isize,
) -> isize {
    // SAFETY: forwards the caller's arguments unchanged; the caller upholds the
    // syscall's contract exactly as it would with libc.
    let result =
        unsafe { crate::linux::sys::raw(number as usize, [a, b, c, d, e, f].map(|v| v as usize)) };
    if result < 0 && result > -4096 {
        // SAFETY: single-threaded, and ERRNO lives for the whole process.
        unsafe { *ERRNO.0.get() = -result as i32 };
        -1
    } else {
        result
    }
}

const FALLBACK_CANARY: usize = 0x2f8a_51c3_9d0e_b600;

/// aarch64: ring's C code (built with Alpine's default `-fstack-protector-strong`) reads
/// this global at every protected function entry and exit.
#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
static mut __stack_chk_guard: usize = FALLBACK_CANARY;

/// Same status as libc's abort(): SIGABRT reported by a shell.
const STACK_SMASH_EXIT_CODE: i32 = 134;

#[unsafe(no_mangle)]
extern "C" fn __stack_chk_fail() -> ! {
    crate::linux::sys::exit(STACK_SMASH_EXIT_CODE)
}

/// x86_64: gcc reads the canary from the thread control block at `%fs:0x28`, which libc
/// normally sets up. Without it `fs` is 0 and the first protected C function faults.
#[cfg(target_arch = "x86_64")]
mod thread_block {
    use core::cell::UnsafeCell;

    /// Linux x86_64 `SYS_arch_prctl`, from the libc crate 0.2.191.
    const SYS_ARCH_PRCTL: usize = 158;
    /// From the kernel's `asm/prctl.h`.
    const ARCH_SET_FS: usize = 0x1002;
    const CANARY_WORD: usize = 0x28 / core::mem::size_of::<usize>();

    #[repr(C, align(64))]
    struct Block(UnsafeCell<[usize; 8]>);

    // SAFETY: written once by `install` before any C code runs, on the only thread.
    unsafe impl Sync for Block {}

    static BLOCK: Block = Block(UnsafeCell::new([0; 8]));

    pub fn install(canary: usize) -> bool {
        let words = BLOCK.0.get();
        // SAFETY: single-threaded startup, no C frame holds the old canary yet; the
        // block is static, so `fs` stays valid for the whole process.
        unsafe {
            (*words)[0] = words as usize;
            (*words)[CANARY_WORD] = canary;
            crate::linux::sys::raw(SYS_ARCH_PRCTL, [ARCH_SET_FS, words as usize, 0, 0, 0, 0]) == 0
        }
    }
}

/// Must run before any TLS call. The low byte is zeroed so string overflows cannot
/// reproduce the canary.
pub fn install_stack_protector() {
    let mut bytes = [0u8; core::mem::size_of::<usize>()];
    let canary = match crate::linux::sys::getrandom(&mut bytes) {
        Ok(()) => usize::from_ne_bytes(bytes) & !0xff,
        Err(_) => FALLBACK_CANARY,
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: called once at startup on the only thread, before any C frame exists.
    unsafe {
        __stack_chk_guard = canary;
    }
    #[cfg(target_arch = "x86_64")]
    if !thread_block::install(canary) {
        crate::linux::sys::exit(1);
    }
}
