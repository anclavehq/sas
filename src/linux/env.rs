/// Process environment as handed over by the kernel on the initial stack.
pub struct Env {
    first_arg: Option<&'static [u8]>,
    envp: *const *const u8,
}

fn c_str(ptr: *const u8) -> &'static [u8] {
    let mut len = 0;
    // SAFETY: the kernel provides NUL-terminated strings that live for the whole
    // process and are never written to by this program.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(ptr, len)
    }
}

impl Env {
    /// # Safety
    /// `sp` must be the stack pointer the kernel passed to `_start`.
    pub unsafe fn from_initial_stack(sp: *const usize) -> Env {
        // SAFETY: the caller passes the initial stack, whose first word is argc.
        let argc = unsafe { *sp };
        // SAFETY: argv starts right after argc, and argv[argc] is the NULL that ends it.
        let argv = unsafe { sp.add(1) } as *const *const u8;
        Env {
            // SAFETY: argc > 1, so argv[1] is a valid pointer to a C string.
            first_arg: (argc > 1).then(|| c_str(unsafe { *argv.add(1) })),
            // SAFETY: envp starts right after the NULL that ends argv.
            envp: unsafe { sp.add(1 + argc + 1) } as *const *const u8,
        }
    }

    pub fn first_arg(&self) -> Option<&'static [u8]> {
        self.first_arg
    }

    pub fn get(&self, key: &[u8]) -> Option<&'static [u8]> {
        let mut index = 0;
        loop {
            // SAFETY: envp is a NULL-terminated array set up by the kernel.
            let entry = unsafe { *self.envp.add(index) };
            if entry.is_null() {
                return None;
            }
            let pair = c_str(entry);
            if pair.len() > key.len() && pair.starts_with(key) && pair[key.len()] == b'=' {
                return Some(&pair[key.len() + 1..]);
            }
            index += 1;
        }
    }
}
