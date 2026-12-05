use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Large static buffer lent to one user at a time. Static rather than on the stack so
/// that only the pages actually written become resident: stack probes would touch them all.
pub struct Scratch<const N: usize> {
    bytes: UnsafeCell<[u8; N]>,
    borrowed: AtomicBool,
}

// SAFETY: access goes through `with`, which hands out at most one `&mut` at a time.
unsafe impl<const N: usize> Sync for Scratch<N> {}

impl<const N: usize> Scratch<N> {
    pub const fn new() -> Self {
        Scratch {
            bytes: UnsafeCell::new([0; N]),
            borrowed: AtomicBool::new(false),
        }
    }

    /// `None` if the buffer is already lent out (re-entrant use).
    pub fn with<T>(&self, f: impl FnOnce(&mut [u8; N]) -> T) -> Option<T> {
        if self.borrowed.swap(true, Ordering::Acquire) {
            return None;
        }
        // SAFETY: the flag above guarantees this is the only live reference.
        let result = f(unsafe { &mut *self.bytes.get() });
        self.borrowed.store(false, Ordering::Release);
        Some(result)
    }
}
