//! Global allocator over a fixed arena in `.bss`: no `brk` or `mmap`, a hard upper bound
//! on heap memory, and pages that are never touched cost no RSS.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, Ordering};

use linked_list_allocator::Heap;

/// Sized for a hostile TLS 1.2 peer: a 64 KiB Certificate message of empty entries grows
/// rustls' certificate `Vec` past 512 KiB. Untouched `.bss` pages cost no RSS.
const ARENA_SIZE: usize = 4 * 1024 * 1024;

struct Arena {
    locked: AtomicBool,
    heap: UnsafeCell<Heap>,
    memory: UnsafeCell<[MaybeUninit<u8>; ARENA_SIZE]>,
}

// SAFETY: `heap` and `memory` are only reached through `with_heap`, which holds `locked`.
unsafe impl Sync for Arena {}

impl Arena {
    fn with_heap<T>(&self, operation: impl FnOnce(&mut Heap) -> T) -> T {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        // SAFETY: `locked` is held, so this is the only reference to the heap.
        let heap = unsafe { &mut *self.heap.get() };
        if heap.size() == 0 {
            // SAFETY: `memory` is valid for ARENA_SIZE bytes for the whole process, is
            // referenced by nothing else, and is handed to the heap exactly once.
            unsafe { heap.init(self.memory.get().cast(), ARENA_SIZE) };
        }
        let result = operation(heap);
        self.locked.store(false, Ordering::Release);
        result
    }
}

// SAFETY: blocks come from `Heap`, which returns non-overlapping regions of `memory`
// honouring the layout, and a failed allocation returns null without touching the heap.
unsafe impl GlobalAlloc for Arena {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with_heap(|heap| {
            heap.allocate_first_fit(layout)
                .map_or(ptr::null_mut(), NonNull::as_ptr)
        })
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if let Some(block) = NonNull::new(block) {
            // SAFETY: the caller guarantees `block` came from `alloc` with this layout.
            self.with_heap(|heap| unsafe { heap.deallocate(block, layout) });
        }
    }
}

#[global_allocator]
static ARENA: Arena = Arena {
    locked: AtomicBool::new(false),
    heap: UnsafeCell::new(Heap::empty()),
    memory: UnsafeCell::new([MaybeUninit::uninit(); ARENA_SIZE]),
};
