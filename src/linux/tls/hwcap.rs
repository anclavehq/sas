//! ring detects the ARMv8 crypto extensions (AES, PMULL, SHA-2) through libc's
//! `getauxval`. This binary has no libc, so the symbol is provided here. Reporting no
//! capability is always safe: ring falls back to its software implementations.

use crate::linux::sys;

const AUXV_PATH: &[u8] = b"/proc/self/auxv";
const AUXV_CAPACITY: usize = 1024;
const WORD: usize = core::mem::size_of::<usize>();

fn read_auxv(buf: &mut [u8]) -> Result<usize, sys::Errno> {
    let file = sys::open_read(AUXV_PATH)?;
    let mut len = 0;
    while len < buf.len() {
        match sys::read(file.0, &mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(sys::Errno(sys::EINTR)) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(len)
}

fn word(bytes: &[u8]) -> usize {
    let mut raw = [0u8; WORD];
    raw.copy_from_slice(bytes);
    usize::from_ne_bytes(raw)
}

#[unsafe(no_mangle)]
extern "C" fn getauxval(kind: usize) -> usize {
    let mut buf = [0u8; AUXV_CAPACITY];
    let Ok(len) = read_auxv(&mut buf) else {
        return 0;
    };
    buf[..len]
        .as_chunks::<{ 2 * WORD }>()
        .0
        .iter()
        .find(|entry| word(&entry[..WORD]) == kind)
        .map_or(0, |entry| word(&entry[WORD..]))
}
