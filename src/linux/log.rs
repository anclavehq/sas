use core::sync::atomic::{AtomicU8, Ordering};

use super::sys;
use crate::text::Writer;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

static MAX_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

pub fn init(raw: Option<&[u8]>) {
    let level = match raw {
        Some(v) if v.eq_ignore_ascii_case(b"error") => Level::Error,
        Some(v) if v.eq_ignore_ascii_case(b"warn") => Level::Warn,
        Some(v) if v.eq_ignore_ascii_case(b"debug") => Level::Debug,
        _ => Level::Info,
    };
    MAX_LEVEL.store(level as u8, Ordering::Relaxed);
}

const STDERR: i32 = 2;

/// Writes one line: `LEVEL message key=value ...`. Lines that do not fit are cut,
/// never dropped, so an error is always visible.
pub fn emit(level: Level, message: &str, fields: &[(&str, &[u8])]) {
    if level as u8 > MAX_LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let mut buf = [0u8; 512];
    let mut w = Writer::new(&mut buf[..511]);
    w.put(match level {
        Level::Error => b"ERROR ",
        Level::Warn => b"WARN ",
        Level::Info => b"INFO ",
        Level::Debug => b"DEBUG ",
    });
    w.put(message.as_bytes());
    for (key, value) in fields {
        w.put(b" ");
        w.put(key.as_bytes());
        w.put(b"=");
        w.put(value);
    }
    let len = w.len();
    buf[len] = b'\n';
    let _ = sys::write(STDERR, &buf[..=len]);
}

pub fn errno_field(errno: sys::Errno, out: &mut [u8; 12]) -> &[u8] {
    let mut w = Writer::new(out);
    w.put_decimal(errno.0.unsigned_abs().into());
    let len = w.len();
    &out[..len]
}
