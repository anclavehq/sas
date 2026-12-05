//! `SAS https-get`, built only with the `tls-probe` feature: one request driven by
//! PROBE_HOST, PROBE_IP and PROBE_PATH, for the TLS integration test and benchmarks.
//! Prints the outcome, the CPU time and the memory peak, then exits.

use crate::linux::env::Env;
use crate::linux::sys;
use crate::text::{parse_ipv4, Writer};

const TIMEOUT_SECONDS: u32 = 15;
const STATS_FILES: [&[u8]; 2] = [b"/proc/self/schedstat", b"/proc/self/status"];

struct FmtWriter<'a, 'b>(&'a mut Writer<'b>);

impl core::fmt::Write for FmtWriter<'_, '_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.put(s.as_bytes());
        Ok(())
    }
}

fn put_stats(w: &mut Writer) {
    for path in STATS_FILES {
        let Ok(fd) = sys::open_read(path) else {
            continue;
        };
        let mut buf = [0u8; 2048];
        let len = sys::read(fd.0, &mut buf).unwrap_or(0);
        let wanted = |line: &[u8]| {
            path.ends_with(b"schedstat")
                || line.starts_with(b"VmHWM")
                || line.starts_with(b"RssAnon")
        };
        for line in buf[..len]
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty() && wanted(l))
        {
            w.put(b" | ");
            w.put(line);
        }
    }
}

pub fn run(env: &Env) -> ! {
    let text =
        |key: &[u8]| core::str::from_utf8(env.get(key).unwrap_or_default()).unwrap_or_default();
    let ip = parse_ipv4(env.get(b"PROBE_IP").unwrap_or_default()).unwrap_or_default();
    let mut received = 0usize;
    let result = super::get(
        text(b"PROBE_HOST"),
        ip,
        text(b"PROBE_PATH"),
        TIMEOUT_SECONDS,
        &mut |chunk| {
            received += chunk.len();
            true
        },
    );
    let mut out = [0u8; 4096];
    let mut w = Writer::new(&mut out);
    match &result {
        Ok(()) => {
            w.put(b"ok bytes=");
            w.put_decimal(received as u64);
        }
        Err(e) => {
            w.put(b"err=");
            let _ = core::fmt::write(&mut FmtWriter(&mut w), format_args!("{e:?}"));
        }
    }
    put_stats(&mut w);
    w.put(b"\n");
    let len = w.len();
    let _ = sys::write(1, &out[..len]);
    sys::exit(i32::from(result.is_err()))
}
