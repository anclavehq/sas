use core::arch::asm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Errno(pub i32);

pub const EAGAIN: i32 = 11;
pub const EINTR: i32 = 4;

#[cfg(target_arch = "x86_64")]
mod nr {
    pub const READ: usize = 0;
    pub const WRITE: usize = 1;
    pub const CLOSE: usize = 3;
    pub const SOCKET: usize = 41;
    pub const SENDTO: usize = 44;
    pub const RECVFROM: usize = 45;
    pub const CONNECT: usize = 42;
    pub const BIND: usize = 49;
    pub const LISTEN: usize = 50;
    pub const SETSOCKOPT: usize = 54;
    pub const EXIT_GROUP: usize = 231;
    pub const EPOLL_CTL: usize = 233;
    pub const OPENAT: usize = 257;
    pub const GETDENTS64: usize = 217;
    pub const GETRANDOM: usize = 318;
    pub const CLOCK_GETTIME: usize = 228;
    pub const EPOLL_PWAIT: usize = 281;
    pub const TIMERFD_CREATE: usize = 283;
    pub const TIMERFD_SETTIME: usize = 286;
    pub const ACCEPT4: usize = 288;
    pub const EPOLL_CREATE1: usize = 291;
}

#[cfg(target_arch = "aarch64")]
mod nr {
    pub const EPOLL_CREATE1: usize = 20;
    pub const EPOLL_CTL: usize = 21;
    pub const EPOLL_PWAIT: usize = 22;
    pub const OPENAT: usize = 56;
    pub const GETDENTS64: usize = 61;
    pub const CLOCK_GETTIME: usize = 113;
    pub const GETRANDOM: usize = 278;
    pub const CLOSE: usize = 57;
    pub const READ: usize = 63;
    pub const WRITE: usize = 64;
    pub const TIMERFD_CREATE: usize = 85;
    pub const TIMERFD_SETTIME: usize = 86;
    pub const EXIT_GROUP: usize = 94;
    pub const SOCKET: usize = 198;
    pub const BIND: usize = 200;
    pub const CONNECT: usize = 203;
    pub const LISTEN: usize = 201;
    pub const SENDTO: usize = 206;
    pub const RECVFROM: usize = 207;
    pub const SETSOCKOPT: usize = 208;
    pub const ACCEPT4: usize = 242;
}

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn raw(n: usize, a: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: the caller upholds the syscall's contract; the kernel clobbers only rcx,
    // r11 and rax, which are declared, and touches no Rust stack memory.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n as isize => ret,
            in("rdi") a[0], in("rsi") a[1], in("rdx") a[2],
            in("r10") a[3], in("r8") a[4], in("r9") a[5],
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn raw(n: usize, a: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: the caller upholds the syscall's contract; the kernel clobbers only x0,
    // which is declared, and touches no Rust stack memory.
    unsafe {
        asm!(
            "svc 0",
            in("x8") n,
            inlateout("x0") a[0] as isize => ret,
            in("x1") a[1], in("x2") a[2], in("x3") a[3], in("x4") a[4], in("x5") a[5],
            options(nostack),
        );
    }
    ret
}

fn check(ret: isize) -> Result<usize, Errno> {
    if (-4095..0).contains(&ret) {
        Err(Errno(-ret as i32))
    } else {
        Ok(ret as usize)
    }
}

/// # Safety
/// Pointer arguments must be valid for the access the syscall performs.
unsafe fn call(n: usize, a: [usize; 6]) -> Result<usize, Errno> {
    // SAFETY: the caller upholds the same contract as `raw`.
    check(unsafe { raw(n, a) })
}

pub fn exit(code: i32) -> ! {
    // SAFETY: exit_group takes no pointers and never returns.
    unsafe {
        raw(nr::EXIT_GROUP, [code as usize, 0, 0, 0, 0, 0]);
    }
    loop {
        core::hint::spin_loop();
    }
}

pub fn write(fd: i32, buf: &[u8]) -> Result<usize, Errno> {
    // SAFETY: buf is a valid readable slice of buf.len() bytes.
    unsafe {
        call(
            nr::WRITE,
            [fd as usize, buf.as_ptr() as usize, buf.len(), 0, 0, 0],
        )
    }
}

pub fn read(fd: i32, buf: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: buf is a valid writable slice of buf.len() bytes.
    unsafe {
        call(
            nr::READ,
            [fd as usize, buf.as_mut_ptr() as usize, buf.len(), 0, 0, 0],
        )
    }
}

pub fn close(fd: i32) {
    // SAFETY: no pointers; closing an fd we own.
    let _ = unsafe { call(nr::CLOSE, [fd as usize, 0, 0, 0, 0, 0]) };
}

/// Owned file descriptor, closed on drop.
pub struct Fd(pub i32);

impl Drop for Fd {
    fn drop(&mut self) {
        close(self.0);
    }
}

pub const AF_INET: u16 = 2;
pub const AF_NETLINK: u16 = 16;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;
pub const SOCK_NONBLOCK: u32 = 0o4000;
pub const SOCK_CLOEXEC: u32 = 0o2000000;
pub const SOL_SOCKET: i32 = 1;
pub const SO_REUSEADDR: i32 = 2;
pub const SO_RCVTIMEO: i32 = 20;
pub const SO_SNDTIMEO: i32 = 21;
pub const SO_MARK: i32 = 36;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const MSG_TRUNC: u32 = 0x20;

pub fn socket(domain: u16, kind: u32, protocol: i32) -> Result<Fd, Errno> {
    // SAFETY: no pointers.
    let fd = unsafe {
        call(
            nr::SOCKET,
            [domain as usize, kind as usize, protocol as usize, 0, 0, 0],
        )?
    };
    Ok(Fd(fd as i32))
}

/// Marks a socket of SAS itself, so an outbound allowlist lets it through. SO_MARK
/// needs CAP_NET_ADMIN: without it (the `https-get` probe of tests/tls.sh) the socket
/// stays unmarked, which only matters when an allowlist is set, and setting one needs
/// CAP_NET_ADMIN too.
pub fn mark_own_traffic(fd: &Fd) {
    let _ = setsockopt(
        fd,
        SOL_SOCKET,
        SO_MARK,
        &crate::nft::OWN_TRAFFIC_MARK.to_ne_bytes(),
    );
}

pub fn setsockopt(fd: &Fd, level: i32, name: i32, value: &[u8]) -> Result<(), Errno> {
    // SAFETY: value is a valid readable slice of value.len() bytes.
    unsafe {
        call(
            nr::SETSOCKOPT,
            [
                fd.0 as usize,
                level as usize,
                name as usize,
                value.as_ptr() as usize,
                value.len(),
                0,
            ],
        )?;
    }
    Ok(())
}

#[repr(C)]
pub struct SockaddrIn {
    pub family: u16,
    pub port_be: u16,
    pub addr: [u8; 4],
    pub zero: [u8; 8],
}

#[repr(C)]
pub struct SockaddrNl {
    pub family: u16,
    pub pad: u16,
    pub pid: u32,
    pub groups: u32,
}

fn bind_raw<T>(fd: &Fd, addr: &T) -> Result<(), Errno> {
    // SAFETY: addr points to a fully initialised repr(C) sockaddr of size_of::<T>() bytes.
    unsafe {
        call(
            nr::BIND,
            [
                fd.0 as usize,
                addr as *const T as usize,
                core::mem::size_of::<T>(),
                0,
                0,
                0,
            ],
        )?;
    }
    Ok(())
}

pub fn bind_in(fd: &Fd, addr: &SockaddrIn) -> Result<(), Errno> {
    bind_raw(fd, addr)
}

pub fn connect_in(fd: &Fd, addr: &SockaddrIn) -> Result<(), Errno> {
    // SAFETY: addr is a fully initialised sockaddr_in of its full size.
    unsafe {
        call(
            nr::CONNECT,
            [
                fd.0 as usize,
                addr as *const SockaddrIn as usize,
                core::mem::size_of::<SockaddrIn>(),
                0,
                0,
                0,
            ],
        )?;
    }
    Ok(())
}

pub fn listen(fd: &Fd, backlog: i32) -> Result<(), Errno> {
    // SAFETY: no pointers.
    unsafe { call(nr::LISTEN, [fd.0 as usize, backlog as usize, 0, 0, 0, 0])? };
    Ok(())
}

pub fn accept(fd: &Fd, flags: u32) -> Result<Fd, Errno> {
    // SAFETY: null addr/addrlen is allowed: the peer address is not requested.
    let conn = unsafe { call(nr::ACCEPT4, [fd.0 as usize, 0, 0, flags as usize, 0, 0])? };
    Ok(Fd(conn as i32))
}

pub fn send(fd: &Fd, buf: &[u8], flags: u32) -> Result<usize, Errno> {
    // SAFETY: buf is valid for reads; null destination means a connected socket.
    unsafe {
        call(
            nr::SENDTO,
            [
                fd.0 as usize,
                buf.as_ptr() as usize,
                buf.len(),
                flags as usize,
                0,
                0,
            ],
        )
    }
}

pub fn send_to_kernel(fd: &Fd, buf: &[u8]) -> Result<usize, Errno> {
    let kernel = SockaddrNl {
        family: AF_NETLINK,
        pad: 0,
        pid: 0,
        groups: 0,
    };
    // SAFETY: buf is valid for reads; kernel is a valid sockaddr_nl of its full size.
    unsafe {
        call(
            nr::SENDTO,
            [
                fd.0 as usize,
                buf.as_ptr() as usize,
                buf.len(),
                0,
                &kernel as *const SockaddrNl as usize,
                core::mem::size_of::<SockaddrNl>(),
            ],
        )
    }
}

pub fn recv(fd: &Fd, buf: &mut [u8], flags: u32) -> Result<usize, Errno> {
    // SAFETY: buf is valid for writes of buf.len() bytes; sender address not requested.
    unsafe {
        call(
            nr::RECVFROM,
            [
                fd.0 as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
                flags as usize,
                0,
                0,
            ],
        )
    }
}

pub const EPOLLIN: u32 = 0x1;
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CLOEXEC: u32 = 0o2000000;

#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

pub fn epoll_create() -> Result<Fd, Errno> {
    // SAFETY: no pointers.
    let fd = unsafe { call(nr::EPOLL_CREATE1, [EPOLL_CLOEXEC as usize, 0, 0, 0, 0, 0])? };
    Ok(Fd(fd as i32))
}

pub fn epoll_ctl(epoll: &Fd, op: i32, fd: i32, events: u32, data: u64) -> Result<(), Errno> {
    let event = EpollEvent { events, data };
    // SAFETY: event is a valid epoll_event for the duration of the call.
    unsafe {
        call(
            nr::EPOLL_CTL,
            [
                epoll.0 as usize,
                op as usize,
                fd as usize,
                &event as *const EpollEvent as usize,
                0,
                0,
            ],
        )?;
    }
    Ok(())
}

pub fn epoll_wait(epoll: &Fd, events: &mut [EpollEvent], timeout_ms: i32) -> Result<usize, Errno> {
    // SAFETY: events is valid for writes of events.len() entries; null sigmask keeps it unchanged.
    unsafe {
        call(
            nr::EPOLL_PWAIT,
            [
                epoll.0 as usize,
                events.as_mut_ptr() as usize,
                events.len(),
                timeout_ms as usize,
                0,
                8,
            ],
        )
    }
}

const CLOCK_MONOTONIC: usize = 1;
const TFD_CLOEXEC: usize = 0o2000000;
const TFD_NONBLOCK: usize = 0o4000;

#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

#[repr(C)]
struct Itimerspec {
    interval: Timespec,
    value: Timespec,
}

pub fn timerfd_create() -> Result<Fd, Errno> {
    // SAFETY: no pointers.
    let fd = unsafe {
        call(
            nr::TIMERFD_CREATE,
            [CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK, 0, 0, 0, 0],
        )?
    };
    Ok(Fd(fd as i32))
}

/// Periodic timer every `seconds`; 0 disarms it.
pub fn timerfd_set_periodic(fd: &Fd, seconds: i64) -> Result<(), Errno> {
    let spec = Itimerspec {
        interval: Timespec {
            seconds,
            nanoseconds: 0,
        },
        value: Timespec {
            seconds,
            nanoseconds: 0,
        },
    };
    // SAFETY: spec is a valid itimerspec; old value not requested.
    unsafe {
        call(
            nr::TIMERFD_SETTIME,
            [
                fd.0 as usize,
                0,
                &spec as *const Itimerspec as usize,
                0,
                0,
                0,
            ],
        )?;
    }
    Ok(())
}

/// Blocks forever without burning CPU.
pub fn park() -> ! {
    if let Ok(epoll) = epoll_create() {
        let mut events = [EpollEvent { events: 0, data: 0 }; 1];
        loop {
            let _ = epoll_wait(&epoll, &mut events, -1);
        }
    }
    exit(1)
}

const AT_FDCWD: isize = -100;
const O_RDONLY: usize = 0;
const O_WRONLY: usize = 0o1;
const O_CREAT: usize = 0o100;
const O_TRUNC: usize = 0o1000;
const O_CLOEXEC: usize = 0o2000000;
const PATH_MAX: usize = 256;

fn with_c_path<T>(path: &[u8], f: impl FnOnce(*const u8) -> Result<T, Errno>) -> Result<T, Errno> {
    const ENAMETOOLONG: i32 = 36;
    let mut buf = [0u8; PATH_MAX];
    if path.len() >= PATH_MAX || path.contains(&0) {
        return Err(Errno(ENAMETOOLONG));
    }
    buf[..path.len()].copy_from_slice(path);
    f(buf.as_ptr())
}

pub fn open_read(path: &[u8]) -> Result<Fd, Errno> {
    with_c_path(path, |p| {
        // SAFETY: p is a NUL-terminated path in a live stack buffer.
        let fd = unsafe {
            call(
                nr::OPENAT,
                [AT_FDCWD as usize, p as usize, O_RDONLY | O_CLOEXEC, 0, 0, 0],
            )?
        };
        Ok(Fd(fd as i32))
    })
}

pub fn getdents64(fd: &Fd, buf: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: buf is a valid writable slice of buf.len() bytes.
    unsafe {
        call(
            nr::GETDENTS64,
            [fd.0 as usize, buf.as_mut_ptr() as usize, buf.len(), 0, 0, 0],
        )
    }
}

pub fn open_write_truncate(path: &[u8], mode: u32) -> Result<Fd, Errno> {
    with_c_path(path, |p| {
        // SAFETY: p is a NUL-terminated path in a live stack buffer.
        let fd = unsafe {
            call(
                nr::OPENAT,
                [
                    AT_FDCWD as usize,
                    p as usize,
                    O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                    mode as usize,
                    0,
                    0,
                ],
            )?
        };
        Ok(Fd(fd as i32))
    })
}

/// Fills `buf` from the kernel CSPRNG, blocking only until the pool is initialised.
pub fn getrandom(buf: &mut [u8]) -> Result<(), Errno> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = &mut buf[filled..];
        // SAFETY: rest is valid for writes of rest.len() bytes.
        match unsafe {
            call(
                nr::GETRANDOM,
                [rest.as_mut_ptr() as usize, rest.len(), 0, 0, 0, 0],
            )
        } {
            Ok(n) => filled += n,
            Err(Errno(EINTR)) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

const CLOCK_REALTIME: usize = 0;

fn clock(id: usize) -> Timespec {
    let mut ts = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // SAFETY: ts is a valid writable timespec; both clocks always exist on Linux.
    let _ = unsafe {
        call(
            nr::CLOCK_GETTIME,
            [id, &mut ts as *mut Timespec as usize, 0, 0, 0, 0],
        )
    };
    ts
}

/// Seconds since boot; never jumps backwards.
pub fn monotonic_seconds() -> u64 {
    clock(CLOCK_MONOTONIC).seconds as u64
}

/// Unix time (seconds, nanoseconds), as needed for certificate validity and handshake ages.
pub fn unix_time() -> (u64, u32) {
    let ts = clock(CLOCK_REALTIME);
    (ts.seconds as u64, ts.nanoseconds as u32)
}
