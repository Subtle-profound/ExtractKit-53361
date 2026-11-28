//! Minimal raw FFI for the Android/aarch64 bionic libc calls used by the
//! harness. No external crates: everything is declared here so the binary
//! stays a single, auditable Rust artifact.

#![allow(non_camel_case_types)]
#![allow(dead_code)]

use std::os::raw::{c_char, c_int, c_void};

pub const AF_UNIX: c_int = 1;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;

pub const SOL_SOCKET: c_int = 1;
pub const SCM_RIGHTS: c_int = 1;

pub const MSG_PEEK: c_int = 0x2;
pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;
pub const MSG_OOB: c_int = 0x1;

pub const CLOCK_MONOTONIC: c_int = 1;
pub const RLIMIT_NOFILE: c_int = 7;

pub const O_NONBLOCK: c_int = 0o4000;
pub const F_SETFL: c_int = 4;
pub const F_SETPIPE_SZ: c_int = 1031;
pub const EFD_NONBLOCK: c_int = 0o4000;
pub const TFD_NONBLOCK: c_int = 0o4000;
pub const TFD_TIMER_ABSTIME: c_int = 1;
pub const POLLIN: i16 = 0x1;
pub const POLLHUP: i16 = 0x10;
pub const WNOHANG: c_int = 1;
pub const SO_SNDBUF: c_int = 7;

pub const PROT_NONE: c_int = 0;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_PRIVATE: c_int = 2;
pub const MAP_FIXED: c_int = 0x10;
pub const MAP_ANONYMOUS: c_int = 0x20;
pub const MADV_DONTNEED: c_int = 4;
pub const MADV_RANDOM: c_int = 1;
pub const POSIX_FADV_RANDOM: c_int = 1;
pub const POSIX_FADV_DONTNEED: c_int = 4;
pub const IPC_PRIVATE: c_int = 0;
pub const IPC_CREAT: c_int = 0o1000;
pub const IPC_RMID: c_int = 0;
pub const IPC_NOWAIT: c_int = 0o4000;
pub const SCHED_OTHER: c_int = 0;
pub const SCHED_BATCH: c_int = 3;

#[repr(C)]
pub struct Iovec {
    pub base: *mut c_void,
    pub len: usize,
}

#[repr(C)]
pub struct Msghdr {
    pub name: *mut c_void,
    pub namelen: u32,
    pub iov: *mut Iovec,
    pub iovlen: usize,
    pub control: *mut c_void,
    pub controllen: usize,
    pub flags: c_int,
}

#[repr(C)]
pub struct Cmsghdr {
    pub len: usize,
    pub level: c_int,
    pub typ: c_int,
}

#[repr(C)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

#[repr(C)]
pub struct Rlimit {
    pub cur: u64,
    pub max: u64,
}

#[repr(C)]
pub struct SockAddrUn {
    pub family: u16,
    pub path: [u8; 108],
}

#[repr(C)]
pub struct Itimerspec {
    pub interval: Timespec,
    pub value: Timespec,
}

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
pub struct SchedParam {
    pub priority: c_int,
}

extern "C" {
    pub fn socket(domain: c_int, typ: c_int, protocol: c_int) -> c_int;
    pub fn socketpair(domain: c_int, typ: c_int, protocol: c_int, sv: *mut c_int) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    pub fn sendmsg(fd: c_int, msg: *const Msghdr, flags: c_int) -> isize;
    pub fn recvmsg(fd: c_int, msg: *mut Msghdr, flags: c_int) -> isize;
    pub fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    pub fn sched_setaffinity(pid: c_int, cpusetsize: usize, mask: *const u64) -> c_int;
    pub fn sched_yield() -> c_int;
    pub fn clock_gettime(clk: c_int, ts: *mut Timespec) -> c_int;
    pub fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;
    pub fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
    pub fn fork() -> c_int;
    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    pub fn _exit(status: c_int) -> !;
    pub fn pipe(fds: *mut c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn eventfd(initval: u32, flags: c_int) -> c_int;
    pub fn timerfd_create(clockid: c_int, flags: c_int) -> c_int;
    pub fn timerfd_settime(
        fd: c_int,
        flags: c_int,
        new: *const Itimerspec,
        old: *mut Itimerspec,
    ) -> c_int;
    pub fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: u64, timeout: c_int) -> c_int;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn setsid() -> c_int;
    pub fn signal(signum: c_int, handler: usize) -> usize;
    pub fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    pub fn dup(oldfd: c_int) -> c_int;
    pub fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, length: usize) -> c_int;
    pub fn madvise(addr: *mut c_void, length: usize, advice: c_int) -> c_int;
    pub fn mprotect(addr: *mut c_void, length: usize, prot: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const SockAddrUn, len: u32) -> c_int;
    pub fn posix_fadvise(fd: c_int, offset: i64, len: i64, advice: c_int) -> c_int;
    pub fn sched_setscheduler(pid: c_int, policy: c_int, param: *const SchedParam) -> c_int;
    pub fn msgget(key: c_int, msgflg: c_int) -> c_int;
    pub fn msgsnd(msqid: c_int, msgp: *const c_void, msgsz: usize, msgflg: c_int) -> c_int;
    pub fn msgctl(msqid: c_int, cmd: c_int, buf: *mut c_void) -> c_int;
    pub fn syscall(number: std::os::raw::c_long, ...) -> std::os::raw::c_long;
    pub fn getuid() -> u32;
    pub fn inotify_init1(flags: c_int) -> c_int;
    pub fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    pub fn setxattr(path: *const c_char, name: *const c_char, value: *const c_void, size: usize, flags: c_int) -> c_int;
}

/// CMSG_ALIGN(sizeof(struct cmsghdr)) on aarch64: the header is 16 bytes.
const CMSG_HDR: usize = 16;

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

pub fn cmsg_space(payload: usize) -> usize {
    CMSG_HDR + align8(payload)
}

/// sendmsg() `data` plus `fds` SCM_RIGHTS descriptors.
pub fn send_data_fds(sock: c_int, data: &[u8], fds: &[c_int]) -> bool {
    if fds.is_empty() || data.is_empty() {
        return false;
    }
    let payload = fds.len() * std::mem::size_of::<c_int>();
    let iov_len = data.len();
    let mut iov = Iovec {
        base: data.as_ptr() as *mut c_void,
        len: data.len(),
    };
    let mut control = vec![0u8; cmsg_space(payload)];
    unsafe {
        let c = control.as_mut_ptr() as *mut Cmsghdr;
        (*c).len = CMSG_HDR + payload; // CMSG_LEN, deliberately unaligned
        (*c).level = SOL_SOCKET;
        (*c).typ = SCM_RIGHTS;
        let cdata = control.as_mut_ptr().add(CMSG_HDR) as *mut c_int;
        for (i, fd) in fds.iter().enumerate() {
            *cdata.add(i) = *fd;
        }
        let msg = Msghdr {
            name: std::ptr::null_mut(),
            namelen: 0,
            iov: &mut iov,
            iovlen: 1,
            control: control.as_mut_ptr() as *mut c_void,
            controllen: control.len(),
            flags: 0,
        };
        sendmsg(sock, &msg, MSG_NOSIGNAL) == iov_len as isize
    }
}

pub fn send_fds(sock: c_int, fds: &[c_int]) -> bool {
    send_data_fds(sock, b"X", fds)
}

pub fn send_fd(sock: c_int, fd: c_int) -> bool {
    send_fds(sock, &[fd])
}

/// recvmsg() with `flags`; returns the number of SCM_RIGHTS fds installed.
/// MSG_PEEK leaves the original message queued.
pub fn recv_fds(sock: c_int, flags: c_int, out: &mut [c_int]) -> c_int {
    let mut data = [0u8; 256];
    let mut iov = Iovec {
        base: data.as_mut_ptr() as *mut c_void,
        len: data.len(),
    };
    let mut control = vec![0u8; cmsg_space(out.len() * 4)];
    let mut msg = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr() as *mut c_void,
        controllen: control.len(),
        flags: 0,
    };
    let n = unsafe { recvmsg(sock, &mut msg, flags) };
    if n < 0 {
        return -1;
    }
    if msg.controllen < CMSG_HDR {
        return 0;
    }
    unsafe {
        let c = control.as_ptr() as *const Cmsghdr;
        if (*c).level != SOL_SOCKET || (*c).typ != SCM_RIGHTS || (*c).len < CMSG_HDR {
            return 0;
        }
        let mut count = ((*c).len - CMSG_HDR) / std::mem::size_of::<c_int>();
        if count > out.len() {
            count = out.len();
        }
        let src = control.as_ptr().add(CMSG_HDR) as *const c_int;
        for i in 0..count {
            out[i] = *src.add(i);
        }
        count as c_int
    }
}

pub fn recv_fd(sock: c_int, flags: c_int) -> c_int {
    let mut fd = -1;
    if recv_fds(sock, flags, std::slice::from_mut(&mut fd)) == 1 {
        fd
    } else {
        -1
    }
}

/// recvmsg() whose data destination is a scatter of one-byte iovecs at
/// 4 KiB spacing across `map`.  Every iovec touches a distinct (cold) page,
/// so the kernel's data copy stalls on one fault per page *before* the
/// SCM_RIGHTS path reaches unix_peek_fds()/scm_fp_dup().
pub fn recv_fds_scatter(
    sock: c_int,
    flags: c_int,
    map: *mut u8,
    pages: usize,
    out: &mut [c_int],
) -> c_int {
    let mut data_iovs: Vec<Iovec> = (0..pages)
        .map(|i| Iovec {
            base: unsafe { map.add(i * 4096) } as *mut c_void,
            len: 1,
        })
        .collect();
    let mut control = vec![0u8; cmsg_space(out.len() * 4)];
    let mut msg = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: data_iovs.as_mut_ptr(),
        iovlen: data_iovs.len(),
        control: control.as_mut_ptr() as *mut c_void,
        controllen: control.len(),
        flags: 0,
    };
    let n = unsafe { recvmsg(sock, &mut msg, flags) };
    if n < 0 {
        return -1;
    }
    if msg.controllen < CMSG_HDR {
        return 0;
    }
    unsafe {
        let c = control.as_ptr() as *const Cmsghdr;
        if (*c).level != SOL_SOCKET || (*c).typ != SCM_RIGHTS || (*c).len < CMSG_HDR {
            return 0;
        }
        let mut count = ((*c).len - CMSG_HDR) / std::mem::size_of::<c_int>();
        if count > out.len() {
            count = out.len();
        }
        let src = control.as_ptr().add(CMSG_HDR) as *const c_int;
        for i in 0..count {
            out[i] = *src.add(i);
        }
        count as c_int
    }
}

pub fn pin_cpu(cpu: usize) {
    let mask: u64 = 1u64 << (cpu & 63);
    unsafe {
        let _ = sched_setaffinity(0, std::mem::size_of::<u64>(), &mask);
    }
}

pub fn mono_ns() -> i64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    unsafe {
        let _ = clock_gettime(CLOCK_MONOTONIC, &mut ts);
    }
    ts.sec as i64 * 1_000_000_000 + ts.nsec as i64
}

pub fn busywait_ns(ns: i64) {
    let end = mono_ns() + ns;
    while mono_ns() < end {
        std::hint::spin_loop();
    }
}

/// Sleep until an absolute CLOCK_MONOTONIC timestamp, coarse-sleeping the
/// bulk and spinning the last few hundred microseconds.
pub fn sleep_until_ns(target: i64) {
    loop {
        let now = mono_ns();
        if now >= target {
            return;
        }
        let delta = target - now;
        if delta > 400_000 {
            let ns = (delta - 200_000) as u64;
            let ts = Timespec {
                sec: (ns / 1_000_000_000) as i64,
                nsec: (ns % 1_000_000_000) as i64,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
        } else {
            std::hint::spin_loop();
        }
    }
}

pub fn trigger_gc() {
    unsafe {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if fd >= 0 {
            let _ = close(fd);
        }
    }
}

/// send_fd() takes unix_gc_lock in unix_add_edges(); it therefore returns
/// only after the current __unix_gc() finished.
pub fn sync_unix_gc_lock() {
    let mut sv = [0i32; 2];
    unsafe {
        if socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr()) == 0 {
            let _ = send_fd(sv[0], sv[0]);
            let _ = close(sv[0]);
            let _ = close(sv[1]);
        }
    }
}

pub fn raise_nofile(limit: u64) {
    let mut rl = Rlimit { cur: 0, max: 0 };
    unsafe {
        if getrlimit(RLIMIT_NOFILE, &mut rl) == 0 {
            let new_cur = if limit < rl.max { limit } else { rl.max };
            rl.cur = new_cur;
            let _ = setrlimit(RLIMIT_NOFILE, &rl);
        }
    }
}

pub fn wait_status_ok(status: c_int) -> bool {
    // WIFEXITED && WEXITSTATUS == 0
    (status & 0x7f) == 0 && ((status >> 8) & 0xff) == 0
}
