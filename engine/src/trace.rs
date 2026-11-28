//! Shell-side tracefs access used by the existing research:
//! the world-writable `rss_stat` trigger enables kmem events, and the
//! readtracefs group can read the per-CPU raw ring. This module only reads
//! allocation metadata (call site, pointer, requested size); it does not
//! enable any dangerous event by itself.

use std::fs::{OpenOptions, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

const TR: &str = "/sys/kernel/tracing";
const O_NONBLOCK: i32 = 0o4000;

fn write_str(path: &str, s: &str) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.write_all(s.as_bytes())
}

pub fn enable_kmem() -> io::Result<()> {
    let trig = format!("{TR}/events/kmem/rss_stat/trigger");
    for s in [
        "!enable_event:kmem:kmalloc\n",
        "!enable_event:kmem:kmem_cache_alloc\n",
        "!enable_event:kmem:kfree\n",
        "enable_event:kmem:kmalloc\n",
        "enable_event:kmem:kmem_cache_alloc\n",
        "enable_event:kmem:kfree\n",
    ] {
        write_str(&trig, s)?;
    }
    write_str(&format!("{TR}/tracing_on"), "0\n")?;
    Ok(())
}

pub fn disable_kmem() -> io::Result<()> {
    let trig = format!("{TR}/events/kmem/rss_stat/trigger");
    for s in [
        "!enable_event:kmem:kmalloc\n",
        "!enable_event:kmem:kmem_cache_alloc\n",
        "!enable_event:kmem:kfree\n",
    ] {
        let _ = write_str(&trig, s);
    }
    write_str(&format!("{TR}/tracing_on"), "0\n")
}

pub fn reset() {
    let _ = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(format!("{TR}/trace"));
}

pub fn start() -> io::Result<()> {
    write_str(&format!("{TR}/tracing_on"), "1\n")
}

pub fn stop() -> io::Result<()> {
    write_str(&format!("{TR}/tracing_on"), "0\n")
}

/// Fault in a few MiB so rss_stat fires and the trigger enables kmem.
pub fn kick() {
    let mut v = vec![0u8; 4 << 20];
    for i in (0..v.len()).step_by(4096) {
        v[i] = 1;
    }
    drop(v);
}

fn read_cpu(cpu: usize) -> io::Result<Vec<u8>> {
    let path = format!("{TR}/per_cpu/cpu{cpu}/trace_pipe_raw");
    let mut f: File = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > (16 << 20) {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
pub struct Alloc {
    pub cpu: usize,
    pub pid: u32,
    pub call_site: u64,
    pub ptr: u64,
    pub req: u64,
    pub alloc: u64,
}

fn parse_page(buf: &[u8], base: usize, cpu: usize, out: &mut Vec<Alloc>) {
    if base + 16 > buf.len() {
        return;
    }
    let commit = u64::from_le_bytes(buf[base + 8..base + 16].try_into().unwrap()) as usize;
    let mut o = base + 16;
    let end = (base + 16 + commit).min(base + 4096).min(buf.len());
    while o + 4 <= end {
        let hdr = u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let tl = (hdr & 31) as usize;
        let td = hdr >> 5;
        let mut data = false;
        let total;
        if tl == 29 {
            if td == 0 || o + 8 > end {
                break;
            }
            total = 4 + u32::from_le_bytes(buf[o + 4..o + 8].try_into().unwrap()) as usize;
        } else if tl == 30 || tl == 31 {
            total = 8;
        } else if tl == 0 {
            if o + 8 > end {
                break;
            }
            total = 4 + u32::from_le_bytes(buf[o + 4..o + 8].try_into().unwrap()) as usize;
            data = true;
        } else {
            total = 4 + tl * 4;
            data = true;
        }
        let p = o + if tl == 0 { 8 } else { 4 };
        let payload_end = o + total;
        if data && total >= 28 && p + 24 <= payload_end && p + 24 <= end {
            let pid = u32::from_le_bytes(buf[p + 4..p + 8].try_into().unwrap());
            let site = u64::from_le_bytes(buf[p + 8..p + 16].try_into().unwrap());
            let ptr = u64::from_le_bytes(buf[p + 16..p + 24].try_into().unwrap());
            let (req, alloc) = if p + 40 <= payload_end && p + 40 <= end {
                (
                    u64::from_le_bytes(buf[p + 24..p + 32].try_into().unwrap()),
                    u64::from_le_bytes(buf[p + 32..p + 40].try_into().unwrap()),
                )
            } else {
                (0, 0)
            };
            out.push(Alloc {
                cpu,
                pid,
                call_site: site,
                ptr,
                req,
                alloc,
            });
        }
        if total < 4 {
            break;
        }
        o += total;
    }
}

pub fn read_allocs() -> Vec<Alloc> {
    let mut out = Vec::new();
    for cpu in 0..8 {
        if let Ok(buf) = read_cpu(cpu) {
            let mut base = 0;
            while base + 4096 <= buf.len() {
                parse_page(&buf, base, cpu, &mut out);
                base += 4096;
            }
        }
    }
    out
}
