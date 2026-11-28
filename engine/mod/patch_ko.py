#!/usr/bin/env python3
"""Make a benign, loadable module out of the kernelsu .ko:
   - rename it to cve53361 (struct module name + .modinfo name)
   - neutralize the __this_module init/exit pointer relocations (R_AARCH64_ABS64
     against init_module/cleanup_module -> STN_UNDEF, addend 0), so the loader
     leaves mod->init/mod->exit NULL and neither kernel code path ever runs.
Everything else (vermagic, symbol CRCs, layout) is left untouched.
"""
import struct
import sys

src, dst = sys.argv[1], sys.argv[2]
b = bytearray(open(src, "rb").read())

assert b[:4] == b"\x7fELF" and b[4] == 2 and b[5] == 1, "not ELF64 LE"
e_shoff = struct.unpack_from("<Q", b, 0x28)[0]
e_shentsize = struct.unpack_from("<H", b, 0x3A)[0]
e_shnum = struct.unpack_from("<H", b, 0x3C)[0]
e_shstrndx = struct.unpack_from("<H", b, 0x3E)[0]

def sh(i):
    o = e_shoff + i * e_shentsize
    return struct.unpack_from("<IIQQQQIIQQ", b, o)

def name_of(hdr, strtab_off):
    no = hdr[0] + strtab_off
    end = b.index(b"\0", no)
    return b[no:end].decode()

strtab_off = sh(e_shstrndx)[4]
sects = {}
for i in range(e_shnum):
    h = sh(i)
    sects[name_of(h, strtab_off)] = (i, h)

def write_sec(name, off, data):
    ih, h = sects[name]
    sh_off, sh_size = h[4], h[5]
    assert 0 <= off and off + len(data) <= sh_size, (name, off, len(data), sh_size)
    b[sh_off + off:sh_off + off + len(data)] = data

# 1) rename in struct module (name[MODULE_NAME_LEN] at 0x18)
ih, h = sects[".gnu.linkonce.this_module"]
tm_off = h[4]
old_off = b.find(b"kernelsu", tm_off)
assert old_off >= 0 and old_off - tm_off < 64, "struct name not found"
print(f"this_module name at section offset 0x{old_off - tm_off:x}")
write_sec(".gnu.linkonce.this_module", old_off - tm_off, b"cve53361\0")

# 2) rename in .modinfo (search inside the section only)
ih, h = sects[".modinfo"]
mi_off, mi_size = h[4], h[5]
i = b.find(b"name=kernelsu", mi_off, mi_off + mi_size)
assert i >= 0, "modinfo name not found"
write_sec(".modinfo", i - mi_off, b"name=cve53361\0")

# 3) neutralize the two this_module pointer relocations
rela_name = ".rela.gnu.linkonce.this_module"
ih, h = sects[rela_name]
r_off, r_size, r_entsize = h[4], h[5], h[9]
n = r_size // 24
patched = 0
for k in range(n):
    o = r_off + k * 24
    r_offset, r_info, r_addend = struct.unpack_from("<QQq", b, o)
    sym = r_info >> 32
    typ = r_info & 0xFFFFFFFF
    if typ == 0x101 and sym != 0:
        struct.pack_into("<QQq", b, o, r_offset, 0x101, 0)  # STN_UNDEF, addend 0
        patched += 1
        print(f"neutralized reloc at this_module+0x{r_offset:x} (was sym {sym})")
assert patched == 2, f"expected 2 pointer relocs, patched {patched}"

# 4) hide the export table: the already-loaded kernelsu owns the same
#    exported names, and verify_exported_symbols() rejects the second module.
#    Renaming the section in .shstrtab (same length) makes find_module_sections
#    skip it; layout and relocation processing do not depend on the name.
shstr_ih, shstr_h = sects[".shstrtab"]
ks_ih, ks_h = sects["__ksymtab"]
name_at = shstr_h[4] + ks_h[0]
end = b.index(b"\0", name_at)
assert end > name_at
b[end - 1] = ord("X") if b[end - 1] != ord("X") else ord("Y")
print("renamed export section:", bytes(b[name_at:end]).decode())

open(dst, "wb").write(b)
print("wrote", dst, len(b), "bytes")
