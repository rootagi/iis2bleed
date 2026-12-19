"""One-shot: locate a string by file offset, find disp32 refs in .text."""
import struct
import sys
import pefile

path = sys.argv[1]
file_off = int(sys.argv[2], 16)
pe = pefile.PE(path, fast_load=True)
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\x00").decode()] = (
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)

def off_to_rva(off):
    for name, (va, vs, rs, ptr) in secs.items():
        if ptr <= off < ptr + rs:
            return va + (off - ptr)
    raise SystemExit("offset not in any section")

target = off_to_rva(file_off)
print(f"file {file_off:#x} -> RVA {target:#x}")

t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = pe.get_data(t_va, t_rs)
hits = []
for p in range(len(text) - 4):
    v = struct.unpack_from("<i", text, p)[0]
    tgt = t_va + p + 4 + v
    if tgt == target:
        hits.append(t_va + p)
print(f"disp32 refs: {[hex(h) for h in hits]}")
for h in hits:
    off = h - t_va
    print(f"  ctx @{h:#x}: {text[max(0,off-12):off+4].hex()}")
