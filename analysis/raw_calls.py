"""Raw scan for E8 rel32 calls targeting a set of RVAs in http.sys."""
import struct
import sys
import pefile

target = int(sys.argv[1], 16)
path = sys.argv[2] if len(sys.argv) > 2 else "http.sys"
pe = pefile.PE(path, fast_load=True)
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\x00").decode()] = (
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)
t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = pe.get_data(t_va, t_rs)

hits = []
for p in range(len(text) - 5):
    if text[p] == 0xE8:
        rel = struct.unpack_from("<i", text, p + 1)[0]
        tgt = t_va + p + 5 + rel
        if tgt == target:
            hits.append(t_va + p)
print(f"calls to {target:#x}: {len(hits)}")
for h in hits:
    print(f"  call at RVA {h:#x}")
