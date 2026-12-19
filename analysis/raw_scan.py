"""Raw scan: find any disp32 in .text that, as a RIP-relative operand ending
right after it, resolves into the multipart string block."""
import struct
import pefile

pe = pefile.PE("http.sys", fast_load=True)
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\x00").decode()] = (
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)
t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = pe.get_data(t_va, t_rs)
LO, HI = 0x64000, 0x64200

found = []
for p in range(0, len(text) - 4):
    v = struct.unpack_from("<i", text, p)[0]
    # instruction end = p + 4 (disp is last field); target RVA:
    tgt = t_va + p + 4 + v
    if LO <= tgt < HI:
        found.append((t_va + p, tgt, text[max(0, p - 8):p + 4].hex()))

print(f"{len(found)} candidate disp32 sites")
for site, tgt, ctx in found:
    print(f"  disp at RVA {site:#x} -> string {tgt:#x}   ctx {ctx}")
