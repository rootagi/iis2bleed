"""Robust RIP-relative reference scan over http.sys functions from .pdata."""
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_IMM, x86_const

pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\x00").decode()] = (
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)

t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = pe.get_data(t_va, t_rs)
r_va, r_vs, r_rs, r_ptr = secs[".rdata"]
p_va, p_vs, p_rs, p_ptr = secs[".pdata"]
pd = pe.get_data(p_va, p_rs)
funcs = []
for i in range(0, len(pd) - 11, 12):
    b, e, u = struct.unpack_from("<III", pd, i)
    if b or e:
        funcs.append((b, e))
funcs.sort()
print(f"{len(funcs)} functions")

def rva_to_off(rva):
    for name, (va, vs, rs, ptr) in secs.items():
        if va <= rva < va + rs:
            return ptr + (rva - va)
    return None

anchors = {}
for off, label in [(0x63200, "boundary"), (0x63240, "crange-fmt"),
                   (0x632c2, "closing"), (0x63310, "ctype-full"),
                   (0x63370, "ctype-prefix"), (0x633b2, "opening")]:
    rva = off - (0x5b200 - 0x5c000)  # .rdata file ptr 0x5b200, RVA 0x5c000
    anchors[base + rva] = label

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
hits = []
for begin, end in funcs:
    code = text[begin:end]
    for insn in md.disasm(code, base + begin):
        for op in insn.operands:
            if op.type == CS_OP_MEM and op.mem.base == x86_const.X86_REG_RIP:
                tgt = insn.address + insn.size + op.mem.disp
                if tgt in anchors:
                    hits.append((begin, end, insn.address - base,
                                 insn.mnemonic + " " + insn.op_str,
                                 anchors[tgt]))
for h in hits:
    print(f"func {h[0]:#07x}-{h[1]:#07x}  at {h[2]:#07x}: {h[3]:30s} -> {h[4]}")
