"""Find every reference into the .rdata string block 0x64000-0x64200, direct
or through pointer tables."""
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_IMM, x86_const

pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = {}
data = {}
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode()
    secs[name] = (s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)
    data[name] = pe.get_data(s.VirtualAddress, s.SizeOfRawData)

t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = data[".text"]
pd = data[".pdata"]
funcs = []
for i in range(0, len(pd) - 11, 12):
    b, e, u = struct.unpack_from("<III", pd, i)
    if b or e:
        funcs.append((b, e))
funcs.sort()

LO, HI = 0x64000, 0x64200  # RVA span of the multipart strings

def rva_of_va(va):
    return va - base

# 1) pointer tables: qwords in any section pointing into the block
ptr_slots = {}
for name, blob in data.items():
    if name in (".text", ".pdata"):
        continue
    va0 = secs[name][0]
    for off in range(0, len(blob) - 7, 8):
        q = struct.unpack_from("<Q", blob, off)[0]
        if base + LO <= q < base + HI:
            ptr_slots[va0 + off] = q

print(f"pointer-table slots: {len(ptr_slots)}")
for slot, q in sorted(ptr_slots.items())[:20]:
    print(f"  slot RVA {slot:#x} -> string RVA {q-base:#x}")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
hits = []
for begin, end in funcs:
    for insn in md.disasm(text[begin:end], base + begin):
        for op in insn.operands:
            if op.type == CS_OP_MEM and op.mem.base == x86_const.X86_REG_RIP:
                tgt = rva_of_va(insn.address + insn.size + op.mem.disp)
                if LO <= tgt < HI:
                    hits.append((begin, end, insn.address - base, insn.mnemonic + " " + insn.op_str, f"string {tgt:#x}"))
                elif tgt in ptr_slots:
                    hits.append((begin, end, insn.address - base, insn.mnemonic + " " + insn.op_str, f"slot {tgt:#x} -> {ptr_slots[tgt]-base:#x}"))
            elif op.type == CS_OP_IMM:
                v = op.imm
                if base + LO <= v < base + HI:
                    hits.append((begin, end, insn.address - base, insn.mnemonic + " " + insn.op_str, f"imm string {v-base:#x}"))
                elif v in ptr_slots:
                    hits.append((begin, end, insn.address - base, insn.mnemonic + " " + insn.op_str, f"imm slot {v:#x}"))

for h in hits:
    print(f"func {h[0]:#07x}-{h[1]:#07x} at {h[2]:#07x}: {h[3]:38s} -> {h[4]}")
