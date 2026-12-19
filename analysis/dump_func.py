"""Dump the http.sys function(s) containing the multipart builder code."""
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase

sections = {}
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode()
    sections[name] = (s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData,
                      s.PointerToRawData)

text_va, text_vsize, text_raw, text_ptr = sections[".text"]
text = pe.get_data(text_va, text_raw)

# .pdata RUNTIME_FUNCTION entries
pd_va, pd_vsize, pd_raw, pd_ptr = sections[".pdata"]
pd = pe.get_data(pd_va, pd_raw)
funcs = []
for i in range(0, len(pd) - 11, 12):
    begin, end, unwind = struct.unpack_from("<III", pd, i)
    if begin == 0 and end == 0:
        continue
    funcs.append((begin, end))
funcs.sort()

def func_for_rva(rva):
    for begin, end in funcs:
        if begin <= rva < end:
            return begin, end
    return None

for target in (0x47ec7, 0x48162):
    f = func_for_rva(target)
    print(f"RVA {target:#x} in function {f[0]:#x}-{f[1]:#x}" if f else f"RVA {target:#x}: not in pdata")

# disassemble the union of the two functions
spans = sorted(set(func_for_rva(t) for t in (0x47ec7, 0x48162)))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
out = []
for begin, end in spans:
    out.append(f"\n===== function RVA {begin:#x}-{end:#x} ({end-begin} bytes) =====\n")
    code = text[begin:text_raw if end > text_raw else end]
    for insn in md.disasm(code, base + begin):
        line = f"{insn.address - base:#08x}: {insn.mnemonic:8s} {insn.op_str}"
        if insn.operands:
            ann = []
            for op in insn.operands:
                if op.type == 3 and op.mem.base == 41:
                    tgt = insn.address + insn.size + op.mem.disp
                    if base <= tgt < base + 0x80000:
                        ann.append(f"-> data {tgt-base:#x}")
                    else:
                        ann.append(f"-> {tgt:#x}")
                elif op.type == 2:
                    if op.imm != 0 and abs(op.imm) < 0x1000:
                        ann.append(f"imm {op.imm:#x}")
            if ann:
                line += "    ; " + ", ".join(ann)
        out.append(line)

open("http_range_func.asm", "w").write("\n".join(out))
print(f"wrote {len(out)} lines to http_range_func.asm")
