"""Dump annotated disassembly windows around given RVAs in http.sys."""
import sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, x86_const

pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\x00").decode()] = (
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)
t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = pe.get_data(t_va, t_rs)

regions = []
for arg in sys.argv[1:]:
    start, _, length = arg.partition(":")
    regions.append((int(start, 16), int(length or "0x200", 16)))

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
for start, length in regions:
    print(f"\n===== RVA {start:#x} (+{length:#x}) =====")
    off = start - t_va
    for insn in md.disasm(text[off:off + length], base + start):
        line = f"{insn.address - base:#08x}: {insn.mnemonic:8s} {insn.op_str}"
        ann = []
        for op in insn.operands:
            if op.type == CS_OP_MEM and op.mem.base == x86_const.X86_REG_RIP:
                tgt = (insn.address + insn.size + op.mem.disp) - base
                ann.append(f"[{tgt:#x}]")
                blob_off = tgt - 0x5c000 + 0x5b200
                if 0 <= blob_off < len(pe.__data__):
                    raw = pe.__data__[blob_off:blob_off + 48]
                    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
                    ann.append(f"'{printable}'")
        if ann:
            line += "    ; " + " ".join(ann)
        print(line)
