"""Find call sites of a target RVA in http.sys (direct rel32 calls)."""
import sys, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM

pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b"\x00").decode()] = (
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData)
t_va, t_vs, t_rs, t_ptr = secs[".text"]
text = pe.get_data(t_va, t_rs)
pd = pe.get_data(*secs[".pdata"][:1], secs[".pdata"][2])
funcs = []
for i in range(0, len(pd) - 11, 12):
    b, e, u = struct.unpack_from("<III", pd, i)
    if b or e:
        funcs.append((b, e))
funcs.sort()

targets = {int(a, 16) for a in sys.argv[1:]}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
for begin, end in funcs:
    for insn in md.disasm(text[begin:end], base + begin):
        if insn.mnemonic == "call" and insn.operands and insn.operands[0].type == CS_OP_IMM:
            tgt = insn.operands[0].imm - base
            if tgt in targets:
                print(f"call to {tgt:#x} at RVA {insn.address - base:#x} (func {begin:#x}-{end:#x})")
