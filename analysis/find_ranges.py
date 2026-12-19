"""Locate code in http.sys that references the multipart/byteranges strings."""
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode()
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.SizeOfRawData, s.PointerToRawData))
    print(f"{name:8s} RVA={s.VirtualAddress:#x} vsize={s.Misc_VirtualSize:#x} "
          f"raw={s.SizeOfRawData:#x} ptr={s.PointerToRawData:#x}")

def fileoff_to_va(off):
    for name, va, vsize, rawsize, ptr in sections:
        if ptr <= off < ptr + rawsize:
            return base + va + (off - ptr), name
    return None, None

targets = {}
for off, label in [(0x63200, "boundary"), (0x63240, "Content-Range: bytes "),
                   (0x632c2, "closing"), (0x63310, "content-type full"),
                   (0x63370, "content-type prefix"), (0x633b2, "opening")]:
    va, sec = fileoff_to_va(off)
    targets[va] = label
    print(f"{label}: file {off:#x} -> VA {va:#x} ({sec})")

text = None
for name, va, vsize, rawsize, ptr in sections:
    if name == ".text":
        text = pe.get_data(va, rawsize)  # by RVA
        text_va = va
        break

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
hits = []
for insn in md.disasm(text, base + text_va):
    for op in insn.operands:
        if op.type == 3:  # X86_OP_MEM
            mem = op.mem
            if mem.base == 41:  # RIP
                target = insn.address + insn.size + mem.disp
                if target in targets:
                    hits.append((insn.address, insn.mnemonic + " " + insn.op_str,
                                 targets[target]))

for addr, text_, label in hits:
    print(f"VA {addr:#x}: {text_}    ; -> {label}")
