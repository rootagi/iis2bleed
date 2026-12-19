import struct, pefile
pe = pefile.PE("http.sys", fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
targets = {base + t: t for t in (0x47e58, 0x48044, 0x4ff30)}
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode()
    if name == ".text": continue
    blob = pe.get_data(s.VirtualAddress, s.SizeOfRawData)
    for off in range(0, len(blob) - 7, 4):
        q = struct.unpack_from("<Q", blob, off)[0]
        if q in targets:
            print(f"{name}: RVA {s.VirtualAddress+off:#x} -> func {targets[q]:#x}")
