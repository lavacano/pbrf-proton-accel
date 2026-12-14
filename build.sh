#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

/usr/bin/x86_64-w64-mingw32-g++ -std=c++20 -O2 -Wall -Wextra -shared -static \
  -Wl,--enable-stdcall-fixup \
  PBRFProtonAccel.cpp -o PBRFProtonAccel.dll -lkernel32 -lshell32

/usr/bin/x86_64-w64-mingw32-g++ -std=c++20 -O2 -Wall -Wextra -static \
  test_accel.cpp -o test_accel.exe -lkernel32

python3 - <<'PY'
import pefile, struct
pe = pefile.PE("PBRFProtonAccel.dll")
exports = [e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
imports = [d.dll.decode() for d in pe.DIRECTORY_ENTRY_IMPORT]
print("Exports:", exports)
print("Imports:", imports)
assert "F4SEPlugin_Version" in exports and "F4SEPlugin_Load" in exports, exports
assert not any(bad in i.lower() for i in imports for bad in ("winpthread", "libstdc", "libgcc")), imports
for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if s.name == b"F4SEPlugin_Version":
        o = pe.get_offset_from_rva(s.address)
        raw = open("PBRFProtonAccel.dll", "rb").read()[o:o+544]
        dv, pv = struct.unpack_from("<II", raw, 0)
        ai, si, cv0 = struct.unpack_from("<III", raw, 520)
        print(f"VersionData: dataVer={dv} pluginVer=0x{pv:08x} addrInd={ai} structInd={si} compat0=0x{cv0:08x}")
        assert dv == 1 and ai == 1 and si == 1 and cv0 == 0x010B0F00
PY

WINEDEBUG=-all /usr/bin/wine ./test_accel.exe
