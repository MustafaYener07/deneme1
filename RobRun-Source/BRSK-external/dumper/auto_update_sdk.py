#!/usr/bin/env python3
r"""ROB RUN - Tam Otomatik GUPS Obfuscator Dumper & SDK/Offsets Yamalayici

Kullanim:
    py -3 auto_update_sdk.py
    py -3 auto_update_sdk.py --force-ram          (yeni yamada RAM'den taze metadata ceker)
    py -3 auto_update_sdk.py --meta-file "YOL"   (belirli bir cozulmus metadata kullanir)
"""
from __future__ import annotations

import argparse
import ctypes
import json
import re
import shutil
import struct
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

try:
    import winreg
except ImportError:
    winreg = None

MAGIC = 0xFAB11BAF
COUNTED_VERSION = 39
FIXED_VERSIONS = (29, 31)

SECTION_NAMES = (
    "stringLiterals", "stringLiteralData", "strings", "events", "properties",
    "methods", "parameterDefaultValues", "fieldDefaultValues",
    "fieldAndParameterDefaultValueData", "fieldMarshaledSizes", "parameters",
    "fields", "genericParameters", "genericParameterConstraints",
    "genericContainers", "nestedTypes", "interfaces", "vtableMethods",
    "interfaceOffsets", "typeDefinitions", "images", "assemblies", "fieldRefs",
    "referencedAssemblies", "attributeData", "attributeDataRanges",
    "unresolvedIndirectCallParameterTypes", "unresolvedIndirectCallParameterRanges",
    "windowsRuntimeTypeNames", "windowsRuntimeStrings", "exportedTypeDefinitions",
)

TYPE_NAMES = {
    0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte",
    0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint", 0x0A: "long",
    0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string", 0x0F: "ptr",
    0x10: "byref", 0x11: "valuetype", 0x12: "class", 0x13: "var", 0x14: "array",
    0x15: "genericinst", 0x16: "typedbyref", 0x18: "IntPtr", 0x19: "UIntPtr",
    0x1B: "fnptr", 0x1C: "object", 0x1D: "szarray", 0x1E: "mvar",
}

FIELD_ATTRIBUTE_STATIC = 0x0010
FIELD_ATTRIBUTE_LITERAL = 0x0040

_META_REG_TYPES_COUNT = 0x30
_META_REG_TYPES = 0x38
_META_REG_FIELD_COUNT = 0x50
_META_REG_FIELDS = 0x58
_META_REG_SIZES_COUNT = 0x60
_META_REG_SIZES = 0x68

SHM_MAGIC = 0x53484D31
SHM_BUILD_ID = 0x00000004
SHM_NAME_SEED = 0x6F1BBCD3
SHM_PAGE_SIZE = 0x10000
SHM_PAYLOAD_OFFSET = 0x1000
SHM_PAYLOAD_SIZE = 0x8000
SHM_MAX_BATCH = 64

CMD_VERIFY = 1
CMD_READ = 2
CMD_BATCH = 4
CMD_GET_PEB = 9

MSG_FMT = "<IIIIQQQQQIIiiIIQQ"
BATCH_ENTRY_FMT = "<QII"


@dataclass(slots=True)
class Section:
    name: str
    va: int
    vsize: int
    raw_offset: int
    raw_size: int


@dataclass(slots=True)
class PEInfo:
    image_base: int
    size_of_image: int
    sections: list[Section]


@dataclass(slots=True)
class FieldEntry:
    name: str
    type_name: str
    offset: int
    kind: str


@dataclass(slots=True)
class ClassEntry:
    index: int
    namespace: str
    name: str
    instance_size: int
    static_size: int
    fields: list[FieldEntry] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.namespace}.{self.name}" if self.namespace else self.name


# ============================================================================
# 64-BIT WIN32 / SHMDRIVER BELLEK OKUMA (SIFRELI METADATA ICIN)
# ============================================================================

def _get_kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.Module32FirstW.restype = wintypes.BOOL
    k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.Module32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.OpenFileMappingW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenFileMappingW.restype = wintypes.HANDLE
    k32.MapViewOfFile.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_size_t]
    k32.MapViewOfFile.restype = ctypes.c_void_p
    k32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
    k32.UnmapViewOfFile.restype = wintypes.BOOL
    k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenEventW.restype = wintypes.HANDLE
    k32.SetEvent.argtypes = [wintypes.HANDLE]
    k32.SetEvent.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    k32.ReadProcessMemory.restype = wintypes.BOOL
    k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    return k32


def _shm_mix(v: int) -> int:
    v = (v ^ ((v << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
    v = (v ^ (v >> 17)) & 0xFFFFFFFF
    v = (v ^ ((v << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return v


def _shm_name(obj_id: int) -> str:
    st = (SHM_NAME_SEED ^ ((obj_id * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
    out = []
    for _ in range(4):
        st = _shm_mix(st)
        for bit in range(28, -1, -4):
            d = (st >> bit) & 0xF
            out.append(chr(ord("0") + d) if d < 10 else chr(ord("A") + d - 10))
    return "Global\\" + "".join(out)


def find_pid(names: tuple[str, ...] = ("rob run.exe", "robrun.exe")) -> int:
    if sys.platform != "win32":
        return 0
    k32 = _get_kernel32()

    class PE32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
        ]

    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return 0
    try:
        pe = PE32()
        pe.dwSize = ctypes.sizeof(PE32)
        if k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                if pe.szExeFile.lower() in names:
                    return int(pe.th32ProcessID)
                if not k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        k32.CloseHandle(snap)
    return 0


class ShmReader:
    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.k32 = _get_kernel32()
        self.section = self.page = self.req = self.rsp = self.buf = None
        self.seq = 0

    def connect(self) -> bool:
        self.section = self.k32.OpenFileMappingW(0x000F001F, False, _shm_name(1))
        if not self.section:
            return False
        self.page = self.k32.MapViewOfFile(self.section, 0x000F001F, 0, 0, SHM_PAGE_SIZE)
        self.req = self.k32.OpenEventW(0x001F0003, False, _shm_name(2))
        self.rsp = self.k32.OpenEventW(0x001F0003, False, _shm_name(3))
        if not self.page or not self.req or not self.rsp:
            self.close()
            return False
        self.buf = (ctypes.c_ubyte * SHM_PAGE_SIZE).from_address(self.page)
        for _ in range(50):
            if struct.unpack_from("<I", bytes(self.buf[:4]), 0)[0] == SHM_MAGIC:
                break
            time.sleep(0.01)
        if not self._ex(0, CMD_VERIFY, 0, 0, 0):
            self.close()
            return False
        return True

    def close(self) -> None:
        if self.rsp:
            self.k32.CloseHandle(self.rsp)
        if self.req:
            self.k32.CloseHandle(self.req)
        if self.page:
            self.k32.UnmapViewOfFile(ctypes.c_void_p(self.page))
        if self.section:
            self.k32.CloseHandle(self.section)
        self.rsp = self.req = self.page = self.section = self.buf = None

    def _ex(self, pid: int, cmd: int, addr: int, sz: int, cnt: int) -> bool:
        self.seq += 1
        while self.k32.WaitForSingleObject(self.rsp, 0) == 0:
            pass
        pkt = struct.pack(MSG_FMT, SHM_MAGIC, cmd, self.seq, pid, addr, sz, 0, 0, 0, cnt, 0, 0, 0, SHM_BUILD_ID, 0, 0, 0)
        ctypes.memmove(ctypes.c_void_p(self.page), pkt, len(pkt))
        if not self.k32.SetEvent(self.req):
            return False
        if self.k32.WaitForSingleObject(self.rsp, 2000) != 0:
            return False
        magic, _, seq, _, _, _, res, *_ = struct.unpack(MSG_FMT, bytes(self.buf[:96]))
        return magic == SHM_MAGIC and seq == self.seq and (res & 0x80000000) == 0

    def _hdr(self) -> tuple:
        return struct.unpack(MSG_FMT, bytes(self.buf[:96]))

    def read(self, addr: int, size: int) -> bytes | None:
        if not addr or size <= 0:
            return None
        out = bytearray(size)
        done = 0
        while done < size:
            chunk = min(SHM_PAYLOAD_SIZE, size - done)
            if not self._ex(self.pid, CMD_READ, addr + done, chunk, 0):
                return None
            if self._hdr()[10] != chunk:
                return None
            out[done : done + chunk] = bytes(self.buf[SHM_PAYLOAD_OFFSET : SHM_PAYLOAD_OFFSET + chunk])
            done += chunk
        return bytes(out)

    def batch_read(self, addrs: list[int], elem_size: int) -> list[bytes | None]:
        res: list[bytes | None] = [None] * len(addrs)
        mpc = min(SHM_MAX_BATCH, SHM_PAYLOAD_SIZE // max(elem_size, 16))
        for i in range(0, len(addrs), max(mpc, 1)):
            batch = addrs[i : i + max(mpc, 1)]
            blob = b"".join(struct.pack(BATCH_ENTRY_FMT, a, elem_size, 0) for a in batch)
            ctypes.memmove(ctypes.c_void_p(self.page + SHM_PAYLOAD_OFFSET), blob, len(blob))
            if self._ex(self.pid, CMD_BATCH, 0, 0, len(batch)):
                tot = self._hdr()[10]
                pay = bytes(self.buf[SHM_PAYLOAD_OFFSET : SHM_PAYLOAD_OFFSET + tot])
                off = 0
                for j in range(len(batch)):
                    if off + elem_size <= tot:
                        res[i + j] = pay[off : off + elem_size]
                    off += elem_size
        return res

    def get_module_base(self, name: str) -> int:
        if not self._ex(self.pid, CMD_GET_PEB, 0, 0, 0):
            return 0
        peb = self._hdr()[7]
        b = self.read(peb + 0x18, 8)
        if not b:
            return 0
        ldr = struct.unpack("<Q", b)[0]
        head = ldr + 0x10
        b = self.read(head, 8)
        if not b:
            return 0
        cur = struct.unpack("<Q", b)[0]
        tgt = name.lower()
        for _ in range(512):
            if not cur or cur == head:
                break
            ent = self.read(cur, 0x68)
            if not ent:
                break
            nxt = struct.unpack_from("<Q", ent, 0)[0]
            base = struct.unpack_from("<Q", ent, 0x30)[0]
            nbuf = struct.unpack_from("<Q", ent, 0x60)[0]
            if base and nbuf:
                rn = self.read(nbuf, 128)
                if rn and rn.decode("utf-16-le", "ignore").split("\x00", 1)[0].lower() == tgt:
                    return base
            cur = nxt
        return 0


class Win32Reader:
    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.k32 = _get_kernel32()
        self.handle = None

    def connect(self) -> bool:
        self.handle = self.k32.OpenProcess(0x0410, False, self.pid) or self.k32.OpenProcess(0x1010, False, self.pid)
        return bool(self.handle)

    def close(self) -> None:
        if self.handle:
            self.k32.CloseHandle(self.handle)
            self.handle = None

    def read(self, addr: int, size: int) -> bytes | None:
        if not self.handle or not addr or size <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        nr = ctypes.c_size_t(0)
        ok = self.k32.ReadProcessMemory(self.handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(nr))
        return buf.raw if (ok and nr.value == size) else None

    def batch_read(self, addrs: list[int], elem_size: int) -> list[bytes | None]:
        return [self.read(a, elem_size) for a in addrs]

    def get_module_base(self, name: str) -> int:
        class ME32(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
                ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.c_void_p),
                ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
                ("szModule", wintypes.WCHAR * 256), ("szExePath", wintypes.WCHAR * 260),
            ]
        snap = self.k32.CreateToolhelp32Snapshot(0x00000018, self.pid)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return 0
        try:
            me = ME32()
            me.dwSize = ctypes.sizeof(ME32)
            tgt = name.lower()
            if self.k32.Module32FirstW(snap, ctypes.byref(me)):
                while True:
                    if me.szModule.lower() == tgt:
                        return int(me.modBaseAddr or 0)
                    if not self.k32.Module32NextW(snap, ctypes.byref(me)):
                        break
        finally:
            self.k32.CloseHandle(snap)
        return 0

    def scan_regions(self) -> tuple[int, int, int] | None:
        class MBI(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("__a1", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__a2", wintypes.DWORD),
            ]
        mbi = MBI()
        addr = 0x10000
        while addr < 0x7FFFFFFFFFFF:
            if not self.k32.VirtualQueryEx(self.handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            base = int(mbi.BaseAddress or addr)
            rsize = int(mbi.RegionSize or 0x1000)
            prot = mbi.Protect & 0xFF
            if mbi.State == 0x1000 and not (mbi.Protect & 0x100) and prot in {2, 4, 0x20, 0x40} and rsize >= 0x80000:
                p = self.read(base, 0x180)
                if p:
                    r = validate_meta_probe(p)
                    if r:
                        return base, r[0], r[1]
            nxt = base + rsize
            if nxt <= addr:
                break
            addr = nxt
        return None


def validate_meta_probe(probe: bytes) -> tuple[int, int] | None:
    if len(probe) < 8 + 12 * len(SECTION_NAMES):
        return None
    magic, ver = struct.unpack_from("<Ii", probe, 0)
    if magic == MAGIC and ver in (29, 31, 39):
        esz = 12 if ver == 39 else 8
        hb = 8 + esz * len(SECTION_NAMES)
        mend, nz = hb, 0
        for i in range(len(SECTION_NAMES)):
            off, sz = struct.unpack_from("<II", probe, 8 + i * esz)
            if off == 0 and sz == 0:
                continue
            if off < hb or off > 0x20000000 or sz > 0x20000000:
                return None
            mend = max(mend, off + sz)
            nz += 1
        if nz >= 10 and mend > 0x10000:
            return ver, mend
    hb39 = 8 + 12 * len(SECTION_NAMES)
    off0, sz0, cnt0 = struct.unpack_from("<III", probe, 8)
    if off0 == hb39 and 0 < sz0 < 0x10000000 and 0 < cnt0 < 0x1000000:
        mend, vs = hb39, 0
        for i in range(len(SECTION_NAMES)):
            off, sz, _ = struct.unpack_from("<III", probe, 8 + i * 12)
            if off == 0 and sz == 0:
                continue
            if off < hb39 or off > 0x20000000 or sz > 0x20000000:
                return None
            mend = max(mend, off + sz)
            vs += 1
        if vs >= 15 and mend > 0x100000:
            return 39, mend
    return None


def dump_metadata_from_ram() -> bytes:
    pid = find_pid()
    if not pid:
        raise RuntimeError("global-metadata.dat sifreli ve ROB RUN.exe acik degil. Oyunu lobiye kadar acip tekrar deneyin.")
    reader = ShmReader(pid)
    if reader.connect():
        print(f"[+] Kernel surucu ile ROB RUN.exe (PID={pid}) baglandi.")
    else:
        reader = Win32Reader(pid)
        if not reader.connect():
            raise RuntimeError("ROB RUN.exe bellegine erisilemedi (CMD'yi Yonetici acin veya DigiMapper ile surucuyu yukleyin).")
        print(f"[+] Win32 ile ROB RUN.exe (PID={pid}) baglandi.")
    try:
        found = None
        ga_base = reader.get_module_base("GameAssembly.dll")
        if ga_base:
            hdr = reader.read(ga_base, 0x1000)
            if hdr and hdr[:2] == b"MZ":
                pe = parse_pe(hdr)
                secs = [s for s in pe.sections if s.name in (".data", ".rdata") and s.vsize > 0] or pe.sections
                lo, hi = ga_base, ga_base + pe.size_of_image
                cands: set[int] = set()
                for s in secs:
                    for off in range(0, s.vsize, 0x8000):
                        ch = reader.read(ga_base + s.va + off, min(0x8000, s.vsize - off))
                        if not ch:
                            continue
                        for p in range(0, len(ch) - 7, 8):
                            v = struct.unpack_from("<Q", ch, p)[0]
                            if 0x10000 < v < 0x7FFFFFFFFFFF and (v & 7) == 0 and not (lo <= v < hi):
                                cands.add(v)
                ordered = [a for a in sorted(cands) if (a & 0xFFF) == 0] + [a for a in sorted(cands) if (a & 0xFFF) != 0]
                for i in range(0, len(ordered), 1024):
                    grp = ordered[i : i + 1024]
                    for addr, data in zip(grp, reader.batch_read(grp, 0x180)):
                        if data:
                            r = validate_meta_probe(data)
                            if r:
                                found = (addr, r[0], r[1])
                                break
                    if found:
                        break
        if not found:
            w32 = reader if isinstance(reader, Win32Reader) else Win32Reader(pid)
            nc = w32 is not reader
            if not nc or w32.connect():
                try:
                    found = w32.scan_regions()
                finally:
                    if nc:
                        w32.close()
        if not found:
            raise RuntimeError("Cozulmus global-metadata.dat bellekte bulunamadi.")
        addr, ver, sz = found
        print(f"[+] RAM'de cozulmus metadata bulundu: 0x{addr:X} (v{ver}, {sz:,} byte)")
        buf = bytearray(sz)
        for off in range(0, sz, 0x8000):
            want = min(0x8000, sz - off)
            blk = reader.read(addr + off, want)
            if blk is None:
                raise RuntimeError(f"RAM okuma hatasi: 0x{addr + off:X}")
            buf[off : off + want] = blk
        if struct.unpack_from("<I", buf, 0)[0] != MAGIC:
            struct.pack_into("<Ii", buf, 0, MAGIC, ver)
        return bytes(buf)
    finally:
        reader.close()


# ============================================================================
# DOSYA / PE / IL2CPP PARSER
# ============================================================================

def desktop_dir() -> Path:
    try:
        class _GUID(ctypes.Structure):
            _fields_ = [("D1", wintypes.DWORD), ("D2", wintypes.WORD), ("D3", wintypes.WORD), ("D4", ctypes.c_ubyte * 8)]
        s32, o32 = ctypes.WinDLL("shell32"), ctypes.WinDLL("ole32")
        s32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        s32.SHGetKnownFolderPath.restype = ctypes.c_long
        o32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        g = _GUID(0xB4BFCC3A, 0xDB2C, 0x424C, (ctypes.c_ubyte * 8)(0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41))
        ptr = ctypes.c_wchar_p()
        if s32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(ptr)) == 0 and ptr.value:
            p = Path(ptr.value)
            o32.CoTaskMemFree(ctypes.cast(ptr, ctypes.c_void_p))
            if p.is_dir():
                return p
    except Exception:
        pass
    return Path.home() / "Desktop"


def find_game_dir(explicit: str = "") -> Path | None:
    cands: list[Path] = []
    if explicit:
        cands.append(Path(explicit))
    cfg = Path(__file__).resolve().parent / "config.json"
    if cfg.is_file():
        try:
            gd = json.loads(cfg.read_text(encoding="utf-8")).get("game_dir")
            if gd:
                cands.append(Path(gd))
        except Exception:
            pass
    roots: list[Path] = []
    if winreg is not None:
        for r, sk in (
            (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam"),
        ):
            for vn in ("SteamPath", "InstallPath"):
                try:
                    with winreg.OpenKey(r, sk) as k:
                        v = str(winreg.QueryValueEx(k, vn)[0]).strip().strip('"')
                        if v:
                            roots.append(Path(v))
                            break
                except OSError:
                    pass
    roots += [Path(r"C:\Program Files (x86)\Steam"), Path(r"C:\Program Files\Steam")]
    libs: list[Path] = []
    for sr in roots:
        if sr.is_dir():
            libs.append(sr)
        for vdf in (sr / "steamapps" / "libraryfolders.vdf", sr / "config" / "libraryfolders.vdf"):
            if vdf.is_file():
                for m in re.findall(r'"path"\s+"((?:[^"\\]|\\.)*)"', vdf.read_text(encoding="utf-8", errors="replace")):
                    p = Path(m.replace("\\\\", "\\"))
                    if p.is_dir():
                        libs.append(p)
    for lib in libs:
        cands.append(lib / "steamapps" / "common" / "ROB RUN")
    for folder in cands:
        if folder.is_dir() and (folder / "GameAssembly.dll").is_file():
            return folder
    return None


def parse_pe(raw: bytes) -> PEInfo:
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    _, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    opt = pe_off + 24
    ibase = struct.unpack_from("<Q", raw, opt + 24)[0]
    isz = struct.unpack_from("<I", raw, opt + 56)[0]
    secs = []
    for i in range(nsec):
        at = opt + opt_sz + i * 40
        nm = raw[at : at + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vs, va, rs, ro = struct.unpack_from("<IIII", raw, at + 8)
        secs.append(Section(nm, va, vs, ro, rs))
    return PEInfo(ibase, isz, secs)


def load_classes(ga_path: Path, meta_raw: bytes) -> list[ClassEntry]:
    raw = ga_path.read_bytes()
    ga = parse_pe(raw)
    magic, ver = struct.unpack_from("<Ii", meta_raw, 0)
    if magic != MAGIC:
        raise ValueError(f"Gecersiz metadata magic: 0x{magic:08X}")
    counted = ver == COUNTED_VERSION
    esz = 12 if counted else 8
    secs = {}
    for idx, nm in enumerate(SECTION_NAMES):
        base = 8 + idx * esz
        off, sz = struct.unpack_from("<II", meta_raw, base)
        cnt = struct.unpack_from("<I", meta_raw, base + 8)[0] if counted else None
        secs[nm] = (off, sz, cnt)

    td_off, td_sz, td_cnt = secs["typeDefinitions"]
    f_off, f_sz, f_cnt = secs["fields"]
    s_off, s_sz, _ = secs["strings"]
    _, _, gc_cnt = secs["genericContainers"]

    if counted:
        td_rec = td_sz // td_cnt
        gw = 1 if (gc_cnt or 0) <= 0xFF else (2 if (gc_cnt or 0) <= 0xFFFF else 4)
        fw = (td_rec - 68 - gw) // 3
        f_rec = f_sz // f_cnt
        starts_off = 12 + 3 * fw + gw
        fcount_off = starts_off + 36
    else:
        td_rec, f_rec = 88, 12
        td_cnt, f_cnt = td_sz // td_rec, f_sz // f_rec
        starts_off, fcount_off = 32, 68

    spool = meta_raw[s_off : s_off + s_sz]

    def s_at(idx: int) -> str:
        if idx < 0 or idx >= len(spool):
            return ""
        end = spool.find(b"\x00", idx)
        return spool[idx:end].decode("utf-8", "replace") if end >= 0 else ""

    def in_img(a: int) -> bool:
        return ga.image_base <= a < ga.image_base + ga.size_of_image

    def read_va(a: int, sz: int) -> bytes | None:
        rva = a - ga.image_base
        for s in ga.sections:
            if s.va <= rva < s.va + max(s.vsize, s.raw_size):
                d = rva - s.va
                if d < s.raw_size and s.raw_offset + d + sz <= len(raw):
                    return raw[s.raw_offset + d : s.raw_offset + d + sz]
        return None

    def tbl_ok(ptr: int, cnt: int) -> bool:
        b = read_va(ptr, min(cnt, 8) * 8)
        if not b:
            return False
        nz = False
        for i in range(min(cnt, 8)):
            e = struct.unpack_from("<Q", b, i * 8)[0]
            if e == 0:
                continue
            if not in_img(e):
                return False
            nz = True
        return nz

    needle = struct.pack("<I", td_cnt)
    reg_hit = None
    for s in ga.sections:
        if s.raw_size < 0x100:
            continue
        data = raw[s.raw_offset : s.raw_offset + s.raw_size]
        pos = data.find(needle)
        sc = 0
        while pos >= 0 and sc < 15000:
            sc += 1
            reg = pos - _META_REG_FIELD_COUNT
            if reg >= 0 and reg + 0x70 <= len(data) and (s.va + reg) % 8 == 0:
                if struct.unpack_from("<I", data, reg + _META_REG_SIZES_COUNT)[0] == td_cnt:
                    fp = struct.unpack_from("<Q", data, reg + _META_REG_FIELDS)[0]
                    sp = struct.unpack_from("<Q", data, reg + _META_REG_SIZES)[0]
                    tp = struct.unpack_from("<Q", data, reg + _META_REG_TYPES)[0]
                    tc = struct.unpack_from("<Q", data, reg + _META_REG_TYPES_COUNT)[0]
                    if 1 <= tc <= 10_000_000 and all(in_img(p) for p in (fp, sp, tp)) and tbl_ok(fp, td_cnt) and tbl_ok(sp, td_cnt) and tbl_ok(tp, min(tc, 8)):
                        reg_hit = (fp, sp, tp, int(tc))
                        break
            pos = data.find(needle, pos + 1)
        if reg_hit:
            break
    if not reg_hit:
        raise ValueError("Il2CppMetadataRegistration bulunamadi.")

    fp, sp, tp, tc = reg_hit
    ftbl = struct.unpack(f"<{td_cnt}Q", read_va(fp, 8 * td_cnt))
    stbl = struct.unpack(f"<{td_cnt}Q", read_va(sp, 8 * td_cnt))
    ttbl = struct.unpack(f"<{tc}Q", read_va(tp, 8 * tc))

    td_names = []
    for i in range(td_cnt):
        at = td_off + i * td_rec
        nm = s_at(struct.unpack_from("<I", meta_raw, at)[0])
        ns = s_at(struct.unpack_from("<I", meta_raw, at + 4)[0])
        td_names.append(f"{ns}.{nm}" if ns else nm)

    tcache: dict[int, tuple[str, int]] = {}

    def rtype(tptr: int, depth: int = 0) -> tuple[str, int]:
        if not tptr or depth > 3:
            return "unknown", 0
        b = read_va(tptr, 16)
        if not b:
            return "unknown", 0
        dq = struct.unpack_from("<Q", b, 0)[0]
        bits = struct.unpack_from("<I", b, 8)[0]
        attrs, code = bits & 0xFFFF, (bits >> 16) & 0xFF
        if code in (0x11, 0x12):
            idx = dq & 0xFFFFFFFF
            if 0 <= idx < td_cnt:
                return td_names[idx], attrs
        elif code == 0x1D and in_img(dq):
            el, _ = rtype(dq, depth + 1)
            return f"{el}[]", attrs
        elif code == 0x15 and in_img(dq):
            gb = read_va(dq, 16)
            if gb:
                ip = struct.unpack_from("<Q", gb, 0)[0]
                if in_img(ip):
                    inm, _ = rtype(ip, depth + 1)
                    return f"generic<{inm}>", attrs
        return TYPE_NAMES.get(code, f"type_0x{code:02X}"), attrs

    def tinfo(tidx: int) -> tuple[str, int]:
        if tidx not in tcache:
            tcache[tidx] = rtype(ttbl[tidx]) if 0 <= tidx < len(ttbl) else ("unknown", 0)
        return tcache[tidx]

    out: list[ClassEntry] = []
    for i in range(td_cnt):
        at = td_off + i * td_rec
        nm = s_at(struct.unpack_from("<I", meta_raw, at)[0])
        ns = s_at(struct.unpack_from("<I", meta_raw, at + 4)[0])
        fs = struct.unpack_from("<I", meta_raw, at + starts_off)[0]
        fc = struct.unpack_from("<H", meta_raw, at + fcount_off)[0]
        if not nm or fc == 0 or fs + fc > f_cnt:
            continue
        isz, ssz = 0, 0
        if stbl[i]:
            sb = read_va(stbl[i], 16)
            if sb:
                isz, _, ssz, _ = struct.unpack("<IiiI", sb)
        offs = None
        if ftbl[i]:
            fb = read_va(ftbl[i], 4 * fc)
            if fb:
                offs = struct.unpack(f"<{fc}i", fb)
        flds = []
        for pos in range(fc):
            fat = f_off + (fs + pos) * f_rec
            fnm = s_at(struct.unpack_from("<I", meta_raw, fat)[0]) or f"f_{pos}"
            ftx = struct.unpack_from("<I", meta_raw, fat + 4)[0]
            tnm, attrs = tinfo(ftx)
            kind = "const" if (attrs & FIELD_ATTRIBUTE_LITERAL) else ("static" if (attrs & FIELD_ATTRIBUTE_STATIC) else "instance")
            flds.append(FieldEntry(fnm, tnm, offs[pos] if offs else -1, kind))
        out.append(ClassEntry(i, ns, nm, isz, ssz, flds))
    return out


# ============================================================================
# YAPISAL PARMAK IZI COZUCU (GUPS OBFUSCATOR BAGIMSIZ)
# ============================================================================

def resolve_game_structure(classes: list[ClassEntry]) -> dict:
    by_name: dict[str, ClassEntry] = {}
    refs_to: dict[str, list[tuple[ClassEntry, FieldEntry]]] = {}
    for c in classes:
        by_name.setdefault(c.full_name, c)
        for fl in c.fields:
            refs_to.setdefault(fl.type_name, []).append((c, fl))

    def get_cls(name: str) -> ClassEntry | None:
        return by_name.get(name)

    def inst_map(c: ClassEntry) -> dict[int, FieldEntry]:
        return {fl.offset: fl for fl in c.fields if fl.kind == "instance" and fl.offset >= 0}

    info: dict = {"classes": {}, "offsets": {}}

    # 1. LookDirectionInputModel (float@0x10, float@0x14, bool@0x18, Inst==0x20) + BattleCharacterModel (Inst>=0x300)
    ldi_cls = bchar_cls = None
    ldi_off = 0xB0
    for c in classes:
        if c.namespace or c.instance_size != 0x20:
            continue
        im = inst_map(c)
        if im.get(0x10) and im[0x10].type_name == "float" and im.get(0x14) and im[0x14].type_name == "float" and im.get(0x18) and im[0x18].type_name == "bool":
            for parent, pfl in refs_to.get(c.full_name, []):
                if parent.instance_size >= 0x300 and 0xA8 <= pfl.offset <= 0xC0:
                    # Dogrulama: 0xB0 LookDirectionInput, 0xA8 MoveInput (benzer 0x20 sinif)
                    if pfl.offset == 0xB0 or len(c.fields) == 3:
                        ldi_cls = c
                        bchar_cls = parent
                        ldi_off = pfl.offset
    if not bchar_cls or not ldi_cls:
        raise RuntimeError("BattleCharacterModel parmak izi bulunamadi.")

    info["classes"]["BattleCharacterModel"] = (bchar_cls.name, bchar_cls.namespace)
    info["classes"]["LookDirectionInputModel"] = (ldi_cls.name, ldi_cls.namespace)
    info["offsets"]["BattleCharacter::LookDirectionInput"] = ldi_off

    bc_im = inst_map(bchar_cls)

    # 2. BattleCharacterModel alt siniflari
    priv_cls = get_cls(bc_im[0x10].type_name) if 0x10 in bc_im else None
    if priv_cls:
        info["classes"]["BattleCharacterPrivateModel"] = (priv_cls.name, priv_cls.namespace)
        # HealthModel: Inst==0x28, 0x10 generic, 0x18 generic, 0x20 int, 0x24 int
        for fl in priv_cls.fields:
            if fl.kind != "instance" or not (0x180 <= fl.offset <= 0x1E0):
                continue
            hc = get_cls(fl.type_name)
            if hc and hc.instance_size == 0x28:
                hm = inst_map(hc)
                if 0x20 in hm and hm[0x20].type_name == "int" and 0x24 in hm and hm[0x24].type_name == "int":
                    info["offsets"]["BattleCharacterPrivate::Health"] = fl.offset
                    break

    # SkeletonModel: 0x10 (14 int/int[] iceren sinif), 0x18 float[]
    for fl in bchar_cls.fields:
        if fl.kind != "instance":
            continue
        sc = get_cls(fl.type_name)
        if sc and sc.instance_size == 0x20:
            sm = inst_map(sc)
            if 0x18 in sm and sm[0x18].type_name == "float[]":
                info["offsets"]["BattleCharacter::SkeletonModel"] = fl.offset
                break

    # LookDirectionModel: Vector3@0x10, float@0x1C, float@0x20
    for fl in bchar_cls.fields:
        if fl.kind != "instance":
            continue
        lc = get_cls(fl.type_name)
        if lc and lc.instance_size == 0x28:
            lm = inst_map(lc)
            if 0x10 in lm and "Vector3" in lm[0x10].type_name and 0x1C in lm and lm[0x1C].type_name == "float" and 0x20 in lm and lm[0x20].type_name == "float":
                info["offsets"]["BattleCharacter::LookDirection"] = fl.offset
                break

    # PlayerBattleModel (bchar + 0x260) -> BattleModel (en buyuk referans veren sinif!)
    pbm_name = bc_im[0x260].type_name if 0x260 in bc_im else ""
    bm_cls = None
    if pbm_name:
        bm_cands = [p for p, _ in refs_to.get(pbm_name, []) if p.instance_size >= 0x480]
        if bm_cands:
            bm_cls = max(bm_cands, key=lambda x: x.instance_size)
    if not bm_cls:
        raise RuntimeError("BattleModel parmak izi bulunamadi.")
    info["classes"]["BattleModel"] = (bm_cls.name, bm_cls.namespace)

    # 3. BattleModel alt alanlari: PlayerRotation, BattleInput, BattleCamera, CharacterSlots, WorldEntities
    for fl in bm_cls.fields:
        if fl.kind != "instance":
            continue
        tc = get_cls(fl.type_name)
        if not tc:
            continue
        tim = inst_map(tc)
        v3 = sum(1 for x in tim.values() if "Vector3" in x.type_name)
        qt = sum(1 for x in tim.values() if "Quaternion" in x.type_name)
        v2 = sum(1 for x in tim.values() if "Vector2" in x.type_name)
        dicts = sum(1 for x in tim.values() if "Dictionary" in x.type_name)

        # PlayerRotationInputModel (nuz: ~0x40, 2 Quat + 2 Vec2)
        if 0x30 <= fl.offset <= 0x60 and qt >= 2 and v2 >= 2 and tc.instance_size <= 0x60:
            info["offsets"]["Chain::BattleModel_PlayerRotation"] = fl.offset
            info["classes"]["PlayerRotationInputModel"] = (tc.name, tc.namespace)

        # BattleInput (ezt: ~0x50, 3 Vector2 @ 0x10..0x20 + long @ 0x28)
        if 0x40 <= fl.offset <= 0x70 and v2 >= 3 and 0x28 in tim and tim[0x28].type_name == "long":
            info["offsets"]["Chain::BattleModel_BattleInput"] = fl.offset

        # BattleCameraModel (kjt: ~0x350..0x380, >=3 Vector3 + >=2 Quaternion)
        if 0x300 <= fl.offset <= 0x3D0 and v3 >= 3 and qt >= 2 and tc.instance_size <= 0xB0:
            info["offsets"]["Chain::BattleModel_BattleCamera"] = fl.offset
            info["classes"]["BattleCameraModel"] = (tc.name, tc.namespace)
            v3_offs = sorted(o for o, x in tim.items() if "Vector3" in x.type_name)
            info["camera_v3_offs"] = v3_offs

        # BattleCharacterSlotsModel (yir: ~0x4C0..0x4E8, Inst==0x28, IReadOnlyDictionary@0x18)
        if 0x4A0 <= fl.offset <= 0x500 and tc.instance_size == 0x28 and 0x18 in tim and "Dictionary" in tim[0x18].type_name:
            info["offsets"]["BattleModel_CharacterSlots"] = fl.offset

        # WorldEntitiesModel (ykj: ~0x510..0x540, 12..30 Dict, Inst 0x80..0x120)
        if 0x500 <= fl.offset <= 0x560 and 12 <= dicts <= 35 and 0x80 <= tc.instance_size <= 0x120:
            info["offsets"]["Chain::BattleModel_WorldEntities"] = fl.offset
            info["classes"]["WorldEntitiesModel"] = (tc.name, tc.namespace)

    # 4. UnityEntry -> Game -> GameModel -> BattleModel zinciri
    gm_cls = game_cls = entry_cls = None
    gm_bm_off = game_gm_off = entry_game_off = 0
    for p, pfl in refs_to.get(bm_cls.full_name, []):
        if not (0x10 <= pfl.offset <= 0x30 and 0x60 <= p.instance_size <= 0x180):
            continue
        for gp, gpfl in refs_to.get(p.full_name, []):
            if not (0x80 <= gp.instance_size <= 0x180):
                continue
            for ep, epfl in refs_to.get(gp.full_name, []):
                if ep.instance_size <= 0x40 and epfl.offset == 0x28:
                    gm_cls, gm_bm_off = p, pfl.offset
                    game_cls, game_gm_off = gp, gpfl.offset
                    entry_cls, entry_game_off = ep, epfl.offset
                    break
            if gm_cls:
                break
        if gm_cls:
            break

    if not (gm_cls and game_cls and entry_cls):
        raise RuntimeError("UnityEntry -> Game -> GameModel -> BattleModel zinciri bulunamadi.")

    info["classes"]["UnityEntry"] = (entry_cls.name, entry_cls.namespace)
    info["classes"]["Game"] = (game_cls.name, game_cls.namespace)
    info["classes"]["GameModel"] = (gm_cls.name, gm_cls.namespace)
    info["offsets"]["Chain::UnityEntry_Game"] = entry_game_off
    info["offsets"]["Chain::Game_GameModel"] = game_gm_off
    info["offsets"]["Chain::GameModel_BattleModel"] = gm_bm_off

    # 5. CinemachineBrain & CinemachineCore (v2 veya v3)
    cb = get_cls("Unity.Cinemachine.CinemachineBrain") or get_cls("Cinemachine.CinemachineBrain")
    cc = get_cls("Unity.Cinemachine.CinemachineCore") or get_cls("Cinemachine.CinemachineCore")
    if cb:
        info["classes"]["CinemachineBrain"] = (cb.name, cb.namespace)
        info["cinemachine_v3"] = cb.namespace == "Unity.Cinemachine"
        for fl in cb.fields:
            if fl.name == "m_OutputCamera":
                info["offsets"]["Cinemachine::Brain_OutputCam"] = fl.offset
            elif fl.name == "s_ActiveBrains":
                info["offsets"]["Cinemachine::Brain_ActiveBrains"] = fl.offset
            elif fl.name == "m_CameraState":
                info["offsets"]["Cinemachine::Brain_CameraState"] = fl.offset
    if cc:
        info["classes"]["CinemachineCore"] = (cc.name, cc.namespace)

    return info


# ============================================================================
# OFFSETS.HPP VE SDK.HPP OTOMATIK YAMALAYICI
# ============================================================================

def patch_offsets_hpp(path: Path, info: dict) -> None:
    if not path.is_file():
        print(f"[!] offsets.hpp bulunamadi: {path}")
        return
    bak = path.with_suffix(".hpp.bak")
    if not bak.exists():
        shutil.copy2(path, bak)

    txt = path.read_text(encoding="utf-8", errors="replace")
    offs = info["offsets"]

    def repl_const(ns: str, name: str, new_val: int) -> None:
        nonlocal txt
        pat = re.compile(
            rf"(namespace\s+{re.escape(ns)}\s*\{{[\s\S]*?constexpr\s+uint64_t\s+{re.escape(name)}\s*=\s*)(0x[0-9A-Fa-f]+|\d+)"
        )
        txt, n = pat.subn(lambda m: f"{m.group(1)}0x{new_val:X}", txt, count=1)
        if n:
            print(f"  [offsets.hpp] {ns}::{name} = 0x{new_val:X}")

    for key, val in offs.items():
        if "::" in key:
            ns, cname = key.split("::", 1)
            repl_const(ns, cname, val)

    # Eski build Getter RVA'larini sifirla (yanlis adresten kod okumayi engeller)
    for gname in (
        "WorldEntitiesModel", "BattleCameraModel", "BattleCharacters",
        "BattleEntitiesModel", "BattleEntitiesPlayer",
        "BattleCharacterHealth", "BattleCharacterTransform",
    ):
        repl_const("Getter", gname, 0)

    path.write_text(txt, encoding="utf-8", newline="\n")
    print(f"[ok] Guncellendi: {path} (yedek: {bak.name})")


def patch_sdk_hpp(path: Path, info: dict) -> None:
    if not path.is_file():
        print(f"[!] sdk.hpp bulunamadi: {path}")
        return
    bak = path.with_suffix(".hpp.bak")
    if not bak.exists():
        shutil.copy2(path, bak)

    txt = path.read_text(encoding="utf-8", errors="replace")
    cls = info["classes"]

    g_nm, g_ns = cls["Game"]
    gm_nm, gm_ns = cls["GameModel"]
    bm_nm, bm_ns = cls["BattleModel"]
    we_nm, we_ns = cls.get("WorldEntitiesModel", ("WorldEntitiesModel", "Models.Models.WorldEntities"))
    cam_nm, cam_ns = cls.get("BattleCameraModel", ("BattleCameraModel", "Game.Battle.Entities.Player.Camera"))
    bc_nm, bc_ns = cls["BattleCharacterModel"]
    ue_nm, ue_ns = cls["UnityEntry"]
    cc_nm, cc_ns = cls.get("CinemachineCore", ("CinemachineCore", "Unity.Cinemachine"))
    cb_nm, cb_ns = cls.get("CinemachineBrain", ("CinemachineBrain", "Unity.Cinemachine"))

    # 1) find_classes() pick() cagrilarini yeni sinif adlariyla guncelle
    replacements = [
        (r'm_klass\.game\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.game            = pick("{g_nm}", "{g_ns}");'),
        (r'm_klass\.game_model\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.game_model      = pick("{gm_nm}", "{gm_ns}");'),
        (r'm_klass\.battle_model\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.battle_model    = pick("{bm_nm}", "{bm_ns}");'),
        (r'm_klass\.world_entities\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.world_entities  = pick("{we_nm}", "{we_ns}");'),
        (r'm_klass\.battle_camera\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.battle_camera   = pick("{cam_nm}", "{cam_ns}");'),
        (r'm_klass\.battle_char\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.battle_char     = pick("{bc_nm}", "{bc_ns}");'),
        (r'm_klass\.cin_core\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.cin_core        = pick("{cc_nm}", "{cc_ns}");'),
        (r'm_klass\.cin_brain\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.cin_brain       = pick("{cb_nm}", "{cb_ns}");'),
        (r'm_klass\.unity_entry\s*=\s*pick\("[^"]*",\s*"[^"]*"\);', f'm_klass.unity_entry     = pick("{ue_nm}", "{ue_ns}");'),
        (r'if \(names\[i\] == "[^"]*"\) m_game_class_hits\.push_back\(cands\[i\]\);', f'if (names[i] == "{g_nm}") m_game_class_hits.push_back(cands[i]);'),
    ]
    for pat, rep in replacements:
        txt = re.sub(pat, rep, txt)

    # 2) obj_is_class ve klass_name eslestirmelerini guncelle
    txt = re.sub(r'if \(!klass_name\(g, n\) \|\| n != "[^"]*"\) return false;', f'if (!klass_name(g, n) || n != "{g_nm}") return false;', txt)
    txt = re.sub(r'if \(!klass_name\(gm, n\) \|\| n != "[^"]*"\) return false;', f'if (!klass_name(gm, n) || n != "{gm_nm}") return false;', txt)
    txt = re.sub(r'obj_is_class\(bm, "[^"]*"\)', f'obj_is_class(bm, "{bm_nm}")', txt)
    txt = re.sub(r'obj_is_class\(bm\[i\], "[^"]*"\)', f'obj_is_class(bm[i], "{bm_nm}")', txt)
    txt = re.sub(r'obj_is_class\(we, "[^"]*"\)', f'obj_is_class(we, "{we_nm}")', txt)
    txt = re.sub(r'obj_is_class\(obj3\[i\], "[^"]*"\)', f'obj_is_class(obj3[i], "{g_nm}")', txt)

    # BattleEntitiesModel obfuscated interface oldugundan zorunlu engeli kaldir (WorldEntitiesModel zaten dogruluyor)
    txt = txt.replace(
        'if (!is_ptr(be) || !obj_is_class(be, "BattleEntitiesModel")) return false;',
        'if (false && !is_ptr(be)) return false;'
    )
    txt = txt.replace(
        'if (be[i] && obj_is_class(be[i], "BattleEntitiesModel")) i3.push_back(i);',
        'i3.push_back(i);'
    )

    # 3) read_camera(): Hem eski duzen hem yeni kjt duzeni (0x40, 0x4C, 0x58, 0x64 -> 4 Vector3)
    v3_offs = info.get("camera_v3_offs", [])
    if len(v3_offs) >= 4 and v3_offs[0] >= 0x38:
        v0 = v3_offs[0]
        new_read_cam = f"""bool read_camera(uint64_t cam) {{
        // Auto-patched for obfuscated BattleCameraModel ({cam_nm}): 4 Vector3 at 0x{v0:X}..0x{v0+36:X}
        Vec3 v[4]{{}};
        if (!m_mem->readBuf(cam + 0x{v0:X}, v, sizeof(v))) return false;
        auto near1 = [](float x) {{ return x > 0.85f && x < 1.15f; }};
        int pos_i = -1;
        int basis[3]{{-1, -1, -1}};
        int bn = 0;
        for (int i = 0; i < 4; ++i) {{
            if (!sane_pos(v[i])) return false;
            const float len = v[i].length();
            if (near1(len) && bn < 3) basis[bn++] = i;
            else if (pos_i < 0) pos_i = i;
        }}
        if (pos_i < 0 || bn != 3) {{
            // Varsayilan sira: 0=pos, 1=fwd, 2=right, 3=up
            pos_i = 0; basis[0] = 1; basis[1] = 2; basis[2] = 3;
        }}
        // Unity Y-up: up vektorunun |y| bileseni genelde en buyuktur, right*up ~ fwd
        Vec3 b0 = v[basis[0]], b1 = v[basis[1]], b2 = v[basis[2]];
        if (!near1(b0.length()) || !near1(b1.length()) || !near1(b2.length())) return false;
        m_cam.pos = v[pos_i];
        m_cam.fwd = b0; m_cam.right = b1; m_cam.up = b2;
        m_cam.valid = true;
        return true;
    }}"""
        txt = re.sub(r"bool read_camera\(uint64_t cam\)\s*\{[\s\S]*?return true;\s*\}", new_read_cam, txt, count=1)
        print(f"  [sdk.hpp] read_camera() yeni {cam_nm} duzenine (0x{v0:X}) uyarlandi.")

    # 4) read_fov(): Cinemachine v3 (Unity.Cinemachine.CinemachineBrain::s_ActiveBrains @ static+0x0, m_CameraState @ +0x90)
    if info.get("cinemachine_v3"):
        ab_off = info["offsets"].get("Cinemachine::Brain_ActiveBrains", 0x0)
        cs_off = info["offsets"].get("Cinemachine::Brain_CameraState", 0x90)
        new_read_fov = f"""float read_fov() {{
        // Auto-patched for Unity.Cinemachine v3 (s_ActiveBrains @ static+0x{ab_off:X}, Lens.FOV @ +0x{cs_off:X})
        if (m_klass.cin_brain) {{
            uint64_t st = m_mem->read<uint64_t>(m_klass.cin_brain + offsets::Il2Cpp::Class_StaticFields, 0);
            if (is_ptr(st)) {{
                uint64_t list = m_mem->read<uint64_t>(st + 0x{ab_off:X}, 0);
                if (is_ptr(list)) {{
                    uint64_t items = m_mem->read<uint64_t>(list + offsets::Cinemachine::List_Items, 0);
                    int size = m_mem->read<int>(list + offsets::Cinemachine::List_Size, 0);
                    if (is_ptr(items) && size > 0 && size <= 64) {{
                        uint64_t brain = m_mem->read<uint64_t>(items + offsets::Cinemachine::List_DataPtr, 0);
                        if (is_ptr(brain)) {{
                            m_brain = brain;
                            float fov = m_mem->read<float>(brain + 0x{cs_off:X}, 0.f);
                            if (fov > 5.f && fov < 170.f) return fov;
                        }}
                    }}
                }}
            }}
        }}
        return 60.f;
    }}"""
        txt = re.sub(r"float read_fov\(\)\s*\{[\s\S]*?return fov;\s*\}", new_read_fov, txt, count=1)
        print(f"  [sdk.hpp] read_fov() Cinemachine v3 (static+0x{ab_off:X}, FOV+0x{cs_off:X}) olarak guncellendi.")

    path.write_text(txt, encoding="utf-8", newline="\n")
    print(f"[ok] Guncellendi: {path} (yedek: {bak.name})")


def main() -> int:
    parser = argparse.ArgumentParser(description="ROB RUN Otomatik GUPS Dumper & SDK/Offsets Yamalayici")
    parser.add_argument("--game-dir", default="", help="ROB RUN klasoru")
    parser.add_argument("--meta-file", default="", help="Cozulmus global-metadata.dat yolu")
    parser.add_argument("--force-ram", action="store_true", help="Disk/cache yerine canli RAM'den yeni metadata cek")
    args = parser.parse_args()

    game_dir = find_game_dir(args.game_dir)
    if not game_dir:
        print("[x] ROB RUN oyun klasoru bulunamadi.", file=sys.stderr)
        return 2
    ga_path = game_dir / "GameAssembly.dll"

    meta_raw: bytes | None = None
    if args.meta_file and not args.force_ram:
        meta_raw = Path(args.meta_file).read_bytes()
        print(f"[*] Belirtilen metadata kullaniliyor: {args.meta_file}")
    elif not args.force_ram:
        # Once diskteki orijinal metadata sifresiz mi bak
        for d in sorted(game_dir.glob("*_Data")):
            m = d / "il2cpp_data" / "Metadata" / "global-metadata.dat"
            if m.is_file():
                b = m.read_bytes()
                if len(b) >= 4 and struct.unpack_from("<I", b, 0)[0] == MAGIC:
                    meta_raw = b
                    print(f"[*] Diskteki sifresiz metadata kullaniliyor: {m}")
                    break
        # Sifreliyse Masaustunde daha once cekilmis global-metadata_decrypted.dat var mi bak
        if meta_raw is None:
            cached = sorted(desktop_dir().glob("RobRun_ESP_Aimbot_Dump_*/global-metadata_decrypted.dat"), reverse=True)
            if cached:
                meta_raw = cached[0].read_bytes()
                print(f"[*] Onceden cekilmis metadata kullaniliyor: {cached[0]}")
                print("    (Oyun yeni guncellendiyse '--force-ram' ile calistirin.)")

    if meta_raw is None:
        meta_raw = dump_metadata_from_ram()
        save_p = Path(__file__).resolve().parent / "global-metadata_decrypted.dat"
        save_p.write_bytes(meta_raw)
        print(f"[+] Cozulmus metadata kaydedildi: {save_p}")

    print("[*] IL2CPP siniflari cozumleniyor...")
    classes = load_classes(ga_path, meta_raw)
    print(f"[+] {len(classes):,} sinif yuklendi. Yapisal parmak izleri araniyor...")

    info = resolve_game_structure(classes)
    print("\n=== BULUNAN SINIFLAR ===")
    for k, (nm, ns) in info["classes"].items():
        print(f"  {k:<28} -> {ns + '.' if ns else ''}{nm}")
    print("\n=== BULUNAN OFFSETLER ===")
    for k, v in info["offsets"].items():
        print(f"  {k:<36} = 0x{v:X}")

    proj_game = Path(__file__).resolve().parent.parent / "game"
    print("\n[*] Proje dosyalari yamalanıyor...")
    patch_offsets_hpp(proj_game / "offsets.hpp", info)
    patch_sdk_hpp(proj_game / "sdk.hpp", info)
    print("\n[ok] ISLEM TAMAM! Simdi BRSK-external projesini yeniden derleyip (x64 Release) calistirabilirsiniz.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())