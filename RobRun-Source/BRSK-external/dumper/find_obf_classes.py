#!/usr/bin/env python3
r"""ROB RUN - GUPS Obfuscator Analiz & Yapisal Sinif Bulucu (ESP + Aimbot)

Onceden RAM'den cekilen global-metadata_decrypted.dat dosyasini kullanir (oyun kapali olsa da calisir).

Kullanim:
    py -3 find_obf_classes.py
"""
from __future__ import annotations

import argparse
import ctypes
import json
import re
import struct
import sys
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
FIELD_ATTRIBUTE_INIT_ONLY = 0x0020
FIELD_ATTRIBUTE_LITERAL = 0x0040

_META_REG_TYPES_COUNT = 0x30
_META_REG_TYPES = 0x38
_META_REG_FIELD_COUNT = 0x50
_META_REG_FIELDS = 0x58
_META_REG_SIZES_COUNT = 0x60
_META_REG_SIZES = 0x68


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
    type_code: int
    offset: int
    kind: str


@dataclass(slots=True)
class ClassEntry:
    index: int
    namespace: str
    name: str
    parent_name: str
    instance_size: int
    static_size: int
    fields: list[FieldEntry] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.namespace}.{self.name}" if self.namespace else self.name


def desktop_dir() -> Path:
    try:
        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8),
            ]
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        ole32 = ctypes.WinDLL("ole32")
        guid = _GUID(0xB4BFCC3A, 0xDB2C, 0x424C, (ctypes.c_ubyte * 8)(0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41))
        shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ptr = ctypes.c_wchar_p()
        if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(ptr)) == 0 and ptr.value:
            p = Path(ptr.value)
            ole32.CoTaskMemFree(ctypes.cast(ptr, ctypes.c_void_p))
            if p.is_dir():
                return p
    except Exception:
        pass
    return Path.home() / "Desktop"


def find_latest_decrypted_meta() -> Path | None:
    desk = desktop_dir()
    hits = sorted(desk.glob("RobRun_ESP_Aimbot_Dump_*/global-metadata_decrypted.dat"), reverse=True)
    return hits[0] if hits else None


def find_game_dir(explicit: str = "") -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    cfg_path = Path(__file__).resolve().parent / "config.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if cfg.get("game_dir"):
                candidates.append(Path(cfg["game_dir"]))
        except Exception:
            pass
    steam_roots: list[Path] = []
    if winreg is not None:
        for root, subkey in (
            (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam"),
        ):
            for val in ("SteamPath", "InstallPath"):
                try:
                    with winreg.OpenKey(root, subkey) as k:
                        v = str(winreg.QueryValueEx(k, val)[0]).strip().strip('"')
                        if v:
                            steam_roots.append(Path(v))
                            break
                except OSError:
                    pass
    steam_roots.extend([Path(r"C:\Program Files (x86)\Steam"), Path(r"C:\Program Files\Steam")])
    libs: list[Path] = []
    for sr in steam_roots:
        if sr.is_dir():
            libs.append(sr)
        for vdf in (sr / "steamapps" / "libraryfolders.vdf", sr / "config" / "libraryfolders.vdf"):
            if vdf.is_file():
                for m in re.findall(r'"path"\s+"((?:[^"\\]|\\.)*)"', vdf.read_text(encoding="utf-8", errors="replace")):
                    p = Path(m.replace("\\\\", "\\"))
                    if p.is_dir():
                        libs.append(p)
    for lib in libs:
        candidates.append(lib / "steamapps" / "common" / "ROB RUN")
    for folder in candidates:
        if folder.is_dir() and (folder / "GameAssembly.dll").is_file():
            return folder
    return None


def parse_pe(raw: bytes) -> PEInfo:
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    _, num_sec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    opt_off = pe_off + 24
    image_base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
    size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]
    sec_off = opt_off + opt_size
    sections: list[Section] = []
    for i in range(num_sec):
        at = sec_off + i * 40
        name = raw[at : at + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, va, raw_size, raw_offset = struct.unpack_from("<IIII", raw, at + 8)
        sections.append(Section(name=name, va=va, vsize=vsize, raw_offset=raw_offset, raw_size=raw_size))
    return PEInfo(image_base=image_base, size_of_image=size_of_image, sections=sections)


def _index_width(entries: int) -> int:
    return 1 if entries <= 0xFF else (2 if entries <= 0xFFFF else 4)


def _table_ok(pointer: int, count: int, read_va, in_image) -> bool:
    if count <= 0:
        return False
    block = read_va(pointer, min(count, 8) * 8)
    if block is None:
        return False
    nonzero = False
    for i in range(min(count, 8)):
        e = struct.unpack_from("<Q", block, i * 8)[0]
        if e == 0:
            continue
        if not in_image(e):
            return False
        nonzero = True
    return nonzero


def find_registration(ga: PEInfo, raw: bytes, td_count: int, read_va, in_image):
    needle = struct.pack("<I", td_count)
    for sec in ga.sections:
        if sec.raw_size < 0x100:
            continue
        data = raw[sec.raw_offset : sec.raw_offset + sec.raw_size]
        pos = data.find(needle)
        scanned = 0
        while pos >= 0 and scanned < 15000:
            scanned += 1
            reg = pos - _META_REG_FIELD_COUNT
            if (
                reg >= 0
                and reg + 0x70 <= len(data)
                and (sec.va + reg) % 8 == 0
                and struct.unpack_from("<I", data, reg + _META_REG_SIZES_COUNT)[0] == td_count
            ):
                fp = struct.unpack_from("<Q", data, reg + _META_REG_FIELDS)[0]
                sp = struct.unpack_from("<Q", data, reg + _META_REG_SIZES)[0]
                tp = struct.unpack_from("<Q", data, reg + _META_REG_TYPES)[0]
                tc = struct.unpack_from("<Q", data, reg + _META_REG_TYPES_COUNT)[0]
                if (
                    1 <= tc <= 10_000_000
                    and all(in_image(p) for p in (fp, sp, tp))
                    and _table_ok(fp, td_count, read_va, in_image)
                    and _table_ok(sp, td_count, read_va, in_image)
                    and _table_ok(tp, min(tc, 8), read_va, in_image)
                ):
                    return sec.va + reg, fp, sp, tp, int(tc)
            pos = data.find(needle, pos + 1)
    raise ValueError("Il2CppMetadataRegistration bulunamadi.")


def load_classes_exact(ga_path: Path, meta_path: Path) -> list[ClassEntry]:
    raw = ga_path.read_bytes()
    meta_raw = meta_path.read_bytes()
    ga = parse_pe(raw)

    magic, version = struct.unpack_from("<Ii", meta_raw, 0)
    if magic != MAGIC:
        raise ValueError(f"Gecersiz metadata magic: 0x{magic:08X}")
    counted = version == COUNTED_VERSION
    esz = 12 if counted else 8
    secs = {}
    for idx, name in enumerate(SECTION_NAMES):
        base = 8 + idx * esz
        off, sz = struct.unpack_from("<II", meta_raw, base)
        cnt = struct.unpack_from("<I", meta_raw, base + 8)[0] if counted else None
        secs[name] = (off, sz, cnt)

    td_off, td_sz, td_cnt = secs["typeDefinitions"]
    f_off, f_sz, f_cnt = secs["fields"]
    s_off, s_sz, _ = secs["strings"]
    _, _, gc_cnt = secs["genericContainers"]

    if counted:
        td_rec = td_sz // td_cnt
        gen_w = _index_width(gc_cnt or 0)
        ft_w = (td_rec - 68 - gen_w) // 3
        f_rec = f_sz // f_cnt
        starts_off = 12 + 3 * ft_w + gen_w
        # DUZELTME: starts+32 = method_count, starts+34 = property_count, starts+36 = field_count
        fcount_off = starts_off + 36
    else:
        td_rec, f_rec = 88, 12
        td_cnt = td_sz // td_rec
        f_cnt = f_sz // f_rec
        starts_off = 32
        fcount_off = 68

    string_pool = meta_raw[s_off : s_off + s_sz]

    def string_at(idx: int) -> str:
        if idx < 0 or idx >= len(string_pool):
            return ""
        end = string_pool.find(b"\x00", idx)
        return string_pool[idx:end].decode("utf-8", "replace") if end >= 0 else ""

    def in_image(addr: int) -> bool:
        return ga.image_base <= addr < ga.image_base + ga.size_of_image

    def rva_to_off(rva: int) -> int | None:
        for s in ga.sections:
            if s.va <= rva < s.va + max(s.vsize, s.raw_size):
                d = rva - s.va
                if d < s.raw_size and s.raw_offset + d < len(raw):
                    return s.raw_offset + d
        return None

    def read_va(addr: int, size: int) -> bytes | None:
        off = rva_to_off(addr - ga.image_base)
        return raw[off : off + size] if (off is not None and off + size <= len(raw)) else None

    td_full_names: list[str] = []
    for i in range(td_cnt):
        at = td_off + i * td_rec
        nm = string_at(struct.unpack_from("<I", meta_raw, at)[0])
        ns = string_at(struct.unpack_from("<I", meta_raw, at + 4)[0])
        td_full_names.append(f"{ns}.{nm}" if ns else nm)

    _, field_ptr, sizes_ptr, types_ptr, type_count = find_registration(ga, raw, td_cnt, read_va, in_image)
    field_table = struct.unpack(f"<{td_cnt}Q", read_va(field_ptr, 8 * td_cnt))
    sizes_table = struct.unpack(f"<{td_cnt}Q", read_va(sizes_ptr, 8 * td_cnt))
    types_table = struct.unpack(f"<{type_count}Q", read_va(types_ptr, 8 * type_count))

    type_cache: dict[int, tuple[str, int, int]] = {}

    def resolve_type_ptr(tp: int, depth: int = 0) -> tuple[str, int, int]:
        if not tp or depth > 3:
            return "unknown", 0, 0
        blk = read_va(tp, 16)
        if blk is None:
            return "unknown", 0, 0
        data_q = struct.unpack_from("<Q", blk, 0)[0]
        bits = struct.unpack_from("<I", blk, 8)[0]
        attrs = bits & 0xFFFF
        code = (bits >> 16) & 0xFF
        base_name = TYPE_NAMES.get(code, f"type_0x{code:02X}")

        if code in (0x11, 0x12):  # valuetype / class
            idx = data_q & 0xFFFFFFFF
            if 0 <= idx < td_cnt:
                return td_full_names[idx], attrs, code
        elif code == 0x1D and in_image(data_q):  # szarray
            elem, _, _ = resolve_type_ptr(data_q, depth + 1)
            return f"{elem}[]", attrs, code
        elif code == 0x15 and in_image(data_q):  # genericinst
            gc_blk = read_va(data_q, 16)
            if gc_blk is not None:
                inner_tp = struct.unpack_from("<Q", gc_blk, 0)[0]
                if in_image(inner_tp):
                    inner_nm, _, _ = resolve_type_ptr(inner_tp, depth + 1)
                    return f"generic<{inner_nm}>", attrs, code
        return base_name, attrs, code

    def type_info(tidx: int) -> tuple[str, int, int]:
        c = type_cache.get(tidx)
        if c is not None:
            return c
        res = resolve_type_ptr(types_table[tidx]) if 0 <= tidx < len(types_table) else ("unknown", 0, 0)
        type_cache[tidx] = res
        return res

    classes: list[ClassEntry] = []
    for i in range(td_cnt):
        at = td_off + i * td_rec
        name = string_at(struct.unpack_from("<I", meta_raw, at)[0])
        ns = string_at(struct.unpack_from("<I", meta_raw, at + 4)[0])
        fstart = struct.unpack_from("<I", meta_raw, at + starts_off)[0]
        fcnt = struct.unpack_from("<H", meta_raw, at + fcount_off)[0]
        if not name or fcnt == 0 or fstart + fcnt > f_cnt:
            continue

        inst_sz, stat_sz = 0, 0
        sptr = sizes_table[i]
        if sptr:
            sb = read_va(sptr, 16)
            if sb is not None:
                inst_sz, _, stat_sz, _ = struct.unpack("<IiiI", sb)

        offsets = None
        fptr = field_table[i]
        if fptr:
            fb = read_va(fptr, 4 * fcnt)
            if fb is not None:
                offsets = struct.unpack(f"<{fcnt}i", fb)

        entries: list[FieldEntry] = []
        for pos in range(fcnt):
            fat = f_off + (fstart + pos) * f_rec
            fname = string_at(struct.unpack_from("<I", meta_raw, fat)[0]) or f"f_{pos}"
            ftidx = struct.unpack_from("<I", meta_raw, fat + 4)[0]
            tname, attrs, code = type_info(ftidx)
            is_static = bool(attrs & FIELD_ATTRIBUTE_STATIC)
            is_const = bool(attrs & FIELD_ATTRIBUTE_LITERAL)
            kind = "const" if is_const else ("static" if is_static else "instance")
            raw_off = offsets[pos] if offsets is not None else -1
            entries.append(FieldEntry(name=fname, type_name=tname, type_code=code, offset=raw_off, kind=kind))

        classes.append(ClassEntry(index=i, namespace=ns, name=name, parent_name="", instance_size=inst_sz, static_size=stat_sz, fields=entries))

    return classes


def is_obfuscated_class(c: ClassEntry) -> bool:
    if c.namespace:
        return False
    return bool(re.match(r"^[a-z]{1,4}(`\d+)?$", c.name))


def main() -> int:
    parser = argparse.ArgumentParser(description="GUPS Obfuscator Yapili Sinif Analizcisi")
    parser.add_argument("--game-dir", default="", help="ROB RUN klasoru")
    parser.add_argument("--meta-file", default="", help="Cozulmus global-metadata_decrypted.dat yolu")
    args = parser.parse_args()

    game_dir = find_game_dir(args.game_dir)
    meta_path = Path(args.meta_file) if args.meta_file else find_latest_decrypted_meta()
    if not game_dir or not meta_path or not meta_path.is_file():
        print("[x] GameAssembly.dll veya global-metadata_decrypted.dat bulunamadi.", file=sys.stderr)
        return 2

    print(f"[*] GameAssembly : {game_dir / 'GameAssembly.dll'}")
    print(f"[*] Metadata     : {meta_path}")
    classes = load_classes_exact(game_dir / "GameAssembly.dll", meta_path)
    obf = [c for c in classes if is_obfuscated_class(c)]
    print(f"[+] Toplam sinif: {len(classes):,} | GUPS sifreli (kisa isimli) sinif: {len(obf):,}")

    out_dir = meta_path.parent
    clean_cs = out_dir / "clean_typed_dump.cs"
    report_path = out_dir / "obf_candidates.txt"

    with clean_cs.open("w", encoding="utf-8", newline="\n") as f:
        for c in classes:
            f.write(f"// TypeDef:{c.index} | Inst:0x{c.instance_size:X} | Stat:0x{c.static_size:X}\n")
            f.write(f"class {c.full_name} {{\n")
            for fld in c.fields:
                off_s = f"0x{fld.offset:X}" if fld.offset >= 0 else "N/A"
                f.write(f"    [{fld.kind}] {fld.type_name} {fld.name}; // {off_s}\n")
            f.write("}\n\n")

    lines: list[str] = []
    def add_section(title: str, hits: list[ClassEntry], limit: int = 12):
        lines.append("=" * 80)
        lines.append(f"{title} (bulunan: {len(hits)})")
        lines.append("=" * 80)
        for c in hits[:limit]:
            lines.append(f"class {c.full_name}  [Inst=0x{c.instance_size:X}, Stat=0x{c.static_size:X}, Fields={len(c.fields)}]")
            for fld in c.fields[:28]:
                off_s = f"0x{fld.offset:X}" if fld.offset >= 0 else "N/A"
                lines.append(f"    {off_s:<6} [{fld.kind:<8}] {fld.type_name} {fld.name}")
            if len(c.fields) > 28:
                lines.append(f"    ... (+{len(c.fields) - 28} alan daha)")
            lines.append("")

    keywords = ("battle", "camera", "character", "skeleton", "health", "nickname", "clantag", "lookdirection", "playerrotation", "worldentit", "vehicle", "weapon", "shot", "unityentry")
    kw_hits = []
    for c in classes:
        if any(c.namespace.startswith(p) for p in ("UnityEngine", "Unity.", "System", "TMPro", "Newtonsoft", "Mono")):
            continue
        blob = (c.full_name + " " + " ".join(fl.name for fl in c.fields)).lower()
        if any(k in blob for k in keywords):
            kw_hits.append(c)
    add_section("1) ACIK ISIMLI / SERIALIZED OYUN SINIFLARI", kw_hits, limit=25)

    cam_hits = []
    for c in obf:
        inst_f = [fl for fl in c.fields if fl.kind == "instance" and fl.offset >= 0x10]
        if not (0x58 <= c.instance_size <= 0xC0 and 5 <= len(inst_f) <= 20):
            continue
        vec_cnt = sum(1 for fl in inst_f if "Vector3" in fl.type_name)
        quat_cnt = sum(1 for fl in inst_f if "Quaternion" in fl.type_name)
        if vec_cnt >= 3 and quat_cnt >= 1:
            cam_hits.append(c)
    add_section("2) BattleCameraModel ADAYLARI (3+ Vector3 + Quaternion)", cam_hits)

    xf_hits = []
    for c in obf:
        offs = {fl.offset: fl.type_name for fl in c.fields if fl.kind == "instance"}
        if all(offs.get(o) == "float" for o in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24)) and c.instance_size <= 0x48:
            xf_hits.append(c)
    add_section("3) CharacterTransformModel ADAYLARI (6 ardisik float 0x10..0x24)", xf_hits)

    ldi_hits = []
    for c in obf:
        offs = {fl.offset: fl.type_name for fl in c.fields if fl.kind == "instance"}
        if offs.get(0x10) == "float" and offs.get(0x14) == "float" and offs.get(0x18) == "bool" and c.instance_size <= 0x28:
            ldi_hits.append(c)
    add_section("4) LookDirectionInputModel ADAYLARI (float 0x10, float 0x14, bool 0x18)", ldi_hits)

    pri_hits = []
    for c in obf:
        offs = {fl.offset: fl.type_name for fl in c.fields if fl.kind == "instance"}
        if (
            offs.get(0x10) == "float" and offs.get(0x14) == "float" and offs.get(0x18) == "float"
            and "Quaternion" in offs.get(0x1C, "")
            and "Vector3" in offs.get(0x2C, "")
        ):
            pri_hits.append(c)
    add_section("5) PlayerRotationInputModel ADAYLARI (Yaw/Pitch/Roll + Quat + Vec3)", pri_hits)

    big_hits = sorted([c for c in obf if c.instance_size >= 0x280], key=lambda x: x.instance_size, reverse=True)
    add_section("6) BUYUK OYUN SINIFLARI (BattleModel ~0x520+, BattleCharacterModel ~0x328+)", big_hits, limit=15)

    we_hits = []
    for c in obf:
        inst_f = [fl for fl in c.fields if fl.kind == "instance"]
        dict_cnt = sum(1 for fl in inst_f if "Dictionary" in fl.type_name or "ReadOnlyDictionary" in fl.type_name)
        if dict_cnt >= 5 and 0x40 <= c.instance_size <= 0x140:
            we_hits.append(c)
    add_section("7) WorldEntitiesModel ADAYLARI (5+ Dictionary iceren sinif)", we_hits, limit=12)

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"[ok] Temiz tipli tam dokum : {clean_cs}")
    print(f"[ok] Obfuscated analiz     : {report_path}")
    print("")
    print("--- OZET ---")
    print(f"  Acik isimli oyun sinifi  : {len(kw_hits)}")
    print(f"  BattleCameraModel aday   : {len(cam_hits)}")
    print(f"  CharacterTransform aday  : {len(xf_hits)}")
    print(f"  LookDirectionInput aday  : {len(ldi_hits)}")
    print(f"  PlayerRotationInput aday : {len(pri_hits)}")
    print(f"  Buyuk siniflar (>=0x280) : {len(big_hits)}")
    print(f"  WorldEntitiesModel aday  : {len(we_hits)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())