#!/usr/bin/env python3
r"""ROB RUN - ESP & Aimbot Ozel IL2CPP Dumper (Disk + Sifreli GMEV Canli RAM Destekli)

Kullanim:
    py -3 esp_aimbot_dumper.py
    py -3 esp_aimbot_dumper.py --game-dir "C:\Program Files (x86)\Steam\steamapps\common\ROB RUN"
    py -3 esp_aimbot_dumper.py --meta-file "C:\...\global-metadata_decrypted.dat"
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import json
import re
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
    "stringLiterals",
    "stringLiteralData",
    "strings",
    "events",
    "properties",
    "methods",
    "parameterDefaultValues",
    "fieldDefaultValues",
    "fieldAndParameterDefaultValueData",
    "fieldMarshaledSizes",
    "parameters",
    "fields",
    "genericParameters",
    "genericParameterConstraints",
    "genericContainers",
    "nestedTypes",
    "interfaces",
    "vtableMethods",
    "interfaceOffsets",
    "typeDefinitions",
    "images",
    "assemblies",
    "fieldRefs",
    "referencedAssemblies",
    "attributeData",
    "attributeDataRanges",
    "unresolvedIndirectCallParameterTypes",
    "unresolvedIndirectCallParameterRanges",
    "windowsRuntimeTypeNames",
    "windowsRuntimeStrings",
    "exportedTypeDefinitions",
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

# Il2CppMetadataRegistration (64-bit)
_META_REG_TYPES_COUNT = 0x30
_META_REG_TYPES = 0x38
_META_REG_FIELD_COUNT = 0x50
_META_REG_FIELDS = 0x58
_META_REG_SIZES_COUNT = 0x60
_META_REG_SIZES = 0x68

# ShmDriver protokol sabitleri (BRSK-external/driver/shmproto.h)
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
CMD_GET_BASE = 5
CMD_GET_PEB = 9

MSG_FMT = "<IIIIQQQQQIIiiIIQQ"  # 96 byte
BATCH_ENTRY_FMT = "<QII"        # 16 byte

TARGET_CLASS_PATTERNS = (
    "UnityEntry",
    "Game.Game",
    "GameModel",
    "BattleModel",
    "WorldEntitiesModel",
    "BattleEntitiesModel",
    "BattleEntitiesUpdater",
    "PlayerEntityModel",
    "BattleCameraModel",
    "CinemachineCore",
    "CinemachineBrain",
    "BattleCharacterModel",
    "BattleCharacterData",
    "BattleCharacterCommonData",
    "BattleCharacterPublicData",
    "BattleCharacterPrivateModel",
    "BattleCharacterPrivateData",
    "BattleCharacterConfig",
    "BattleCharacterSlotsModel",
    "BattleCharacterSlotModel",
    "BattleCharacterSlotData",
    "BattlePartyMemberData",
    "HealthModel",
    "CharacterTransformModel",
    "ReplicatedTransform",
    "PrimitiveData",
    "LookDirectionModel",
    "LookDirectionInputModel",
    "LastLookDirectionModel",
    "PlayerRotationInputModel",
    "ShotInterpolationModel",
    "BattleInput",
    "SkeletonModel",
    "SkeletonDescription",
    "CharacterView",
    "HeadControl",
    "RoleDescription",
    "CapsuleCollider",
    "VehicleModel",
    "VehicleTransform",
    "CarModel",
    "HelicopterModel",
    "ItemInHands",
    "HandsModel",
    "LootModel",
)

OFFSET_MAPPINGS: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = [
    ("Chain", "UnityEntry_Game", ("Start.UnityEntry", "UnityEntry"), ("_game", "Game")),
    ("Chain", "Game_GameModel", ("Game.Game",), ("GameModel", "_gameModel")),
    ("Chain", "GameModel_BattleModel", ("Game.GameModel", "GameModel"), ("BattleModel", "_battleModel")),
    ("Chain", "BattleModel_WorldEntities", ("Game.Battle.BattleModel", "BattleModel"), ("WorldEntitiesModel", "_worldEntitiesModel", "WorldEntities")),
    ("Chain", "BattleModel_BattleCamera", ("Game.Battle.BattleModel", "BattleModel"), ("BattleCameraModel", "_battleCameraModel", "BattleCamera")),
    ("Chain", "BattleModel_PlayerRotation", ("Game.Battle.BattleModel", "BattleModel"), ("PlayerRotationInputModel", "PlayerRotationInput", "_playerRotationInput")),
    ("Chain", "BattleModel_BattleInput", ("Game.Battle.BattleModel", "BattleModel"), ("BattleInputModel", "BattleInput", "_battleInput")),
    ("Chain", "BattleModel_BattleEntities", ("Game.Battle.BattleModel", "BattleModel"), ("BattleEntitiesModel", "_battleEntitiesModel", "BattleEntities")),
    ("Chain", "BattleEntities_Player", ("BattleEntitiesModel",), ("Player", "_player", "PlayerEntityModel")),
    ("Chain", "BattleEntities_WorldEntities", ("BattleEntitiesModel",), ("WorldEntitiesModel", "WorldEntities", "_worldEntities")),
    ("Chain", "PlayerEntity_ClientModel", ("PlayerEntityModel",), ("ClientModel", "_clientModel")),
    ("Chain", "PlayerEntity_ServerModel", ("PlayerEntityModel",), ("ServerModel", "_serverModel")),
    ("Chain", "PlayerEntity_PublicId", ("PlayerEntityModel",), ("PublicId", "_publicId")),
    ("Chain", "WorldEntities_BattleChars", ("WorldEntitiesModel",), ("BattleCharacters", "_battleCharacters")),
    ("Chain", "WorldEntities_NotSpawned", ("WorldEntitiesModel",), ("NotSpawnedBattleCharacters", "NotSpawned", "_notSpawned")),
    ("Chain", "WorldEntities_Vehicles", ("WorldEntitiesModel",), ("Vehicles", "_vehicles")),
    ("Chain", "WorldEntities_Cars", ("WorldEntitiesModel",), ("Cars", "_cars")),
    ("Chain", "WorldEntities_Helicopters", ("WorldEntitiesModel",), ("Helicopters", "_helicopters")),
    ("Chain", "WorldEntities_Loots", ("WorldEntitiesModel",), ("Loots", "_loots")),

    ("BattleCharacter", "PrivateModel", ("BattleCharacterModel",), ("PrivateModel", "_privateModel")),
    ("BattleCharacter", "Id", ("BattleCharacterModel",), ("Id", "_id", "EntityId")),
    ("BattleCharacter", "Data", ("BattleCharacterModel",), ("Data", "_data")),
    ("BattleCharacter", "Config", ("BattleCharacterModel",), ("Config", "_config")),
    ("BattleCharacter", "Transform", ("BattleCharacterModel",), ("Transform", "_transform")),
    ("BattleCharacter", "ReplicatedTransform", ("BattleCharacterModel",), ("ReplicatedTransform", "_replicatedTransform")),
    ("BattleCharacter", "LookDirection", ("BattleCharacterModel",), ("LookDirection", "_lookDirection")),
    ("BattleCharacter", "ReplicatedLookDirection", ("BattleCharacterModel",), ("ReplicatedLookDirection", "_replicatedLookDirection")),
    ("BattleCharacter", "LookDirectionInput", ("BattleCharacterModel",), ("LookDirectionInput", "_lookDirectionInput")),
    ("BattleCharacter", "Velocity", ("BattleCharacterModel",), ("Velocity", "_velocity")),
    ("BattleCharacter", "IsDead", ("BattleCharacterModel",), ("IsDead", "_isDead")),
    ("BattleCharacter", "SkeletonModel", ("BattleCharacterModel",), ("SkeletonModel", "Skeleton", "_skeletonModel")),
    ("BattleCharacter", "Nickname", ("BattleCharacterModel",), ("Nickname", "_nickname")),
    ("BattleCharacter", "Role", ("BattleCharacterModel",), ("Role", "_role")),
    ("BattleCharacter", "CapsuleCollider", ("BattleCharacterModel",), ("CapsuleCollider", "_capsuleCollider", "Collider")),

    ("BattleCharacterModel", "LookDirection", ("BattleCharacterModel",), ("LookDirection", "_lookDirection")),
    ("BattleCharacterModel", "LastLookDirection", ("BattleCharacterModel",), ("LastLookDirection", "_lastLookDirection")),
    ("BattleCharacterModel", "LookDirectionInput", ("BattleCharacterModel",), ("LookDirectionInput", "_lookDirectionInput")),
    ("LookDirectionInputModel", "X", ("LookDirectionInputModel",), ("X", "_x")),
    ("LookDirectionInputModel", "Y", ("LookDirectionInputModel",), ("Y", "_y")),
    ("LookDirectionInputModel", "Contains", ("LookDirectionInputModel",), ("Contains", "_contains", "HasValue")),
    ("PlayerRotationInputModel", "Yaw", ("PlayerRotationInputModel",), ("Yaw", "_yaw")),
    ("PlayerRotationInputModel", "Pitch", ("PlayerRotationInputModel",), ("Pitch", "_pitch")),
    ("PlayerRotationInputModel", "Roll", ("PlayerRotationInputModel",), ("Roll", "_roll")),
    ("PlayerRotationInputModel", "Rotation", ("PlayerRotationInputModel",), ("Rotation", "_rotation")),
    ("PlayerRotationInputModel", "Look", ("PlayerRotationInputModel",), ("Look", "_look", "LookDirection")),
    ("LookDirectionModel", "Value", ("LookDirectionModel",), ("Value", "_value")),
    ("LookDirectionModel", "Yaw", ("LookDirectionModel",), ("Yaw", "_yaw")),
    ("LookDirectionModel", "Pitch", ("LookDirectionModel",), ("Pitch", "_pitch")),
    ("LastLookDirectionModel", "Yaw", ("LastLookDirectionModel",), ("Yaw", "_yaw")),
    ("LastLookDirectionModel", "Pitch", ("LastLookDirectionModel",), ("Pitch", "_pitch")),
    ("LastLookDirectionModel", "Direction", ("LastLookDirectionModel",), ("Direction", "_direction")),
    ("CharacterTransform", "X", ("CharacterTransformModel",), ("X", "_x")),
    ("CharacterTransform", "Y", ("CharacterTransformModel",), ("Y", "_y")),
    ("CharacterTransform", "Z", ("CharacterTransformModel",), ("Z", "_z")),
    ("CharacterTransform", "Pitch", ("CharacterTransformModel",), ("Pitch", "_pitch")),
    ("CharacterTransform", "Yaw", ("CharacterTransformModel",), ("Yaw", "_yaw")),
    ("CharacterTransform", "Roll", ("CharacterTransformModel",), ("Roll", "_roll")),

    ("Camera", "Position", ("BattleCameraModel",), ("Position", "_position")),
    ("Camera", "Orientation", ("BattleCameraModel",), ("Orientation", "_orientation")),
    ("Camera", "LookAtCameraOrientation", ("BattleCameraModel",), ("LookAtCameraOrientation", "_lookAtCameraOrientation")),
    ("Camera", "Forward", ("BattleCameraModel",), ("Forward", "_forward")),
    ("Camera", "Right", ("BattleCameraModel",), ("Right", "_right")),
    ("Camera", "Up", ("BattleCameraModel",), ("Up", "_up")),
    ("Camera", "DistanceToFollowTarget", ("BattleCameraModel",), ("DistanceToFollowTarget", "_distanceToFollowTarget")),
    ("Cinemachine", "Core_Instance", ("CinemachineCore",), ("sInstance", "Instance", "_instance")),
    ("Cinemachine", "Core_Brains", ("CinemachineCore",), ("mActiveBrains", "ActiveBrains", "_brains")),
    ("Cinemachine", "Brain_OutputCam", ("CinemachineBrain",), ("m_OutputCamera", "OutputCamera")),

    ("BattleCharacterPrivate", "Health", ("BattleCharacterPrivateModel",), ("Health", "_health", "HealthModel")),
    ("HealthModel", "HealthData", ("HealthModel",), ("HealthData", "_healthData", "Data")),
    ("HealthModel", "IsDead", ("HealthModel",), ("IsDead", "_isDead")),
    ("HealthModel", "MaxAmount", ("HealthModel",), ("MaxAmount", "_maxAmount", "MaxHealth")),
    ("BattleCharacterConfig", "MaxHealth", ("BattleCharacterConfig",), ("MaxHealth", "_maxHealth")),
    ("BattleCharacterData", "CommonData", ("BattleCharacterData",), ("CommonData", "_commonData")),
    ("BattleCharacterData", "PrivateData", ("BattleCharacterData",), ("PrivateData", "_privateData")),
    ("BattleCharacterData", "PublicData", ("BattleCharacterData",), ("PublicData", "_publicData")),
    ("CommonData", "Position", ("BattleCharacterCommonData", "CommonData"), ("Position", "_position")),
    ("CommonData", "IsDead", ("BattleCharacterCommonData", "CommonData"), ("IsDead", "_isDead")),
    ("CommonData", "VehicleEntityId", ("BattleCharacterCommonData", "CommonData"), ("VehicleEntityId", "_vehicleEntityId")),
    ("BattleCharacterPublicData", "Nickname", ("BattleCharacterPublicData",), ("Nickname", "_nickname")),
    ("BattleCharacterPrivateData", "Health", ("BattleCharacterPrivateData",), ("Health", "_health")),
    ("CharacterSlots", "Model", ("BattleEntitiesModel",), ("_characterSlotModel", "CharacterSlotModel", "CharacterSlotsModel")),
    ("CharacterSlots", "SlotByEntity", ("BattleCharacterSlotsModel",), ("Slots", "_slots")),
    ("CharacterSlots", "SlotModelData", ("BattleCharacterSlotModel",), ("_data", "Data")),
    ("CharacterSlots", "SlotNickname", ("BattleCharacterSlotModel",), ("Nickname", "_nickname")),
    ("CharacterSlots", "SlotEntityId", ("BattleCharacterSlotData",), ("EntityId", "_entityId")),
    ("CharacterSlots", "SlotClanTag", ("BattleCharacterSlotData",), ("ClanTag", "_clanTag")),
    ("Skeleton", "Description", ("SkeletonModel",), ("Description", "_description")),
    ("Skeleton", "BonesData", ("SkeletonModel",), ("BonesData", "_bonesData")),
    ("ViewChain", "Updater_CharacterViews", ("BattleEntitiesUpdater",), ("CharacterViews", "_characterViews")),
    ("RoleDescription", "Id", ("RoleDescription",), ("Id", "_id")),
    ("RoleDescription", "Index", ("RoleDescription",), ("Index", "_index")),
    ("Capsule", "Radius", ("CapsuleColliderModel", "CapsuleCollider"), ("Radius", "_radius")),
    ("Capsule", "Length", ("CapsuleColliderModel", "CapsuleCollider"), ("Length", "_length")),
]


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
    timestamp: int
    sections: list[Section]


@dataclass(slots=True)
class MetaSection:
    name: str
    offset: int
    size: int
    count: int | None


@dataclass(slots=True)
class FieldEntry:
    name: str
    clean_name: str
    type_name: str
    offset: int
    kind: str
    readonly: bool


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
# 64-BIT GUVENLI KERNEL32 TANIMLARI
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

    k32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ]
    k32.VirtualQueryEx.restype = ctypes.c_size_t

    return k32


def _shm_name_mix(val: int) -> int:
    val = (val ^ ((val << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
    val = (val ^ (val >> 17)) & 0xFFFFFFFF
    val = (val ^ ((val << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return val


def _shm_build_name(obj_id: int) -> str:
    state = (SHM_NAME_SEED ^ ((obj_id * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
    chars = []
    for _ in range(4):
        state = _shm_name_mix(state)
        for bit in range(28, -1, -4):
            d = (state >> bit) & 0xF
            chars.append(chr(ord("0") + d) if d < 10 else chr(ord("A") + d - 10))
    return "Global\\" + "".join(chars)


def find_process_pid(exe_names: tuple[str, ...] = ("rob run.exe", "robrun.exe")) -> int:
    if sys.platform != "win32":
        return 0
    k32 = _get_kernel32()

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return 0
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                if pe.szExeFile.lower() in exe_names:
                    return int(pe.th32ProcessID)
                if not k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        k32.CloseHandle(snap)
    return 0


class ShmReader:
    """BRSK-external ksthunk.sys paylasimli bellek surucusu uzerinden okuma."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.k32 = _get_kernel32()
        self.section = None
        self.page = None
        self.req = None
        self.rsp = None
        self.seq = 0
        self.buf = None
        self.last_error = ""

    def connect(self) -> bool:
        sec_name = _shm_build_name(1)
        req_name = _shm_build_name(2)
        rsp_name = _shm_build_name(3)

        self.section = self.k32.OpenFileMappingW(0x000F001F, False, sec_name)
        if not self.section:
            self.last_error = f"OpenFileMappingW hatasi (win32={ctypes.get_last_error()})"
            return False
        self.page = self.k32.MapViewOfFile(self.section, 0x000F001F, 0, 0, SHM_PAGE_SIZE)
        self.req = self.k32.OpenEventW(0x001F0003, False, req_name)
        self.rsp = self.k32.OpenEventW(0x001F0003, False, rsp_name)
        if not self.page or not self.req or not self.rsp:
            self.last_error = "Shared memory nesneleri eksik."
            self.close()
            return False

        self.buf = (ctypes.c_ubyte * SHM_PAGE_SIZE).from_address(self.page)
        for _ in range(50):
            magic = struct.unpack_from("<I", bytes(self.buf[:4]), 0)[0]
            if magic == SHM_MAGIC:
                break
            time.sleep(0.01)

        if not self._exchange(0, CMD_VERIFY, 0, 0, 0, 2000):
            self.last_error = "Surucu verify cevabi vermedi."
            self.close()
            return False
        return True

    def close(self) -> None:
        if self.rsp:
            self.k32.CloseHandle(self.rsp)
            self.rsp = None
        if self.req:
            self.k32.CloseHandle(self.req)
            self.req = None
        if self.page:
            self.k32.UnmapViewOfFile(ctypes.c_void_p(self.page))
            self.page = None
        if self.section:
            self.k32.CloseHandle(self.section)
            self.section = None
        self.buf = None

    def _exchange(self, pid: int, cmd: int, address: int, size: int, count: int, timeout_ms: int = 2000) -> bool:
        self.seq += 1
        while self.k32.WaitForSingleObject(self.rsp, 0) == 0:
            pass
        packed = struct.pack(
            MSG_FMT,
            SHM_MAGIC, cmd, self.seq, pid,
            address, size, 0, 0, 0,
            count, 0, 0, 0, SHM_BUILD_ID, 0, 0, 0,
        )
        ctypes.memmove(ctypes.c_void_p(self.page), packed, len(packed))
        if not self.k32.SetEvent(self.req):
            return False
        if self.k32.WaitForSingleObject(self.rsp, timeout_ms) != 0:
            return False
        hdr = bytes(self.buf[:96])
        magic, _, seq, _, _, _, result, *_ = struct.unpack(MSG_FMT, hdr)
        if magic != SHM_MAGIC or seq != self.seq:
            return False
        if (result & 0x80000000) != 0:
            return False
        return True

    def _header(self) -> tuple:
        return struct.unpack(MSG_FMT, bytes(self.buf[:96]))

    def get_peb(self) -> int:
        if not self._exchange(self.pid, CMD_GET_PEB, 0, 0, 0, 1000):
            return 0
        return self._header()[7]

    def read(self, addr: int, size: int) -> bytes | None:
        if not addr or size <= 0:
            return None
        out = bytearray(size)
        done = 0
        while done < size:
            chunk = min(SHM_PAYLOAD_SIZE, size - done)
            if not self._exchange(self.pid, CMD_READ, addr + done, chunk, 0, 2000):
                return None
            total = self._header()[10]
            if total != chunk:
                return None
            out[done : done + chunk] = bytes(self.buf[SHM_PAYLOAD_OFFSET : SHM_PAYLOAD_OFFSET + chunk])
            done += chunk
        return bytes(out)

    def batch_read(self, addrs: list[int], elem_size: int) -> list[bytes | None]:
        results: list[bytes | None] = [None] * len(addrs)
        max_per_call = min(SHM_MAX_BATCH, SHM_PAYLOAD_SIZE // max(elem_size, 16))
        if max_per_call < 1:
            return [self.read(a, elem_size) for a in addrs]
        i = 0
        while i < len(addrs):
            batch = addrs[i : i + max_per_call]
            req_blob = b"".join(struct.pack(BATCH_ENTRY_FMT, a, elem_size, 0) for a in batch)
            ctypes.memmove(ctypes.c_void_p(self.page + SHM_PAYLOAD_OFFSET), req_blob, len(req_blob))
            if self._exchange(self.pid, CMD_BATCH, 0, 0, len(batch), 2000):
                total = self._header()[10]
                payload = bytes(self.buf[SHM_PAYLOAD_OFFSET : SHM_PAYLOAD_OFFSET + total])
                off = 0
                for j in range(len(batch)):
                    if off + elem_size <= total:
                        results[i + j] = payload[off : off + elem_size]
                    off += elem_size
            i += len(batch)
        return results

    def get_module_base(self, mod_name: str) -> int:
        peb = self.get_peb()
        if not peb:
            return 0
        b = self.read(peb + 0x18, 8)
        if not b:
            return 0
        ldr = struct.unpack("<Q", b)[0]
        if not ldr:
            return 0
        head_addr = ldr + 0x10
        b = self.read(head_addr, 8)
        if not b:
            return 0
        cur = struct.unpack("<Q", b)[0]
        target = mod_name.lower()
        steps = 0
        while cur and cur != head_addr and steps < 512:
            steps += 1
            entry = self.read(cur, 0x68)
            if not entry:
                break
            nxt = struct.unpack_from("<Q", entry, 0)[0]
            dll_base = struct.unpack_from("<Q", entry, 0x30)[0]
            name_buf = struct.unpack_from("<Q", entry, 0x60)[0]
            if dll_base and name_buf:
                raw_name = self.read(name_buf, 128)
                if raw_name:
                    s = raw_name.decode("utf-16-le", "ignore").split("\x00", 1)[0]
                    if s.lower() == target:
                        return dll_base
            cur = nxt
        return 0

    def scan_regions_for_metadata(self) -> tuple[int, int, int] | None:
        return None


class Win32Reader:
    """Standart Win32 OpenProcess + ReadProcessMemory + VirtualQueryEx okuyucusu."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.k32 = _get_kernel32()
        self.handle = None

    def connect(self) -> bool:
        self.handle = self.k32.OpenProcess(0x0410, False, self.pid)
        if not self.handle:
            self.handle = self.k32.OpenProcess(0x1010, False, self.pid)
        return bool(self.handle)

    def close(self) -> None:
        if self.handle:
            self.k32.CloseHandle(self.handle)
            self.handle = None

    def read(self, addr: int, size: int) -> bytes | None:
        if not self.handle or not addr or size <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        nread = ctypes.c_size_t(0)
        ok = self.k32.ReadProcessMemory(self.handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(nread))
        if not ok or nread.value != size:
            return None
        return buf.raw

    def batch_read(self, addrs: list[int], elem_size: int) -> list[bytes | None]:
        return [self.read(a, elem_size) for a in addrs]

    def get_module_base(self, mod_name: str) -> int:
        class MODULEENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("th32ModuleID", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("GlblcntUsage", wintypes.DWORD),
                ("ProccntUsage", wintypes.DWORD),
                ("modBaseAddr", ctypes.c_void_p),
                ("modBaseSize", wintypes.DWORD),
                ("hModule", wintypes.HMODULE),
                ("szModule", wintypes.WCHAR * 256),
                ("szExePath", wintypes.WCHAR * 260),
            ]
        snap = self.k32.CreateToolhelp32Snapshot(0x00000018, self.pid)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return 0
        try:
            me = MODULEENTRY32W()
            me.dwSize = ctypes.sizeof(MODULEENTRY32W)
            target = mod_name.lower()
            if self.k32.Module32FirstW(snap, ctypes.byref(me)):
                while True:
                    if me.szModule.lower() == target:
                        return int(me.modBaseAddr or 0)
                    if not self.k32.Module32NextW(snap, ctypes.byref(me)):
                        break
        finally:
            self.k32.CloseHandle(snap)
        return 0

    def scan_regions_for_metadata(self) -> tuple[int, int, int] | None:
        """Tum okunabilir buyuk bellek bolgelerinde (MEM_COMMIT >= 512KB) metadata arar."""
        class MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),
                ("__alignment1", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("__alignment2", wintypes.DWORD),
            ]

        mbi = MEMORY_BASIC_INFORMATION()
        mbi_sz = ctypes.sizeof(mbi)
        addr = 0x10000
        max_addr = 0x7FFFFFFFFFFF
        readable_prot = {0x02, 0x04, 0x20, 0x40}  # R, RW, RX, RWX

        while addr < max_addr:
            ret = self.k32.VirtualQueryEx(self.handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_sz)
            if ret == 0:
                break
            base = int(mbi.BaseAddress or addr)
            rsize = int(mbi.RegionSize or 0x1000)
            prot = mbi.Protect & 0xFF
            is_guard = (mbi.Protect & 0x100) != 0

            if mbi.State == 0x1000 and not is_guard and prot in readable_prot and rsize >= 0x80000:
                probe = self.read(base, 0x180)
                if probe:
                    res = validate_metadata_probe(probe)
                    if res is not None:
                        return base, res[0], res[1]
            nxt = base + rsize
            if nxt <= addr:
                break
            addr = nxt
        return None


def validate_metadata_probe(probe: bytes) -> tuple[int, int] | None:
    if len(probe) < 8 + 12 * len(SECTION_NAMES):
        return None
    magic, version = struct.unpack_from("<Ii", probe, 0)

    if magic == MAGIC and version in (29, 31, 39):
        counted = version == COUNTED_VERSION
        esz = 12 if counted else 8
        hdr_bytes = 8 + esz * len(SECTION_NAMES)
        max_end = hdr_bytes
        nonzero = 0
        for idx in range(len(SECTION_NAMES)):
            off, sz = struct.unpack_from("<II", probe, 8 + idx * esz)
            if off == 0 and sz == 0:
                continue
            if off < hdr_bytes or off > 0x20000000 or sz > 0x20000000:
                return None
            if off + sz > max_end:
                max_end = off + sz
            nonzero += 1
        if nonzero >= 10 and max_end > 0x10000:
            return version, max_end

    hdr39 = 8 + 12 * len(SECTION_NAMES)
    off0, sz0, cnt0 = struct.unpack_from("<III", probe, 8)
    if off0 == hdr39 and 0 < sz0 < 0x10000000 and 0 < cnt0 < 0x1000000:
        max_end = hdr39
        valid_secs = 0
        for idx in range(len(SECTION_NAMES)):
            off, sz, _ = struct.unpack_from("<III", probe, 8 + idx * 12)
            if off == 0 and sz == 0:
                continue
            if off < hdr39 or off > 0x20000000 or sz > 0x20000000:
                return None
            if off + sz > max_end:
                max_end = off + sz
            valid_secs += 1
        if valid_secs >= 15 and max_end > 0x100000:
            return 39, max_end

    return None


def dump_decrypted_metadata_from_ram() -> bytes:
    pid = find_process_pid()
    if not pid:
        raise RuntimeError(
            "global-metadata.dat diskte sifreli (GMEV) ve 'ROB RUN.exe' su an acik degil.\n"
            "COZUM: Oyunu acip ana menuye/lobiye girin, ardindan bu komutu tekrar calistirin."
        )

    print(f"[*] ROB RUN.exe bulundu (PID={pid}). Canli bellekten cozulmus metadata araniyor...")

    reader = None
    shm = ShmReader(pid)
    if shm.connect():
        print("[+] Kernel surucu (ksthunk.sys / ShmDriver) baglantisi basarili!")
        reader = shm
    else:
        print(f"[*] Kernel surucu aktif degil ({shm.last_error}), Win32 okuma deneniyor...")
        w32 = Win32Reader(pid)
        if w32.connect():
            print("[+] Win32 ReadProcessMemory baglantisi basarili!")
            reader = w32
        else:
            raise RuntimeError(
                "ROB RUN.exe bellegine erisilemedi.\n"
                "COZUM: CMD'yi Yonetici olarak acin ve once 'DigiMapper.exe ksthunk.sys' ile surucuyu yukleyip tekrar deneyin."
            )

    try:
        found_addr = 0
        found_ver = 0
        found_size = 0

        ga_base = reader.get_module_base("GameAssembly.dll")
        if ga_base:
            print(f"[+] GameAssembly.dll bellek tabani: 0x{ga_base:X}")
            pe_hdr = reader.read(ga_base, 0x1000)
            if pe_hdr and pe_hdr[:2] == b"MZ":
                pe_info = parse_pe(pe_hdr)
                data_secs = [s for s in pe_info.sections if s.name in (".data", ".rdata") and s.vsize > 0]
                if not data_secs:
                    data_secs = pe_info.sections

                img_lo = ga_base
                img_hi = ga_base + pe_info.size_of_image
                cands: set[int] = set()

                for sec in data_secs:
                    print(f"[*] GameAssembly.dll {sec.name} bolumu taraniyor (0x{sec.vsize:X} byte)...")
                    off = 0
                    while off < sec.vsize:
                        want = min(0x8000, sec.vsize - off)
                        chunk = reader.read(ga_base + sec.va + off, want)
                        if chunk:
                            for pos in range(0, len(chunk) - 7, 8):
                                val = struct.unpack_from("<Q", chunk, pos)[0]
                                if 0x10000 < val < 0x7FFFFFFFFFFF and (val & 0x7) == 0:
                                    if not (img_lo <= val < img_hi):
                                        cands.add(val)
                        off += want

                cand_list = sorted(cands)
                print(f"[*] {len(cand_list):,} benzersiz heap isaretcisi kontrol ediliyor...")

                probe_sz = 0x180
                aligned_first = [a for a in cand_list if (a & 0xFFF) == 0]
                unaligned_rest = [a for a in cand_list if (a & 0xFFF) != 0]

                for group_name, group in (("sayfa-hizali", aligned_first), ("diger", unaligned_rest)):
                    if not group:
                        continue
                    print(f"[*] {group_name} isaretciler kontrol ediliyor ({len(group):,} aday)...")
                    for i in range(0, len(group), 1024):
                        chunk_addrs = group[i : i + 1024]
                        probes = reader.batch_read(chunk_addrs, probe_sz)
                        for addr, data in zip(chunk_addrs, probes):
                            if not data:
                                continue
                            res = validate_metadata_probe(data)
                            if res is not None:
                                found_ver, found_size = res
                                found_addr = addr
                                break
                        if found_addr:
                            break
                    if found_addr:
                        break

        if not found_addr:
            print("[*] .data taramasinda cikmadi, tum bellek bolgeleri taraniyor...")
            w32_scan = reader if isinstance(reader, Win32Reader) else Win32Reader(pid)
            need_close = w32_scan is not reader
            if not need_close or w32_scan.connect():
                try:
                    reg_hit = w32_scan.scan_regions_for_metadata()
                    if reg_hit is not None:
                        found_addr, found_ver, found_size = reg_hit
                finally:
                    if need_close:
                        w32_scan.close()

        if not found_addr:
            raise RuntimeError(
                "Cozulmus global-metadata.dat bellekte bulunamadi.\n"
                "Not: Oyun tamamen acilip lobi ekrani geldikten sonra tekrar deneyin."
            )

        print(f"[+] BULUNDU! Adres: 0x{found_addr:X} | Metadata v{found_ver} | Boyut: {found_size:,} byte")
        print("[*] Cozulmus global-metadata.dat bellekten cekiliyor...")

        meta_buf = bytearray(found_size)
        done = 0
        while done < found_size:
            want = min(0x8000, found_size - done)
            blk = reader.read(found_addr + done, want)
            if blk is None:
                sub = bytearray(want)
                for s_off in range(0, want, 0x1000):
                    s_want = min(0x1000, want - s_off)
                    p_blk = reader.read(found_addr + done + s_off, s_want)
                    if p_blk is None:
                        raise RuntimeError(f"Bellek okuma hatasi: 0x{found_addr + done + s_off:X}")
                    sub[s_off : s_off + s_want] = p_blk
                blk = bytes(sub)
            meta_buf[done : done + want] = blk
            done += want

        if struct.unpack_from("<I", meta_buf, 0)[0] != MAGIC:
            struct.pack_into("<Ii", meta_buf, 0, MAGIC, found_ver)
            print("[*] Bilgi: RAM'deki sifirlanmis magic alani otomatik onarildi (0xFAB11BAF).")

        return bytes(meta_buf)
    finally:
        reader.close()


# ============================================================================
# YARDIMCI & IL2CPP PARSER FONKSIYONLARI
# ============================================================================

def clean_field_name(raw_name: str) -> str:
    if raw_name.startswith("<") and ">k__BackingField" in raw_name:
        return raw_name[1 : raw_name.index(">k__BackingField")]
    return raw_name


def desktop_dir() -> Path:
    try:
        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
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

    libraries: list[Path] = []
    for sr in steam_roots:
        if sr.is_dir():
            libraries.append(sr)
        for vdf in (sr / "steamapps" / "libraryfolders.vdf", sr / "config" / "libraryfolders.vdf"):
            if vdf.is_file():
                txt = vdf.read_text(encoding="utf-8", errors="replace")
                for m in re.findall(r'"path"\s+"((?:[^"\\]|\\.)*)"', txt):
                    p = Path(m.replace("\\\\", "\\"))
                    if p.is_dir():
                        libraries.append(p)

    for lib in libraries:
        candidates.append(lib / "steamapps" / "common" / "ROB RUN")

    for folder in candidates:
        if folder.is_dir() and (folder / "GameAssembly.dll").is_file():
            return folder
    return None


def locate_metadata(game_dir: Path) -> Path | None:
    for d in sorted(game_dir.glob("*_Data")):
        m = d / "il2cpp_data" / "Metadata" / "global-metadata.dat"
        if m.is_file():
            return m
    return None


def parse_pe(raw: bytes) -> PEInfo:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise ValueError("GameAssembly.dll gecerli bir PE dosyasi degil.")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("PE basligi bulunamadi.")
    _, num_sec, timestamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", raw, opt_off)[0]
    if opt_magic != 0x20B:
        raise ValueError(f"Sadece 64-bit GameAssembly.dll desteklenir (magic=0x{opt_magic:X}).")
    image_base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
    size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]

    sec_off = opt_off + opt_size
    sections: list[Section] = []
    for i in range(num_sec):
        at = sec_off + i * 40
        name = raw[at : at + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, va, raw_size, raw_offset = struct.unpack_from("<IIII", raw, at + 8)
        sections.append(Section(name=name, va=va, vsize=vsize, raw_offset=raw_offset, raw_size=raw_size))
    return PEInfo(image_base=image_base, size_of_image=size_of_image, timestamp=timestamp, sections=sections)


def read_metadata_header(meta_raw: bytes) -> tuple[int, dict[str, MetaSection]]:
    if len(meta_raw) < 16:
        raise ValueError("global-metadata.dat cok kisa.")
    magic, version = struct.unpack_from("<Ii", meta_raw, 0)
    if magic != MAGIC:
        raise ValueError(f"Metadata magic hatali (0x{magic:08X})")
    if version not in FIXED_VERSIONS and version != COUNTED_VERSION:
        raise ValueError(f"Desteklenmeyen metadata surumu: v{version}")

    counted = version == COUNTED_VERSION
    entry_sz = 12 if counted else 8
    sections: dict[str, MetaSection] = {}
    for idx, name in enumerate(SECTION_NAMES):
        base = 8 + idx * entry_sz
        off, sz = struct.unpack_from("<II", meta_raw, base)
        cnt = struct.unpack_from("<I", meta_raw, base + 8)[0] if counted else None
        sections[name] = MetaSection(name=name, offset=off, size=sz, count=cnt)
    return version, sections


def _index_width(entries: int) -> int:
    if entries <= 0xFF:
        return 1
    if entries <= 0xFFFF:
        return 2
    return 4


def _table_ok(pointer: int, count: int, read_va, in_image) -> bool:
    if count <= 0:
        return False
    block = read_va(pointer, min(count, 8) * 8)
    if block is None:
        return False
    nonzero = False
    for i in range(min(count, 8)):
        entry = struct.unpack_from("<Q", block, i * 8)[0]
        if entry == 0:
            continue
        if not in_image(entry):
            return False
        nonzero = True
    return nonzero


def find_registration(ga: PEInfo, raw: bytes, type_def_count: int, read_va, in_image):
    needle = struct.pack("<I", type_def_count)
    candidates: dict[int, tuple[int, int, int, int, int]] = {}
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
                and struct.unpack_from("<I", data, reg + _META_REG_SIZES_COUNT)[0] == type_def_count
            ):
                field_ptr = struct.unpack_from("<Q", data, reg + _META_REG_FIELDS)[0]
                sizes_ptr = struct.unpack_from("<Q", data, reg + _META_REG_SIZES)[0]
                types_ptr = struct.unpack_from("<Q", data, reg + _META_REG_TYPES)[0]
                types_count = struct.unpack_from("<Q", data, reg + _META_REG_TYPES_COUNT)[0]
                if (
                    1 <= types_count <= 10_000_000
                    and all(in_image(p) for p in (field_ptr, sizes_ptr, types_ptr))
                    and _table_ok(field_ptr, type_def_count, read_va, in_image)
                    and _table_ok(sizes_ptr, type_def_count, read_va, in_image)
                    and _table_ok(types_ptr, min(types_count, 8), read_va, in_image)
                ):
                    rva = sec.va + reg
                    candidates[rva] = (rva, field_ptr, sizes_ptr, types_ptr, int(types_count))
            pos = data.find(needle, pos + 1)

    if not candidates:
        raise ValueError("Il2CppMetadataRegistration bulunamadi.")
    return next(iter(candidates.values()))


def parse_existing_offsets_hpp(path: Path) -> dict[tuple[str, str], int]:
    result: dict[tuple[str, str], int] = {}
    if not path.is_file():
        return result
    ns_stack: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.split("//", 1)[0].strip()
        m_ns = re.match(r"^namespace\s+([A-Za-z0-9_]+)\s*\{", stripped)
        if m_ns:
            ns_stack.append(m_ns.group(1))
            continue
        if stripped.startswith("}") and ns_stack:
            ns_stack.pop()
            continue
        if len(ns_stack) >= 2 and stripped.startswith("constexpr uint64_t "):
            body = stripped[len("constexpr uint64_t ") :].rstrip(";")
            for part in body.split(","):
                m_val = re.match(r"^\s*([A-Za-z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)", part)
                if m_val:
                    result[(ns_stack[-1], m_val.group(1))] = int(m_val.group(2), 0)
    return result


def dump_game(ga_path: Path, meta_raw: bytes) -> tuple[int, int, list[ClassEntry]]:
    raw = ga_path.read_bytes()
    ga = parse_pe(raw)
    version, sections = read_metadata_header(meta_raw)

    type_defs = sections["typeDefinitions"]
    fields_sec = sections["fields"]
    strings_sec = sections["strings"]
    containers = sections["genericContainers"]

    if version == COUNTED_VERSION:
        td_count = type_defs.count or 0
        f_count = fields_sec.count or 0
        td_rec = type_defs.size // td_count
        gen_w = _index_width(containers.count or 0)
        ft_w = (td_rec - 68 - gen_w) // 3
        f_rec = fields_sec.size // f_count
        starts_off = 12 + 3 * ft_w + gen_w
        fcount_off = starts_off + 32
    else:
        td_rec = 88
        f_rec = 12
        td_count = type_defs.size // td_rec
        f_count = fields_sec.size // f_rec
        starts_off = 32
        fcount_off = 64

    string_pool = meta_raw[strings_sec.offset : strings_sec.offset + strings_sec.size]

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
        if off is None or off + size > len(raw):
            return None
        return raw[off : off + size]

    def string_at(idx: int) -> str:
        if idx < 0 or idx >= len(string_pool):
            return ""
        end = string_pool.find(b"\x00", idx)
        if end < 0:
            return ""
        return string_pool[idx:end].decode("utf-8", "replace")

    reg_rva, field_ptr, sizes_ptr, types_ptr, type_count = find_registration(ga, raw, td_count, read_va, in_image)

    field_blk = read_va(field_ptr, 8 * td_count)
    sizes_blk = read_va(sizes_ptr, 8 * td_count)
    types_blk = read_va(types_ptr, 8 * type_count)
    if field_blk is None or sizes_blk is None or types_blk is None:
        raise ValueError("IL2CPP tablolari okunamadi.")

    field_table = struct.unpack(f"<{td_count}Q", field_blk)
    sizes_table = struct.unpack(f"<{td_count}Q", sizes_blk)
    types_table = struct.unpack(f"<{type_count}Q", types_blk)

    type_cache: dict[int, tuple[str, int]] = {}

    def type_info(tidx: int) -> tuple[str, int]:
        c = type_cache.get(tidx)
        if c is not None:
            return c
        tname, attrs = "unknown", 0
        if 0 <= tidx < len(types_table):
            tp = types_table[tidx]
            blk = read_va(tp, 16) if tp else None
            if blk is not None:
                bits = struct.unpack_from("<I", blk, 8)[0]
                attrs = bits & 0xFFFF
                code = (bits >> 16) & 0xFF
                tname = TYPE_NAMES.get(code, f"type_0x{code:02X}")
        type_cache[tidx] = (tname, attrs)
        return tname, attrs

    classes: list[ClassEntry] = []
    for i in range(td_count):
        at = type_defs.offset + i * td_rec
        name = string_at(struct.unpack_from("<I", meta_raw, at)[0])
        ns = string_at(struct.unpack_from("<I", meta_raw, at + 4)[0])
        fstart = struct.unpack_from("<I", meta_raw, at + starts_off)[0]
        fcnt = struct.unpack_from("<H", meta_raw, at + fcount_off)[0]
        if not name or fcnt == 0 or fstart + fcnt > f_count:
            continue

        inst_sz, stat_sz = 0, 0
        sptr = sizes_table[i]
        if sptr:
            sb = read_va(sptr, 16)
            if sb is not None:
                inst_sz, _, stat_sz, _ = struct.unpack("<IiiI", sb)

        offsets: tuple[int, ...] | None = None
        fptr = field_table[i]
        if fptr:
            fb = read_va(fptr, 4 * fcnt)
            if fb is not None:
                offsets = struct.unpack(f"<{fcnt}i", fb)

        entries: list[FieldEntry] = []
        for pos in range(fcnt):
            fat = fields_sec.offset + (fstart + pos) * f_rec
            fname = string_at(struct.unpack_from("<I", meta_raw, fat)[0]) or f"field_{pos}"
            ftidx = struct.unpack_from("<I", meta_raw, fat + 4)[0]
            tname, attrs = type_info(ftidx)
            is_static = bool(attrs & FIELD_ATTRIBUTE_STATIC)
            is_const = bool(attrs & FIELD_ATTRIBUTE_LITERAL)
            is_ro = bool(attrs & FIELD_ATTRIBUTE_INIT_ONLY)
            kind = "const" if is_const else ("static" if is_static else "instance")
            raw_off = offsets[pos] if offsets is not None else -1
            entries.append(
                FieldEntry(
                    name=fname,
                    clean_name=clean_field_name(fname),
                    type_name=tname,
                    offset=raw_off,
                    kind=kind,
                    readonly=is_ro,
                )
            )
        classes.append(ClassEntry(index=i, namespace=ns, name=name, instance_size=inst_sz, static_size=stat_sz, fields=entries))

    return version, reg_rva, classes


def match_class(classes: list[ClassEntry], hints: tuple[str, ...]) -> list[ClassEntry]:
    hits: list[ClassEntry] = []
    for h in hints:
        hl = h.lower()
        for c in classes:
            if c.full_name.lower() == hl or c.name.lower() == hl:
                if c not in hits:
                    hits.append(c)
    if hits:
        return hits
    for h in hints:
        hl = h.lower()
        for c in classes:
            if hl in c.full_name.lower() and c not in hits:
                hits.append(c)
    return hits


def match_field(cls_list: list[ClassEntry], field_hints: tuple[str, ...]) -> tuple[ClassEntry, FieldEntry] | None:
    for cls in cls_list:
        for fh in field_hints:
            fhl = fh.lower()
            for f in cls.fields:
                if f.offset < 0:
                    continue
                if f.clean_name.lower() == fhl or f.name.lower() == fhl:
                    return cls, f
    for cls in cls_list:
        for fh in field_hints:
            fhl = fh.lower().lstrip("_")
            for f in cls.fields:
                if f.offset < 0:
                    continue
                if fhl in f.clean_name.lower():
                    return cls, f
    return None


def write_cs_dump(path: Path, title: str, classes: list[ClassEntry]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(f"// {title}\n// Toplam Sinif: {len(classes)}\n\n")
        for c in classes:
            f.write(f"// TypeDefIndex: {c.index} | InstanceSize: 0x{c.instance_size:X} | StaticSize: 0x{c.static_size:X}\n")
            f.write(f"class {c.full_name}\n{{\n")
            for fld in c.fields:
                off_s = f"0x{fld.offset:X}" if fld.offset >= 0 else "N/A"
                mods = []
                if fld.kind == "static":
                    mods.append("static")
                elif fld.kind == "const":
                    mods.append("const")
                if fld.readonly:
                    mods.append("readonly")
                mstr = (" ".join(mods) + " ") if mods else ""
                f.write(f"    {mstr}{fld.type_name} {fld.name}; // {off_s} [{fld.kind}]\n")
            f.write("}\n\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="ROB RUN ESP & Aimbot Ozel IL2CPP Dumper (RAM + Disk)")
    parser.add_argument("--game-dir", default="", help="ROB RUN kurulu klasoru")
    parser.add_argument("--meta-file", default="", help="Onceden cozulmus global-metadata.dat yolu")
    parser.add_argument("--offsets", default="", help="Karsilastirilacak mevcut offsets.hpp yolu")
    parser.add_argument("--out", default="", help="Cikti klasoru (varsayilan: Masaustu)")
    args = parser.parse_args()

    game_dir = find_game_dir(args.game_dir)
    if game_dir is None:
        print("[x] ROB RUN oyun klasoru bulunamadi.", file=sys.stderr)
        return 2

    ga_path = game_dir / "GameAssembly.dll"
    meta_path = Path(args.meta_file) if args.meta_file else locate_metadata(game_dir)
    if not ga_path.is_file() or meta_path is None or not meta_path.is_file():
        print(f"[x] GameAssembly.dll veya global-metadata.dat bulunamadi: {game_dir}", file=sys.stderr)
        return 2

    offsets_hpp_path = Path(args.offsets) if args.offsets else (Path(__file__).resolve().parent.parent / "game" / "offsets.hpp")
    old_offsets = parse_existing_offsets_hpp(offsets_hpp_path)

    print(f"[*] Oyun klasoru : {game_dir}")
    print(f"[*] Metadata     : {meta_path}")

    meta_raw = meta_path.read_bytes()
    disk_magic = struct.unpack_from("<I", meta_raw, 0)[0] if len(meta_raw) >= 4 else 0
    dumped_from_ram = False

    if disk_magic != MAGIC:
        sig_ascii = "".join(chr(b) if 32 <= b < 127 else "." for b in meta_raw[:4])
        print(f"[!] Diskteki metadata sifreli/paketli gorunuyor: magic=0x{disk_magic:08X} ('{sig_ascii}')")
        print(f"[*] Disk basligi (ilk 64 byte): {meta_raw[:64].hex(' ')}")
        try:
            meta_raw = dump_decrypted_metadata_from_ram()
            dumped_from_ram = True
        except Exception as exc:
            print(f"\n[x] RAM dump basarisiz: {exc}", file=sys.stderr)
            return 1

    print("[*] IL2CPP siniflari ve tum alanlar (filtresiz) ayiklaniyor...")
    version, reg_rva, classes = dump_game(ga_path, meta_raw)
    print(f"[+] Metadata v{version} | Registration RVA: 0x{reg_rva:X} | Toplam Sinif: {len(classes):,}")

    base = Path(args.out) if args.out else desktop_dir()
    stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = base / f"RobRun_ESP_Aimbot_Dump_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)

    if dumped_from_ram:
        dec_path = out_dir / "global-metadata_decrypted.dat"
        dec_path.write_bytes(meta_raw)
        print(f"[+] Cozulmus metadata kaydedildi: {dec_path.name}")

    all_cs = out_dir / "all_classes_dump.cs"
    write_cs_dump(all_cs, f"ROB RUN Tum Siniflar (Metadata v{version}, Reg 0x{reg_rva:X})", classes)

    target_classes = [
        c for c in classes
        if any(pat.lower() in c.full_name.lower() for pat in TARGET_CLASS_PATTERNS)
    ]
    ea_cs = out_dir / "esp_aimbot_classes.cs"
    write_cs_dump(ea_cs, "ROB RUN ESP & Aimbot Ilgili Tum Siniflar (Filtresiz)", target_classes)

    hpp_lines = [
        "// ROB RUN - ESP & Aimbot Otomatik Offset Raporu",
        f"// Tarih: {_dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Metadata v{version} | Reg RVA: 0x{reg_rva:X}",
        "#pragma once",
        "#include <cstdint>",
        "",
        "namespace offsets {",
    ]
    diff_lines = [
        "=== ESP & AIMBOT OFFSET KARSILASTIRMA RAPORU ===",
        f"Metadata: v{version} | Reg RVA: 0x{reg_rva:X}",
        "",
    ]

    changed_cnt = 0
    same_cnt = 0
    missing_cnt = 0
    current_ns = None

    for ns, const_name, cls_hints, fld_hints in OFFSET_MAPPINGS:
        if ns != current_ns:
            if current_ns is not None:
                hpp_lines.append("}")
                hpp_lines.append("")
            hpp_lines.append(f"namespace {ns} {{")
            current_ns = ns

        cls_list = match_class(classes, cls_hints)
        hit = match_field(cls_list, fld_hints)
        old_val = old_offsets.get((ns, const_name))

        if hit is not None:
            cls, fld = hit
            status = "YENI"
            if old_val is not None:
                if old_val == fld.offset:
                    status = "AYNI"
                    same_cnt += 1
                else:
                    status = f"DEGISTI (eski: 0x{old_val:X})"
                    changed_cnt += 1
            hpp_lines.append(
                f"    constexpr uint64_t {const_name:<28} = 0x{fld.offset:X};  // [{status}] {cls.full_name}.{fld.name} ({fld.type_name}, {fld.kind})"
            )
            diff_lines.append(f"[{status:<22}] {ns}::{const_name:<28} -> 0x{fld.offset:X}  ({cls.name}.{fld.name})")
        else:
            missing_cnt += 1
            fallback = f"0x{old_val:X}" if old_val is not None else "0x0"
            hpp_lines.append(
                f"    constexpr uint64_t {const_name:<28} = {fallback};  // [BULUNAMADI - esp_aimbot_classes.cs icinden elle bakin]"
            )
            diff_lines.append(f"[BULUNAMADI            ] {ns}::{const_name:<28} -> eski={fallback} (sinif aday: {len(cls_list)})")

    if current_ns is not None:
        hpp_lines.append("}")
    hpp_lines.append("} // namespace offsets")

    hpp_out = out_dir / "esp_aimbot_offsets.hpp"
    diff_out = out_dir / "diff_report.txt"
    hpp_out.write_text("\n".join(hpp_lines) + "\n", encoding="utf-8", newline="\n")
    diff_out.write_text("\n".join(diff_lines) + "\n", encoding="utf-8", newline="\n")

    print("")
    print(f"[ok] Dump tamamlandi -> {out_dir}")
    print(f"     * Ayni: {same_cnt} | DEGISTI: {changed_cnt} | Bulunamadi: {missing_cnt}")
    print(f"     * C++ Offset Dosyasi : {hpp_out.name}")
    print(f"     * Karsilastirma      : {diff_out.name}")
    print(f"     * ESP/Aimbot Sinif   : {ea_cs.name} ({len(target_classes)} sinif)")
    print(f"     * Tum Oyun Siniflari : {all_cs.name} ({len(classes):,} sinif)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())