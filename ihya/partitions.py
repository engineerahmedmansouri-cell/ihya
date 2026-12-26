"""قراءة جدول الأقسام: MBR وGPT.

MBR: بايت 446 فيه أربع مدخلات، كل واحد 16 بايت، والتوقيع 0x55AA في آخر قطاع الإقلاع.
GPT: قطاع حماية من نوع 0xEE في الـMBR، ورأس "EFI PART" في القطاع 1، ومصفوفة مدخلات.
كل حاجة هنا قراءة فقط، وكل تحقق فاشل بيرجع سبب مطبوع مش تخمين.
"""

from __future__ import annotations

import struct
import uuid
import zlib

SECTOR = 512
MBR_SIGNATURE = 0xAA55
GPT_SIGNATURE = b"EFI PART"
GPT_PROTECTIVE_TYPE = 0xEE


class PartitionError(Exception):
    pass


def _guid(raw):
    return str(uuid.UUID(bytes_le=raw))


def read_mbr(image):
    """يرجع (مدخلات الأقسام، السبب لو فيه مشكلة)."""
    sector = image.read_at(0, SECTOR)
    signature = struct.unpack_from("<H", sector, 510)[0]
    if signature != MBR_SIGNATURE:
        return [], f"توقيع MBR مش موجود (0x{signature:04x} بدل 0xaa55)"
    entries = []
    for index in range(4):
        offset = 446 + index * 16
        status, ptype = sector[offset], sector[offset + 4]
        lba_start, sectors = struct.unpack_from("<II", sector, offset + 8)
        if ptype == 0 and sectors == 0:
            continue
        entries.append(
            {
                "index": index + 1,
                "type": ptype,
                "bootable": status == 0x80,
                "start_lba": lba_start,
                "sectors": sectors,
                "offset": lba_start * SECTOR,
                "size": sectors * SECTOR,
            }
        )
    if not entries:
        return [], "MBR سليم بس مفيش أي قسم فيه"
    return entries, ""


def read_gpt(image):
    """يقرا رأس GPT ومصفوفة المدخلات، ويتحقق من الـCRC. بيرجع (رأس، مدخلات، سبب)."""
    header = image.read_at(SECTOR, SECTOR)
    if header[0:8] != GPT_SIGNATURE:
        return None, [], "رأس GPT مش موجود (توقيع EFI PART مش مقروء)"
    header_size = struct.unpack_from("<I", header, 12)[0]
    if header_size < 92 or header_size > SECTOR:
        return None, [], f"حجم رأس GPT غير منطقي: {header_size}"
    stored_crc = struct.unpack_from("<I", header, 16)[0]
    check = bytearray(header[:header_size])
    struct.pack_into("<I", check, 16, 0)
    if zlib.crc32(bytes(check)) & 0xFFFFFFFF != stored_crc:
        return None, [], "CRC رأس GPT مش مطابق، فالمحتوى مش موثوق"
    current_lba, backup_lba = struct.unpack_from("<QQ", header, 24)
    first_usable, last_usable = struct.unpack_from("<QQ", header, 40)
    entries_lba = struct.unpack_from("<Q", header, 72)[0]
    entry_count, entry_size = struct.unpack_from("<II", header, 80)
    entries_crc = struct.unpack_from("<I", header, 88)[0]
    if entry_size < 128 or entry_size % 8:
        return None, [], f"حجم مدخل GPT غير منطقي: {entry_size}"
    raw = image.read_at(entries_lba * SECTOR, entry_count * entry_size)
    if zlib.crc32(raw) & 0xFFFFFFFF != entries_crc:
        return None, [], "CRC مصفوفة مدخلات GPT مش مطابق"
    entries = []
    for index in range(entry_count):
        chunk = raw[index * entry_size : (index + 1) * entry_size]
        type_guid = _guid(chunk[0:16])
        if type_guid == "00000000-0000-0000-0000-000000000000":
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", chunk, 32)
        name = chunk[56:128].decode("utf-16-le", errors="replace").rstrip("\x00")
        entries.append(
            {
                "index": index + 1,
                "type_guid": type_guid,
                "partition_guid": _guid(chunk[16:32]),
                "first_lba": first_lba,
                "last_lba": last_lba,
                "offset": first_lba * SECTOR,
                "size": (last_lba - first_lba + 1) * SECTOR,
                "name": name,
            }
        )
    info = {
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "entry_count": entry_count,
        "entry_size": entry_size,
    }
    if not entries:
        return info, [], "GPT سليم بس مفيش أقسام مستخدمة"
    return info, entries, ""


def read_partitions(image):
    """يحاول GPT الأول، وبعدين MBR. بيرجع dict فيه النوع والأقسام وأي سبب."""
    mbr_entries, mbr_reason = read_mbr(image)
    protective = [entry for entry in mbr_entries if entry["type"] == GPT_PROTECTIVE_TYPE]
    if protective:
        info, entries, reason = read_gpt(image)
        if entries:
            return {"scheme": "gpt", "partitions": entries, "reason": "", "gpt": info}
        return {
            "scheme": "gpt",
            "partitions": [],
            "reason": reason or "GPT موجود بس مفيش أقسام مقروءة",
            "gpt": info,
        }
    if mbr_entries:
        return {"scheme": "mbr", "partitions": mbr_entries, "reason": ""}
    return {"scheme": None, "partitions": [], "reason": mbr_reason or "مفيش جدول أقسام مقروء"}
