"""كاتب صور اختبار بالبايثون، من غير root ومن غير أي أداة خارجية.

الغرض إننا نعمل الحالات اللي مستحيل نعملها بأدوات جاهزة: مدخل محذوف وكتلته لسه
سليمة، ومدخل تاني كتلته اتكتب عليها. كل بايت هنا مكتوب بوعي، والمواصفات مذكورة
جنب كل بنية.
"""

from __future__ import annotations

import struct
import uuid
import zlib

SECTOR = 512


def _crc(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def mbr_image(path, partitions, size=SECTOR * 64):
    """صورة فيها MBR بسيط. partitions = [(type, start_lba, sectors), ...] بحد أقصى 4."""
    image = bytearray(size)
    for index, (ptype, start, sectors) in enumerate(partitions[:4]):
        offset = 446 + index * 16
        image[offset] = 0x00
        image[offset + 4] = ptype
        struct.pack_into("<II", image, offset + 8, start, sectors)
    struct.pack_into("<H", image, 510, 0xAA55)
    with open(path, "wb") as handle:
        handle.write(image)
    return path


def gpt_image(path, partitions, total_sectors=64):
    """صورة فيها GPT سليم مع CRC صح. partitions = [(name, first_lba, last_lba), ...]."""
    size = total_sectors * SECTOR
    image = bytearray(size)
    # MBR حماية: قسم واحد من النوع 0xEE بيغطي القرص
    image[446 + 4] = 0xEE
    struct.pack_into("<II", image, 446 + 8, 1, total_sectors - 1)
    struct.pack_into("<H", image, 510, 0xAA55)

    entry_size = 128
    entry_count = 8
    entries = bytearray(entry_size * entry_count)
    for index, (name, first_lba, last_lba) in enumerate(partitions):
        offset = index * entry_size
        entries[offset : offset + 16] = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
        entries[offset + 16 : offset + 32] = uuid.uuid4().bytes_le
        struct.pack_into("<QQ", entries, offset + 32, first_lba, last_lba)
        name_bytes = name.encode("utf-16-le")[:72]
        entries[offset + 56 : offset + 56 + len(name_bytes)] = name_bytes

    entries_lba = 2
    image[entries_lba * SECTOR : entries_lba * SECTOR + len(entries)] = entries

    header = bytearray(SECTOR)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<Q", header, 24, 1)
    struct.pack_into("<Q", header, 32, total_sectors - 1)
    struct.pack_into("<Q", header, 40, 6)
    struct.pack_into("<Q", header, 48, total_sectors - 2)
    header[56:72] = uuid.uuid4().bytes_le
    struct.pack_into("<Q", header, 72, entries_lba)
    struct.pack_into("<I", header, 80, entry_count)
    struct.pack_into("<I", header, 84, entry_size)
    struct.pack_into("<I", header, 88, _crc(bytes(entries)))
    struct.pack_into("<I", header, 16, 0)
    struct.pack_into("<I", header, 16, _crc(bytes(header[:92])))
    image[SECTOR : SECTOR * 2] = header

    with open(path, "wb") as handle:
        handle.write(image)
    return path


def fat16_image(path, files, total_sectors=8192, sectors_per_cluster=1):
    """صورة FAT16 مبنية على مواصفة Microsoft FAT.

    files = [{"name": "HELLO.TXT", "data": b"...", "deleted": True/False}, ...]
    كل ملف بياخد كتل متجاورة من أول الكتل الحرة.
    """
    bytes_per_sector = 512
    reserved = 1
    fats = 1
    root_entries = 512
    root_sectors = (root_entries * 32 + bytes_per_sector - 1) // bytes_per_sector
    fat_size = 32  # 16384 بايت = 8192 مدخل، أكتر من عدد الكتل
    cluster_size = bytes_per_sector * sectors_per_cluster
    data_sectors = total_sectors - reserved - fats * fat_size - root_sectors
    cluster_count = data_sectors // sectors_per_cluster
    size = total_sectors * bytes_per_sector
    image = bytearray(size)

    boot = bytearray(bytes_per_sector)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", boot, 11, bytes_per_sector)
    boot[13] = sectors_per_cluster
    struct.pack_into("<H", boot, 14, reserved)
    boot[16] = fats
    struct.pack_into("<H", boot, 17, root_entries)
    struct.pack_into("<H", boot, 19, total_sectors if total_sectors < 65536 else 0)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, fat_size)
    struct.pack_into("<H", boot, 24, 32)
    struct.pack_into("<H", boot, 26, 64)
    struct.pack_into("<I", boot, 28, 0)
    struct.pack_into("<I", boot, 32, total_sectors if total_sectors >= 65536 else 0)
    boot[36] = 0x80
    boot[38] = 0x29
    struct.pack_into("<I", boot, 39, 0x12345678)
    boot[43:54] = b"NO NAME    "
    boot[54:62] = b"FAT16   "
    boot[510:512] = b"\x55\xaa"
    image[0:bytes_per_sector] = boot

    fat_offset = reserved * bytes_per_sector
    root_offset = fat_offset + fats * fat_size * bytes_per_sector
    data_offset = root_offset + root_sectors * bytes_per_sector
    fat = bytearray(fat_size * bytes_per_sector)
    struct.pack_into("<H", fat, 0, 0xFFF8)
    struct.pack_into("<H", fat, 2, 0xFFFF)

    next_cluster = 2
    for index, item in enumerate(files):
        data = item["data"]
        clusters = max(1, (len(data) + cluster_size - 1) // cluster_size)
        first = next_cluster
        for offset in range(clusters):
            cluster = first + offset
            chunk = data[offset * cluster_size : (offset + 1) * cluster_size]
            start = data_offset + (cluster - 2) * cluster_size
            image[start : start + len(chunk)] = chunk
            if not item.get("deleted"):
                value = cluster + 1 if offset < clusters - 1 else 0xFFFF
                struct.pack_into("<H", fat, cluster * 2, value)
        entry = bytearray(32)
        base, _, extension = item["name"].partition(".")
        entry[0:8] = base.upper().ljust(8)[:8].encode("ascii")
        entry[8:11] = extension.upper().ljust(3)[:3].encode("ascii")
        entry[11] = 0x20
        struct.pack_into("<H", entry, 26, first)
        struct.pack_into("<I", entry, 28, len(data))
        if item.get("deleted"):
            entry[0] = 0xE5
        start = root_offset + index * 32
        image[start : start + 32] = entry
        next_cluster = first + clusters

    image[fat_offset : fat_offset + len(fat)] = fat
    with open(path, "wb") as handle:
        handle.write(image)
    return path


def fat16_occupy_cluster(path, cluster, fat_size=32):
    """بيحجز كتلة واحدة في جدول FAT كأن ملف تاني خدها."""
    with open(path, "r+b") as handle:
        handle.seek(512 + cluster * 2)
        handle.write(struct.pack("<H", 0xFFFF))


def disk_with_partition(path, volume_path, ptype=0x0E):
    """بيلفّ مجسم ملفات واحد جوه صورة فيها MBR، زي ما بيحصل في قرص حقيقي."""
    with open(volume_path, "rb") as handle:
        volume = handle.read()
    sectors = (len(volume) + SECTOR - 1) // SECTOR
    disk = bytearray(SECTOR + sectors * SECTOR)
    disk[SECTOR : SECTOR + len(volume)] = volume
    entry = 446
    disk[entry + 4] = ptype
    struct.pack_into("<II", disk, entry + 8, 1, sectors)
    struct.pack_into("<H", disk, 510, 0xAA55)
    with open(path, "wb") as handle:
        handle.write(disk)
    return path
