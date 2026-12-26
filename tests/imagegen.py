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


# -- exFAT --------------------------------------------------------------
def _exfat_entry(entry_type, secondary_count, attributes, stream, names):
    """بيبني مجموعة مدخلات exFAT: مدخل ملف + امتداد البيانات + مدخلات الاسم."""
    file_entry = bytearray(32)
    file_entry[0] = entry_type
    file_entry[1] = secondary_count
    struct.pack_into("<H", file_entry, 4, attributes)

    stream_entry = bytearray(32)
    stream_entry[0] = stream["type"]
    stream_entry[1] = stream["flags"]
    stream_entry[3] = stream["name_length"]
    struct.pack_into("<Q", stream_entry, 8, stream["data_length"])
    struct.pack_into("<I", stream_entry, 20, stream["first_cluster"])
    struct.pack_into("<Q", stream_entry, 24, stream["data_length"])

    name_entries = []
    for piece in names:
        entry = bytearray(32)
        entry[0] = 0x41 if entry_type == 0x05 else 0xC1
        entry[1] = stream["flags"]
        encoded = piece.encode("utf-16-le")
        entry[2 : 2 + len(encoded)] = encoded
        name_entries.append(bytes(entry))

    return bytes(file_entry) + bytes(stream_entry) + b"".join(name_entries)


def _split_name(name):
    return [name[i : i + 15] for i in range(0, len(name), 15)]


def make_exfat_image(path, cluster_size=512, cluster_count=64, files=()):
    """بيكتب صورة exFAT صغيرة: قطاع إقلاع، جدول FAT، خريطة تخصيص، وجذر.

    files: قايمة dicts فيها name, data, deleted, first_cluster, allocated
    (allocated=False معناها إن الكتل بتاعة الملف حرّة في الخريطة = ملف محذوف لسه
    بياناته موجودة).
    """
    bytes_per_sector = 512
    sectors_per_cluster = cluster_size // bytes_per_sector
    fat_sector = 4
    fat_sectors = 8
    heap_sector = fat_sector + fat_sectors
    root_cluster = 2
    bitmap_cluster = 3

    image = bytearray(heap_sector * bytes_per_sector + cluster_count * cluster_size)
    boot = bytearray(bytes_per_sector)
    boot[0:3] = b"\xeb\x76\x90"
    boot[3:11] = b"EXFAT   "
    struct.pack_into("<Q", boot, 64, 0)                     # PartitionOffset
    struct.pack_into("<Q", boot, 72, len(image) // bytes_per_sector)  # VolumeLength
    struct.pack_into("<I", boot, 80, fat_sector)            # FatOffset
    struct.pack_into("<I", boot, 84, fat_sectors)           # FatLength
    struct.pack_into("<I", boot, 88, heap_sector)           # ClusterHeapOffset
    struct.pack_into("<I", boot, 92, cluster_count)         # ClusterCount
    struct.pack_into("<I", boot, 96, root_cluster)          # FirstClusterOfRootDirectory
    struct.pack_into("<I", boot, 100, 0x12345678)           # VolumeSerialNumber
    struct.pack_into("<H", boot, 104, 0x0100)               # FileSystemRevision
    boot[108] = 9                                           # 512 بايت للقطاع
    boot[109] = sectors_per_cluster.bit_length() - 1        # 2^shift قطاع للكتلة
    boot[110] = 1                                           # NumberOfFats
    boot[111] = 0x80
    boot[112] = 0xFF
    boot[510:512] = b"\x55\xaa"
    image[0:bytes_per_sector] = boot

    def cluster_offset(cluster):
        return heap_sector * bytes_per_sector + (cluster - 2) * cluster_size

    fat = bytearray(fat_sectors * bytes_per_sector)
    struct.pack_into("<I", fat, 0, 0xFFFFFFF8)
    struct.pack_into("<I", fat, 4, 0xFFFFFFFF)
    struct.pack_into("<I", fat, root_cluster * 4, 0xFFFFFFFF)
    struct.pack_into("<I", fat, bitmap_cluster * 4, 0xFFFFFFFF)
    image[fat_sector * bytes_per_sector : (fat_sector + fat_sectors) * bytes_per_sector] = fat

    bitmap = bytearray((cluster_count + 7) // 8)
    for cluster in (root_cluster, bitmap_cluster):
        index = cluster - 2
        bitmap[index // 8] |= 1 << (index % 8)

    directory = bytearray(cluster_size)
    cursor = 0
    for spec in files:
        data = spec["data"]
        first_cluster = spec["first_cluster"]
        if spec.get("allocated", False):
            needed = max(1, (len(data) + cluster_size - 1) // cluster_size)
            for cluster in range(first_cluster, first_cluster + needed):
                index = cluster - 2
                bitmap[index // 8] |= 1 << (index % 8)
        if not spec.get("deleted", False):
            needed = max(1, (len(data) + cluster_size - 1) // cluster_size)
            for cluster in range(first_cluster, first_cluster + needed):
                index = cluster - 2
                bitmap[index // 8] |= 1 << (index % 8)
        if data:
            start = cluster_offset(first_cluster)
            image[start : start + len(data)] = data
        names = _split_name(spec["name"])
        stream = {
            "type": 0x40 if spec.get("deleted") else 0xC0,
            "flags": 0x03 if spec.get("no_fat_chain", True) else 0x01,
            "name_length": len(spec["name"]),
            "data_length": len(data),
            "first_cluster": first_cluster,
        }
        entry = _exfat_entry(
            0x05 if spec.get("deleted") else 0x85,
            1 + len(names),
            spec.get("attributes", 0x20),
            stream,
            names,
        )
        directory[cursor : cursor + len(entry)] = entry
        cursor += len(entry)

    bitmap_entry = bytearray(32)
    bitmap_entry[0] = 0x81
    bitmap_entry[1] = 0
    struct.pack_into("<I", bitmap_entry, 20, bitmap_cluster)
    struct.pack_into("<Q", bitmap_entry, 24, len(bitmap))
    directory[cursor : cursor + 32] = bytes(bitmap_entry)

    start = cluster_offset(root_cluster)
    image[start : start + cluster_size] = directory
    start = cluster_offset(bitmap_cluster)
    image[start : start + len(bitmap)] = bytes(bitmap)

    with open(path, "wb") as handle:
        handle.write(image)
    return path


# -- NTFS ---------------------------------------------------------------
NTFS_SECTOR = 512
NTFS_RECORD = 1024


def _ntfs_resident(attr_type, value, name=""):
    name_bytes = name.encode("utf-16-le")
    header = 24
    name_offset = header if name_bytes else 0
    value_offset = header + len(name_bytes)
    total = (value_offset + len(value) + 7) & ~7
    buf = bytearray(total)
    struct.pack_into("<I", buf, 0, attr_type)
    struct.pack_into("<I", buf, 4, total)
    buf[8] = 0
    buf[9] = len(name)
    struct.pack_into("<H", buf, 10, name_offset)
    struct.pack_into("<I", buf, 16, len(value))
    struct.pack_into("<H", buf, 20, value_offset)
    buf[name_offset : name_offset + len(name_bytes)] = name_bytes
    buf[value_offset : value_offset + len(value)] = value
    return bytes(buf)


def _ntfs_nonresident(attr_type, runs, real_size, allocated_size):
    header = 64
    total = (header + len(runs) + 7) & ~7
    buf = bytearray(total)
    struct.pack_into("<I", buf, 0, attr_type)
    struct.pack_into("<I", buf, 4, total)
    buf[8] = 1
    struct.pack_into("<Q", buf, 16, 0)
    struct.pack_into("<Q", buf, 24, max(0, allocated_size // NTFS_SECTOR - 1))
    struct.pack_into("<H", buf, 32, header)
    struct.pack_into("<Q", buf, 40, allocated_size)
    struct.pack_into("<Q", buf, 48, real_size)
    struct.pack_into("<Q", buf, 56, real_size)
    buf[header : header + len(runs)] = runs
    return bytes(buf)


def _ntfs_runs(first_lcn, clusters):
    """data run واحد متجاور: هيدر 0x11 وبعده الطول وبعده الإزاحة."""
    return bytes([0x11, clusters, first_lcn & 0xFF, 0x00])


def _ntfs_file_name(parent, name, real_size, allocated_size, namespace=1):
    name_bytes = name.encode("utf-16-le")
    value = bytearray(66 + len(name_bytes))
    struct.pack_into("<Q", value, 0, parent)
    struct.pack_into("<Q", value, 40, allocated_size)
    struct.pack_into("<Q", value, 48, real_size)
    struct.pack_into("<I", value, 56, 0x20)
    value[64] = len(name)
    value[65] = namespace
    value[66 : 66 + len(name_bytes)] = name_bytes
    return bytes(value)


def _ntfs_record(flags, attributes):
    record = bytearray(NTFS_RECORD)
    record[0:4] = b"FILE"
    struct.pack_into("<H", record, 4, 0x30)      # Update Sequence Array offset
    struct.pack_into("<H", record, 6, 3)         # USN + قطاعين
    struct.pack_into("<H", record, 16, 1)        # sequence number
    struct.pack_into("<H", record, 18, 1)        # hard link count
    struct.pack_into("<H", record, 20, 0x38)     # first attribute offset
    struct.pack_into("<H", record, 22, flags)
    struct.pack_into("<I", record, 28, NTFS_RECORD)
    cursor = 0x38
    for attribute in attributes:
        record[cursor : cursor + len(attribute)] = attribute
        cursor += len(attribute)
    struct.pack_into("<I", record, cursor, 0xFFFFFFFF)
    cursor += 4
    struct.pack_into("<I", record, 24, cursor)   # used size
    usn = b"\xaa\xbb"
    record[0x30:0x32] = usn
    record[0x32:0x34] = record[510:512]
    record[0x34:0x36] = record[NTFS_RECORD - 2 : NTFS_RECORD]
    record[510:512] = usn
    record[NTFS_RECORD - 2 : NTFS_RECORD] = usn
    return bytes(record)


def make_ntfs_image(path, cluster_count=160, files=(), allocated_extra=()):
    """صورة NTFS صغيرة: قطاع إقلاع، MFT، $Bitmap، وسجلات ملفات.

    files: dicts فيها name, data, deleted, resident, first_lcn
    allocated_extra: أرقام كتل بتتحسب محجوزة في $Bitmap (عشان حالة «جزئي»).
    """
    bytes_per_sector = NTFS_SECTOR
    cluster_size = bytes_per_sector
    mft_lcn = 4
    mft_records = 24
    mft_bytes = mft_records * NTFS_RECORD
    total_size = cluster_count * cluster_size
    if mft_lcn * cluster_size + mft_bytes > total_size:
        raise ValueError("الصورة صغيرة على MFT")

    image = bytearray(total_size)
    boot = bytearray(bytes_per_sector)
    boot[0:3] = b"\xeb\x52\x90"
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 11, bytes_per_sector)
    boot[13] = 1
    struct.pack_into("<Q", boot, 40, cluster_count)
    struct.pack_into("<Q", boot, 48, mft_lcn)
    struct.pack_into("<Q", boot, 56, mft_lcn + 2)
    struct.pack_into("<b", boot, 64, -10)        # سجل = 2^10 = 1024 بايت
    struct.pack_into("<b", boot, 68, 1)
    boot[510:512] = b"\x55\xaa"
    image[0:bytes_per_sector] = boot

    allocated = set(range(0, mft_lcn + (mft_bytes + cluster_size - 1) // cluster_size))
    allocated.update(allocated_extra)

    records = {}
    # السجلات الأساسية: 0 = $MFT، 6 = $Bitmap، 5 = الجذر
    records[0] = _ntfs_record(0x0001, [_ntfs_resident(0x30, _ntfs_file_name(5, "$MFT", mft_bytes, mft_bytes))])
    records[5] = _ntfs_record(
        0x0003, [_ntfs_resident(0x30, _ntfs_file_name(5, ".", 0, 0, namespace=3))]
    )

    index = 8
    for spec in files:
        data = spec["data"]
        name_value = _ntfs_file_name(5, spec["name"], len(data), len(data))
        attributes = [_ntfs_resident(0x30, name_value)]
        if spec.get("resident", False):
            attributes.append(_ntfs_resident(0x80, data))
        else:
            clusters = max(1, (len(data) + cluster_size - 1) // cluster_size)
            first_lcn = spec["first_lcn"]
            attributes.append(
                _ntfs_nonresident(0x80, _ntfs_runs(first_lcn, clusters), len(data), clusters * cluster_size)
            )
            start = first_lcn * cluster_size
            image[start : start + len(data)] = data
            if not spec.get("deleted", False):
                allocated.update(range(first_lcn, first_lcn + clusters))
        records[index] = _ntfs_record(
            0x0001 if not spec.get("deleted", False) else 0x0000, attributes
        )
        index += 1

    # $Bitmap: بت لكل كتلة، والقيمة 1 معناها محجوزة
    bitmap = bytearray((cluster_count + 7) // 8)
    for cluster in allocated:
        if cluster < cluster_count:
            bitmap[cluster // 8] |= 1 << (cluster % 8)
    records[6] = _ntfs_record(0x0001, [_ntfs_resident(0x80, bytes(bitmap))])

    for record_index, record in records.items():
        start = mft_lcn * cluster_size + record_index * NTFS_RECORD
        image[start : start + NTFS_RECORD] = record

    with open(path, "wb") as handle:
        handle.write(image)
    return path
