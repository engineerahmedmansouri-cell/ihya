"""FAT12 / FAT16 / FAT32: قراءة المدخلات المحذوفة واسترجاع بياناتها.

المرجع: مواصفة Microsoft FAT (FAT: General Overview of On-Disk Format, النسخة 1.03).
البنى المستخدمة هنا كلها من المواصفة: BPB في قطاع الإقلاع، جدول FAT، ومجموعة
المدخلات 32 بايت. الحقول اللي المواصفة بتسيبها لتنفيذ معين مكتوب جنبها «غير مؤكد»
بدل ما نفترض سلوك.

قاعدة الاسترجاع: المدخل المحذوف أول بايت فيه 0xE5. جدول FAT بيرجّع كتل الملف
المحذوف للحجم الحر، فسلسلة الكتل بتضيع غالبًا. عشان كده بنقرا الكتل المتجاورة
من كتلة البداية على قد الحجم، وبنقول «سليم» بس لو كل الكتل اللي قاربناها كانت
حرة. أي كتلة محجوزة في النص = «جزئي» وبنقول عند أنهي كتلة.
"""

from __future__ import annotations

import hashlib
import struct

SECTOR = 512
DELETED_MARKER = 0xE5
ATTR_LFN = 0x0F
ATTR_DIRECTORY = 0x10
ATTR_VOLUME_ID = 0x08

FAT12_EOC = 0xFF8
FAT16_EOC = 0xFFF8
FAT32_EOC = 0x0FFFFFF8


class FatError(Exception):
    pass


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


class FatVolume:
    """مجسم FAT واحد جوه صورة. كل القراءات بتمر عن DiskImage.read_at."""

    def __init__(self, image, offset=0):
        self.image = image
        self.offset = offset
        boot = image.read_at(offset, SECTOR)
        if boot[510:512] != b"\x55\xaa":
            raise FatError("توقيع قطاع الإقلاع مش موجود (0x55aa)")
        self.bytes_per_sector = _u16(boot, 11)
        self.sectors_per_cluster = boot[13]
        self.reserved_sectors = _u16(boot, 14)
        self.fat_count = boot[16]
        self.root_entry_count = _u16(boot, 17)
        self.total_sectors_16 = _u16(boot, 19)
        self.fat_size_16 = _u16(boot, 22)
        self.total_sectors_32 = _u32(boot, 32)
        self.fat_size_32 = _u32(boot, 36)
        self.root_cluster = _u32(boot, 44)
        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            raise FatError(f"حجم القطاع غير مدعوم: {self.bytes_per_sector}")
        if self.sectors_per_cluster == 0:
            raise FatError("عدد قطاعات الكتلة صفر، وده غير صالح")
        self.fat_size = self.fat_size_16 or self.fat_size_32
        self.total_sectors = self.total_sectors_16 or self.total_sectors_32
        if not self.fat_size or not self.total_sectors:
            raise FatError("BPB ناقص: حجم FAT أو عدد القطاعات صفر")
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.fat_offset = offset + self.reserved_sectors * self.bytes_per_sector
        self.root_dir_offset = self.fat_offset + self.fat_count * self.fat_size * self.bytes_per_sector
        self.root_dir_sectors = (self.root_entry_count * 32 + self.bytes_per_sector - 1) // self.bytes_per_sector
        self.data_offset = self.root_dir_offset + self.root_dir_sectors * self.bytes_per_sector
        self.data_sectors = self.total_sectors - (
            self.reserved_sectors + self.fat_count * self.fat_size + self.root_dir_sectors
        )
        self.cluster_count = self.data_sectors // self.sectors_per_cluster
        if self.cluster_count < 4085:
            self.kind = "fat12"
        elif self.cluster_count < 65525:
            self.kind = "fat16"
        else:
            self.kind = "fat32"

    # -- جدول FAT -------------------------------------------------------
    def _fat_bytes(self, length=None):
        length = length or self.fat_size * self.bytes_per_sector
        return self.image.read_at(self.fat_offset, length)

    def fat_entry(self, cluster):
        """قيمة الكتلة في جدول FAT، بصيغة موحّدة."""
        if self.kind == "fat12":
            offset = cluster + cluster // 2
            data = self.image.read_at(self.fat_offset + offset, 2)
            value = struct.unpack_from("<H", data)[0]
            return value >> 4 if cluster & 1 else value & 0x0FFF
        if self.kind == "fat16":
            return _u16(self.image.read_at(self.fat_offset + cluster * 2, 2), 0)
        return _u32(self.image.read_at(self.fat_offset + cluster * 4, 4), 0) & 0x0FFFFFFF

    def is_free(self, cluster):
        return self.fat_entry(cluster) == 0

    def is_end(self, cluster):
        value = self.fat_entry(cluster)
        if self.kind == "fat12":
            return value >= FAT12_EOC
        if self.kind == "fat16":
            return value >= FAT16_EOC
        return value >= FAT32_EOC

    # -- الكتل ----------------------------------------------------------
    def cluster_offset(self, cluster):
        if cluster < 2:
            raise FatError(f"رقم كتلة غير صالح: {cluster}")
        return self.data_offset + (cluster - 2) * self.cluster_size

    def read_cluster(self, cluster):
        return self.image.read_at(self.cluster_offset(cluster), self.cluster_size)

    # -- المدخلات -------------------------------------------------------
    def _root_dir_bytes(self):
        if self.kind == "fat32":
            return self._chain_bytes(self.root_cluster)
        return self.image.read_at(self.root_dir_offset, self.root_dir_sectors * self.bytes_per_sector)

    def _chain_bytes(self, first_cluster, limit_clusters=4096):
        data = b""
        cluster = first_cluster
        seen = set()
        while cluster and cluster not in seen and len(seen) < limit_clusters:
            seen.add(cluster)
            data += self.read_cluster(cluster)
            if self.is_end(cluster):
                break
            cluster = self.fat_entry(cluster)
        return data

    @staticmethod
    def entry_name(raw_name, first_byte):
        name = bytearray(raw_name)
        if first_byte == DELETED_MARKER:
            name[0:1] = b"_"
        base = bytes(name[0:8]).decode("cp437", errors="replace").rstrip()
        extension = bytes(name[8:11]).decode("cp437", errors="replace").rstrip()
        return f"{base}.{extension}" if extension else base

    def entries(self):
        """كل مدخلات الجذر (من غير مدخلات الاسم الطويل)."""
        data = self._root_dir_bytes()
        result = []
        for offset in range(0, len(data) - 31, 32):
            chunk = data[offset : offset + 32]
            first = chunk[0]
            if first == 0x00:
                break
            if first == DELETED_MARKER and chunk[11] == ATTR_LFN:
                continue
            attr = chunk[11]
            if attr == ATTR_LFN or attr & ATTR_VOLUME_ID:
                continue
            deleted = first == DELETED_MARKER
            result.append(
                {
                    "name": self.entry_name(chunk[0:11], first),
                    "name_note": (
                        "أول حرف من الاسم ضاع: الحذف في FAT بيكتب 0xE5 مكانه"
                        if deleted
                        else ""
                    ),
                    "raw_name": chunk[0:11],
                    "attr": attr,
                    "is_directory": bool(attr & ATTR_DIRECTORY),
                    "deleted": deleted,
                    "first_cluster": _u16(chunk, 26) | (_u16(chunk, 20) << 16 if self.kind == "fat32" else 0),
                    "size": _u32(chunk, 28),
                }
            )
        return result

    def deleted_files(self):
        return [entry for entry in self.entries() if entry["deleted"] and not entry["is_directory"]]

    # -- الاسترجاع ------------------------------------------------------
    def recover(self, entry):
        """يرجع dict فيه data وstatus وreason وsha256."""
        size = entry["size"]
        if size == 0:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "المدخل بيقول إن حجم الملف صفر، فمفيش بيانات تسترجع",
                "sha256": hashlib.sha256(b"").hexdigest(),
            }
        cluster = entry["first_cluster"]
        if cluster < 2:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "مدخل الملف مش بيشاور على كتلة بداية صالحة",
                "sha256": hashlib.sha256(b"").hexdigest(),
            }
        needed = (size + self.cluster_size - 1) // self.cluster_size
        chunks = []
        taken = []
        lost_at = None
        for index in range(needed):
            current = cluster + index
            if current - 2 >= self.cluster_count:
                lost_at = index
                break
            if not self.is_free(current):
                lost_at = index
                break
            chunks.append(self.read_cluster(current))
            taken.append(current)
        data = b"".join(chunks)[:size]
        status, reason = self._verdict(size, len(chunks), needed, lost_at, taken)
        return {
            "data": data,
            "status": status,
            "reason": reason,
            "sha256": hashlib.sha256(data).hexdigest(),
            "clusters": taken,
        }

    def _verdict(self, size, got, needed, lost_at, taken):
        if got == 0:
            return (
                "unrecoverable",
                f"كتلة البداية مستخدمة بالفعل بواسطة ملف تاني، فمفيش أي جزء من البيانات متاح",
            )
        if lost_at is None and got == needed:
            return (
                "intact",
                f"الملف اتسترجع كامل ({got} كتلة متجاورة، كلها حرة في جدول FAT)",
            )
        return (
            "partial",
            f"اتسترجع {got} من {needed} كتلة ({len(taken)} كتلة مقروءة)، "
            f"والكتلة رقم {lost_at + 1} في تسلسل الملف محجوزة لملف تاني",
        )
