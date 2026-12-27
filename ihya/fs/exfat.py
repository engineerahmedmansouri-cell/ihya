"""exFAT: قراءة المدخلات المحذوفة واسترجاع بياناتها.

المرجع: مواصفة Microsoft الرسمية (exFAT File System Specification)، قسم
6 Directory Structure وقسم 3 Main and Backup Boot Sector.

فكرة الحذف في exFAT مختلفة عن FAT: كل مدخل 32 بايت أول حاجة فيه «نوع المدخل»،
وأهم بت فيه هو InUse (بت 0x80). الحذف بيصفّر البت ده بس، فمدخل الملف بيتحول من
0x85 لـ0x05، ومدخل امتداد البيانات من 0xC0 لـ0x40، ومدخل الاسم من 0xC1 لـ0x41.
يعني الاسم والحجم ورقم أول كتلة بيفضلوا زي ما هما — وده اللي بيخلي استرجاع
exFAT أدق من FAT اللي بيمسح أول حرف من الاسم.

قاعدة الحكم: exFAT بيحتفظ بخريطة تخصيص (Allocation Bitmap، مدخل نوعه 0x81)
وكل بت فيها بيقول الكتلة محجوزة ولا حرة. الحكم بيتاخد من الخريطة دي، مش من
جدول FAT، لأن exFAT مابيكتبش سلسلة في FAT للملفات المتجاورة أصلًا.

«غير مؤكد» في الملف ده:
- المواصفة بتقول إن الملف ممكن يتقسم لسلسلة كتل في FAT لو علم NoFatChain
  مش متظبط. إحنا بنقرا السلسلة لو موجودة، ولو لقيناها فاضية (0) بنقرا الكتل
  المتجاورة وبنقول كده صريح في سبب الحكم. المواصفة مش بتقول إيه اللي بيحصل
  للسلسلة وقت الحذف، فده استنتاج مش نص.
- فحص checksum قطاع الإقلاع (Boot Checksum) مش متعمل هنا. المواصفة بتشترطه
  قبل الاعتماد على القطاع، وده ناقص عندنا ومسجّل كقيد.
"""

from __future__ import annotations

import hashlib
import struct

SECTOR = 512
ENTRY_SIZE = 32

ENTRY_FILE = 0x85
ENTRY_STREAM = 0xC0
ENTRY_NAME = 0xC1
ENTRY_BITMAP = 0x81
# بعد إقفال بت InUse بتفضل نفس القيمة من غير 0x80: 0x05 و0x40 و0x41
MASKED_FILE = ENTRY_FILE & 0x7F
MASKED_STREAM = ENTRY_STREAM & 0x7F
MASKED_NAME = ENTRY_NAME & 0x7F
MASKED_BITMAP = ENTRY_BITMAP & 0x7F
INUSE_BIT = 0x80
TYPE_MASK = 0x7F

EXFAT_EOC = 0xFFFFFFF8


class ExfatError(Exception):
    pass


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def looks_like_exfat(boot):
    """التوقيع اللي المواصفة بتحدده: الاسم عند الإزاحة 3 لازم يكون EXFAT ثم مسافات."""
    return len(boot) >= 512 and boot[3:11] == b"EXFAT   " and boot[510:512] == b"\x55\xaa"


class ExfatVolume:
    """مجسم exFAT واحد جوه صورة. كل القراءات بتمر عن DiskImage.read_at."""

    def __init__(self, image, offset=0):
        self.image = image
        self.offset = offset
        boot = image.read_at(offset, SECTOR)
        if not looks_like_exfat(boot):
            raise ExfatError("توقيع exFAT مش موجود (EXFAT عند الإزاحة 3)")
        self.volume_length = _u64(boot, 72)
        self.fat_sector = _u32(boot, 80)
        self.fat_length = _u32(boot, 84)
        self.heap_sector = _u32(boot, 88)
        self.cluster_count = _u32(boot, 92)
        self.root_cluster = _u32(boot, 96)
        self.sector_shift = boot[108]
        self.cluster_shift = boot[109]
        self.fat_count = boot[110]
        if not 9 <= self.sector_shift <= 12:
            raise ExfatError(f"حجم القطاع غير مدعوم (shift={self.sector_shift})")
        self.bytes_per_sector = 1 << self.sector_shift
        self.cluster_size = self.bytes_per_sector << self.cluster_shift
        if self.cluster_count == 0 or self.root_cluster < 2:
            raise ExfatError("قطاع الإقلاع ناقص: عدد الكتل أو كتلة الجذر غير صالح")
        self.fat_offset = offset + self.fat_sector * self.bytes_per_sector
        self.heap_offset = offset + self.heap_sector * self.bytes_per_sector
        self.kind = "exfat"
        self._bitmap = None

    # -- الكتل ----------------------------------------------------------
    def cluster_offset(self, cluster):
        if cluster < 2:
            raise ExfatError(f"رقم كتلة غير صالح: {cluster}")
        return self.heap_offset + (cluster - 2) * self.cluster_size

    def read_cluster(self, cluster):
        return self.image.read_at(self.cluster_offset(cluster), self.cluster_size)

    def fat_entry(self, cluster):
        return _u32(self.image.read_at(self.fat_offset + cluster * 4, 4), 0)

    def is_end(self, cluster):
        return self.fat_entry(cluster) >= EXFAT_EOC

    def chain(self, first_cluster, limit_clusters=4096):
        """سلسلة الكتل من FAT. بترجع (الكتل، اتقطعت ولا لأ)."""
        clusters = []
        cluster = first_cluster
        seen = set()
        while cluster >= 2 and cluster not in seen and len(clusters) < limit_clusters:
            seen.add(cluster)
            clusters.append(cluster)
            if self.is_end(cluster):
                break
            nxt = self.fat_entry(cluster)
            if nxt == 0:
                # «غير مؤكد»: المواصفة مش بتقول إن الحذف بيفضي السلسلة.
                # ده سلوك شفناه، فبنقول إن السلسلة اتقطعت وبنكمّل بالكتل المتجاورة.
                return clusters, True
            cluster = nxt
        return clusters, False

    def chain_bytes(self, first_cluster):
        return b"".join(self.read_cluster(cluster) for cluster in self.chain(first_cluster)[0])

    # -- خريطة التخصيص --------------------------------------------------
    def _root_entries_raw(self):
        return self.chain_bytes(self.root_cluster)

    def _find_bitmap(self):
        data = self._root_entries_raw()
        for offset in range(0, len(data) - (ENTRY_SIZE - 1), ENTRY_SIZE):
            chunk = data[offset : offset + ENTRY_SIZE]
            if chunk[0] & INUSE_BIT and (chunk[0] & TYPE_MASK) == MASKED_BITMAP:
                return _u32(chunk, 20), _u64(chunk, 24)
        return None

    def bitmap(self):
        """بايتات خريطة التخصيص، أو None لو مش موجودة في الجذر."""
        if self._bitmap is not None:
            return self._bitmap
        found = self._find_bitmap()
        if not found:
            self._bitmap = b""
            return self._bitmap
        first_cluster, length = found
        need = min(length, (self.cluster_count + 7) // 8 + self.cluster_size)
        clusters, _ = self.chain(first_cluster)
        data = b"".join(self.read_cluster(cluster) for cluster in clusters)
        self._bitmap = data[:need]
        return self._bitmap

    def is_allocated(self, cluster):
        """الكتلة محجوزة؟ من خريطة التخصيص لو موجودة، وإلا من FAT (وبنقول كده في السبب)."""
        bitmap = self.bitmap()
        index = cluster - 2
        if bitmap:
            if index // 8 >= len(bitmap):
                return None
            return bool(bitmap[index // 8] >> (index % 8) & 1)
        return self.fat_entry(cluster) != 0

    # -- المدخلات -------------------------------------------------------
    def _decode_name(self, chunks, name_length):
        raw = b"".join(chunk[2:32] for chunk in chunks)
        text = raw[: name_length * 2].decode("utf-16-le", errors="replace")
        return text

    def entries(self):
        """كل مدخلات الجذر اللي عرفنا نقراها: الملفات الحية والمحذوفة.

        المدخل المحذوف نوعه 0x05 (InUse مقفول) وبيمشي وراه مدخلات ثانوية
        بأنواع 0x40 و0x41 — لسه محتاجة تتقري عشان الاسم والحجم والكتلة.
        """
        data = self._root_entries_raw()
        result = []
        offset = 0
        while offset + ENTRY_SIZE <= len(data):
            chunk = data[offset : offset + ENTRY_SIZE]
            entry_type = chunk[0]
            if entry_type == 0x00:
                break
            if (entry_type & TYPE_MASK) != MASKED_FILE:
                offset += ENTRY_SIZE
                continue
            secondary_count = chunk[1]
            if secondary_count == 0 or secondary_count > 18:
                offset += ENTRY_SIZE
                continue
            group = [
                data[offset + i * ENTRY_SIZE : offset + (i + 1) * ENTRY_SIZE]
                for i in range(1, secondary_count + 1)
            ]
            offset += (secondary_count + 1) * ENTRY_SIZE
            stream = None
            names = []
            for sub in group:
                sub_type = sub[0] & TYPE_MASK
                if sub_type == MASKED_STREAM and stream is None:
                    stream = sub
                elif sub_type == MASKED_NAME:
                    names.append(sub)
            if stream is None or not names:
                continue
            name_length = stream[3]
            if name_length == 0:
                continue
            attributes = _u16(chunk, 4)
            deleted = not entry_type & INUSE_BIT
            result.append(
                {
                    "name": self._decode_name(names, name_length),
                    "name_note": (
                        "الاسم كامل: exFAT بيقفل بت InUse في نوع المدخل بس وقت الحذف"
                        if deleted
                        else ""
                    ),
                    "attributes": attributes,
                    "is_directory": bool(attributes & 0x10),
                    "deleted": deleted,
                    "first_cluster": _u32(stream, 20),
                    "size": _u64(stream, 24),
                    "valid_data_length": _u64(stream, 8),
                    "no_fat_chain": bool(stream[1] & 0x02),
                }
            )
        return result

    def deleted_files(self):
        return [entry for entry in self.entries() if entry["deleted"] and not entry["is_directory"]]

    # -- الاسترجاع ------------------------------------------------------
    def recover(self, entry):
        size = entry["size"]
        empty = hashlib.sha256(b"").hexdigest()
        if size == 0:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "المدخل بيقول إن حجم الملف صفر، فمفيش بيانات تسترجع",
                "sha256": empty,
            }
        first_cluster = entry["first_cluster"]
        if first_cluster < 2:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "مدخل الملف مش بيشاور على كتلة بداية صالحة",
                "sha256": empty,
            }
        needed = (size + self.cluster_size - 1) // self.cluster_size
        # الحجم جاي من المدخل، والمدخل مش موثوق. ملف مينفعش يشغل أكتر من كتل
        # القسم نفسه، فأي رقم أكبر من كده بنرفضه قبل ما نبني قايمة كتل بطول
        # الحجم ده (اللي كان بيخلّي صورة معدّة بعناية تفشّل الأداة بـMemoryError).
        if needed > self.cluster_count:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "الحجم المكتوب في المدخل أكبر من حجم القسم كله، فمش ممكن يكون ملف حقيقي",
                "sha256": empty,
            }
        order = list(range(first_cluster, first_cluster + needed))
        chain_note = "الكتل متجاورة"
        if not entry["no_fat_chain"]:
            clusters, broken = self.chain(first_cluster)
            if len(clusters) >= needed and not broken:
                order = clusters[:needed]
                chain_note = "الكتل متسلسلة في جدول FAT"
            elif broken:
                chain_note = "سلسلة FAT اتقطعت، فبنقرا الكتل المتجاورة"
        chunks = []
        lost_at = None
        for index, cluster in enumerate(order):
            if cluster - 2 >= self.cluster_count:
                lost_at = index
                break
            allocated = self.is_allocated(cluster)
            if allocated is None:
                lost_at = index
                break
            if allocated:
                lost_at = index
                break
            chunks.append(self.read_cluster(cluster))
        data = b"".join(chunks)[:size]
        status, reason = self._verdict(len(chunks), needed, lost_at, chain_note)
        return {
            "data": data,
            "status": status,
            "reason": reason,
            "sha256": hashlib.sha256(data).hexdigest(),
            "clusters": order[: len(chunks)],
        }

    def _verdict(self, got, needed, lost_at, chain_note):
        if got == 0:
            return (
                "unrecoverable",
                "كتلة البداية محجوزة في خريطة التخصيص، يعني البيانات اتكتب عليها ملف تاني",
            )
        if lost_at is None and got == needed:
            return (
                "intact",
                f"الملف اتسترجع كامل ({got} كتلة، كلها حرة في خريطة التخصيص؛ {chain_note})",
            )
        return (
            "partial",
            f"اتسترجع {got} من {needed} كتلة، والكتلة رقم {lost_at + 1} في تسلسل الملف "
            f"محجوزة لملف تاني ({chain_note})",
        )
