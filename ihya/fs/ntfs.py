"""NTFS: قراءة سجلات MFT واسترجاع بيانات الملفات المحذوفة.

المرجع: مواصفة Microsoft الرسمية لبنية NTFS على learn.microsoft.com
(«Master File Table» و«NTFS Technical Reference»)، وبنية السجلات والحقول
زي ما هي معرّفة هناك. الحقول اللي المواصفة مش بتحددها بشكل قاطع، أو اللي
سلوك NTFS فيها اتغير بين إصدارات، مكتوب جنبها «غير مؤكد» بدل ما نفترض.

الأساسيات اللي بنعتمد عليها:
- قطاع الإقلاع فيه OEM ID = "NTFS    "، وحجم القطاع، وحجم الكتلة، وموقع MFT
  (LCN) وحجم سجل الملف (لو القيمة سالبة يبقى الحجم 2^|n| بايت).
- كل سجل ملف بيبدأ بـ"FILE". آخر كلمتين في كل قطاع 512 جوه السجل بتتبدل
  بـUpdate Sequence Number، وأصلهم متخزّن في Update Sequence Array. لازم
  نرجّع الأصل قبل أي قراءة، وإلا السجل بيطلع تالف.
- أول بت في flags (الإزاحة 22) معناه «السجل مستخدم». الحذف بيقفل البت ده،
  فالملف المحذوف = سجل سليم بـ"FILE" والبت مقفول.
- السمات: 0x30 اسمها $FILE_NAME (فيه الاسم والأحجام)، و0x80 اسمها $DATA
  (البيانات)، و0x10 اسمها $STANDARD_INFORMATION. السمة إما مقيمة (resident،
  البيانات جوه السجل) أو غير مقيمة (non-resident، بقتائمة كتل data runs).

«غير مؤكد» في الملف ده:
- إحنا بنقرا MFT من سجلاته واحد ورا التاني لحد عدد محدود، وبنوقف بعد سلسلة
  سجلات مش FILE. المواصفة مش بتقول مكان نهاية MFT بشكل صريح من غير $MFT
  record، فده حد عملي عندنا ومسجّل.
- لو خريطة الكتل ($Bitmap) مش متاحة، الحكم بيتقال معاه إن الخريطة ناقصة.
- سجلات الـindex بتاعة المجلدات ($I30) مش بتتقرا؛ بنعتمد على MFT مباشرة.
"""

from __future__ import annotations

import hashlib
import struct

SECTOR = 512
RECORD_MAGIC = b"FILE"
ATTR_END = 0xFFFFFFFF
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80
ATTR_BITMAP = 0xB0

FLAG_IN_USE = 0x0001
FLAG_DIRECTORY = 0x0002


class NtfsError(Exception):
    pass


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def looks_like_ntfs(boot):
    return len(boot) >= 512 and boot[3:11] == b"NTFS    " and boot[510:512] == b"\x55\xaa"


class NtfsVolume:
    """مجسم NTFS واحد جوه صورة. كل القراءات بتمر عن DiskImage.read_at."""

    def __init__(self, image, offset=0, max_records=4096):
        self.image = image
        self.offset = offset
        self.max_records = max_records
        boot = image.read_at(offset, SECTOR)
        if not looks_like_ntfs(boot):
            raise NtfsError("توقيع NTFS مش موجود (OEM ID لازم يكون NTFS)")
        self.bytes_per_sector = _u16(boot, 11)
        self.sectors_per_cluster = boot[13]
        if self.bytes_per_sector not in (512, 1024, 2048, 4096) or self.sectors_per_cluster == 0:
            raise NtfsError("قيم BPB غير صالحة (حجم القطاع أو عدد قطاعات الكتلة)")
        self.total_sectors = _u64(boot, 40)
        self.mft_lcn = _u64(boot, 48)
        clusters_per_record = struct.unpack_from("<b", boot, 64)[0]
        if clusters_per_record < 0:
            self.record_size = 1 << (-clusters_per_record)
        else:
            self.record_size = clusters_per_record * self.bytes_per_sector * self.sectors_per_cluster
        if self.record_size < 256:
            raise NtfsError(f"حجم سجل MFT غير معقول: {self.record_size}")
        self.cluster_size = self.bytes_per_sector * self.sectors_per_cluster
        self.mft_offset = offset + self.mft_lcn * self.cluster_size
        self.kind = "ntfs"
        self._bitmap = None
        self._bitmap_note = ""

    # -- سجلات MFT ------------------------------------------------------
    def apply_fixups(self, record):
        """بيرجّع الأصل في آخر كلمتين من كل قطاع، وبيرمي لو التوقيع مش متطابق."""
        usa_offset = _u16(record, 4)
        usa_count = _u16(record, 6)
        if usa_count < 2 or usa_offset + usa_count * 2 > len(record):
            raise NtfsError("Update Sequence Array خارج حدود السجل")
        usn = record[usa_offset : usa_offset + 2]
        fixed = bytearray(record)
        for index in range(1, usa_count):
            end = index * SECTOR
            if end > len(fixed):
                break
            if fixed[end - 2 : end] != usn:
                raise NtfsError("Update Sequence Number مش متطابق، السجل تالف")
            original = record[usa_offset + index * 2 : usa_offset + index * 2 + 2]
            fixed[end - 2 : end] = original
        return bytes(fixed)

    def record(self, index):
        """سجل MFT رقم index بعد إرجاع الأصل، أو None لو مش سجل FILE."""
        raw = self.image.read_at(self.mft_offset + index * self.record_size, self.record_size)
        if raw[0:4] != RECORD_MAGIC:
            return None
        return self.apply_fixups(raw)

    def attributes(self, record):
        offset = _u16(record, 20)
        result = []
        while offset + 8 <= len(record):
            attr_type = _u32(record, offset)
            if attr_type == ATTR_END or attr_type == 0:
                break
            length = _u32(record, offset + 4)
            if length < 24 or offset + length > len(record):
                break
            result.append(self._parse_attribute(record, offset, attr_type, length))
            offset += length
        return result

    def _parse_attribute(self, record, offset, attr_type, length):
        non_resident = record[offset + 8]
        name_length = record[offset + 9]
        name_offset = _u16(record, offset + 10)
        attr = {
            "type": attr_type,
            "non_resident": bool(non_resident),
            "name": "",
        }
        if name_length and name_offset:
            attr["name"] = record[
                offset + name_offset : offset + name_offset + name_length * 2
            ].decode("utf-16-le", errors="replace")
        if not non_resident:
            value_length = _u32(record, offset + 16)
            value_offset = _u16(record, offset + 20)
            start = offset + value_offset
            attr["value"] = record[start : start + value_length]
            attr["real_size"] = value_length
            attr["runs"] = []
        else:
            pairs_offset = _u16(record, offset + 32)
            attr["real_size"] = _u64(record, offset + 48)
            attr["allocated_size"] = _u64(record, offset + 40)
            attr["value"] = b""
            attr["runs"] = self.decode_runs(record[offset + pairs_offset : offset + length])
        return attr

    @staticmethod
    def decode_runs(data):
        """فك data runs: كل مجموعة بايت واحد للطول وواحد للإزاحة، والصفر بيقفل."""
        runs = []
        position = 0
        current_lcn = 0
        while position < len(data):
            header = data[position]
            if header == 0:
                break
            length_size = header & 0x0F
            offset_size = header >> 4
            position += 1
            if position + length_size + offset_size > len(data) or length_size == 0:
                break
            run_length = int.from_bytes(data[position : position + length_size], "little")
            position += length_size
            delta = int.from_bytes(
                data[position : position + offset_size], "little", signed=True
            )
            position += offset_size
            current_lcn += delta
            runs.append((current_lcn, run_length))
        return runs

    def read_runs(self, runs, size):
        data = b""
        for lcn, length in runs:
            data += self.image.read_at(self.offset + lcn * self.cluster_size, length * self.cluster_size)
        return data[:size]

    # -- خريطة الكتل ----------------------------------------------------
    def bitmap(self):
        """$Bitmap من سجل MFT رقم 6، أو b'' لو مش موجودة."""
        if self._bitmap is not None:
            return self._bitmap
        self._bitmap = b""
        self._bitmap_note = "$Bitmap مش متاحة في الصورة، فالحكم مبني على قراءة البيانات بس"
        try:
            record = self.record(6)
        except NtfsError:
            record = None
        if not record:
            return self._bitmap
        for attr in self.attributes(record):
            # بيانات $Bitmap بتتخزن في سمة $DATA (0x80) للسجل رقم 6 نفسه
            if attr["type"] != ATTR_DATA or attr["name"]:
                continue
            if attr["non_resident"]:
                self._bitmap = self.read_runs(attr["runs"], attr["real_size"])
            else:
                self._bitmap = attr["value"]
            self._bitmap_note = ""
            break
        return self._bitmap

    def is_allocated(self, cluster):
        bitmap = self.bitmap()
        index = cluster
        if not bitmap or index // 8 >= len(bitmap):
            return None
        return bool(bitmap[index // 8] >> (index % 8) & 1)

    # -- الملفات المحذوفة -----------------------------------------------
    def entries(self, limit=None):
        limit = limit or self.max_records
        result = []
        missing = 0
        for index in range(limit):
            try:
                record = self.record(index)
            except NtfsError:
                record = None
            if record is None:
                missing += 1
                if missing >= 16 and index > 16:
                    break
                continue
            missing = 0
            flags = _u16(record, 22)
            attrs = self.attributes(record)
            names = [attr for attr in attrs if attr["type"] == ATTR_FILE_NAME]
            data_attrs = [attr for attr in attrs if attr["type"] == ATTR_DATA and not attr["name"]]
            if not names:
                continue
            info = self._file_name(names)
            data = data_attrs[0] if data_attrs else None
            result.append(
                {
                    "record": index,
                    "name": info["name"],
                    "parent": info["parent"],
                    "namespace": info["namespace"],
                    "name_note": "",
                    "deleted": not flags & FLAG_IN_USE,
                    "is_directory": bool(flags & FLAG_DIRECTORY),
                    "size": data["real_size"] if data else info["real_size"],
                    "data": data,
                }
            )
        return result

    @staticmethod
    def _file_name(attributes):
        """بيختار أفضل $FILE_NAME: Win32 (1) أو Win32+DOS (3) قبل DOS (2)."""
        chosen = None
        for attr in attributes:
            value = attr["value"]
            if len(value) < 66:
                continue
            namespace = value[65]
            if chosen is None or namespace in (1, 3):
                chosen = attr
                if namespace in (1, 3):
                    break
        if chosen is None:
            return {"name": "", "parent": 0, "namespace": 0, "real_size": 0}
        value = chosen["value"]
        name_length = value[64]
        name = value[66 : 66 + name_length * 2].decode("utf-16-le", errors="replace")
        return {
            "name": name,
            "parent": _u64(value, 0),
            "namespace": value[65],
            "real_size": _u64(value, 48),
        }

    def deleted_files(self):
        return [
            entry
            for entry in self.entries()
            if entry["deleted"] and not entry["is_directory"] and entry["name"]
        ]

    # -- الاسترجاع ------------------------------------------------------
    def recover(self, entry):
        empty = hashlib.sha256(b"").hexdigest()
        data_attr = entry.get("data")
        if data_attr is None:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "السجل مافيهوش سمة $DATA، فمفيش بيانات أصلًا",
                "sha256": empty,
            }
        size = data_attr["real_size"]
        if size == 0:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "حجم البيانات صفر، فمفيش حاجة تسترجع",
                "sha256": empty,
            }
        if not data_attr["non_resident"]:
            data = data_attr["value"][:size]
            status = "intact"
            reason = "البيانات مقيمة جوه سجل MFT، فاتقريت كاملة من غير ما نلمس كتل القرص"
            if len(data) < size:
                status = "partial"
                reason = f"اتقري {len(data)} بايت من {size}: السجل بيقول حجم أكبر من اللي متخزّن"
            return {"data": data, "status": status, "reason": reason, "sha256": hashlib.sha256(data).hexdigest()}
        runs = data_attr["runs"]
        if not runs:
            return {
                "data": b"",
                "status": "unrecoverable",
                "reason": "قائمة الكتل (data runs) فاضية، فمش معروف مكان البيانات",
                "sha256": empty,
            }
        chunks = []
        taken = []
        lost_at = None
        for lcn, length in runs:
            for step in range(length):
                cluster = lcn + step
                allocated = self.is_allocated(cluster)
                if allocated:
                    lost_at = len(taken)
                    break
                chunks.append(
                    self.image.read_at(self.offset + cluster * self.cluster_size, self.cluster_size)
                )
                taken.append(cluster)
            if lost_at is not None:
                break
        data = b"".join(chunks)[:size]
        note = f" {self._bitmap_note}" if self._bitmap_note else ""
        if lost_at is None and len(data) >= size:
            status = "intact"
            reason = f"الملف اتسترجع كامل ({len(taken)} كتلة، كلها حرة في $Bitmap).{note}"
        elif not taken:
            status = "unrecoverable"
            reason = f"أول كتلة في الملف محجوزة، يعني البيانات اتكتب عليها ملف تاني.{note}"
        else:
            status = "partial"
            reason = (
                f"اتسترجع {len(taken)} كتلة بس، والكتلة رقم {lost_at + 1} في تسلسل الملف "
                f"محجوزة لملف تاني.{note}"
            )
        return {
            "data": data,
            "status": status,
            "reason": reason,
            "sha256": hashlib.sha256(data).hexdigest(),
            "clusters": taken,
        }
