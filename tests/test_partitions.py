import os
import struct
import tempfile
import unittest

from ihya.image import DiskImage
from ihya.partitions import read_gpt, read_mbr, read_partitions
from tests.imagegen import gpt_image, mbr_image


class TestMbr(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def test_reads_two_partitions(self):
        path = mbr_image(
            os.path.join(self.directory, "mbr.img"), [(0x0B, 1, 8), (0x83, 9, 4)]
        )
        with DiskImage(path) as image:
            entries, reason = read_mbr(image)
        self.assertEqual("", reason)
        self.assertEqual(2, len(entries))
        self.assertEqual(0x0B, entries[0]["type"])
        self.assertEqual(512, entries[0]["offset"])
        self.assertEqual(4 * 512, entries[1]["size"])

    def test_missing_signature_reports_reason(self):
        path = os.path.join(self.directory, "empty.img")
        with open(path, "wb") as handle:
            handle.write(b"\x00" * 1024)
        with DiskImage(path) as image:
            entries, reason = read_mbr(image)
        self.assertEqual([], entries)
        self.assertIn("توقيع", reason)

    def test_signature_without_partitions_reports_reason(self):
        path = os.path.join(self.directory, "nodisk.img")
        with open(path, "wb") as handle:
            data = bytearray(1024)
            struct.pack_into("<H", data, 510, 0xAA55)
            handle.write(data)
        with DiskImage(path) as image:
            entries, reason = read_mbr(image)
        self.assertEqual([], entries)
        self.assertIn("مفيش أي قسم", reason)


class TestGpt(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def test_reads_gpt_partitions(self):
        path = gpt_image(
            os.path.join(self.directory, "gpt.img"),
            [("basic data", 6, 20), ("backup", 21, 30)],
        )
        with DiskImage(path) as image:
            info, entries, reason = read_gpt(image)
        self.assertEqual("", reason)
        self.assertEqual(2, len(entries))
        self.assertEqual("basic data", entries[0]["name"])
        self.assertEqual(6 * 512, entries[0]["offset"])
        self.assertEqual((30 - 21 + 1) * 512, entries[1]["size"])

    def test_bad_header_crc_is_refused(self):
        path = gpt_image(os.path.join(self.directory, "gpt.img"), [("data", 6, 10)])
        with open(path, "r+b") as handle:
            handle.seek(512 + 24)
            handle.write(b"\xff\xff")
        with DiskImage(path) as image:
            info, entries, reason = read_gpt(image)
        self.assertEqual([], entries)
        self.assertIn("CRC", reason)

    def test_scheme_detection_prefers_gpt(self):
        path = gpt_image(os.path.join(self.directory, "gpt.img"), [("data", 6, 10)])
        with DiskImage(path) as image:
            result = read_partitions(image)
        self.assertEqual("gpt", result["scheme"])
        self.assertEqual(1, len(result["partitions"]))

    def test_mbr_scheme_when_no_protective_entry(self):
        path = mbr_image(os.path.join(self.directory, "mbr.img"), [(0x07, 1, 8)])
        with DiskImage(path) as image:
            result = read_partitions(image)
        self.assertEqual("mbr", result["scheme"])
        self.assertEqual(1, len(result["partitions"]))
