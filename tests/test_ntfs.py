"""اختبارات NTFS: صورة بتتولّد هنا، سجلات MFT حقيقية، وبنقارن الهاش."""

import hashlib
import os
import tempfile
import unittest

from ihya.fs.ntfs import NtfsError, NtfsVolume, looks_like_ntfs
from ihya.image import DiskImage
from tests.imagegen import make_ntfs_image

RESIDENT = b"small resident payload inside the MFT record"
RUNS_PAYLOAD = b"NTFS-DATA-RUNS " * 40  # 600 بايت = كتلة ونص


class NtfsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ntfs.img")

    def tearDown(self):
        self.tmp.cleanup()

    def _volume(self, files, allocated_extra=()):
        make_ntfs_image(self.path, files=files, allocated_extra=allocated_extra)
        image = DiskImage(self.path)
        self.addCleanup(image.close)
        return image, NtfsVolume(image)

    def test_boot_sector_geometry(self):
        _, volume = self._volume([])
        self.assertEqual(volume.kind, "ntfs")
        self.assertEqual(volume.bytes_per_sector, 512)
        self.assertEqual(volume.cluster_size, 512)
        self.assertEqual(volume.record_size, 1024)

    def test_wrong_signature_is_rejected(self):
        with open(self.path, "wb") as handle:
            handle.write(b"\x00" * 1024)
        image = DiskImage(self.path)
        self.addCleanup(image.close)
        with self.assertRaises(NtfsError):
            NtfsVolume(image)
        self.assertFalse(looks_like_ntfs(image.read_at(0, 512)))

    def test_fixups_are_applied(self):
        _, volume = self._volume([])
        record = volume.record(0)
        self.assertIsNotNone(record)
        # بعد إرجاع الأصل مفيش Update Sequence Number في آخر القطاع الأول
        self.assertNotEqual(record[510:512], b"\xaa\xbb")

    def test_resident_deleted_file_recovers(self):
        _, volume = self._volume(
            [{"name": "RESIDENT.TXT", "data": RESIDENT, "deleted": True, "resident": True}]
        )
        deleted = volume.deleted_files()
        self.assertEqual([entry["name"] for entry in deleted], ["RESIDENT.TXT"])
        result = volume.recover(deleted[0])
        self.assertEqual(result["status"], "intact", result["reason"])
        self.assertEqual(result["data"], RESIDENT)
        self.assertEqual(result["sha256"], hashlib.sha256(RESIDENT).hexdigest())

    def test_non_resident_deleted_file_recovers_with_matching_hash(self):
        _, volume = self._volume(
            [{"name": "INTACT.BIN", "data": RUNS_PAYLOAD, "deleted": True, "first_lcn": 100}]
        )
        deleted = volume.deleted_files()
        self.assertEqual(len(deleted), 1)
        self.assertTrue(deleted[0]["data"]["non_resident"])
        result = volume.recover(deleted[0])
        self.assertEqual(result["status"], "intact", result["reason"])
        self.assertEqual(result["data"], RUNS_PAYLOAD)
        self.assertEqual(result["sha256"], hashlib.sha256(RUNS_PAYLOAD).hexdigest())

    def test_partial_when_a_cluster_is_allocated(self):
        _, volume = self._volume(
            [{"name": "PART.BIN", "data": b"X" * 1000, "deleted": True, "first_lcn": 110}],
            allocated_extra={111},
        )
        deleted = volume.deleted_files()
        result = volume.recover(deleted[0])
        self.assertEqual(result["status"], "partial", result["reason"])
        self.assertEqual(len(result["data"]), 512)
        self.assertIn("2", result["reason"])

    def test_live_records_are_not_reported(self):
        _, volume = self._volume(
            [
                {"name": "LIVE.BIN", "data": b"live", "first_lcn": 120},
                {"name": "GONE.BIN", "data": b"gone", "deleted": True, "first_lcn": 124},
            ]
        )
        self.assertEqual([entry["name"] for entry in volume.deleted_files()], ["GONE.BIN"])

    def test_image_hash_is_unchanged_after_reading(self):
        make_ntfs_image(
            self.path,
            files=[{"name": "INTACT.BIN", "data": RUNS_PAYLOAD, "deleted": True, "first_lcn": 100}],
        )
        with DiskImage(self.path) as image:
            volume = NtfsVolume(image)
            for entry in volume.deleted_files():
                volume.recover(entry)
            self.assertEqual(image.verify_unchanged(), image.hash_before)


if __name__ == "__main__":
    unittest.main()
