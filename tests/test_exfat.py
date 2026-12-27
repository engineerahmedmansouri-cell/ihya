"""اختبارات exFAT: صورة بتتولّد هنا، ملف بيتحذف، وبنقارن الهاش."""

import hashlib
import os
import tempfile
import unittest

from ihya.fs.exfat import ExfatError, ExfatVolume, looks_like_exfat
from ihya.image import DiskImage
from tests.imagegen import make_exfat_image

PAYLOAD = bytes(range(256)) * 3  # 768 بايت = كتلة ونص


class ExfatTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "exfat.img")

    def tearDown(self):
        self.tmp.cleanup()

    def _volume(self, files):
        make_exfat_image(self.path, files=files)
        image = DiskImage(self.path)
        self.addCleanup(image.close)
        return image, ExfatVolume(image)

    def test_signature_and_geometry(self):
        _, volume = self._volume([])
        self.assertEqual(volume.kind, "exfat")
        self.assertEqual(volume.bytes_per_sector, 512)
        self.assertEqual(volume.cluster_size, 512)
        self.assertEqual(volume.cluster_count, 64)
        self.assertEqual(volume.root_cluster, 2)

    def test_wrong_signature_is_rejected(self):
        with open(self.path, "wb") as handle:
            handle.write(b"\x00" * 1024)
        image = DiskImage(self.path)
        self.addCleanup(image.close)
        with self.assertRaises(ExfatError):
            ExfatVolume(image)
        self.assertFalse(looks_like_exfat(image.read_at(0, 512)))

    def test_deleted_file_recovers_with_matching_hash(self):
        _, volume = self._volume(
            [{"name": "EVIDENCE.TXT", "data": PAYLOAD, "deleted": True, "first_cluster": 5}]
        )
        deleted = volume.deleted_files()
        self.assertEqual(len(deleted), 1)
        self.assertEqual(deleted[0]["name"], "EVIDENCE.TXT")
        self.assertEqual(deleted[0]["size"], len(PAYLOAD))
        result = volume.recover(deleted[0])
        self.assertEqual(result["status"], "intact", result["reason"])
        self.assertEqual(result["data"], PAYLOAD)
        self.assertEqual(result["sha256"], hashlib.sha256(PAYLOAD).hexdigest())

    def test_name_survives_deletion_in_exfat(self):
        _, volume = self._volume(
            [{"name": "REPORT.PDF", "data": b"x" * 100, "deleted": True, "first_cluster": 5}]
        )
        deleted = volume.deleted_files()[0]
        self.assertEqual(deleted["name"], "REPORT.PDF")
        self.assertIn("InUse", deleted["name_note"])

    def test_live_files_are_not_reported_as_deleted(self):
        _, volume = self._volume(
            [
                {"name": "KEEP.TXT", "data": b"keep me", "first_cluster": 4},
                {"name": "GONE.TXT", "data": b"gone", "deleted": True, "first_cluster": 5},
            ]
        )
        names = [entry["name"] for entry in volume.deleted_files()]
        self.assertEqual(names, ["GONE.TXT"])

    def test_partial_when_a_cluster_was_reused(self):
        payload = b"A" * 512 + b"B" * 512 + b"C" * 512
        _, volume = self._volume(
            [
                {"name": "HALF.BIN", "data": payload, "deleted": True, "first_cluster": 5},
                {"name": "NEW.BIN", "data": b"new" * 200, "first_cluster": 6},
            ]
        )
        deleted = [entry for entry in volume.deleted_files() if entry["name"] == "HALF.BIN"][0]
        result = volume.recover(deleted)
        self.assertEqual(result["status"], "partial", result["reason"])
        self.assertEqual(len(result["data"]), 512)
        self.assertIn("2", result["reason"])

    def test_unrecoverable_when_first_cluster_is_allocated(self):
        _, volume = self._volume(
            [
                {"name": "OLD.BIN", "data": b"old" * 100, "deleted": True, "first_cluster": 4},
                {"name": "NEW.BIN", "data": b"new" * 100, "first_cluster": 4},
            ]
        )
        deleted = [entry for entry in volume.deleted_files() if entry["name"] == "OLD.BIN"][0]
        result = volume.recover(deleted)
        self.assertEqual(result["status"], "unrecoverable")
        self.assertEqual(result["data"], b"")

    def test_image_hash_is_unchanged_after_reading(self):
        make_exfat_image(
            self.path,
            files=[{"name": "EVIDENCE.TXT", "data": PAYLOAD, "deleted": True, "first_cluster": 5}],
        )
        with DiskImage(self.path) as image:
            volume = ExfatVolume(image)
            for entry in volume.deleted_files():
                volume.recover(entry)
            self.assertEqual(image.verify_unchanged(), image.hash_before)


if __name__ == "__main__":
    unittest.main()


class ExfatSizeCapTests(unittest.TestCase):
    """الحجم جاي من المدخل: رقم أكبر من القسم مينفعش يبني قايمة كتل بطوله."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "exfat.img")

    def tearDown(self):
        self.tmp.cleanup()

    def test_absurd_size_is_refused_instead_of_allocating(self):
        make_exfat_image(self.path, files=[{"name": "A.TXT", "data": PAYLOAD, "deleted": True, "first_cluster": 5}])
        image = DiskImage(self.path)
        self.addCleanup(image.close)
        volume = ExfatVolume(image)
        entry = dict(volume.deleted_files()[0])
        entry["size"] = 1 << 62
        result = volume.recover(entry)
        self.assertEqual(result["status"], "unrecoverable")
        self.assertEqual(result["data"], b"")
        self.assertIn("أكبر من حجم القسم", result["reason"])
