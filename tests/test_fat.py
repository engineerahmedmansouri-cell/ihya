import hashlib
import os
import tempfile
import unittest

from ihya.fs.fat import FatVolume
from ihya.image import DiskImage
from tests.imagegen import fat16_occupy_cluster, fat16_image

PAYLOAD = bytes(range(256)) * 6  # 1536 بايت = 3 كتل بالظبط


class TestFat16(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def build(self, files):
        return fat16_image(os.path.join(self.directory, "fat16.img"), files)

    def test_volume_is_recognised_as_fat16(self):
        path = self.build([{"name": "KEEP.TXT", "data": b"hello", "deleted": False}])
        with DiskImage(path) as image:
            volume = FatVolume(image)
            self.assertEqual("fat16", volume.kind)
            self.assertEqual(512, volume.cluster_size)

    def test_live_file_is_listed_and_not_deleted(self):
        path = self.build([{"name": "KEEP.TXT", "data": b"hello", "deleted": False}])
        with DiskImage(path) as image:
            volume = FatVolume(image)
            entries = volume.entries()
            self.assertEqual(1, len(entries))
            self.assertFalse(entries[0]["deleted"])
            self.assertEqual("KEEP.TXT", entries[0]["name"])

    def test_deleted_file_is_recovered_with_matching_hash(self):
        path = self.build([{"name": "SECRET.TXT", "data": PAYLOAD, "deleted": True}])
        with DiskImage(path) as image:
            volume = FatVolume(image)
            deleted = volume.deleted_files()
            self.assertEqual(1, len(deleted))
            result = volume.recover(deleted[0])
            self.assertEqual("intact", result["status"])
            self.assertEqual(PAYLOAD, result["data"])
            self.assertEqual(hashlib.sha256(PAYLOAD).hexdigest(), result["sha256"])

    def test_reason_is_printed_for_intact_recovery(self):
        path = self.build([{"name": "A.TXT", "data": PAYLOAD, "deleted": True}])
        with DiskImage(path) as image:
            volume = FatVolume(image)
            result = volume.recover(volume.deleted_files()[0])
            self.assertIn("3 كتلة", result["reason"])

    def test_partial_recovery_when_a_cluster_is_reused(self):
        path = self.build([{"name": "A.TXT", "data": PAYLOAD, "deleted": True}])
        fat16_occupy_cluster(path, 3)
        with DiskImage(path) as image:
            volume = FatVolume(image)
            result = volume.recover(volume.deleted_files()[0])
            self.assertEqual("partial", result["status"])
            self.assertEqual(512, len(result["data"]))
            self.assertIn("محجوزة", result["reason"])

    def test_unrecoverable_when_first_cluster_is_taken(self):
        path = self.build([{"name": "A.TXT", "data": PAYLOAD, "deleted": True}])
        fat16_occupy_cluster(path, 2)
        with DiskImage(path) as image:
            volume = FatVolume(image)
            result = volume.recover(volume.deleted_files()[0])
            self.assertEqual("unrecoverable", result["status"])
            self.assertIn("مفيش", result["reason"])

    def test_zero_size_entry_is_reported_not_guessed(self):
        path = self.build([{"name": "EMPTY.TXT", "data": b"", "deleted": True}])
        with DiskImage(path) as image:
            volume = FatVolume(image)
            result = volume.recover(volume.deleted_files()[0])
            self.assertEqual("unrecoverable", result["status"])
            self.assertIn("صفر", result["reason"])

    def test_image_hash_is_unchanged_by_recovery(self):
        path = self.build([{"name": "A.TXT", "data": PAYLOAD, "deleted": True}])
        with DiskImage(path) as image:
            volume = FatVolume(image)
            volume.recover(volume.deleted_files()[0])
            self.assertEqual(image.hash_before, image.verify_unchanged())
