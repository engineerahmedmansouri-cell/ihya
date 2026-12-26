import hashlib
import os
import tempfile
import unittest

from ihya.image import DiskImage, ImageChanged


class TestDiskImage(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.path = os.path.join(self.directory, "disk.img")
        with open(self.path, "wb") as handle:
            handle.write(b"0123456789" * 1000)

    def test_reads_at_offset(self):
        with DiskImage(self.path) as image:
            self.assertEqual(b"0123", image.read_at(0, 4))
            self.assertEqual(b"89", image.read_at(8, 2))

    def test_refuses_read_past_end(self):
        with DiskImage(self.path) as image:
            with self.assertRaises(ValueError):
                image.read_at(image.size - 2, 10)

    def test_hash_matches_hashlib(self):
        with DiskImage(self.path) as image:
            with open(self.path, "rb") as handle:
                expected = hashlib.sha256(handle.read()).hexdigest()
            self.assertEqual(expected, image.sha256())

    def test_unchanged_image_passes(self):
        with DiskImage(self.path) as image:
            before = image.verify_unchanged()
            self.assertEqual(before, image.hash_before)

    def test_changed_image_is_detected(self):
        with DiskImage(self.path) as image:
            with open(self.path, "r+b") as handle:
                handle.seek(0)
                handle.write(b"X")
            with self.assertRaises(ImageChanged):
                image.verify_unchanged()

    def test_file_is_not_modified_by_reading(self):
        with open(self.path, "rb") as handle:
            before = hashlib.sha256(handle.read()).hexdigest()
        with DiskImage(self.path) as image:
            image.read_at(0, 100)
            image.sha256()
        with open(self.path, "rb") as handle:
            after = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(before, after)
