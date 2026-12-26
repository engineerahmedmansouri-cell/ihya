"""فتح صورة قرص للقراءة فقط، مع إثبات إنها ما اتغيّرتش.

القاعدة الأولى في الأداة: الصورة مصدر أدلة، وممنوع تتعدّل. عشان كده:

1. الفتح بـ os.O_RDONLY، ومفيش أي استدعاء كتابة في الملف ده ولا في أي ملف تاني
   على مسار الصورة.
2. بنحسب SHA-256 للصورة قبل الفحص وبعده. لو اختلفوا، الفحص كله بيترمي بخطأ،
   لأن معناه إن الصورة اتغيّرت في الوقت اللي إحنا شغالين فيه.
3. أي قراءة برّه حدود الملف بترجع خطأ صريح، مش أصفار صامتة.
"""

from __future__ import annotations

import hashlib
import os

CHUNK = 4 * 1024 * 1024


class ImageChanged(Exception):
    """الصورة اتغيّرت أثناء الفحص."""


class DiskImage:
    """صورة قرص مفتوحة للقراءة فقط."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self._handle = os.open(self.path, os.O_RDONLY)
        try:
            self.size = os.lseek(self._handle, 0, os.SEEK_END)
            os.lseek(self._handle, 0, os.SEEK_SET)
        except OSError:
            os.close(self._handle)
            raise
        self._hash_before = None

    def __enter__(self):
        self._hash_before = self.sha256()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        if self._handle is not None:
            os.close(self._handle)
            self._handle = None

    def read_at(self, offset, length):
        """قراءة عند إزاحة محددة. بترفض أي قراءة برّه حدود الصورة."""
        if offset < 0 or length < 0:
            raise ValueError("الإزاحة والطول لازم يكونوا موجبين")
        if offset + length > self.size:
            raise ValueError(
                f"قراءة برّه حدود الصورة: إزاحة {offset} وطول {length} من أصل {self.size} بايت"
            )
        os.lseek(self._handle, offset, os.SEEK_SET)
        data = b""
        while len(data) < length:
            piece = os.read(self._handle, length - len(data))
            if not piece:
                break
            data += piece
        return data

    def sha256(self):
        """SHA-256 للصورة كلها، بالقراءة فقط."""
        digest = hashlib.sha256()
        os.lseek(self._handle, 0, os.SEEK_SET)
        while True:
            piece = os.read(self._handle, CHUNK)
            if not piece:
                break
            digest.update(piece)
        os.lseek(self._handle, 0, os.SEEK_SET)
        return digest.hexdigest()

    def verify_unchanged(self):
        """بيقارن الهاش بالهاش اللي اتاخد عند الفتح. بيرفع ImageChanged لو اختلفوا."""
        if self._hash_before is None:
            raise RuntimeError("اتنادى قبل ما الصورة تتفتح بـ with")
        now = self.sha256()
        if now != self._hash_before:
            raise ImageChanged(
                f"الصورة اتغيّرت أثناء الفحص. قبل: {self._hash_before} بعد: {now}"
            )
        return self._hash_before

    @property
    def hash_before(self):
        return self._hash_before
