"""واجهة سطر الأوامر: scan بيقرا الصورة ويسترجع ويكتب تقرير عربي."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

from . import __version__, partitions, report
from .fs.exfat import ExfatError, ExfatVolume, looks_like_exfat
from .fs.ntfs import NtfsError, NtfsVolume, looks_like_ntfs
from .fs.fat import FatError, FatVolume
from .image import DiskImage, ImageChanged

FAT_TYPES = {0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E}
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_name(name, index):
    cleaned = SAFE_NAME.sub("_", name).strip("._") or f"file{index}"
    return f"{index:03d}-{cleaned}"


def _fs_for_partition(image, entry):
    """بيحاول يفتح نظام الملفات عند بداية القسم، وبيرجع (المجسم، النوع، السبب).

    الترتيب: توقيع exFAT، وبعده NTFS، وبعده FAT. قسم نوعه
    0x07 أو أي نوع تاني بيتجرّب برضه، ولو فشل الاتنين بنقول السبب.
    """
    offset = entry["offset"]
    try:
        boot = image.read_at(offset, 512)
    except (OSError, ValueError):
        boot = b""
    if looks_like_exfat(boot):
        try:
            return ExfatVolume(image, offset), None, ""
        except ExfatError as error:
            return None, None, f"exFAT مش مقروء: {error}"
    if looks_like_ntfs(boot):
        try:
            return NtfsVolume(image, offset), None, ""
        except NtfsError as error:
            return None, None, f"NTFS مش مقروء: {error}"
    try:
        return FatVolume(image, offset), None, ""
    except FatError as error:
        return None, None, f"نظام الملفات مش مدعوم في النسخة دي ({error})"


def command_scan(args):
    out_dir = os.path.abspath(args.extract) if args.extract else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    found_files = []
    partition_rows = []
    try:
        with DiskImage(args.image) as image:
            hash_before = image.hash_before
            table = partitions.read_partitions(image)
            for entry in table["partitions"]:
                volume, _, reason = _fs_for_partition(image, entry)
                fs_kind = volume.kind if volume else None
                row = dict(entry)
                row["fs"] = fs_kind
                if reason:
                    row["name"] = (entry.get("name") or "") + f" — {reason}"
                partition_rows.append(row)
                if not volume:
                    continue
                for index, deleted in enumerate(volume.deleted_files(), start=1):
                    result = volume.recover(deleted)
                    item = {
                        "name": deleted["name"],
                        "name_note": deleted.get("name_note", ""),
                        "size": deleted["size"],
                        "status": result["status"],
                        "reason": result["reason"],
                        "sha256": result["sha256"],
                        "partition": entry.get("index"),
                        "fs": fs_kind,
                    }
                    if out_dir and result["data"]:
                        target = os.path.join(
                            out_dir, f"p{entry.get('index')}-{_safe_name(deleted['name'], index)}"
                        )
                        if os.path.commonpath([out_dir, os.path.abspath(target)]) != out_dir:
                            item["reason"] += " (مسار الاستخراج مرفوض)"
                        else:
                            with open(target, "wb") as handle:
                                handle.write(result["data"])
                            item["saved_to"] = target
                    found_files.append(item)
            hash_after = image.verify_unchanged()
    except ImageChanged as error:
        print(f"توقف: {error}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as error:
        print(f"تعذر فتح الصورة: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(
            json.dumps(
                {
                    "image": os.path.abspath(args.image),
                    "sha256_before": hash_before,
                    "sha256_after": hash_after,
                    "partitions": partition_rows,
                    "files": found_files,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    html_text = report.render(
        os.path.abspath(args.image), hash_before, hash_after, partition_rows, found_files, extracted=out_dir
    )
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(html_text)
    counts = {status: sum(1 for item in found_files if item["status"] == status) for status in ("intact", "partial", "unrecoverable")}
    print(
        f"التقرير: {args.out}  |  سليم: {counts['intact']}  جزئي: {counts['partial']}  "
        f"غير مسترجع: {counts['unrecoverable']}  |  هاش الصورة: {hash_before[:16]}…"
    )
    return 0


def command_info(args):
    try:
        with DiskImage(args.image) as image:
            table = partitions.read_partitions(image)
            for entry in table["partitions"]:
                volume, _, reason = _fs_for_partition(image, entry)
                print(
                    f"قسم {entry.get('index')}: بداية {entry.get('offset')} حجم {entry.get('size')} "
                    f"نظام {volume.kind if volume else 'غير معروف'} {reason}"
                )
            if not table["partitions"]:
                print(f"مفيش أقسام: {table['reason']}")
            print(f"هاش الصورة: {image.verify_unchanged()}")
    except (OSError, ValueError, ImageChanged) as error:
        print(f"تعذر القراءة: {error}", file=sys.stderr)
        return 2
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ihya", description="إحياء — استرجاع الملفات المحذوفة من صور الأقراص (قراءة فقط)"
    )
    parser.add_argument("--version", action="version", version=f"ihya {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="يفحص صورة ويسترجع المحذوف ويكتب تقرير عربي")
    scan.add_argument("image")
    scan.add_argument("--out", default="ihya-report.html")
    scan.add_argument("--extract", default=None, help="مجلد لكتابة الملفات المسترجعة")
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=command_scan)

    info = subparsers.add_parser("info", help="يعرض الأقسام والهاش من غير استرجاع")
    info.add_argument("image")
    info.set_defaults(func=command_info)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
