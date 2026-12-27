"""تقرير عربي واحد، HTML مكتفي بذاته، لكل ملف مسترجع ومعاه حالته وسببه وهاشه."""

from __future__ import annotations

import html
from datetime import datetime

STATUS_AR = {"intact": "سليم", "partial": "جزئي", "unrecoverable": "غير مسترجع"}
STATUS_CLASS = {"intact": "ok", "partial": "warn", "unrecoverable": "bad"}
FS_AR = {"fat12": "FAT12", "fat16": "FAT16", "fat32": "FAT32", "exfat": "exFAT", "ntfs": "NTFS"}


def _esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def _status(value):
    return STATUS_AR.get(value, "غير مسترجع")


def render(image_path, hash_before, hash_after, partitions, files, generated_at=None, extracted=None):
    generated_at = generated_at or datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = {key: sum(1 for item in files if item["status"] == key) for key in STATUS_AR}
    parts = [
        f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>تقرير إحياء — {_esc(image_path)}</title>
<style>
:root {{ --ink:#16181d; --muted:#5a616a; --line:#d8dde3; --bad:#b42318; --warn:#b54708; --ok:#067647; --bg:#f7f8fa; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink); font-family:"Segoe UI","Noto Naskh Arabic",Tahoma,Arial,sans-serif; line-height:1.7; }}
main {{ max-width:1040px; margin:0 auto; padding:28px 20px 60px; }}
h1 {{ font-size:26px; margin:0 0 4px; }}
h2 {{ font-size:19px; margin:26px 0 10px; border-bottom:1px solid var(--line); padding-bottom:6px; }}
.meta {{ color:var(--muted); font-size:14px; }}
.cards {{ display:flex; gap:12px; flex-wrap:wrap; margin:18px 0 6px; }}
.card {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:12px 16px; min-width:140px; }}
.card b {{ display:block; font-size:24px; }}
.bad b {{ color:var(--bad); }} .warn b {{ color:var(--warn); }} .ok b {{ color:var(--ok); }}
table {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
th, td {{ text-align:right; padding:9px 12px; border-bottom:1px solid var(--line); font-size:14px; vertical-align:top; }}
th {{ background:#eef1f5; font-weight:600; }}
tr:last-child td {{ border-bottom:0; }}
.pill {{ display:inline-block; padding:1px 9px; border-radius:999px; font-size:12px; font-weight:600; }}
.pill.bad {{ background:#fde3e1; color:var(--bad); }}
.pill.warn {{ background:#fdefd7; color:var(--warn); }}
.pill.ok {{ background:#e2f5ec; color:var(--ok); }}
.hash {{ font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; direction:ltr; text-align:left; word-break:break-all; }}
.note {{ background:#fff; border:1px solid var(--line); border-right:4px solid var(--muted); border-radius:8px; padding:12px 14px; font-size:14px; }}
footer {{ margin-top:28px; color:var(--muted); font-size:13px; }}
</style>
</head>
<body><main>
<h1>تقرير إحياء</h1>
<p class="meta">الصورة: <bdi>{_esc(image_path)}</bdi> &nbsp;·&nbsp; وقت التقرير: <bdi>{_esc(generated_at)}</bdi></p>

<h2>سلامة الصورة</h2>
<div class="note">
<p>هاش SHA-256 قبل الفحص: <span class="hash">{_esc(hash_before)}</span></p>
<p>هاش SHA-256 بعد الفحص: <span class="hash">{_esc(hash_after)}</span></p>
<p>{'<b>الصورة ما اتغيّرتش.</b> الفحص كله قراءة فقط.' if hash_before == hash_after else '<b>تحذير: الهاش اتغيّر، والتقرير ده مش موثوق.</b>'}</p>
</div>

<div class="cards">
  <div class="card ok"><b>{counts['intact']}</b>ملف سليم</div>
  <div class="card warn"><b>{counts['partial']}</b>ملف جزئي</div>
  <div class="card bad"><b>{counts['unrecoverable']}</b>ملف غير مسترجع</div>
  <div class="card"><b>{len(files)}</b>إجمالي المدخلات المحذوفة</div>
</div>

<h2>الأقسام</h2>
"""
    ]
    if not partitions:
        parts.append('<div class="note">مفيش جدول أقسام مقروء في الصورة.</div>')
    else:
        parts.append("<table><tr><th>#</th><th>النظام</th><th>البداية</th><th>الحجم</th><th>الاسم</th></tr>")
        for entry in partitions:
            parts.append(
                f'<tr><td>{_esc(entry.get("index"))}</td>'
                f'<td>{_esc(FS_AR.get(entry.get("fs"), entry.get("fs") or "غير معروف"))}</td>'
                f'<td>{_esc(entry.get("offset"))}</td>'
                f'<td>{_esc(entry.get("size"))}</td>'
                f'<td>{_esc(entry.get("name") or "")}</td></tr>'
            )
        parts.append("</table>")

    parts.append("<h2>الملفات المحذوفة</h2>")
    if not files:
        parts.append('<div class="note">مفيش مدخلات محذوفة قابلة للقراءة في الأنظمة المدعومة حاليًا.</div>')
    else:
        parts.append(
            "<table><tr><th>الملف</th><th>الحجم</th><th>الحالة</th><th>السبب</th><th>SHA-256</th></tr>"
        )
        for item in files:
            path = item.get("saved_to")
            # اسم الملف جاي من الصورة نفسها، والصورة مش موثوقة: اسم فيه
            # <script> أو onerror لازم يظهر كنص، مش يتنفّذ وقت فتح التقرير.
            name = _esc(item["name"])
            if item.get("name_note"):
                name += f'<br><span class="meta">{_esc(item["name_note"])}</span>'
            if path:
                name += f'<br><span class="hash">{_esc(path)}</span>'
            parts.append(
                f'<tr><td>{name}</td><td>{_esc(item["size"])}</td>'
                f'<td><span class="pill {STATUS_CLASS.get(item["status"], "bad")}">{_status(item["status"])}</span></td>'
                f'<td>{_esc(item["reason"])}</td>'
                f'<td><span class="hash">{_esc(item["sha256"])}</span></td></tr>'
            )
        parts.append("</table>")
    if extracted:
        parts.append(f'<p class="meta">الملفات المسترجعة اتكتبت في: <bdi>{_esc(extracted)}</bdi></p>')

    parts.append(
        """<h2>الأداة دي مش بتقيس إيه</h2>
<div class="note">
<ul>
<li>الملف اللي الـmetadata بتاعته اتكتب عليها بالكامل مش هيتشاف، ومش هيتقال عليه إنه اترجع.</li>
<li>الملف الجزئي بيتقال عليه جزئي مع سبب مطبوع، ومش بيتقدم كأنه سليم.</li>
<li>الـTRIM في أقراص SSD بيمسح البيانات فعليًا، والأداة مش بتقدر ترجعها.</li>
<li>الصورة المتشفرة أو المضغوطة مش مدعومة، والأداة بتقول كده بدل ما تخمّن.</li>
<li>الـNTFS وexFAT لسه مش مدعومين في النسخة دي.</li>
</ul>
</div>
<footer>إحياء — أداة مفتوحة المصدر، MIT. الصورة اتقرت للقراءة فقط، والهاش قبل وبعد موجود فوق.</footer>
</main></body></html>"""
    )
    return "\n".join(parts)
