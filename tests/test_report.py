"""اختبارات التقرير: أي اسم ملف جاي من الصورة لازم يطلع كنص، مش HTML."""

import unittest

from ihya import report


def _file(name, **extra):
    item = {
        "name": name,
        "name_note": "",
        "size": 768,
        "status": "intact",
        "reason": "",
        "sha256": "0" * 64,
        "partition": 1,
        "fs": "exfat",
    }
    item.update(extra)
    return item


class ReportEscapingTests(unittest.TestCase):
    def _render(self, files):
        return report.render(
            "/tmp/evidence.img", "a" * 64, "a" * 64, [{"index": 1, "fs": "exfat"}], files
        )

    def test_script_tag_in_file_name_is_escaped(self):
        html_text = self._render([_file('<script>alert("ihya")</script>')])
        self.assertNotIn('<script>alert("ihya")</script>', html_text)
        self.assertIn("&lt;script&gt;", html_text)

    def test_event_handler_in_file_name_is_escaped(self):
        payload = '<img src=x onerror="alert(document.domain)">.txt'
        html_text = self._render([_file(payload)])
        self.assertNotIn("onerror=\"alert(document.domain)\"", html_text)
        self.assertIn("&lt;img src=x", html_text)

    def test_ordinary_name_is_untouched(self):
        html_text = self._render([_file("EVIDENCE.TXT")])
        self.assertIn("EVIDENCE.TXT", html_text)

    def test_quote_in_name_does_not_break_out_of_attribute(self):
        html_text = self._render([_file('a" onmouseover="alert(1)')])
        self.assertIn("&quot;", html_text)
        self.assertNotIn('onmouseover="alert(1)"', html_text)


if __name__ == "__main__":
    unittest.main()
