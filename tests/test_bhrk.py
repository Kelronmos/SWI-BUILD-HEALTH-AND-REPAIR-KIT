import ast
import json
import tempfile
import unittest

from pathlib import Path

from engine.swi_bhrk import (
    OLD_STATUS,
    EXPECTED_STATUS,
    classify_finding,
    inspect_file
)


class BHRKTests(unittest.TestCase):

    def test_valid_python_is_not_reported_as_syntax_error(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "valid.py"
            path.write_text("value = 10\n", encoding="utf-8")
            findings, digest = inspect_file(
                path, Path("valid.py"), 10000
            )
            self.assertEqual(findings, [])
            self.assertTrue(digest)

    def test_invalid_python_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "invalid.py"
            path.write_text("def broken(:\n", encoding="utf-8")
            findings, _ = inspect_file(
                path, Path("invalid.py"), 10000
            )
            self.assertTrue(
                any(x["type"] == "PYTHON_SYNTAX" for x in findings)
            )

    def test_invalid_json_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "invalid.json"
            path.write_text("{bad json}", encoding="utf-8")
            findings, _ = inspect_file(
                path, Path("invalid.json"), 10000
            )
            self.assertTrue(
                any(x["type"] == "JSON_SYNTAX" for x in findings)
            )

    def test_legacy_status_is_review_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "engine.py"
            path.write_text(
                f'status = "{OLD_STATUS}"\n',
                encoding="utf-8"
            )
            findings, _ = inspect_file(
                path, Path("engine.py"), 10000
            )
            self.assertTrue(
                any(
                    x["type"] == "LEGACY_STATUS"
                    and x["severity"] == "REVIEW"
                    for x in findings
                )
            )

    def test_expected_fix_is_not_applied_by_inspector(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "engine.py"
            original = f'status = "{OLD_STATUS}"\n'
            path.write_text(original, encoding="utf-8")

            inspect_file(path, Path("engine.py"), 10000)

            self.assertEqual(
                path.read_text(encoding="utf-8"), original
            )
            self.assertNotEqual(OLD_STATUS, EXPECTED_STATUS)

    def test_finding_preserves_severity(self):
        finding = classify_finding(
            "EXAMPLE", "UNKNOWN", "a.py", 4, "test"
        )
        self.assertEqual(finding["severity"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
