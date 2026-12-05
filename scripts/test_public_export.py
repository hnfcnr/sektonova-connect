"""Tests for scripts/public_export.py: what is excluded, what is flagged, and that the current tree is clean."""

import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import public_export as pe  # noqa: E402


class PublicExportTest(unittest.TestCase):
    def test_internal_notes_are_never_exported(self):
        files = ["context/state.md", "context/private-patterns.txt", "CLAUDE.md", ".claude/pm.json",
                 "docs/arastirma/hukuk-uzaktan-destek.md", "client/prepare.py", "docs/kvkk-onay-metni.md", "server/audit/audit.py"]
        self.assertEqual(pe.publishable(files), ["client/prepare.py", "docs/kvkk-onay-metni.md", "server/audit/audit.py"])

    def test_private_match_is_reported_with_file_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("ok\nid 999888777 here\n", encoding="utf-8")
            (root / "b.ico").write_bytes(b"\0\x01999888777")
            found = pe.problems(["a.txt", "b.ico"], [re.compile("999888777")], root)
        self.assertEqual(found, ["a.txt:2: matches '999888777'"])

    def test_export_refuses_a_non_empty_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "x").write_text("x", encoding="utf-8")
            with self.assertRaises(SystemExit):
                pe.export([], Path(tmp))

    def test_current_tree_has_no_private_data(self):
        files = pe.publishable(pe.tracked_files())
        self.assertNotIn("context/state.md", files)
        self.assertEqual(pe.problems(files, pe.load_patterns()), [])


if __name__ == "__main__":
    unittest.main()
