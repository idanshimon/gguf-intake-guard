"""Tests for the interactive offline demo script."""
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "demo.py"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class DemoTests(unittest.TestCase):
    def test_fast_plain_output_and_box_alignment(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(DEMO), "--fast", "--no-color"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertNotIn("\x1b[", out)
        # Verify banner box rows have identical character widths
        box_lines = [l for l in out.splitlines() if l.startswith(("╭", "│", "╰"))]
        self.assertEqual(len(box_lines), 4)
        self.assertEqual(len({len(l) for l in box_lines}), 1, box_lines)
        # Verify all Gate 2 verdicts and Agent Guard verdicts appear
        for token in (
            "clean.gguf",
            "appended-tail.gguf",
            "trailing_bytes",
            "poisoned-template.gguf",
            "suspicious_template",
            "overlapping-tensors.gguf",
            "range_violation",
            "ALLOW",
            "BLOCK",
            "1 pass · 2 review · 1 block",
        ):
            self.assertIn(token, out)

    def test_forced_color_mode_emits_ansi_and_preserves_alignment(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(DEMO), "--fast", "--color"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("\x1b[38;2;0;240;255m", proc.stdout)
        stripped = ANSI_RE.sub("", proc.stdout)
        box_lines = [l for l in stripped.splitlines() if l.startswith(("╭", "│", "╰"))]
        self.assertEqual(len({len(l) for l in box_lines}), 1, box_lines)


if __name__ == "__main__":
    unittest.main()
