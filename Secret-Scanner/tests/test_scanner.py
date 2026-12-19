"""Automated tests use only fictional values."""
import io
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout

from secret_scanner import (
    ScanStats, collect_files, scan_file, scan_line, report, main,
)


class ScannerTests(unittest.TestCase):
    def test_all_nine_patterns(self):
        # Construct provider-shaped filler at runtime; not valid credentials.
        examples = {
            "GitHub classic token": "ghp_" + "A" * 36,
            "GitHub fine-grained token": "github_pat_" + "A" * 82,
            "GitLab access token": "glpat-" + "A" * 20,
            "JWT token": "eyJ" + "A" * 12 + "." + "B" * 15 + "." + "C" * 15,
            "Private key header": "-----BEGIN " + "PRIVATE KEY-----",
            "Hardcoded password": 'password = "Fictional!27"',
            "Generic API key": 'api_key = "FAKE-CLASSROOM-KEY"',
            "Generic access token": 'access_token = "FAKE-CLASSROOM-TOKEN"',
            "Client secret": 'client_secret = "FAKE-CLIENT-SECRET"',
        }
        for kind, example in examples.items():
            with self.subTest(kind=kind):
                matches = scan_line(example, "example.txt", 3)
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].kind, kind)
                self.assertEqual(matches[0].line, 3)

    def test_clean_inputs(self):
        for line in [
            'username = "student"', 'password = "your_password"',
            'api_key = "your_api_key"', 'password = os.getenv("PASSWORD")',
            "token = 12", "-----BEGIN PUBLIC KEY-----",
        ]:
            with self.subTest(line=line):
                self.assertEqual(scan_line(line, "clean.txt", 1), [])

    def test_multiple_matches_and_line_numbers(self):
        line = 'password="DemoPass!99"; api_key="DEMO-KEY-24680"'
        matches = scan_line(line, "sample.txt", 4)
        self.assertEqual([x.kind for x in matches],
                         ["Hardcoded password", "Generic API key"])
        self.assertTrue(all(x.line == 4 for x in matches))

    def test_provider_overlap_is_not_duplicated(self):
        line = 'access_token = "' + "ghp_" + "A" * 36 + '"'
        matches = scan_line(line, "sample.txt", 1)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].kind, "GitHub classic token")

    def test_directory_and_binary_skip(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "nested").mkdir()
            (root / "nested" / "config.txt").write_text(
                'first line\npassword="FakePass!22"\n', encoding="utf-8")
            (root / "binary.bin").write_bytes(b"\x00\x01")
            (root / ".git").mkdir()
            (root / ".git" / "ignore.txt").write_text(
                'password="IgnoreMe!22"', encoding="utf-8")
            stats = ScanStats()
            findings = []
            for file in collect_files(root, stats):
                findings.extend(scan_file(file, stats))
            self.assertEqual(stats.scanned, 1)
            self.assertEqual(stats.skipped, 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].line, 2)

    def test_report_redacts_by_default(self):
        value = "FakePass!22"
        matches = scan_line(f'password="{value}"', "demo", 1)
        out = io.StringIO()
        with redirect_stdout(out):
            report(matches, ScanStats(scanned=1))
        self.assertIn("[REDACTED]", out.getvalue())
        self.assertNotIn(value, out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            report(matches, ScanStats(scanned=1), show_secrets=True)
        self.assertIn(value, out.getvalue())

    def test_main_file_and_directory_and_invalid_path(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            file = root / "test.txt"
            file.write_text('password="FakePass!22"\n', encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(file)]), 1)
                self.assertEqual(main([str(root)]), 1)
            with self.assertRaises(SystemExit) as error:
                main([str(root / "not-found")])
            self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
