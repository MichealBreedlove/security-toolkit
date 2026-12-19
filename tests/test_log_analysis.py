"""Run the public SSH example locally with Bash and Python's standard library."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "tests/fixtures/ssh-signins.log"
ANALYZER = ROOT / "scripts/log_analysis.sh"


class LogAnalysisTests(unittest.TestCase):
    def analyze(self, path, *options, expected=0):
        run = subprocess.run(
            ["bash", str(ANALYZER), "--file", str(path), *options],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(run.returncode, expected, run.stderr + run.stdout)
        return run.stdout

    def test_case_counts_distinguish_failures_and_acceptance(self):
        result = json.loads(self.analyze(CASE, "--format", "json"))
        summary = result["summary"]
        self.assertEqual(summary["auth_failures"]["count"], 5)
        self.assertEqual(summary["brute_force_ips"]["count"], 1)
        self.assertEqual(summary["sessions_opened"]["count"], 1)
        self.assertEqual(summary["invalid_users"]["count"], 0)
        self.assertEqual(result["high_severity_count"], 0)

    def test_threshold_is_inclusive_and_configurable(self):
        result = json.loads(self.analyze(CASE, "--threshold", "6", "--format", "json"))
        self.assertEqual(result["summary"]["brute_force_ips"]["count"], 0)
        self.assertEqual(result["summary"]["auth_failures"]["count"], 5)

    def test_verbose_shows_the_two_different_addresses(self):
        report = self.analyze(CASE, "--verbose")
        self.assertIn("192.0.2.18", report)
        self.assertIn("Accepted publickey for labuser from 198.51.100.23", report)
        self.assertIn("review recommended", report)

    def test_empty_log_and_quoted_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'empty "sample".log'
            path.touch()
            result = json.loads(self.analyze(path, "--format", "json"))
            self.assertEqual(result["log_source"], str(path))
            for record in result["summary"].values():
                self.assertEqual(record["count"], 0)

    def test_high_severity_matches_text_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "repeated.log"
            path.write_text(CASE.read_text() * 6)
            report = self.analyze(path, expected=1)
            self.assertIn("HIGH SEVERITY", report)
            data = json.loads(self.analyze(path, "--format", "json", expected=1))
            self.assertEqual(data["high_severity_count"], 1)
            self.assertEqual(data["summary"]["auth_failures"]["severity"], "HIGH")

    def test_input_errors_remain_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            self.analyze(Path(directory) / "missing.log", expected=2)
            self.analyze(directory, expected=2)
        self.analyze(CASE, "--threshold", "0", expected=2)


if __name__ == "__main__":
    unittest.main()
