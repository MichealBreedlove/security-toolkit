"""Check all eleven scanner rules with generated, nonfunctional examples."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / "scripts/secret_scan.sh"


class SecretScanTests(unittest.TestCase):
    def test_pattern_coverage_and_redaction(self):
        # Build samples only in the temporary directory at test time.
        samples = {
            "AWS_ACCESS_KEY_ID": "AKIA" + "0" * 16,
            "AWS_SECRET_ACCESS_KEY": "aws_secret" + "=" + "0" * 40,
            "GITHUB_PAT": "ghp_" + "0" * 36,
            "OPENAI_API_KEY": "sk-" + "0" * 48,
            "GENERIC_API_KEY": "api_key" + "=" + "0" * 24,
            "PEM_PRIVATE_KEY": "-----BEGIN " + "PRIVATE KEY-----",
            "PASSWORD_ASSIGNMENT": "password" + "=" + "0" * 10,
            "DATABASE_URI": "postgres://" + "test:sample" + "@example.invalid",
            "SLACK_WEBHOOK": "hooks.slack.com/services/" + "A/B/C",
            "STRIPE_KEY": "sk_test_" + "0" * 24,
            "BEARER_TOKEN": "Bearer " + "0" * 24,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.txt"
            path.write_text("\n".join(samples.values()) + "\n")
            run = subprocess.run(
                ["bash", str(SCANNER), "--json", str(path)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(run.returncode, 1, run.stderr)
            data = json.loads(run.stdout)
            self.assertEqual(data["pattern_count"], 11)
            self.assertEqual({f["pattern"] for f in data["findings"]}, set(samples))
            for finding in data["findings"]:
                self.assertEqual(finding["line_preview"], "***REDACTED***")
            for sample in samples.values():
                self.assertNotIn(sample, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
