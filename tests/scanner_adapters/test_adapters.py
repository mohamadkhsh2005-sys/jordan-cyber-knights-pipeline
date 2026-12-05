from pathlib import Path
import unittest

from scanner_adapters.bandit_adapter import parse_bandit_report, run_bandit_scan
from scanner_adapters.models import hide_secrets
from scanner_adapters.trivy_adapter import parse_trivy_report, run_trivy_scan
from scanner_adapters.trufflehog_adapter import parse_trufflehog_lines, run_trufflehog_scan


class TestScannerAdapters(unittest.TestCase):
    def test_hide_secrets_works(self):
        raw = "api_key=AKIAIOSFODNN7EXAMPLE1234"
        cleaned = hide_secrets(raw)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE1234", cleaned)
        self.assertIn("***HIDDEN***", cleaned)

    def test_parse_bandit_report(self):
        sample = {
            "results": [
                {
                    "test_id": "B102",
                    "issue_severity": "HIGH",
                    "filename": "evaluation/examples/unsafe_code.py",
                    "line_number": 3,
                    "issue_text": "Use of exec detected.",
                    "code": "exec(cmd)",
                }
            ]
        }
        findings = parse_bandit_report(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "B102")

    def test_parse_trivy_report(self):
        sample = {
            "Results": [
                {
                    "Target": "evaluation/examples/vulnerable_requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2018-1000656",
                            "PkgName": "flask",
                            "InstalledVersion": "0.12",
                            "FixedVersion": "0.12.3",
                            "Severity": "HIGH",
                            "Title": "DoS in Flask",
                        }
                    ],
                }
            ]
        }
        findings = parse_trivy_report(sample)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "CVE-2018-1000656")

    def test_parse_trufflehog_lines_hides_secret(self):
        line = '{"DetectorName":"AWS","Verified":false,"Raw":"AKIAIOSFODNN7EXAMPLE1234","SourceMetadata":{"Data":{"Filesystem":{"file":"evaluation/examples/dummy_secret_sample.txt","line":2}}}}'
        findings = parse_trufflehog_lines([line])
        self.assertEqual(len(findings), 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE1234", str(findings[0]))

    def test_missing_path_returns_failed(self):
        missing = str(Path("evaluation/examples/no_such_path"))
        self.assertEqual(run_bandit_scan(missing)["status"], "failed")
        self.assertEqual(run_trivy_scan(missing)["status"], "failed")
        self.assertEqual(run_trufflehog_scan(missing)["status"], "failed")


if __name__ == "__main__":
    unittest.main()