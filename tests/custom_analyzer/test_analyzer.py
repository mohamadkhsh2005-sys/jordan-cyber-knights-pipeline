import os
import tempfile
import unittest
from custom_analyzer.analyzer import analyze_file, run_scan


class TestCustomAnalyzer(unittest.TestCase):
    def _scan_snippet(self, code: str):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(code)
            tmp_path = tmp.name

        try:
            return analyze_file(tmp_path, base_dir=os.path.dirname(tmp_path))
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_detects_unsafe_eval(self):
        findings = self._scan_snippet('user_data = input()\nresult = eval(user_data)\n')
        rule_ids = [f["rule_id"] for f in findings]
        self.assertIn("PY001", rule_ids)

    def test_detects_command_injection(self):
        findings = self._scan_snippet('import os\nos.system("ping " + host)\n')
        rule_ids = [f["rule_id"] for f in findings]
        self.assertIn("PY002", rule_ids)

    def test_detects_sql_injection(self):
        code = 'def get_user(cursor, name):\n    query = f"SELECT * FROM users WHERE name = \'{name}\'"\n    cursor.execute(query)\n'
        findings = self._scan_snippet(code)
        rule_ids = [f["rule_id"] for f in findings]
        self.assertIn("PY004", rule_ids)

    def test_detects_hardcoded_secret(self):
        findings = self._scan_snippet('api_key = "12345-secret-token"\n')
        rule_ids = [f["rule_id"] for f in findings]
        self.assertIn("PY005", rule_ids)
        # Ensure secret value is never leaked in message or evidence
        for f in findings:
            self.assertNotIn("12345-secret-token", f["message"])
            self.assertNotIn("12345-secret-token", f["evidence"])

    def test_clean_code_has_zero_findings(self):
        clean_code = (
            "import subprocess\n"
            "def safe_ping(host: str):\n"
            '    subprocess.run(["ping", "-c", "1", host], shell=False)\n'
        )
        findings = self._scan_snippet(clean_code)
        self.assertEqual(len(findings), 0)

    def test_run_scan_contract_schema(self):
        report = run_scan("app.py")
        self.assertEqual(report["schema_version"], "1")
        self.assertEqual(len(report["scans"]), 1)
        scan = report["scans"][0]
        self.assertEqual(scan["tool"], "custom_analyzer")
        self.assertEqual(scan["status"], "completed")


if __name__ == "__main__":
    unittest.main()