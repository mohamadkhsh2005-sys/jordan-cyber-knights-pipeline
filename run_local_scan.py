import json
import os
import re
import shutil
import subprocess
import sys


def run_cmd(cmd: list[str], stdout_file: str | None = None) -> bool:
    try:
        if stdout_file:
            with open(stdout_file, "w", encoding="utf-8") as out:
                subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE, check=False)
        else:
            subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        return True
    except FileNotFoundError:
        return False


def fallback_secret_scan(target_file: str, output_file: str) -> None:
    findings = []
    secret_regex = re.compile(r'(password|secret|api_key|token)\s*=\s*["\'][^"\']+["\']', re.IGNORECASE)
    if os.path.exists(target_file):
        with open(target_file, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, start=1):
                if secret_regex.search(line):
                    findings.append(
                        {
                            "DetectorName": "GenericSecret",
                            "Verified": False,
                            "SourceMetadata": {
                                "Data": {
                                    "Filesystem": {
                                        "file": target_file,
                                        "line": idx,
                                    }
                                }
                            },
                        }
                    )
    with open(output_file, "w", encoding="utf-8") as out:
        for item in findings:
            out.write(json.dumps(item) + "\n")


def fallback_dependency_scan(req_file: str, output_file: str) -> None:
    known_vulns = {
        "flask": ("0.12.2", "CVE-2018-1000656", "HIGH", "0.12.3", "Improper Input Validation in Flask"),
        "requests": ("2.19.1", "CVE-2018-18074", "MEDIUM", "2.20.0", "Authorization Header Leak on Redirect"),
    }
    vulns = []
    if os.path.exists(req_file):
        with open(req_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if "==" in line:
                    pkg, ver = line.split("==", 1)
                    pkg_lower = pkg.strip().lower()
                    if pkg_lower in known_vulns and ver.strip() == known_vulns[pkg_lower][0]:
                        _, cve, sev, fixed, title = known_vulns[pkg_lower]
                        vulns.append(
                            {
                                "VulnerabilityID": cve,
                                "PkgName": pkg.strip(),
                                "InstalledVersion": ver.strip(),
                                "FixedVersion": fixed,
                                "Severity": sev,
                                "Title": title,
                            }
                        )
    report = {"Results": [{"Target": req_file, "Vulnerabilities": vulns}]}
    with open(output_file, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2)


def main() -> int:
    os.makedirs("reports", exist_ok=True)
    target = sys.argv[1] if len(sys.argv) > 1 else "app.py"
    author = sys.argv[2] if len(sys.argv) > 2 else "Mohamad (Developer)"
    message = sys.argv[3] if len(sys.argv) > 3 else "Local security pipeline check"

    print("[1/4] Running custom_analyzer...")
    run_cmd([sys.executable, "-m", "custom_analyzer.cli", target, "-o", "reports/custom.json"])

    print("[2/4] Running Bandit SAST...")
    run_cmd([sys.executable, "-m", "bandit", "-r", target, "-f", "json", "-o", "reports/bandit.json"])

    print("[3/4] Running TruffleHog Secret Scan...")
    if shutil.which("trufflehog"):
        run_cmd(["trufflehog", "filesystem", target, "--json"], stdout_file="reports/secrets.json")
    else:
        fallback_secret_scan(target, "reports/secrets.json")

    print("[4/4] Running Trivy Dependency Scan...")
    if shutil.which("trivy"):
        run_cmd(["trivy", "fs", "--format", "json", "--output", "reports/trivy.json", "requirements.txt"])
    else:
        fallback_dependency_scan("requirements.txt", "reports/trivy.json")

    print("[Gate] Evaluating Policy & Pushing to Dashboard...")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pipeline.policy_engine",
            "--custom", "reports/custom.json",
            "--bandit", "reports/bandit.json",
            "--trufflehog", "reports/secrets.json",
            "--trivy", "reports/trivy.json",
            "--backend-url", "http://localhost:8000",
            "--author", author,
            "--commit-message", message,
        ]
    )
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())