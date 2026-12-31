import json
import os
from typing import Any, Dict, List


def _make_scan_entry(
    tool: str,
    status: str,
    findings: List[Dict[str, Any]],
    error: str | None = None,
    tool_version: str = "unknown",
    duration_ms: int | None = None,
) -> Dict[str, Any]:
    return {
        "tool": tool,
        "tool_version": tool_version,
        "status": status,
        "duration_ms": duration_ms,
        "error": error,
        "findings": findings,
    }


def parse_custom_analyzer(report_path: str) -> Dict[str, Any]:
    if not os.path.exists(report_path):
        return _make_scan_entry(
            tool="custom_analyzer",
            status="error",
            findings=[],
            error="Custom analyzer report file not found.",
        )
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # 1) الصيغة الأصلية التي تحتوي على scans
        scans = data.get("scans")
        if isinstance(scans, list) and scans:
            return scans[0]

        # 2) الصيغة المجمعة من الفحص لكل ملف (diff-based)
        if "findings" in data and isinstance(data["findings"], list):
            return _make_scan_entry(
                tool="custom_analyzer",
                status="completed",
                findings=data["findings"],
                error=None,
            )

        return _make_scan_entry(
            tool="custom_analyzer",
            status="error",
            findings=[],
            error="Invalid custom analyzer report structure.",
        )
    except Exception as exc:
        return _make_scan_entry(
            tool="custom_analyzer",
            status="error",
            findings=[],
            error=f"Failed to parse custom analyzer report: {type(exc).__name__}",
        )


def parse_bandit(report_path: str) -> Dict[str, Any]:
    if not os.path.exists(report_path):
        return _make_scan_entry(
            tool="bandit",
            status="error",
            findings=[],
            error="Bandit report file not found.",
        )
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        findings: List[Dict[str, Any]] = []
        for item in data.get("results", []):
            severity = str(item.get("issue_severity", "UNKNOWN")).upper()
            confidence = str(item.get("issue_confidence", "UNKNOWN")).upper()
            if confidence == "UNDEFINED":
                confidence = None

            file_path = str(item.get("filename", "")).replace("\\", "/")
            if file_path.startswith("./"):
                file_path = file_path[2:]

            test_id = item.get("test_id", "BANDIT")
            test_name = item.get("test_name", "security_issue")
            more_info = item.get("more_info", "")

            findings.append(
                {
                    "rule_id": test_id,
                    "category": test_name,
                    "severity": severity,
                    "confidence": confidence,
                    "file": file_path or None,
                    "line": item.get("line_number"),
                    "message": item.get("issue_text", "Bandit security finding."),
                    "evidence": f"Rule {test_id} ({test_name}) triggered at line {item.get('line_number')}",
                    "recommendation": f"Review and remediate {test_name}. Reference: {more_info}".strip(),
                    "package": None,
                    "installed_version": None,
                    "fixed_version": None,
                }
            )

        return _make_scan_entry(
            tool="bandit",
            status="completed",
            findings=findings,
            error=None,
        )
    except Exception as exc:
        return _make_scan_entry(
            tool="bandit",
            status="error",
            findings=[],
            error=f"Failed to parse Bandit report: {type(exc).__name__}",
        )


def parse_trufflehog(report_path: str) -> Dict[str, Any]:
    """
    Parses TruffleHog JSON / NDJSON output.
    STRICT CONTRACT RULE: Never store or expose the raw secret value.
    """
    if not os.path.exists(report_path):
        return _make_scan_entry(
            tool="trufflehog",
            status="error",
            findings=[],
            error="TruffleHog report file not found.",
        )
    try:
        findings: List[Dict[str, Any]] = []
        with open(report_path, "r", encoding="utf-8") as f:
            content = f.read().strip()

        if not content:
            return _make_scan_entry(
                tool="trufflehog",
                status="completed",
                findings=[],
                error=None,
            )

        records = []
        if content.startswith("["):
            records = json.loads(content)
        else:
            for line in content.splitlines():
                line = line.strip()
                if line:
                    records.append(json.loads(line))

        for rec in records:
            detector_name = rec.get("DetectorName", "SecretDetector")
            verified = bool(rec.get("Verified", False))
            source_meta = rec.get("SourceMetadata", {}).get("Data", {})
            fs_info = source_meta.get("Filesystem") or source_meta.get("Git") or {}

            file_path = fs_info.get("file")
            if file_path:
                file_path = str(file_path).replace("\\", "/")
                if file_path.startswith("./"):
                    file_path = file_path[2:]
            line_num = fs_info.get("line")

            findings.append(
                {
                    "rule_id": f"TH-{detector_name}",
                    "category": "secret_leak",
                    "severity": "CRITICAL" if verified else "HIGH",
                    "confidence": "HIGH" if verified else "MEDIUM",
                    "file": file_path,
                    "line": line_num,
                    "message": f"Exposed secret detected by {detector_name} (verified={verified}).",
                    "evidence": f"Detector {detector_name} matched secret pattern (value redacted per security policy)",
                    "recommendation": "Revoke/rotate the exposed credential immediately and store secrets in environment variables or a secret manager.",
                    "package": None,
                    "installed_version": None,
                    "fixed_version": None,
                }
            )

        return _make_scan_entry(
            tool="trufflehog",
            status="completed",
            findings=findings,
            error=None,
        )
    except Exception as exc:
        return _make_scan_entry(
            tool="trufflehog",
            status="error",
            findings=[],
            error=f"Failed to parse TruffleHog report: {type(exc).__name__}",
        )


def parse_trivy(report_path: str) -> Dict[str, Any]:
    if not os.path.exists(report_path):
        return _make_scan_entry(
            tool="trivy",
            status="error",
            findings=[],
            error="Trivy report file not found.",
        )
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        findings: List[Dict[str, Any]] = []
        for result in data.get("Results", []):
            target_file = result.get("Target")
            for vuln in result.get("Vulnerabilities") or []:
                vuln_id = vuln.get("VulnerabilityID", "CVE-UNKNOWN")
                pkg_name = vuln.get("PkgName")
                installed_ver = vuln.get("InstalledVersion")
                fixed_ver = vuln.get("FixedVersion")
                severity = str(vuln.get("Severity", "UNKNOWN")).upper()
                title = vuln.get("Title") or vuln.get("Description") or "Vulnerable dependency"

                fix_advice = (
                    f"Upgrade '{pkg_name}' from {installed_ver} to {fixed_ver}."
                    if fixed_ver
                    else f"Review '{pkg_name}' ({installed_ver}) for mitigation or alternative packages."
                )

                findings.append(
                    {
                        "rule_id": vuln_id,
                        "category": "vulnerable_dependency",
                        "severity": severity,
                        "confidence": "HIGH",
                        "file": target_file,
                        "line": None,
                        "message": f"{pkg_name} {installed_ver}: {title}",
                        "evidence": f"{vuln_id} in {pkg_name}=={installed_ver}",
                        "recommendation": fix_advice,
                        "package": pkg_name,
                        "installed_version": installed_ver,
                        "fixed_version": fixed_ver,
                    }
                )

        return _make_scan_entry(
            tool="trivy",
            status="completed",
            findings=findings,
            error=None,
        )
    except Exception as exc:
        return _make_scan_entry(
            tool="trivy",
            status="error",
            findings=[],
            error=f"Failed to parse Trivy report: {type(exc).__name__}",
        )