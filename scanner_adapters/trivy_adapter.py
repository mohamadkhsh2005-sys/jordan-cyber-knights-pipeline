import json
from pathlib import Path
import shutil
import subprocess

from scanner_adapters.models import make_finding, make_result


def parse_trivy_report(report):
    out = []
    for sec in report.get("Results", []):
        target_file = sec.get("Target", "")
        for v in sec.get("Vulnerabilities") or []:
            msg = f"{v.get('PkgName', '')} ({v.get('InstalledVersion', '')}): {v.get('Title', '')}"
            out.append(make_finding(
                scanner="trivy",
                rule_id=v.get("VulnerabilityID", "UNKNOWN"),
                severity=v.get("Severity", "MEDIUM"),
                file=target_file,
                message=msg,
                extra={"fixed_version": v.get("FixedVersion", "")},
            ))
    return out


def run_trivy_scan(target):
    if not Path(target).exists():
        return make_result("trivy", target, "failed", error="Path not found")
    tool = shutil.which("trivy")
    if not tool:
        return make_result("trivy", target, "failed", error="Trivy not installed")

    mode = "fs" if Path(target).is_dir() else "rootfs"
    proc = subprocess.run([tool, mode, "--format", "json", "--quiet", target], capture_output=True, text=True)
    if not proc.stdout:
        return make_result("trivy", target, "failed", error=proc.stderr or "Empty output")

    data = json.loads(proc.stdout)
    return make_result("trivy", target, "ok", findings=parse_trivy_report(data))