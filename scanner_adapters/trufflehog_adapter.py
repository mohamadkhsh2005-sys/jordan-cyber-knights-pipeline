import json
from pathlib import Path
import shutil
import subprocess

from scanner_adapters.models import make_finding, make_result


def parse_trufflehog_lines(lines):
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        fs = (((item.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem")) or {}
        verified = bool(item.get("Verified", False))
        detector = item.get("DetectorName", "SECRET")
        out.append(make_finding(
            scanner="trufflehog",
            rule_id=detector,
            severity="CRITICAL" if verified else "HIGH",
            file=fs.get("file", ""),
            line=fs.get("line"),
            message=f"{detector} secret found (verified={verified})",
            extra={"verified": verified, "secret": "***HIDDEN***"},
        ))
    return out


def run_trufflehog_scan(target):
    if not Path(target).exists():
        return make_result("trufflehog", target, "failed", error="Path not found")
    tool = shutil.which("trufflehog")
    if not tool:
        return make_result("trufflehog", target, "failed", error="TruffleHog not installed")

    proc = subprocess.run([tool, "filesystem", target, "--json", "--no-update"], capture_output=True, text=True)
    lines = (proc.stdout or "").splitlines()
    if not lines and proc.returncode != 0:
        return make_result("trufflehog", target, "failed", error=proc.stderr or "Scan failed")

    return make_result("trufflehog", target, "ok", findings=parse_trufflehog_lines(lines))