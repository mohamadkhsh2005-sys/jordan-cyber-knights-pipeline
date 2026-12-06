from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from custom_analyzer.analyzer import analyze_file, build_report


def test_does_not_execute_or_import_target_file(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    target = tmp_path / "side_effect.py"
    target.write_text(
        f'from pathlib import Path\nPath("{marker}").write_text("ran")\n',
        encoding="utf-8",
    )

    findings = analyze_file(target)
    assert findings == []
    assert not marker.exists()


def test_eval_and_exec_taint_vs_warning(tmp_path: Path) -> None:
    target = tmp_path / "dynamic_exec.py"
    target.write_text(
        "def run_dynamic():\n"
        "    user_expr = input()\n"
        "    alias = user_expr\n"
        "    eval(alias)\n"
        "\n"
        "def static_exec():\n"
        '    exec("x = 1")\n',
        encoding="utf-8",
    )

    findings = analyze_file(target)
    assert len(findings) == 2

    tainted = [f for f in findings if f["line"] == 4][0]
    assert tainted["rule_id"] == "PY001"
    assert tainted["severity"] == "HIGH"
    assert tainted["confidence"] == "HIGH"
    assert "input" in tainted["evidence"] and "alias" in tainted["evidence"] and "eval" in tainted["evidence"]

    warning = [f for f in findings if f["line"] == 7][0]
    assert warning["rule_id"] == "PY001"
    assert warning["severity"] == "MEDIUM"
    assert warning["confidence"] == "MEDIUM"


def test_subprocess_shell_true_with_flask_input(tmp_path: Path) -> None:
    target = tmp_path / "cmd_runner.py"
    target.write_text(
        "import subprocess\n"
        "\n"
        "def ping_host(request):\n"
        '    host = request.args.get("host")\n'
        "    cmd = host\n"
        "    subprocess.run(cmd, shell=True)\n"
        "def static_ping():\n"
        '    subprocess.run("echo hello", shell=True)\n',
        encoding="utf-8",
    )

    findings = analyze_file(target)
    assert len(findings) == 2

    high_finding = [f for f in findings if f["line"] == 6][0]
    assert high_finding["rule_id"] == "PY002"
    assert high_finding["severity"] == "HIGH"
    assert high_finding["confidence"] == "HIGH"
    assert high_finding["evidence"] == "request.args.get -> cmd -> subprocess.run(shell=True)"

    med_finding = [f for f in findings if f["line"] == 8][0]
    assert med_finding["rule_id"] == "PY002"
    assert med_finding["severity"] == "MEDIUM"
    assert med_finding["confidence"] == "MEDIUM"


def test_report_contract_and_cli_output(tmp_path: Path) -> None:
    target = tmp_path / "sample.py"
    target.write_text('eval("1 + 1")\n', encoding="utf-8")
    out_json = tmp_path / "custom_report.json"

    proc = subprocess.run(
        [sys.executable, "-m", "custom_analyzer.cli", str(target), "--output", str(out_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert out_json.exists()

    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1"
    assert len(data["scans"]) == 1
    scan = data["scans"][0]
    assert scan["tool"] == "custom_analyzer"
    assert scan["status"] == "completed"
    assert scan["error"] is None
    assert len(scan["findings"]) == 1

    finding = scan["findings"][0]
    for key in (
        "rule_id",
        "category",
        "severity",
        "confidence",
        "file",
        "line",
        "message",
        "evidence",
        "recommendation",
        "package",
        "installed_version",
        "fixed_version",
    ):
        assert key in finding

    built = build_report(target)
    assert built["schema_version"] == "1"


if __name__ == "__main__":
    import tempfile

    for fn in (
        test_does_not_execute_or_import_target_file,
        test_eval_and_exec_taint_vs_warning,
        test_subprocess_shell_true_with_flask_input,
        test_report_contract_and_cli_output,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            fn(Path(tmp))
    print("ALL_UNIT_TESTS_PASSED")
