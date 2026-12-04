from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from backend.models import PipelineRun, ScannerRun, Finding

TOOLS = {"custom_analyzer", "bandit", "trufflehog", "trivy"}
STATUSES = {"completed", "error", "skipped"}
SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}
CONFIDENCES = {"LOW", "MEDIUM", "HIGH", None}


class ValidationError(ValueError):
    pass


def validate(report: dict) -> None:
    for key in ("schema_version", "run_id", "repository", "commit_sha", "branch", "scans"):
        if key not in report:
            raise ValidationError(f"missing field: {key}")
    if report["schema_version"] != "1":
        raise ValidationError("unsupported schema_version")
    for scan in report["scans"]:
        if scan.get("tool") not in TOOLS:
            raise ValidationError(f"unknown tool: {scan.get('tool')}")
        if scan.get("status") not in STATUSES:
            raise ValidationError(f"bad status for {scan.get('tool')}")
        if scan["status"] == "completed" and scan.get("error") is not None:
            raise ValidationError("completed scan must have error = null")
        if scan["status"] == "error" and not scan.get("error"):
            raise ValidationError("error scan must describe the error")
        for f in scan.get("findings", []):
            if f.get("severity") not in SEVERITIES:
                raise ValidationError(f"bad severity: {f.get('severity')}")
            if f.get("confidence") not in CONFIDENCES:
                raise ValidationError(f"bad confidence: {f.get('confidence')}")
            if f.get("line") is not None and f["line"] < 1:
                raise ValidationError("line numbers start at 1")


def import_report(session, report: dict):
    """Returns (run, created). created=False means the run already existed."""
    validate(report)

    existing = session.scalar(
        select(PipelineRun).where(PipelineRun.run_id == report["run_id"])
    )
    if existing:
        return existing, False

    run = PipelineRun(
        run_id=report["run_id"],
        schema_version=report["schema_version"],
        repository=report["repository"],
        commit_sha=report["commit_sha"],
        branch=report["branch"],
    )
    for scan in report["scans"]:
        sr = ScannerRun(
            tool=scan["tool"],
            tool_version=scan.get("tool_version"),
            status=scan["status"],
            duration_ms=scan.get("duration_ms"),
            error=scan.get("error"),
        )
        for f in scan.get("findings", []):
            sr.findings.append(Finding(
                rule_id=f["rule_id"], category=f.get("category"),
                severity=f["severity"], confidence=f.get("confidence"),
                file=f.get("file"), line=f.get("line"),
                message=f.get("message"), evidence=f.get("evidence"),
                recommendation=f.get("recommendation"),
                package=f.get("package"),
                installed_version=f.get("installed_version"),
                fixed_version=f.get("fixed_version"),
            ))
        run.scanner_runs.append(sr)

    session.add(run)
    try:
        session.commit()
    except IntegrityError:  # two imports raced; the unique run_id caught it
        session.rollback()
        existing = session.scalar(
            select(PipelineRun).where(PipelineRun.run_id == report["run_id"])
        )
        return existing, False
    return run, True