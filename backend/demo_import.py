import json
from sqlalchemy import select, func
from backend.db import SessionLocal
from backend.importer import import_report
from backend.models import PipelineRun, Finding

with open("contracts/report.example.json", encoding="utf-8") as f:
    report = json.load(f)

with SessionLocal() as session:
    for attempt in (1, 2):
        run, created = import_report(session, report)
        print(f"Import #{attempt}: {'saved' if created else 'already existed, skipped'}")

    print("Runs in database:", session.scalar(select(func.count(PipelineRun.id))))
    print("Findings in database:", session.scalar(select(func.count(Finding.id))))

    run = session.scalar(select(PipelineRun).where(PipelineRun.run_id == "example-run-1"))
    print(run.repository, run.branch)
    for sr in run.scanner_runs:
        print(" ", sr.tool, sr.status, f"({len(sr.findings)} findings)")
        for fd in sr.findings:
            print("    ", fd.severity, fd.rule_id, fd.file, fd.line)