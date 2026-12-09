"""Real Bandit scan -> policy -> Actions annotations, JSON and admin HTML.

This vertical slice scans ONLY demo/employee_app.py. It is not a full-project
security approval, and does not claim Trivy/TruffleHog/custom analyzer ran.
Exit codes: 0 ALLOWED, 1 BLOCKED, 2 ERROR. Target code is never executed.
"""
import argparse
import html
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone


class ScanFailure(ValueError):
    """A predefined diagnostic safe to include in public scanner reports."""


def scan(target):
    if not target.is_file():
        raise ScanFailure("The scan target is missing or is not a file.")
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-f", "json", str(target)],
        capture_output=True, text=True, timeout=90,
    )
    if proc.returncode not in (0, 1):
        raise ScanFailure("Bandit returned an operational error.")
    raw = json.loads(proc.stdout)
    if not isinstance(raw, dict):
        raise ScanFailure("Bandit returned an invalid report structure.")
    if raw.get("errors"):
        reasons = " ".join(str(e.get("reason", "")) for e in raw["errors"] if isinstance(e, dict)).lower()
        if "syntax" in reasons or "parsing" in reasons:
            raise ScanFailure("Python syntax error in the scanned file. Correct the source syntax and retry.")
        raise ScanFailure("Bandit could not analyze the scanned file; review its syntax and readability.")
    if not isinstance(raw.get("results"), list):
        raise ScanFailure("Bandit report is missing its results list.")
    metrics = raw.get("metrics", {}).get("_totals", {})
    if metrics.get("loc", 0) <= 0:
        raise ScanFailure("No source lines were scanned; approval is unavailable.")
    findings = []
    for item in raw["results"]:
        severity = item.get("issue_severity")
        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ScanFailure("A finding has missing or unknown severity.")
        if not item.get("test_id") or not isinstance(item.get("line_number"), int):
            raise ScanFailure("A finding is missing its rule or location.")
        findings.append({
            "rule_id": item["test_id"], "category": "sast",
            "severity": severity, "confidence": item.get("issue_confidence"),
            "file": target.as_posix(), "line": item["line_number"],
            "message": item.get("issue_text", "Security issue detected."),
            "evidence": None, "recommendation": "Review the rule documentation: " + item.get("more_info", ""),
            "package": None, "installed_version": None, "fixed_version": None,
        })
    return findings


def decide(findings, policy, error):
    if error:
        return {"decision": "ERROR", "reasons": [error], "policy_version": policy["policy_version"]}
    blocked = [f for f in findings if f["severity"] in policy["blocking_severities"]]
    return {
        "decision": "BLOCKED" if blocked else "ALLOWED",
        "reasons": [f"{f['rule_id']} / {f['severity']} / {f['file']}:{f['line']}" for f in blocked]
        or ["Bandit completed with no policy-blocking findings in the configured demo file."],
        "policy_version": policy["policy_version"],
    }


def command_escape(value):
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(",", "%2C").replace(":", "%3A")


def summary(report):
    decision = report["gate_decision"]
    rows = ["# JCK — Live security gate", f"## {decision['decision']}",
            "Real Bandit results. Scope: `demo/employee_app.py` only. No deployment occurs in this demo.",
            f"Actor: `{report['actor']}` · Commit: `{report['commit_sha']}`",
            "", "### Decision reasons"]
    rows += ["- " + reason for reason in decision["reasons"]]
    rows += ["", "### Developer feedback"]
    for f in report["scans"][0]["findings"]:
        rows += [f"- **{f['severity']} {f['rule_id']}**, `{f['file']}:{f['line']}`: {f['message']}"]
    rows += ["", "### Admin dashboard", "Download the **jck-live-report** artifact below, unzip it and open **dashboard.html**.",
             "The HTML and JSON are generated from this scan, including actor, commit, file, line and reasons.",
             "A failed check prevents merging ONLY when branch protection requires it. This workflow cannot reject the original push."]
    return "\n".join(rows) + "\n"


def dashboard(report):
    payload = json.dumps(report, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    page = '''<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>JCK | تقرير الفحص الفعلي</title>
<style>body{font:16px/1.8 Tahoma,Arial;background:#eef3f8;color:#193047;margin:0}header{background:#102438;color:#fff;padding:26px 6%}header small{color:#8ad6b0}main{max-width:1120px;margin:30px auto;padding:0 20px}h1{font-size:27px;margin:5px 0}h2{font-size:19px}.box{background:#fff;border:1px solid #d6e0e9;border-radius:12px;padding:22px;margin:18px 0;overflow:auto}.info{background:#e5f1fb;padding:12px;border-radius:8px}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}.grid div{background:#fff;border:1px solid #d6e0e9;border-radius:10px;padding:18px}.grid strong{display:block;font:600 24px/1.8 Arial}.blocked{color:#b53249}.allowed{color:#087d5d}.error{color:#956207}table{width:100%;border-collapse:collapse;text-align:right;font-size:14px}td,th{padding:12px;border-bottom:1px solid #e0e6ee;vertical-align:top}th{color:#647a8f}code{font:13px/1.8 Consolas,monospace;overflow-wrap:anywhere;direction:ltr;unicode-bidi:isolate}input{max-width:100%;font:inherit}a{color:#24609a}@media(max-width:650px){.grid{grid-template-columns:1fr}td,th{padding:8px}}</style>
<header><small>JORDAN CYBER KNIGHTS / LIVE REPORT</small><h1>لوحة متابعة نتائج الفحص</h1><div>بيانات ناتجة عن تشغيل فعلي لأداة Bandit.</div></header><main>
<p class="info">نطاق الديمو: ملف الموظف التجريبي فقط. نتيجة ALLOWED تعني اجتياز السياسة لهذا النطاق؛ لا تعني أمان المشروع كاملًا أو حدوث نشر. هذه نسخة تقرير ثابتة من تشغيل CI، وليست لوحة متصلة تلقائيًا بخادم.</p>
<div class="grid"><div>التشغيلات المعروضة<strong id="count"></strong></div><div>تشغيلات مرفوضة<strong class="blocked" id="blocked"></strong></div><div>تشغيلات ناجحة<strong class="allowed" id="allowed"></strong></div></div>
<section class="box"><h2>سجل التشغيلات</h2><table><thead><tr><th>صاحب التشغيل</th><th>نسخة الكود</th><th>قرار الفحص</th><th>السبب</th></tr></thead><tbody id="runs"></tbody></table></section>
<section class="box"><h2>المشكلات المكتشفة</h2><table><thead><tr><th>التشغيل</th><th>القاعدة والشدة</th><th>الملف والسطر</th><th>وصف الأداة</th></tr></thead><tbody id="findings"></tbody></table></section>
<section class="box"><h2>مقارنة تشغيلات فعلية</h2><p>يمكن إضافة ملفات report.json من Artifacts لتشغيلات أخرى. تبقى البيانات محليًا داخل هذه الصفحة ولا تُرسل لأي خدمة.</p><input id="files" type="file" accept=".json,application/json" multiple><p id="status" role="status"></p></section>
<p>رفع الكود للفرع يسبق الفحص. منع الدمج إلى الفرع الرئيسي يحتاج قاعدة حماية مفعّلة.</p></main>
<script id="initial" type="application/json">__REPORT__</script><script>
const reports=[JSON.parse(document.getElementById('initial').textContent)];
const e=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function render(){document.getElementById('count').textContent=reports.length;for(const [id,value] of [['blocked','BLOCKED'],['allowed','ALLOWED']])document.getElementById(id).textContent=reports.filter(r=>r.gate_decision.decision===value).length;
document.getElementById('runs').innerHTML=reports.map(r=>`<tr><td>${e(r.actor)}<br><small>${e(r.created_at)}</small></td><td><code>${e(r.commit_sha.slice(0,12))}</code><br>${e(r.branch)}</td><td class="${e(r.gate_decision.decision.toLowerCase())}"><b>${e(r.gate_decision.decision)}</b></td><td>${r.gate_decision.reasons.map(e).join('<br>')}</td></tr>`).join('');
document.getElementById('findings').innerHTML=reports.flatMap(r=>r.scans.flatMap(s=>s.findings.map(f=>`<tr><td>${e(r.run_id)}</td><td>${e(f.rule_id)}<br>${e(f.severity)}</td><td><code>${e(f.file)}:${e(f.line)}</code></td><td>${e(f.message)}</td></tr>`))).join('')||'<tr><td colspan="4">لا نتائج مكتشفة؛ راجع حالة اكتمال الفحص وقراره أعلاه.</td></tr>';}
document.getElementById('files').addEventListener('change',async ev=>{let count=0;for(const file of ev.target.files){try{if(file.size>5000000)throw Error();const r=JSON.parse(await file.text());if(!r.run_id||!r.commit_sha||!Array.isArray(r.scans)||!['BLOCKED','ALLOWED','ERROR'].includes(r.gate_decision?.decision)||!Array.isArray(r.gate_decision.reasons)||r.scans.some(s=>!Array.isArray(s.findings)))throw Error();if(!reports.some(x=>x.run_id===r.run_id)){reports.push(r);count++;}}catch{document.getElementById('status').textContent='تعذّر استيراد '+file.name;return;}}render();document.getElementById('status').textContent='أضيف '+count+' تشغيل.';});render();
</script></html>'''
    return page.replace("__REPORT__", payload)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("target", nargs="?", default="demo/employee_app.py")
    parser.add_argument("--output", default="live-report")
    args = parser.parse_args(argv)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    policy = json.loads(Path("demo/policy.json").read_text())
    findings, error = [], None
    try:
        findings = scan(Path(args.target))
    except ScanFailure as exc:
        error = "Scan did not complete: " + str(exc)
    except json.JSONDecodeError:
        error = "Bandit returned invalid JSON; no security approval was issued."
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        # Do not publish raw scanner output, stderr, or source-code excerpts.
        error = "Scan did not complete: " + type(exc).__name__
    try:
        version = importlib.metadata.version("bandit")
    except importlib.metadata.PackageNotFoundError:
        version = "unavailable"
    run = os.getenv("GITHUB_RUN_ID", "local") + "-" + os.getenv("GITHUB_RUN_ATTEMPT", "1")
    report = {"schema_version":"1", "run_id":run, "repository":os.getenv("GITHUB_REPOSITORY","local"),
              "commit_sha":os.getenv("JCK_HEAD_SHA",os.getenv("GITHUB_SHA","local")),
              "branch":os.getenv("GITHUB_HEAD_REF") or os.getenv("GITHUB_REF_NAME","local"),
              "actor":os.getenv("GITHUB_ACTOR","local"), "created_at":datetime.now(timezone.utc).isoformat(),
              "scope":args.target, "scans":[{"tool":"bandit","tool_version":version,
              "status":"error" if error else "completed","duration_ms":None,"error":error,"findings":findings}],
              "gate_decision":decide(findings,policy,error)}
    (out / "report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
    (out / "dashboard.html").write_text(dashboard(report),encoding="utf-8")
    text = summary(report)
    (out / "summary.md").write_text(text,encoding="utf-8")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as file:
            file.write(text)
    for f in findings:
        level = "error" if f["severity"] in policy["blocking_severities"] else "warning"
        print(f"::{level} file={command_escape(f['file'])},line={f['line']},title={command_escape(f['rule_id'])}::{command_escape(f['message'])}")
    decision = report["gate_decision"]["decision"]
    if error:
        print("::error title=Security scan incomplete::"+command_escape(error))
    print("SECURITY DECISION:", decision)
    return {"ALLOWED":0,"BLOCKED":1,"ERROR":2}[decision]


if __name__ == "__main__":
    sys.exit(main())
