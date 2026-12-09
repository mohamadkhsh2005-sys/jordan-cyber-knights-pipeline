"""Local-only live admin dashboard. Reads GitHub with the owner's GitHub CLI login.

No credentials are sent to the browser. No uploads, merges, or writes to GitHub.
Run: python admin/server.py --repo OWNER/REPO
"""
import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import threading
import time
from urllib.parse import urlparse
import zipfile

REPO_PATTERN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
WORKFLOW = ".github/workflows/jck-live-demo.yml"


class ProviderError(Exception):
    pass


def gh_api(endpoint, binary=False):
    try:
        result = subprocess.run(["gh", "api", "--method", "GET", endpoint], capture_output=True, timeout=30)
    except FileNotFoundError:
        raise ProviderError("GitHub CLI غير مثبت. ثبّته ثم نفّذ gh auth login.") from None
    except subprocess.TimeoutExpired:
        raise ProviderError("انتهت مهلة الاتصال بـGitHub؛ ستتم إعادة المحاولة.") from None
    if result.returncode:
        # Never return CLI stderr: it can contain authentication details.
        raise ProviderError("تعذّرت قراءة GitHub. تحقق من gh auth status وصلاحية الوصول للمستودع وحدود الطلبات.")
    if len(result.stdout) > 10_000_000:
        raise ProviderError("استجابة GitHub أكبر من الحد المسموح.")
    try:
        return result.stdout if binary else json.loads(result.stdout)
    except ValueError:
        raise ProviderError("أعاد GitHub استجابة غير قابلة للقراءة.") from None


def read_report(archive, run, repo):
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            info = z.getinfo("report.json")
            if info.file_size > 2_000_000:
                raise ValueError()
            report = json.loads(z.read(info))
        decision = report["gate_decision"]
        if report["repository"].lower() != repo.lower() or report["commit_sha"] != run["head_sha"]:
            raise ValueError()
        if report["run_id"] != f"{run['id']}-{run.get('run_attempt', 1)}":
            raise ValueError()
        if decision["decision"] not in {"ALLOWED", "BLOCKED", "ERROR"}:
            raise ValueError()
        if not isinstance(decision["reasons"], list) or not all(isinstance(s, str) for s in decision["reasons"]):
            raise ValueError()
        scans = report["scans"]
        if not isinstance(scans, list) or not scans:
            raise ValueError()
        clean_scans = []
        for scan in scans:
            if scan["status"] not in {"completed", "error", "skipped"} or not isinstance(scan["findings"], list):
                raise ValueError()
            findings = []
            for f in scan["findings"][:1000]:
                if f.get("severity") not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
                    raise ValueError()
                if f.get("line") is not None and (type(f["line"]) is not int or f["line"] < 1):
                    raise ValueError()
                findings.append({k: f.get(k) for k in ("rule_id", "severity", "confidence", "file", "line", "message", "recommendation")})
            clean_scans.append({"tool": scan["tool"], "status": scan["status"], "error": scan.get("error"), "findings": findings})
        if decision["decision"] == "ALLOWED" and (run.get("conclusion") != "success" or any(s["status"] != "completed" for s in clean_scans)):
            raise ValueError()
        return {"decision": decision["decision"], "reasons": decision["reasons"], "policy_version": decision.get("policy_version"),
                "scope": report.get("scope", "غير محدد"), "scans": clean_scans}
    except (ValueError, KeyError, TypeError, zipfile.BadZipFile, RuntimeError, OSError):
        raise ProviderError("تقرير غير صالح أو لا يطابق التشغيل. لن يُعرض كنجاح أمني.") from None


def choose_runs(runs):
    selected = {}
    for run in runs:
        key = (run["head_sha"], run["head_branch"])
        previous = selected.get(key)
        if previous is None or run.get("path") == WORKFLOW and previous.get("path") != WORKFLOW:
            selected[key] = run
    return list(selected.values())


class Monitor:
    def __init__(self, repo, database, api=gh_api):
        self.repo, self.api = repo, api
        self.lock = threading.Lock()
        self.cache = {}
        self.state = {"repo": repo, "last_success": None, "last_attempt": None, "error": None, "runs": [], "syncing": True}
        self.db = sqlite3.connect(database, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS observed_runs (run_key TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        for key, payload in self.db.execute("SELECT run_key, payload FROM observed_runs"):
            self.cache[key] = json.loads(payload)

    def collect(self, run):
        row = {"id": run["id"], "attempt": run.get("run_attempt", 1), "actor": (run.get("actor") or {}).get("login", "غير معروف"),
               "branch": run["head_branch"], "commit": run["head_sha"], "created_at": run.get("created_at"), "url": run["html_url"],
               "workflow": run.get("name"), "status": run["status"], "conclusion": run.get("conclusion"), "report": None, "issue": None}
        if run["status"] != "completed":
            row["decision"] = "RUNNING" if run["status"] == "in_progress" else "QUEUED"
        elif run.get("path") != WORKFLOW:
            row["decision"] = "NOT_SCANNED"
            row["issue"] = "لا يوجد تشغيل لبوابة JCK ضمن النتائج المسترجعة لهذا التغيير."
        else:
            artifacts = self.api(f"repos/{self.repo}/actions/runs/{run['id']}/artifacts?per_page=30")["artifacts"]
            artifact = next((a for a in artifacts if a["name"] == "jck-live-report" and not a.get("expired")), None)
            if artifact is None:
                row["decision"] = "REPORT_MISSING"
                row["issue"] = "التقرير غير متاح بعد، منتهي الصلاحية، أو لم يُنتج. لا يمكن استنتاج نجاح أمني."
            else:
                archive = self.api(f"repos/{self.repo}/actions/artifacts/{artifact['id']}/zip", binary=True)
                row["report"] = read_report(archive, run, self.repo)
                row["decision"] = row["report"]["decision"]
        return row

    def sync(self):
        now = datetime.now(timezone.utc).isoformat()
        try:
            raw = self.api(f"repos/{self.repo}/actions/runs?event=push&per_page=50")
            rows = []
            for run in choose_runs(raw["workflow_runs"]):
                key = f"{run['id']}-{run.get('run_attempt', 1)}"
                cached = self.cache.get(key)
                if cached and cached.get("report") and cached.get("status") == "completed":
                    row = cached
                else:
                    try:
                        row = self.collect(run)
                    except ProviderError as exc:
                        row = {"id":run["id"],"attempt":run.get("run_attempt",1),"actor":(run.get("actor") or {}).get("login","غير معروف"),
                               "branch":run["head_branch"],"commit":run["head_sha"],"created_at":run.get("created_at"),"url":run["html_url"],
                               "workflow":run.get("name"),"status":run["status"],"conclusion":run.get("conclusion"),"decision":"READ_ERROR","issue":str(exc),"report":None}
                self.cache[key] = row
                self.db.execute("INSERT OR REPLACE INTO observed_runs VALUES (?, ?)", (key, json.dumps(row, ensure_ascii=False)))
                rows.append(row)
            self.db.commit()
            rows.sort(key=lambda r:r.get("created_at") or "", reverse=True)
            with self.lock:
                self.state = {"repo":self.repo,"last_success":now,"last_attempt":now,"error":None,"runs":rows,"syncing":False}
        except (ProviderError, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            with self.lock:
                self.state.update(last_attempt=now, error=str(exc) if isinstance(exc, ProviderError) else "تعذّرت المزامنة؛ البيانات السابقة قديمة.", syncing=False)

    def snapshot(self):
        with self.lock:
            return dict(self.state)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default="mohamadkhsh2005-sys/jordan-cyber-knights-pipeline")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--database", default=str(Path(__file__).with_name("state.sqlite3")))
    args = parser.parse_args()
    if not REPO_PATTERN.fullmatch(args.repo):
        parser.error("Repository must be OWNER/REPO")
    monitor = Monitor(args.repo, args.database)
    stop = threading.Event()
    def poll():
        while not stop.is_set():
            monitor.sync()
            stop.wait(10)
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            host = self.headers.get("Host", "")
            if host not in {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}:
                self.send_error(403)
                return
            path = urlparse(self.path).path
            if path == "/":
                payload = Path(__file__).with_name("index.html").read_bytes()
                content_type = "text/html; charset=utf-8"
            elif path == "/api/runs":
                payload = json.dumps(monitor.snapshot(), ensure_ascii=False).encode()
                content_type = "application/json; charset=utf-8"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self, *_):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=poll, daemon=True).start()
    print(f"Admin dashboard: http://127.0.0.1:{args.port}", flush=True)
    print("Read-only GitHub polling; authenticate locally with gh auth login.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
