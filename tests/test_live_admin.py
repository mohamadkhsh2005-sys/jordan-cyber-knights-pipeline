import io
import json
import tempfile
import unittest
import zipfile
from admin.server import Monitor, ProviderError, WORKFLOW, choose_runs, read_report


REPO = "team/project"


def run():
    return {"id":123,"run_attempt":1,"actor":{"login":"developer"},"head_sha":"abc123", "head_branch":"feature/test", "html_url":"https://github.com/team/project/actions/runs/123", "path":WORKFLOW,"name":"JCK Live Security Gate","status":"completed","conclusion":"failure","created_at":"2026-12-09T12:00:00Z"}


def archive(decision="BLOCKED", sha="abc123"):
    report={"run_id":"123-1","repository":REPO,"commit_sha":sha,"scope":"demo/employee_app.py", "gate_decision":{"decision":decision,"reasons":["B307 / MEDIUM"],"policy_version":"demo-1"}, "scans":[{"tool":"bandit","status":"completed","error":None,"findings":[]}]}
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w") as z:z.writestr("report.json",json.dumps(report))
    return stream.getvalue()


class LiveAdminTests(unittest.TestCase):
    def test_reads_report_and_preserves_block(self):
        self.assertEqual(read_report(archive(),run(),REPO)["decision"],"BLOCKED")

    def test_wrong_commit_rejected(self):
        with self.assertRaises(ProviderError):read_report(archive(sha="another-commit"),run(),REPO)

    def test_allowed_report_cannot_override_failed_workflow(self):
        with self.assertRaises(ProviderError):read_report(archive(decision="ALLOWED"),run(),REPO)

    def test_success_without_gate_is_not_scanned(self):
        data=run();data.update(path=".github/workflows/other.yml",conclusion="success")
        with tempfile.TemporaryDirectory() as td:
            m=Monitor(REPO,td+"/db.sqlite",api=lambda *_args,**_kwargs:self.fail("No artifact fetch expected"))
            self.assertEqual(m.collect(data)["decision"],"NOT_SCANNED")

    def test_prefer_gate_when_same_push_has_multiple_workflows(self):
        other=run();other.update(id=122,path=".github/workflows/other.yml")
        self.assertEqual(choose_runs([other,run()]),[run()])

    def test_cache_and_stale_status(self):
        healthy=True
        calls=[]
        def api(endpoint,binary=False):
            calls.append(endpoint)
            if not healthy:raise ProviderError("GitHub unavailable")
            if binary:return archive()
            if "/artifacts?" in endpoint:return {"artifacts":[{"id":22,"name":"jck-live-report","expired":False}]}
            return {"workflow_runs":[run()]}
        with tempfile.TemporaryDirectory() as td:
            m=Monitor(REPO,td+"/db.sqlite",api)
            m.sync();first=m.snapshot()
            self.assertEqual(first["runs"][0]["decision"],"BLOCKED")
            self.assertEqual(first["runs"][0]["actor"],"developer")
            n=len(calls);m.sync();self.assertEqual(len(calls),n+1)
            self.assertEqual(m.db.execute("SELECT count(*) FROM observed_runs").fetchone()[0],1)
            last_success=m.snapshot()["last_success"]
            healthy=False;m.sync();stale=m.snapshot()
            self.assertIsNotNone(stale["error"])
            self.assertEqual(stale["last_success"],last_success)
            self.assertEqual(stale["runs"],first["runs"])


if __name__ == "__main__":unittest.main()
