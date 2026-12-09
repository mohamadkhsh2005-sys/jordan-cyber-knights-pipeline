# Live CI prototype — actual Bandit scan

This isolated prototype scans `demo/employee_app.py` only. It does not claim the
other tools or custom analyzer ran, and it does not deploy anything. The full
project policy in `policy/policy.json` is unchanged. The demo has its own policy.

1. Open Actions and select **JCK Live Security Gate**, then **JCK Security Gate**.
2. The unsafe sample contains `eval` and must produce BLOCKED and a failing job.
3. Read the Summary and file/line annotation for the actual reason.
4. Download `jck-live-report`, unzip and open `dashboard.html` locally. Actor,
   commit, finding and decision are generated from this run, not mock data.
5. In the fixed sample replace `eval` with `ast.literal_eval`, commit and watch
   the same gate succeed. This is a safe parser for the limited literal demo,
   not a general arithmetic evaluator or a guarantee against resource exhaustion.
6. To compare runs, select multiple downloaded report.json files in the HTML
   dashboard. Reports are loaded locally; no token or server is needed.

The dashboard is a run artifact, not an automatically synced central admin
service. It supports the live demonstration without exposing private code.

## Local verification

Run from the repository root with Python 3.11 or newer:

```sh
python -m pip install bandit==1.9.4
python demo/gate.py demo/employee_app.py
```

Exit 0 = ALLOWED, 1 = BLOCKED, 2 = scan ERROR. Source is never executed.

## What is actually prevented?

A push to a feature branch happens BEFORE Actions. A failed gate does not undo
the push. To prevent merging to main, enable branch protection/rulesets requiring
the **JCK Security Gate** status check and pull requests. Disable bypass where
appropriate. The current private repository reports that rulesets require a plan
upgrade. Do not make private project code public just to enable this feature.

Until protection is enabled, describe this as a failing security check, not an
enforced merge block. A developer who can change the workflow or policy can
change this prototype; production gate code needs trusted workflow ownership.

Other pre-existing workflows are unchanged and have their own results; select
the named **JCK Live Security Gate** workflow when presenting this prototype.
