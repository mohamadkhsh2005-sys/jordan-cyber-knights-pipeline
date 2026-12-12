import ast
import os
import re
import time
from typing import Any, Dict, List, Optional

TOOL_NAME = "custom_analyzer"
TOOL_VERSION = "0.1.0"

SENSITIVE_VAR_PATTERN = re.compile(
    r"(password|passwd|pwd|secret|api_key|apikey|token|access_key|private_key)",
    re.IGNORECASE,
)


class SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, source_lines: List[str]) -> None:
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[Dict[str, Any]] = []

    def _get_line_snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def _add_finding(
        self,
        rule_id: str,
        category: str,
        severity: str,
        confidence: str,
        line: int,
        message: str,
        evidence: str,
        recommendation: str,
    ) -> None:
        self.findings.append(
            {
                "rule_id": rule_id,
                "category": category,
                "severity": severity,
                "confidence": confidence,
                "file": self.file_path,
                "line": line,
                "message": message,
                "evidence": evidence,
                "recommendation": recommendation,
                "package": None,
                "installed_version": None,
                "fixed_version": None,
            }
        )

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._resolve_func_name(node.func)

        # PY001: Unsafe execution (eval / exec)
        if func_name in {"eval", "exec"}:
            self._add_finding(
                rule_id="PY001",
                category="unsafe_execution",
                severity="HIGH",
                confidence="HIGH",
                line=node.lineno,
                message=f"Unsafe use of {func_name}() allows arbitrary code execution.",
                evidence=f"Call to {func_name}() at line {node.lineno}",
                recommendation=f"Replace {func_name}() with safe parsing such as ast.literal_eval() or json.loads().",
            )

        # PY002: Command Injection via os.system / os.popen
        elif func_name in {"os.system", "os.popen"}:
            has_dynamic_arg = any(
                not isinstance(arg, ast.Constant) for arg in node.args
            )
            severity = "HIGH" if has_dynamic_arg else "MEDIUM"
            self._add_finding(
                rule_id="PY002",
                category="command_injection",
                severity=severity,
                confidence="HIGH",
                line=node.lineno,
                message=f"Shell command execution via {func_name}() risks OS command injection.",
                evidence=self._get_line_snippet(node.lineno),
                recommendation="Use subprocess.run([...], shell=False) with an explicit argument list instead of shell strings.",
            )

        # PY003: subprocess with shell=True
        elif func_name.startswith("subprocess.") and func_name.split(".")[-1] in {
            "run",
            "Popen",
            "call",
            "check_call",
            "check_output",
        }:
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    self._add_finding(
                        rule_id="PY003",
                        category="command_injection",
                        severity="HIGH",
                        confidence="HIGH",
                        line=node.lineno,
                        message=f"{func_name}() invoked with shell=True.",
                        evidence=self._get_line_snippet(node.lineno),
                        recommendation="Set shell=False and pass command arguments as a list of strings.",
                    )

        # PY004: SQL Injection via formatted/concatenated query in .execute()
        elif func_name.endswith(".execute") and node.args:
            first_arg = node.args[0]
            if self._is_unsafe_sql_expr(first_arg):
                self._add_finding(
                    rule_id="PY004",
                    category="sql_injection",
                    severity="HIGH",
                    confidence="MEDIUM",
                    line=node.lineno,
                    message="Possible SQL injection due to dynamic string formatting in SQL query.",
                    evidence="Dynamic string construction passed to execute()",
                    recommendation="Use parameterized queries with placeholders (e.g., cursor.execute('SELECT ... WHERE name = ?', (name,))).",
                )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # PY004 (Variable assignment check): query = f"SELECT ... {var}"
        if isinstance(node.value, (ast.JoinedStr, ast.BinOp)):
            for target in node.targets:
                if isinstance(target, ast.Name) and "query" in target.id.lower():
                    if self._is_unsafe_sql_expr(node.value):
                        self._add_finding(
                            rule_id="PY004",
                            category="sql_injection",
                            severity="HIGH",
                            confidence="MEDIUM",
                            line=node.lineno,
                            message="SQL query constructed dynamically using string interpolation or concatenation.",
                            evidence=f"Variable '{target.id}' builds a dynamic SQL query",
                            recommendation="Use parameterized SQL queries with bound parameters instead of f-strings or '+' concatenation.",
                        )

        # PY005: Hardcoded secrets / passwords (NEVER expose the actual secret value)
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if len(node.value.value.strip()) > 0:
                for target in node.targets:
                    if isinstance(target, ast.Name) and SENSITIVE_VAR_PATTERN.search(
                        target.id
                    ):
                        self._add_finding(
                            rule_id="PY005",
                            category="hardcoded_secret",
                            severity="HIGH",
                            confidence="MEDIUM",
                            line=node.lineno,
                            message=f"Hardcoded credential detected in variable '{target.id}'.",
                            evidence=f"Sensitive assignment to '{target.id}' (value redacted)",
                            recommendation="Move secrets to environment variables (os.environ) or GitHub Actions Secrets.",
                        )

        self.generic_visit(node)

    @staticmethod
    def _resolve_func_name(func: ast.expr) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parent = SecurityASTVisitor._resolve_func_name(func.value)
            return f"{parent}.{func.attr}" if parent else func.attr
        return ""

    @staticmethod
    def _is_unsafe_sql_expr(expr: ast.expr) -> bool:
        sql_keywords = ("select ", "insert ", "update ", "delete ", "drop ", "where ")
        if isinstance(expr, ast.JoinedStr):
            raw = "".join(
                v.value.lower()
                for v in expr.values
                if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
            return any(k in raw for k in sql_keywords)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
            if isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
                return any(k in expr.left.value.lower() for k in sql_keywords)
        return False


def analyze_file(file_path: str, base_dir: str = ".") -> List[Dict[str, Any]]:
    with open(file_path, "r", encoding="utf-8") as f:
        source = f.read()

    source_lines = source.splitlines()
    tree = ast.parse(source, filename=file_path)
    rel_path = os.path.relpath(file_path, base_dir).replace("\\", "/")

    visitor = SecurityASTVisitor(file_path=rel_path, source_lines=source_lines)
    visitor.visit(tree)
    return visitor.findings


def run_scan(
    target_path: str,
    run_id: str = "local-run-1",
    repository: str = "mohamadkhsh2005-sys/jordan-cyber-knights-pipeline",
    commit_sha: str = "LOCAL_COMMIT_SHA",
    branch: str = "main",
) -> Dict[str, Any]:
    start_time = time.perf_counter()
    findings: List[Dict[str, Any]] = []
    status = "completed"
    error: Optional[str] = None

    excluded_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", "tests"}

    try:
        if os.path.isfile(target_path):
            findings.extend(
                analyze_file(target_path, base_dir=os.path.dirname(target_path) or ".")
            )
        elif os.path.isdir(target_path):
            for root, dirs, files in os.walk(target_path):
                dirs[:] = [d for d in dirs if d not in excluded_dirs]
                for filename in sorted(files):
                    if filename.endswith(".py"):
                        full_path = os.path.join(root, filename)
                        findings.extend(analyze_file(full_path, base_dir=target_path))
        else:
            status = "error"
            error = f"Target path does not exist: {target_path}"
    except SyntaxError as exc:
        status = "error"
        error = f"Python syntax error during AST analysis at line {exc.lineno}."
    except Exception as exc:
        status = "error"
        error = f"Analyzer execution failed: {type(exc).__name__}"

    duration_ms = int((time.perf_counter() - start_time) * 1000)

    return {
        "schema_version": "1",
        "run_id": run_id,
        "repository": repository,
        "commit_sha": commit_sha,
        "branch": branch,
        "scans": [
            {
                "tool": TOOL_NAME,
                "tool_version": TOOL_VERSION,
                "status": status,
                "duration_ms": duration_ms,
                "error": error,
                "findings": findings,
            }
        ],
    }
