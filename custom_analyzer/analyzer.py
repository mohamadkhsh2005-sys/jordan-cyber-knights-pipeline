from __future__ import annotations

import ast
import time
from pathlib import Path
from typing import Any

TOOL_NAME = "custom_analyzer"
TOOL_VERSION = "0.1.0"
DANGEROUS_DYNAMIC_CALLS = {"eval", "exec"}
SUBPROCESS_CALL_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}


def _make_finding(
    *,
    rule_id: str,
    category: str,
    severity: str,
    confidence: str | None,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
    recommendation: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "file": file_path,
        "line": line,
        "message": message,
        "evidence": evidence,
        "recommendation": recommendation,
        "package": None,
        "installed_version": None,
        "fixed_version": None,
    }


def _is_input_source(expr: ast.AST) -> str | None:
    """Identify supported user input expressions (input() and basic Flask request access)."""
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id == "input":
            return "input"
        if isinstance(expr.func, ast.Attribute) and expr.func.attr in {"get", "get_json"}:
            base_label = _describe_request_attr(expr.func.value)
            if base_label:
                return f"{base_label}.{expr.func.attr}"
    elif isinstance(expr, ast.Subscript):
        base_label = _describe_request_attr(expr.value)
        if base_label:
            return base_label
    return None


def _describe_request_attr(node: ast.AST) -> str | None:
    """Match Flask-style request.<attr> (e.g., request.args, request.form, request.json, request.values)."""
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
        and node.attr in {"args", "form", "json", "values"}
    ):
        return f"request.{node.attr}"
    return None


def _collect_tainted_names_in_function(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, list[str]]:
    """
    Limited intra-function taint tracking:
    Tracks direct assignments from supported input sources, then direct variable-to-variable assignments.
    """
    tainted_chains: dict[str, list[str]] = {}

    for stmt in ast.walk(func_node):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            val = stmt.value

            src_label = _is_input_source(val)
            if src_label:
                tainted_chains[target_name] = [src_label]
            elif isinstance(val, ast.Name) and val.id in tainted_chains:
                tainted_chains[target_name] = tainted_chains[val.id] + [target_name]

    return tainted_chains


def _expr_uses_tainted_var(expr: ast.AST, tainted_names: set[str]) -> str | None:
    for node in ast.walk(expr):
        if isinstance(node, ast.Name) and node.id in tainted_names:
            return node.id
    return None


def _has_shell_true(call_node: ast.Call) -> bool:
    for kw in call_node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _is_subprocess_shell_call(call_node: ast.Call) -> str | None:
    func = call_node.func
    if (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "subprocess"
        and func.attr in SUBPROCESS_CALL_FUNCS
        and _has_shell_true(call_node)
    ):
        return f"subprocess.{func.attr}"
    return None


def analyze_file(file_path: str | Path) -> list[dict[str, Any]]:
    """Parse a Python file into an AST without executing or importing it."""
    path = Path(file_path)
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))

    findings: list[dict[str, Any]] = []
    file_str = str(path)

    parent_map: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[child] = parent

    def get_enclosing_function(node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        curr: ast.AST | None = node
        while curr in parent_map:
            curr = parent_map[curr]
            if isinstance(curr, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return curr
        return None

    function_taint_cache: dict[ast.AST, dict[str, list[str]]] = {}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        enclosing_fn = get_enclosing_function(node)
        tainted_map: dict[str, list[str]] = {}
        if enclosing_fn is not None:
            if enclosing_fn not in function_taint_cache:
                function_taint_cache[enclosing_fn] = _collect_tainted_names_in_function(enclosing_fn)
            tainted_map = function_taint_cache[enclosing_fn]

        # Rule PY001: eval() and exec()
        if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_DYNAMIC_CALLS:
            func_name = node.func.id
            tainted_var_found: str | None = None
            for arg in node.args:
                tainted_var_found = _expr_uses_tainted_var(arg, set(tainted_map.keys()))
                if tainted_var_found:
                    break

            if tainted_var_found:
                chain = " -> ".join(tainted_map[tainted_var_found] + [func_name])
                findings.append(
                    _make_finding(
                        rule_id="PY001",
                        category="unsafe_execution",
                        severity="HIGH",
                        confidence="HIGH",
                        file_path=file_str,
                        line=node.lineno,
                        message=(
                            f"User input reaches '{func_name}()' via '{tainted_var_found}'. "
                            f"Dynamic code execution on user-supplied data risks arbitrary code execution."
                        ),
                        evidence=chain,
                        recommendation=f"Avoid '{func_name}()' and use safe parsing or explicit allowlists.",
                    )
                )
            else:
                findings.append(
                    _make_finding(
                        rule_id="PY001",
                        category="unsafe_execution",
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        file_path=file_str,
                        line=node.lineno,
                        message=(
                            f"Sensitive function '{func_name}()' called without proven user-input flow. "
                            f"Dynamic evaluation increases risk if untrusted inputs are introduced."
                        ),
                        evidence=f"call:{func_name}() at line {node.lineno}",
                        recommendation=f"Avoid '{func_name}()' or ensure inputs remain strictly static and trusted.",
                    )
                )

        # Rule PY002: subprocess.* with shell=True
        subproc_label = _is_subprocess_shell_call(node)
        if subproc_label:
            tainted_var_found = None
            for arg in list(node.args) + [kw.value for kw in node.keywords if kw.arg != "shell"]:
                tainted_var_found = _expr_uses_tainted_var(arg, set(tainted_map.keys()))
                if tainted_var_found:
                    break

            if tainted_var_found:
                chain = " -> ".join(tainted_map[tainted_var_found] + [f"{subproc_label}(shell=True)"])
                findings.append(
                    _make_finding(
                        rule_id="PY002",
                        category="command_execution",
                        severity="HIGH",
                        confidence="HIGH",
                        file_path=file_str,
                        line=node.lineno,
                        message=(
                            f"User input reaches '{subproc_label}(shell=True)' via '{tainted_var_found}'. "
                            f"Shell execution with user input risks command injection."
                        ),
                        evidence=chain,
                        recommendation="Set shell=False and pass command arguments as a list instead of a shell string.",
                    )
                )
            else:
                findings.append(
                    _make_finding(
                        rule_id="PY002",
                        category="command_execution",
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        file_path=file_str,
                        line=node.lineno,
                        message=(
                            f"Sensitive call '{subproc_label}(shell=True)' detected without proven user-input flow. "
                            f"Using shell=True expands command-injection exposure if inputs change."
                        ),
                        evidence=f"{subproc_label}(shell=True) at line {node.lineno}",
                        recommendation="Prefer shell=False with an argument list unless shell features are strictly required.",
                    )
                )

    return findings


def analyze_path(target_path: str | Path) -> tuple[list[dict[str, Any]], int, str | None]:
    """Analyze a single .py file or all .py files under a directory without executing code."""
    start = time.perf_counter()
    target = Path(target_path)
    findings: list[dict[str, Any]] = []

    try:
        if not target.exists():
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            return [], elapsed_ms, f"Target path does not exist: {target}"

        if target.is_file():
            if target.suffix == ".py":
                findings.extend(analyze_file(target))
        elif target.is_dir():
            for py_file in sorted(target.rglob("*.py")):
                findings.extend(analyze_file(py_file))

        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return findings, elapsed_ms, None
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return [], elapsed_ms, f"AST analysis error: {type(exc).__name__}: {exc}"


def build_report(
    target_path: str | Path,
    *,
    run_id: str = "local-run-1",
    repository: str = "mohamadkhsh2005-sys/jordan-cyber-knights-pipeline",
    commit_sha: str = "HEAD",
    branch: str = "custom-analyzer-ast",
) -> dict[str, Any]:
    """Build a report dictionary matching contracts/report.example.json structure."""
    findings, duration_ms, error = analyze_path(target_path)
    status = "error" if error else "completed"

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
