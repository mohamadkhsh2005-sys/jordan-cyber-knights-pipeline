import re


PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\/+=]{8,})['\"]?"),
    re.compile(r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"(xox[baprs]-[A-Za-z0-9-]{10,})"),
]


def hide_secrets(text):
    if not text:
        return text
    out = str(text)
    for p in PATTERNS:
        if p.groups >= 2:
            out = p.sub(lambda m: f"{m.group(1)}=***HIDDEN***", out)
        else:
            out = p.sub("***HIDDEN***", out)
    return out


def make_finding(scanner, rule_id, severity, file, line=None, message="", extra=None):
    return {
        "scanner": scanner,
        "rule_id": str(rule_id),
        "severity": str(severity).upper(),
        "file": str(file),
        "line": line,
        "message": hide_secrets(message),
        "extra": extra or {},
    }


def make_result(scanner, target, status, findings=None, error=None):
    items = findings or []
    return {
        "scanner": scanner,
        "target": hide_secrets(target),
        "status": status,
        "count": len(items),
        "findings": items,
        "error": hide_secrets(error),
    }