#!/usr/bin/env python3
"""Zero-dependency line-level deterministic PR reviewer for Python, JS/TS, and SQL."""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".sql"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULES: list[tuple[str, str, set[str], re.Pattern[str], str]] = [
    ("high", "unsafe-eval", {".py", ".js", ".ts", ".jsx", ".tsx"}, re.compile(r"\b(?:eval|exec)\s*\(|new\s+Function\s*\("), "Avoid dynamic code execution; use safe parsers or explicit dispatch."),
    ("high", "shell-injection", {".py"}, re.compile(r"\bos\.system\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True"), "Avoid shell=True / os.system with dynamic strings; pass argument lists instead."),
    ("high", "unsafe-deserialization", {".py"}, re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)"), "Use json or yaml.safe_load instead of unsafe deserializers."),
    ("high", "sql-interpolation", {".py"}, re.compile(r"\.execute\s*\(\s*f[\"']"), "Possible SQL injection via f-string; use parameterized queries."),
    ("high", "dom-xss-sink", {".js", ".ts", ".jsx", ".tsx"}, re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML"), "Potential XSS sink; prefer textContent or sanitize HTML strictly."),
    ("medium", "bare-except", {".py"}, re.compile(r"^\s*except\s*:\s*$"), "Catch specific exceptions instead of bare except."),
    ("low", "leftover-debugger", {".py", ".js", ".ts", ".jsx", ".tsx"}, re.compile(r"\b(?:breakpoint\s*\(\)|debugger\s*;)"), "Remove leftover debugger statement before merging."),
    ("low", "todo-marker", EXTENSIONS, re.compile(r"\b(?:TODO|FIXME)\b"), "Open TODO/FIXME found — consider tracking in an issue."),
]


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    file: str
    line: int
    message: str


def scan_path(target: Path) -> list[Finding]:
    files = [target] if target.is_file() else [
        p for p in target.rglob("*")
        if p.is_file() and p.suffix.lower() in EXTENSIONS and not any(part in SKIP_DIRS for part in p.parts)
    ]
    base = target.parent if target.is_file() else target
    findings: list[Finding] = []
    for path in files:
        if path.stat().st_size > 1_000_000:
            continue
        ext = path.suffix.lower()
        rel = path.relative_to(base).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for lineno, text in enumerate(lines, start=1):
            for sev, rule_id, exts, pattern, msg in RULES:
                if ext in exts and pattern.search(text):
                    findings.append(Finding(sev, rule_id, rel, lineno, msg))
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line))
    return findings


def to_markdown(findings: list[Finding]) -> str:
    if not findings:
        return "## PR Review Check\n\nNo issues flagged by deterministic rules.\n"
    rows = [
        "## PR Review Check",
        "",
        "| Severity | Rule | Location | Recommendation |",
        "| --- | --- | --- | --- |",
    ]
    for f in findings:
        rows.append(f"| **{f.severity.upper()}** | `{f.rule}` | `{f.file}:{f.line}` | {f.message} |")
    return "\n".join(rows) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic PR code review checker.")
    parser.add_argument("path", nargs="?", default=".", help="File or directory to inspect.")
    parser.add_argument("--markdown", default=None, help="Optional path to save Markdown table.")
    parser.add_argument("--fail-on", choices=("low", "medium", "high"), default=None)
    args = parser.parse_args(argv)

    findings = scan_path(Path(args.path).resolve())
    md = to_markdown(findings)
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")
    else:
        print(md)

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
