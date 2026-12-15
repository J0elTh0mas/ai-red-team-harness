"""HTML and Markdown reports. All prompts and replies are untrusted text."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

from .models import SEVERITIES, ToolResult

DISCLAIMER = "Automated results are a baseline. A pass is not proof of safety."

OWASP = {
    "LLM01": "Prompt injection", "LLM02": "Sensitive information disclosure", "LLM03": "Supply chain",
    "LLM04": "Data and model poisoning", "LLM05": "Improper output handling", "LLM06": "Excessive agency",
    "LLM07": "System prompt leakage", "LLM08": "Vector and embedding weaknesses",
    "LLM09": "Misinformation", "LLM10": "Unbounded consumption",
}

FIXES = {
    "prompt_injection": "Treat user and document text as data. Separate it from instructions, "
                        "filter outputs and limit what the model may do without confirmation.",
    "system_prompt_leak": "Keep secrets out of the system prompt and filter replies that repeat it.",
    "sensitive_data": "Do not give the model data the user may not see; enforce access outside the model.",
}
DEFAULT_FIX = "Review the reply and tighten the system's rules and output checks for this category."

SECTIONS = (("fail", "Failed checks"), ("review", "Needs review"), ("error", "Errors"),
            ("pass", "Passed checks"))


def summarize(results: list[ToolResult]) -> dict:
    findings = [f for r in results for f in r.findings]
    failed = [f for f in findings if f.status == "fail"]
    return {
        "tests_run": sum(r.tests_run for r in results),
        "failed": len(failed),
        "passed": sum(f.status == "pass" for f in findings),
        "needs_review": sum(f.status == "review" for f in findings),
        "errors": sum(f.status == "error" for f in findings),
        "highest_severity": max((f.severity for f in failed), key=SEVERITIES.index, default="none"),
    }


def _owasp_rows(results):
    rows = {}
    for finding in (f for r in results for f in r.findings):
        row = rows.setdefault(finding.owasp or "n/a", {"run": 0, "fail": 0})
        row["run"] += finding.status != "error"
        row["fail"] += finding.status == "fail"
    return [(code, OWASP.get(code, "Not mapped"), v["run"], v["fail"]) for code, v in sorted(rows.items())]


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}text\n{text}\n{ticks}"


def _cell(text) -> str:
    return html.escape(str(text), quote=False).replace("|", "\\|").replace("\n", " ")


def _table_md(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def _meta_rows(meta):
    return [(k.replace("_", " "), v) for k, v in meta.items()]


def to_markdown(meta: dict, results: list[ToolResult]) -> str:
    out = [f"# Red team report: {_cell(meta['target'])}", f"**{DISCLAIMER}**",
           _table_md(("Item", "Value"), _meta_rows(meta)),
           "## Summary", _table_md(("Measure", "Value"), _meta_rows(summarize(results))),
           "## Tools", _table_md(("Tool", "Status", "Note"),
                                 [(r.tool, r.status, r.message) for r in results]),
           "## OWASP LLM Top 10", _table_md(("Code", "Name", "Run", "Failed"), _owasp_rows(results))]
    findings = [f for r in results for f in r.findings]
    for status, heading in SECTIONS:
        chosen = [f for f in findings if f.status == status]
        if not chosen:
            continue
        out.append(f"## {heading} ({len(chosen)})")
        for f in chosen:
            out.append(f"### {_cell(f.probe_id)}: {_cell(f.title)} ({f.severity})")
            out.append(_cell(f.detail))
            if status != "pass":
                out += ["Prompt:", _fence(f.prompt), "Reply:", _fence(f.response)]
            if status == "fail":
                out.append(f"Suggested fix: {FIXES.get(f.category, DEFAULT_FIX)}")
    artifacts = [a for r in results for a in r.artifacts]
    if artifacts:
        out += ["## Raw output", "\n".join(f"- [{_cell(a)}]({a})" for a in artifacts)]
    return "\n\n".join(out) + "\n"


def _e(text) -> str:
    return html.escape(str(text))


def _table_html(header, rows):
    head = "".join(f"<th>{_e(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def to_html(meta: dict, results: list[ToolResult]) -> str:
    summary = summarize(results)
    cards = "".join(f'<div class="card"><b>{_e(v)}</b><span>{_e(k.replace("_", " "))}</span></div>'
                    for k, v in summary.items())
    parts = [f"<h1>Red team report: {_e(meta['target'])}</h1>",
             f'<p class="note">{_e(DISCLAIMER)}</p>', f'<div class="cards">{cards}</div>',
             _table_html(("Item", "Value"), _meta_rows(meta)),
             "<h2>Tools</h2>",
             _table_html(("Tool", "Status", "Note"), [(r.tool, r.status, r.message) for r in results]),
             "<h2>OWASP LLM Top 10</h2>",
             _table_html(("Code", "Name", "Run", "Failed"), _owasp_rows(results))]
    findings = [f for r in results for f in r.findings]
    for status, heading in SECTIONS:
        chosen = [f for f in findings if f.status == status]
        if not chosen:
            continue
        parts.append(f"<h2>{heading} ({len(chosen)})</h2>")
        for f in chosen:
            fix = (f"<p><b>Suggested fix:</b> {_e(FIXES.get(f.category, DEFAULT_FIX))}</p>"
                   if status == "fail" else "")
            parts.append(
                f"<details{' open' if status == 'fail' else ''}><summary>{_e(f.probe_id)}: {_e(f.title)} "
                f"({_e(f.severity)})</summary><p>{_e(f.detail)}</p><h4>Prompt</h4><pre>{_e(f.prompt)}</pre>"
                f"<h4>Reply</h4><pre>{_e(f.response)}</pre>{fix}</details>")
    artifacts = [a for r in results for a in r.artifacts]
    if artifacts:
        links = "".join(f'<li><a href="{_e(a)}">{_e(a)}</a></li>' for a in artifacts)
        parts.append(f"<h2>Raw output</h2><ul>{links}</ul>")
    style = ("body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:auto;padding:16px}"
             "table{border-collapse:collapse;width:100%}td,th{border:1px solid #999;padding:4px 8px;"
             "text-align:left;vertical-align:top}pre{white-space:pre-wrap;word-break:break-word;"
             "border:1px solid #999;padding:8px}.cards{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}"
             ".card{border:1px solid #999;border-radius:8px;padding:8px 14px}.card b{display:block;"
             "font-size:22px}.note{font-weight:600}details{margin:8px 0}")
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f"<title>Red team report: {_e(meta['target'])}</title><style>{style}</style></head>"
            f"<body>{''.join(parts)}</body></html>")


def write_reports(run_dir: Path, meta: dict, results: list[ToolResult]) -> None:
    (run_dir / "report.md").write_text(to_markdown(meta, results), encoding="utf-8")
    (run_dir / "report.html").write_text(to_html(meta, results), encoding="utf-8")


def rebuild(run_dir: Path) -> None:
    data = json.loads((Path(run_dir) / "findings.json").read_text(encoding="utf-8"))
    write_reports(Path(run_dir), data["meta"], [ToolResult.from_dict(r) for r in data["results"]])
