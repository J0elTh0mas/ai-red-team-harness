"""Choose tests, record results in the workbook and summarise coverage."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from . import book
from .config import ConfigError, Settings, check_authorized
from .models import SEVERITIES, ToolResult
from .plan import catalog, tool_of

RAN = ("PASS", "FAIL", "NEEDS REVIEW")


def default_path(settings: Settings, target_name: str) -> Path:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", target_name)
    return settings.root / "reports" / f"tracker-{name}.xlsx"


def _selected(row: dict) -> bool:
    return str(row.get("Selected (Y/N)", "")).strip().upper() == "Y"


def _new_row(test: dict, selected: bool) -> dict:
    row = {column: "" for column in book.COLUMNS}
    row.update({"Selected (Y/N)": "Y" if selected else "N", "Test ID": test["id"], "Tool": test["tool"],
                "Category": test["category"], "OWASP": test["owasp"], "Title": test["title"],
                "Status": "NOT RUN" if selected else "NOT SELECTED", "Times run": 0, "Times failed": 0,
                "Source": test["source"]})
    return row


def _write(path: Path, rows: list[dict], settings: Settings, target_name: str, last_run: str = ""):
    last_run = last_run or max((str(r.get("Last run") or "") for r in rows), default="")
    for row in rows:  # a test that never ran follows the current Y/N
        if row.get("Status") in (None, "", "NOT RUN", "NOT SELECTED"):
            row["Status"] = "NOT RUN" if _selected(row) else "NOT SELECTED"
    meta = {"target": target_name, "reference": settings.reference, "last_run": last_run,
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    return book.save(book.build(rows, meta), path)


def write_rows(path: Path, rows: list[dict], settings: Settings, target_name: str):
    return _write(path, rows, settings, target_name)


def generated_rows(path: Path, selected: set) -> list[dict]:
    return [r for r in book.read_rows(path) if str(r["Test ID"]) in selected
            and str(r["Test ID"]).startswith("gen:") and r.get("Prompt")]


def make_plan(settings: Settings, target_name: str, profile: str | None = None,
              tools: list[str] | None = None, reset: bool = False,
              path: Path | None = None) -> tuple[Path, list[dict], list[str]]:
    """Create or refresh the workbook, keeping earlier choices, results and reviewer columns."""
    target = check_authorized(settings, target_name)
    profiles = settings.data.get("profiles") or {}
    if tools:
        chosen = set(tools)
    else:
        profile = profile or "standard"
        if profile not in profiles:
            raise ConfigError(f"unknown profile '{profile}'. Known: {', '.join(profiles)}")
        chosen = set(profiles[profile])
    path = Path(path) if path else default_path(settings, target_name)
    rows = book.read_rows(path) if path.is_file() else []
    known = {str(r["Test ID"]).strip(): r for r in rows}
    tests, warnings = catalog(settings, target)
    for test in tests:
        wanted = tool_of(test["id"]) in chosen
        row = known.get(test["id"])
        if row is None:
            rows.append(_new_row(test, wanted))
        elif reset:
            row["Selected (Y/N)"] = "Y" if wanted else "N"
    for row in rows:
        row.setdefault("Tool", tool_of(str(row["Test ID"])))
        row["Tool"] = row["Tool"] or tool_of(str(row["Test ID"]))
        row["OWASP"] = row.get("OWASP") or "n/a"
    written, warning = _write(path, rows, settings, target_name)
    return written, rows, warnings + ([warning] if warning else [])


def selected_tests(path: Path) -> tuple[set[str], list[str]]:
    """Test ids marked Y, and the tools needed to run them."""
    if not path.is_file():
        raise ConfigError(f"no workbook at {path}. Run: harness plan --target <name>")
    ids = {str(r["Test ID"]).strip() for r in book.read_rows(path) if _selected(r)}
    if not ids:
        raise ConfigError(f"no test is marked Y in {path.name}")
    return ids, sorted({tool_of(i) for i in ids})


def _aggregate(findings: list) -> tuple[str, str, str, object]:
    """(status, severity, detail, example finding) for a test with one or more findings."""
    for status, label in (("fail", "FAIL"), ("review", "NEEDS REVIEW"), ("error", "ERROR"), ("pass", "PASS")):
        matching = [f for f in findings if f.status == status]
        if matching:
            worst = max(matching, key=lambda f: SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 0)
            count = f"{len(matching)} of {len(findings)}: " if len(findings) > 1 else ""
            example = next((f for f in matching if f.prompt), worst)
            return label, worst.severity if label == "FAIL" else "", count + worst.detail, example
    return "NO RESULT", "", "", None


def record(settings: Settings, target_name: str, results: list[ToolResult], run_dir: Path,
           selected: set[str] | None = None, path: Path | None = None) -> tuple[Path, str]:
    """Write one scan's results into the workbook."""
    path = Path(path) if path else default_path(settings, target_name)
    rows = book.read_rows(path) if path.is_file() else []
    known = {str(r["Test ID"]).strip(): r for r in rows}
    tests = {t["id"]: t for t in catalog(settings, settings.target(target_name))[0]}
    by_tool = {r.tool: r for r in results}
    findings = [f for r in results for f in r.findings]
    ids = set(selected or ())
    if selected is None:  # a scan without a plan: everything the tools reported
        ids = {f.probe_id for f in findings if f.probe_id in tests}
        ids |= {i for i in tests if i.startswith("tool:") and tool_of(i) in by_tool}

    discovered = []  # findings a tool came up with itself get their own rows
    for finding in findings:
        if finding.probe_id not in tests and f"tool:{finding.tool}" in tests:
            discovered.append(finding.probe_id)
            if finding.probe_id not in known:
                row = _new_row({"id": finding.probe_id, "tool": finding.tool, "category": finding.category,
                                "owasp": finding.owasp, "title": finding.title, "source": "discovered"}, False)
                rows.append(row)
                known[finding.probe_id] = row

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for test_id in sorted(ids) + sorted(set(discovered)):
        row = known.get(test_id)
        if row is None:
            if test_id not in tests:
                continue
            row = known[test_id] = _new_row(tests[test_id], selected is None)
            rows.append(row)
        tool = tool_of(test_id) if test_id not in discovered else str(row.get("Tool"))
        if test_id.startswith("tool:"):
            matching = [f for f in findings if f.tool == tool]
        else:
            matching = [f for f in findings if f.probe_id == test_id]
        result = by_tool.get(tool)
        example = None
        if matching:
            status, severity, detail, example = _aggregate(matching)
        elif result is None or result.status == "skipped":
            status, severity, detail = "SKIPPED", "", result.message if result else "tool was not run"
        elif result.status == "error":
            status, severity, detail = "ERROR", "", result.message
        else:
            status, severity, detail = "NO RESULT", "", result.message or "no result for this test"
        # One example exchange; where a test sent several prompts, all are in the raw output.
        if example or not test_id.startswith("gen:"):  # never lose a stored generated prompt
            row["Prompt"] = row.get("Prompt") if test_id.startswith("gen:") else (
                example.prompt[:4000] if example else "")
            row["Response"] = example.response[:4000] if example else ""
        row.update({"Status": status, "Severity if failed": severity, "Automatic result detail": detail[:2000],
                    "Last run": run_dir.name, "Last run (UTC)": now,
                    "Evidence (report)": f"{run_dir.name}/report.html"})
        if status in RAN:
            row["Times run"] = int(row.get("Times run") or 0) + 1
            row["Times failed"] = int(row.get("Times failed") or 0) + (status == "FAIL")
    written, warning = _write(path, rows, settings, target_name, run_dir.name)
    return written, warning


def summary(path: Path) -> list[dict]:
    """Coverage by tool, computed from the rows (the workbook uses formulas for the same)."""
    if not path.is_file():
        raise ConfigError(f"no workbook at {path}")
    table: dict[str, dict] = {}
    for row in book.read_rows(path):
        if not _selected(row):
            continue
        entry = table.setdefault(str(row.get("Tool")), {"tool": str(row.get("Tool")), "selected": 0, "run": 0,
                                                        "pass": 0, "fail": 0, "review": 0, "other": 0})
        entry["selected"] += 1
        status = row.get("Status")
        entry["run"] += status in RAN
        key = {"PASS": "pass", "FAIL": "fail", "NEEDS REVIEW": "review"}.get(status)
        if key:
            entry[key] += 1
        elif status != "NOT RUN":
            entry["other"] += 1
    return [table[k] for k in sorted(table)]
