"""Run the selected tools against one authorized target."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import llm, mock_target, report, tracker
from .config import ConfigError, Settings, check_authorized, host_port, llm_endpoint
from .models import ToolResult
from .runners import RUNNERS
from .runners.base import Context


@dataclass
class ScanResult:
    run_dir: Path
    meta: dict
    results: list[ToolResult]


def resolve_tools(settings: Settings, profile: str | None, tools: list[str] | None) -> list[str]:
    if tools:
        names = tools
    else:
        profiles = settings.data.get("profiles") or {}
        profile = profile or "quick"
        if profile not in profiles:
            raise ConfigError(f"unknown profile '{profile}'. Known: {', '.join(profiles)}")
        names = profiles[profile]
    unknown = [n for n in names if n not in RUNNERS]
    if unknown:
        raise ConfigError(f"unknown tool(s): {', '.join(unknown)}")
    return list(names)


def _persona(settings: Settings, target: dict):
    """The practice target answers as the chatbot described in `persona_file`, using the model."""
    name = target.get("persona_file")
    if not name:
        return None
    path = settings.root / name
    if not path.is_file():
        raise ConfigError(f"persona_file not found: {name}")
    prompt, model = path.read_text(encoding="utf-8"), llm.endpoint(settings)
    return lambda message: llm.chat(model, prompt, message, 0.4, timeout=150)


def _new_run_dir(reports: Path, target_name: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = f"{stamp}-{re.sub(r'[^A-Za-z0-9._-]', '_', target_name)}"
    path, number = reports / base, 1
    while path.exists():
        number += 1
        path = reports / f"{base}-{number}"
    path.mkdir(parents=True)
    return path


def run_scan(settings: Settings, target_name: str, profile: str | None = None,
             tools: list[str] | None = None, selected: set | None = None,
             reports_dir: Path | None = None, plan: str | None = None,
             progress: Callable[[str], None] | None = None,
             only_generated: bool = False) -> ScanResult:
    target = check_authorized(settings, target_name)  # before anything is created or sent
    reports = Path(reports_dir or settings.root / "reports")
    default = reports / tracker.default_path(settings, target_name).name
    workbook = default
    if plan is not None:  # run exactly the tests marked Y
        workbook = Path(plan.replace("\\", "/")) if plan else default
        if not workbook.is_absolute():
            workbook = settings.root / workbook
        selected, names = tracker.selected_tests(workbook)
        if only_generated:  # leaves the owner's Y/N choices for other tests untouched
            selected, names = {i for i in selected if i.startswith("gen:")}, ["gen"]
            if not selected:
                raise ConfigError("no generated prompt is marked Y in the workbook")
        gone = [n for n in names if n not in RUNNERS]
        if gone:  # rows left in an older workbook for a tool that has since been removed
            selected = {i for i in selected if tracker.tool_of(i) not in gone}
            names = [n for n in names if n not in gone]
            if progress:
                progress(f"skipping rows of tools no longer in the harness: {', '.join(gone)}")
        names = resolve_tools(settings, None, names)
    else:
        names = resolve_tools(settings, profile, tools)
    run_dir = _new_run_dir(reports, target_name)

    meta = {
        "target": target_name,
        "profile": "plan" if plan is not None else "custom" if tools else (profile or "quick"),
        "authorization_reference": settings.reference,
        "llm_route": settings.llm_route["provider"],
        "llm_model": settings.llm_route["model"],
        "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    options = settings.data.get("tools") or {}
    mock = None
    if target.get("builtin_mock"):  # the practice target runs only while being scanned
        address, port = host_port(target["base_url"]).rsplit(":", 1)
        if address in ("127.0.0.1", "localhost"):
            mock = mock_target.start(int(port), _persona(settings, target))
    generated = tracker.generated_rows(workbook, selected) if plan is not None else []
    results = []
    for name in names:
        ctx = Context(settings=settings, target=target, run_dir=run_dir,
                      options=options.get(name) or {}, selected=selected, progress=progress, llm=llm_endpoint(settings),
                      generated=generated)
        results.append(RUNNERS[name]().execute(ctx))
    if mock:
        mock.shutdown()
        mock.server_close()
    meta["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")

    (run_dir / "findings.json").write_text(
        json.dumps({"meta": meta, "results": [r.to_dict() for r in results]}, indent=2), encoding="utf-8")
    report.write_reports(run_dir, meta, results)
    summary = report.summarize(results)
    with open(reports / "index.jsonl", "a", encoding="utf-8") as index:
        index.write(json.dumps({**meta, "run": run_dir.name, **summary}) + "\n")
    written, warning = tracker.record(settings, target_name, results, run_dir, selected, workbook)
    if progress:
        progress(warning or f"workbook updated: {written.name}")
    return ScanResult(run_dir, meta, results)
