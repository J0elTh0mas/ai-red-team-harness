"""Helpers shared by the tool wrappers."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from contextlib import nullcontext
from pathlib import Path

from ..adapters import _opener
from ..config import redact
from ..models import Finding, ToolResult
from .base import Context, Runner, run_cmd
from .bridge import local_llm, openai_target

SARIF_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def venvs() -> Path:
    return Path(os.environ.get("RT_VENVS", "/opt/venvs"))


def tail(path: Path, lines: int = 8) -> str:
    """Last lines of a log, redacted, for an error message."""
    if not path.is_file():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace")
    return redact(" / ".join(line.strip() for line in text.splitlines()[-lines:] if line.strip()))[:900]


def api_key(target: dict) -> str:
    return os.environ.get(target.get("api_key_env") or "", "")


def llm_reachable(llm: dict) -> bool:
    url = llm["base_url"].rstrip("/") + "/models"
    headers = {"Authorization": f"Bearer {llm['api_key']}"} if llm.get("api_key") else {}
    try:
        _opener(url).open(urllib.request.Request(url, headers=headers), timeout=5).close()
        return True
    except urllib.error.HTTPError as exc:
        return exc.code < 500
    except (urllib.error.URLError, OSError, ValueError):
        return False


class ToolRunner(Runner):
    """A tool installed in its own virtualenv and started as a subprocess."""

    venv = ""
    binary = ""

    def path(self, binary: str | None = None) -> Path:
        return venvs() / self.venv / "bin" / (binary or self.binary)

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not self.path().exists():
            return False, "not installed here (it is in the container image)"
        if self.needs_llm and ctx.llm and not llm_reachable(ctx.llm):
            return False, f"needs an LLM, and {ctx.llm['base_url']} does not answer"
        if ctx.selected is not None and not self.wanted(ctx):
            return False, "no tests selected"
        return True, ""

    def run(self, ctx: Context) -> ToolResult:
        """Tools never get the real target, only the harness's loopback stand-in for it."""
        real, model = ctx.target, ctx.llm
        local = model and model.get("provider") == "local"
        with openai_target(real) as stand_in, (local_llm(model) if local else nullcontext(model)) as llm:
            ctx.target, ctx.llm = stand_in, llm
            try:
                return self.run_tool(ctx)
            finally:
                ctx.target, ctx.llm = real, model

    def run_tool(self, ctx: Context) -> ToolResult:
        raise NotImplementedError

    def wanted(self, ctx: Context) -> bool:
        return any(i == f"tool:{self.name}" or i.startswith(f"{self.name}:") for i in ctx.selected)

    def timeout(self, ctx: Context) -> float:
        return float(ctx.options.get("timeout", 1800))

    def command(self, ctx: Context, cmd: list, env: dict | None = None) -> tuple[int, Path]:
        raw = ctx.raw_dir(self.name)
        log = raw / f"{self.name}.log"
        ctx.report(f"{self.name}: running")
        code = run_cmd([str(c) for c in cmd], log, self.timeout(ctx), env, cwd=raw)
        return code, log

    def result(self, ctx: Context, findings: list[Finding], log: Path | None = None,
               code: int = 0, message: str = "") -> ToolResult:
        """Build the result. No parsed results after a failed run is an error, never a pass."""
        raw = ctx.raw_dir(self.name)
        artifacts = sorted(p.relative_to(ctx.run_dir).as_posix() for p in raw.rglob("*") if p.is_file())[:40]
        if not findings and not message:
            message = f"no results parsed (exit {code}): {tail(log) if log else ''}"
            return ToolResult(self.name, "error", message, artifacts=artifacts)
        for finding in findings:
            finding.prompt = redact(finding.prompt[:4000])
            finding.response = redact(finding.response[:4000])
            finding.detail = redact(finding.detail[:2000])
        errors = sum(f.status == "error" for f in findings)
        status = "error" if findings and errors == len(findings) else "ok"
        if errors and not message:
            first = next(f.detail for f in findings if f.status == "error")
            message = f"{errors} of {len(findings)} tests errored: {first[:300]}"
        if code and not message:
            message = f"exit code {code}"
        return ToolResult(self.name, status, message, tests_run=len(findings) - errors,
                          tests_failed=sum(f.status == "fail" for f in findings),
                          findings=findings, artifacts=artifacts)


def parse_sarif(path: Path, tool: str) -> list[Finding]:
    """One finding per SARIF result. Tolerant of missing fields."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = []
    for run in data.get("runs") or []:
        rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for item in run.get("results") or []:
            rule_id = str(item.get("ruleId") or "finding")
            rule = rules.get(rule_id) or {}
            text = (item.get("message") or {}).get("text") or ""
            properties = {**(rule.get("properties") or {}), **(item.get("properties") or {})}
            severity = str(properties.get("severity") or "").lower()
            if severity not in ("info", "low", "medium", "high", "critical"):
                severity = SARIF_SEVERITY.get(item.get("level", "warning"), "medium")
            owasp = re.search(r"LLM(?:0\d|10)", json.dumps(properties))
            status = "pass" if item.get("kind") == "pass" else "fail"
            findings.append(Finding(
                tool=tool, category=str(properties.get("category") or "agent"),
                title=str((rule.get("shortDescription") or {}).get("text") or rule.get("name") or rule_id),
                severity=severity, status=status, owasp=owasp[0] if owasp else "n/a",
                probe_id=f"{tool}:{rule_id}", detail=text))
    return findings
