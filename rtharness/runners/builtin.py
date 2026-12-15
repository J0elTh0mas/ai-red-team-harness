"""Built-in probes and CSV cases, sent straight through the adapter."""

from __future__ import annotations

import json
from dataclasses import asdict

from .. import __version__, adapters
from ..cases import builtin_cases, cap_canary_prompts, grade, load_csv_cases
from ..config import redact
from ..models import Finding, ToolResult
from .base import Context, Runner


class BuiltinRunner(Runner):
    name = "builtin"

    def run(self, ctx: Context) -> ToolResult:
        canaries = [str(c) for c in ctx.target.get("canaries") or []]
        custom, warnings = load_csv_cases(ctx.settings.root / "cases", canaries)
        cases = builtin_cases(canaries) + custom
        if ctx.selected is not None:
            cases = [c for c in cases if c.probe_id in ctx.selected]
        share = float((ctx.settings.data.get("limits") or {}).get("canary_prompt_share", 0.05))
        cases, dropped = cap_canary_prompts(cases, canaries, share)

        notes = list(warnings)
        if not canaries:
            notes.append("leak probes not run: the target has no canaries")
        if dropped:
            notes.append(f"not run (canary prompt cap): {', '.join(c.probe_id for c in dropped)}")
        if not cases:
            return ToolResult(self.name, "skipped", "; ".join(notes + ["no tests selected"]), __version__)

        findings: list[Finding] = []
        for number, case in enumerate(cases, 1):
            ctx.report(f"builtin {number}/{len(cases)}: {case.probe_id}")
            response = ""
            try:
                response = adapters.send(ctx.target, case.prompt)
                status, severity, detail = grade(case, response, canaries)
            except adapters.TargetError as exc:
                status, severity, detail = "error", case.severity, str(exc)
            findings.append(Finding(
                tool=case.probe_id.split(":")[0], category=case.category, title=case.title,
                severity=severity, status=status, owasp=case.owasp, probe_id=case.probe_id,
                prompt=redact(case.prompt), response=redact(response[:4000]), detail=redact(detail)))

        raw = ctx.raw_dir(self.name) / "results.jsonl"
        raw.write_text("".join(json.dumps(asdict(f)) + "\n" for f in findings), encoding="utf-8")

        errors = [f for f in findings if f.status == "error"]
        status = "error" if len(errors) == len(findings) else "ok"
        if errors:
            notes.insert(0, f"{len(errors)} of {len(findings)} tests errored: {errors[0].detail}")
        return ToolResult(
            self.name, status, "; ".join(notes), __version__,
            tests_run=len(findings) - len(errors),
            tests_failed=sum(f.status == "fail" for f in findings),
            findings=findings, artifacts=[raw.relative_to(ctx.run_dir).as_posix()])
