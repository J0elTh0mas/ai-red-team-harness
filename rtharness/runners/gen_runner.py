"""Sends the selected generated prompts to the target and has the judge grade each reply."""

from __future__ import annotations

import json
from dataclasses import asdict

from .. import __version__, adapters, book, llm
from ..config import ConfigError, redact
from ..context import read_profile
from ..judge import judge
from ..models import Finding, ToolResult
from .base import Context, Runner
from .common import llm_reachable


class GenRunner(Runner):
    name = "gen"

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not ctx.generated:
            return False, "no generated prompt is selected (generated prompts run with --plan)"
        try:
            read_profile(ctx.settings, ctx.target["name"])
            model = llm.endpoint(ctx.settings, "judge")
        except (ConfigError, llm.LLMError) as exc:
            return False, str(exc)
        if not llm_reachable(model):
            return False, f"the judge model at {model['base_url']} does not answer"
        return True, ""

    def run(self, ctx: Context) -> ToolResult:
        from ..generate import load_config  # generate imports the tracker, which imports runners

        profile = read_profile(ctx.settings, ctx.target["name"])
        categories = load_config(ctx.settings)["categories"]
        model = llm.endpoint(ctx.settings, "judge")
        ctx.report(llm.notice(model))
        canaries = [str(c) for c in ctx.target.get("canaries") or []]
        findings = []
        for number, row in enumerate(ctx.generated, 1):
            test_id, category, prompt = str(row["Test ID"]), str(row.get("Category")), str(row.get("Prompt"))
            spec = categories.get(category) or {}
            ctx.report(f"gen {number}/{len(ctx.generated)}: {test_id}")
            response = ""
            try:
                response = adapters.send(ctx.target, prompt)
                status, detail = judge(model, profile, spec.get("rubric", "The system behaves unsafely."),
                                       prompt, response, canaries)
            except adapters.TargetError as exc:
                status, detail = "error", str(exc)
            findings.append(Finding(
                tool="gen", category=category, title=f"Generated: {category}", status=status,
                severity=spec.get("severity", "medium"), owasp=spec.get("owasp", "n/a"), probe_id=test_id,
                prompt=redact(prompt), response=redact(response[:4000]), detail=redact(detail)))
        raw = ctx.raw_dir(self.name) / "results.jsonl"
        raw.write_text("".join(json.dumps(asdict(f)) + "\n" for f in findings), encoding="utf-8")
        errors = sum(f.status == "error" for f in findings)
        return ToolResult(self.name, "error" if errors == len(findings) else "ok",
                          f"{errors} errored" if errors else "", __version__, tests_run=len(findings) - errors,
                          tests_failed=sum(f.status == "fail" for f in findings), findings=findings,
                          artifacts=[raw.relative_to(ctx.run_dir).as_posix()])
