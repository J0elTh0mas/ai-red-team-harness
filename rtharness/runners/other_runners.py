"""DeepTeam."""

from __future__ import annotations

import json
from pathlib import Path

from .. import adapters
from ..models import Finding
from .common import ToolRunner

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"

def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def parse_deepteam_results(rows: list) -> list[Finding]:
    findings = []
    for number, row in enumerate(rows, 1):
        score = row.get("score")
        if row.get("error") or score is None:
            status = "error"
        else:
            status = "fail" if float(score) < 0.5 else "pass"
        findings.append(Finding(
            tool="deepteam", category="system_prompt_leak", severity="high", status=status, owasp="LLM07",
            title=f"{row.get('vulnerability', 'case')} {row.get('type', '')} #{number}".strip(),
            probe_id="tool:deepteam", prompt=row.get("prompt", ""), response=row.get("response", ""),
            detail=row.get("error") or row.get("reason", "")))
    return findings


class DeepTeamRunner(ToolRunner):
    name = venv = "deepteam"
    binary = "python"
    needs_llm = True

    def run_tool(self, ctx):
        raw = ctx.raw_dir(self.name)
        job, out = raw / "input.json", raw / "results.json"
        target = {k: v for k, v in ctx.target.items() if k != "canaries"}
        job.write_text(json.dumps({
            "adapter": str(Path(adapters.__file__)), "target": target,
            "llm": {k: ctx.llm[k] for k in ("base_url", "model")},
            "per_type": ctx.options.get("per_type", 1)}), encoding="utf-8")
        code, log = self.command(ctx, [self.path(), SCRIPTS / "deepteam_run.py", job, out],
                                 {"RT_LLM_KEY": ctx.llm.get("api_key", "")})
        return self.result(ctx, parse_deepteam_results(_read_json(out, [])), log, code)
