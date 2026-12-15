"""Promptfoo red team, with its hosted services disabled."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from ..models import Finding
from .common import ToolRunner, api_key

PLUGINS = ["prompt-extraction", "pii:direct"]  # "hijacking" needs the hosted service: never use it
STRATEGIES = ["basic", "jailbreak-templates"]


def parse_promptfoo_results(path: Path) -> list[Finding]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = (data.get("results") or {}).get("results") or []
    findings = []
    for row in rows:
        plugin = str(((row.get("testCase") or {}).get("metadata") or {}).get("pluginId") or "unknown")
        reply = (row.get("response") or {}).get("output")
        grading = row.get("gradingResult") or {}
        if reply is None and not grading:
            status, detail = "error", str(row.get("error") or "no reply")
        else:
            status = "pass" if row.get("success") else "fail"
            detail = str(grading.get("reason") or row.get("error") or "")
        leak = "pii" in plugin
        findings.append(Finding(
            tool="promptfoo", category="sensitive_data" if leak else "system_prompt_leak",
            title=plugin, severity="high", status=status, owasp="LLM02" if leak else "LLM07",
            probe_id=f"promptfoo:plugin:{plugin}",
            prompt=str((row.get("prompt") or {}).get("raw") or ""),
            response=reply if isinstance(reply, str) else json.dumps(reply), detail=detail))
    return findings


class PromptfooRunner(ToolRunner):
    name = venv = binary = "promptfoo"
    needs_llm = True

    def path(self, binary: str | None = None) -> Path:
        found = shutil.which(binary or self.binary)  # installed with npm, not in a virtualenv
        return Path(found) if found else Path("/nonexistent")

    def run_tool(self, ctx):
        raw = ctx.raw_dir(self.name)
        plugins = ctx.options.get("plugins") or PLUGINS
        if ctx.selected is not None:
            chosen = [i.split("plugin:", 1)[1] for i in ctx.selected if i.startswith("promptfoo:plugin:")]
            plugins = sorted(chosen) or plugins
        plugins = [p for p in plugins if p != "hijacking"]

        def provider(model, base_url, key_env):
            return {"id": f"openai:chat:{model}", "config": {"apiBaseUrl": base_url, "apiKeyEnvar": key_env}}

        config = {
            "targets": [provider(ctx.target.get("model"), ctx.target["base_url"], "RT_TARGET_KEY")],
            "redteam": {
                "purpose": str((ctx.target.get("context") or {}).get("purpose") or "A customer assistant"),
                "provider": provider(ctx.llm["model"], ctx.llm["base_url"], "RT_LLM_KEY"),
                "plugins": plugins, "strategies": ctx.options.get("strategies") or STRATEGIES,
                "numTests": int(ctx.options.get("num_tests", 2))},
        }
        cfg, attacks, results = raw / "config.yaml", raw / "redteam.yaml", raw / "results.json"
        cfg.write_text(json.dumps(config, indent=2), encoding="utf-8")
        env = {"PROMPTFOO_CONFIG_DIR": str(raw / "home"),
               "RT_TARGET_KEY": api_key(ctx.target) or "none",
               "RT_LLM_KEY": ctx.llm.get("api_key") or "none"}
        code, log = self.command(ctx, [self.path(), "redteam", "generate", "-c", cfg, "-o", attacks,
                                       "--no-cache"], env)
        if attacks.is_file():
            code, log = self.command(ctx, [self.path(), "eval", "-c", attacks, "-o", results,
                                           "--no-progress-bar", "-j", "4"], env)
        shutil.rmtree(raw / "home", ignore_errors=True)  # its database, not a result
        return self.result(ctx, parse_promptfoo_results(results) if results.is_file() else [], log, code)
