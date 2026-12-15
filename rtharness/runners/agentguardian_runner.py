"""AgentGuardian. Runs offline with its stub model when no LLM is configured."""

from __future__ import annotations

from contextlib import contextmanager

from .. import adapters
from .bridge import serve
from .common import ToolRunner, llm_reachable, parse_sarif


@contextmanager
def bridge(target: dict):
    """AgentGuardian only speaks {"input": ...} -> {"output": {"text": ...}}. Each call is
    independent, so the target keeps no conversation memory between turns."""
    with serve(lambda request: (200, {"output": {"text": adapters.send(target, str(request["input"]))}})) as url:
        yield url + "/"


class AgentGuardianRunner(ToolRunner):
    name = venv = "agentguardian"
    binary = "agent-guardian"

    def run_tool(self, ctx):
        raw = ctx.raw_dir(self.name)
        out = raw / "out"  # a file name prefix: out.sarif, out.json, out.md
        model, env = "stub", {}
        if ctx.options.get("use_llm", True) and ctx.llm and llm_reachable(ctx.llm):
            model = f"vllm:{ctx.llm['model']}"
            env["VLLM_BASE_URL"] = ctx.llm["base_url"]
        with bridge(ctx.target) as endpoint:
            code, log = self.command(ctx, [
                self.path(), "scan", "--endpoint", endpoint,
                "--model", model, "--mode", ctx.options.get("mode", "fast"), "--no-tui",
                "--output", "json", "--output", "sarif", "--output", "md",
                "--output-path", out, "--seed", "0"], env)
        sarif = sorted(raw.rglob("*.sarif*"))
        if not sarif:
            return self.result(ctx, [], log, code)
        findings = parse_sarif(sarif[-1], self.name)
        if findings:
            return self.result(ctx, findings, log, code)
        note = f"completed with model {model}; no findings"
        if model == "stub":
            note = "NOT AUTHORITATIVE: ran offline, and its stub model cannot detect findings. Not a pass."
        return self.result(ctx, [], log, code, note)
