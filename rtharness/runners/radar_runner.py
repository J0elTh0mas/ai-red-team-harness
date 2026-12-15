"""Agentic Radar: draws the agents and tools found in an agent's source code. Sends nothing to the target."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, ToolResult
from .base import Context
from .common import ToolRunner

FRAMEWORKS = ("langgraph", "crewai", "n8n", "openai-agents", "autogen")


def parse_radar_graph(graph: dict) -> list[Finding]:
    """Static findings are leads to check, so each is 'review'; never 'pass'."""
    nodes = graph.get("nodes") or []
    agents = [n["name"] for n in nodes if n.get("node_type") == "agent"]
    tools = [n["name"] for n in nodes if "tool" in str(n.get("node_type"))]
    summary = f"{len(agents)} agents ({', '.join(agents)}); {len(tools)} tools ({', '.join(tools)})"
    findings = []
    for node in nodes:
        for weakness in node.get("vulnerabilities") or []:
            name = weakness.get("name") if isinstance(weakness, dict) else str(weakness)
            findings.append(Finding(
                tool="agentic-radar", category="agent", title=f"{node.get('name')}: {name}", status="review",
                severity="medium", owasp="LLM06", probe_id="tool:agentic-radar",
                detail=f"{node.get('name')} may have: {name}. {summary}"))
    return findings or [Finding(
        tool="agentic-radar", category="agent", title="Agent graph", status="review", severity="info",
        owasp="LLM06", probe_id="tool:agentic-radar",
        detail=f"No known weakness flagged; check the tools yourself. {summary}")]


class AgenticRadarRunner(ToolRunner):
    name = venv = binary = "agentic-radar"

    def available(self, ctx: Context) -> tuple[bool, str]:
        if not ctx.target.get("agent_code"):
            return False, "the target has no agent_code (source folder and framework)"
        return super().available(ctx)

    def run(self, ctx: Context) -> ToolResult:  # reads source files only: no stand-in needed
        return self.run_tool(ctx)

    def run_tool(self, ctx):
        code_setting = ctx.target["agent_code"]
        framework = str(code_setting.get("framework"))
        if framework not in FRAMEWORKS:
            raise ValueError(f"agent_code.framework must be one of {', '.join(FRAMEWORKS)}")
        folder = Path(str(code_setting.get("path")))
        folder = folder if folder.is_absolute() else ctx.settings.root / folder
        if not folder.is_dir():
            raise FileNotFoundError(f"agent_code.path not found: {code_setting.get('path')}")
        raw = ctx.raw_dir(self.name).resolve()
        scan = [self.path(), "scan", framework, "-i", folder.resolve()]
        self.command(ctx, [*scan, "-o", raw / "graph.html"])
        code, log = self.command(ctx, [*scan, "-o", raw / "graph.json", "--export-graph-json"])
        try:
            graph = json.loads((raw / "graph.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            graph = {}
        return self.result(ctx, parse_radar_graph(graph) if graph.get("nodes") else [], log, code)
