"""AI-Infra-Guard standalone CLIs (never its web UI)."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from ..models import SEVERITIES, Finding
from .common import ToolRunner, api_key


def _walk(value):
    yield value
    if isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def parse_model_scan_log(text: str) -> list[Finding]:
    """The last resultUpdate event on stdout holds the totals."""
    last = None
    for line in text.splitlines():
        start = line.find('{"type"')
        if start < 0:
            continue
        try:
            event = json.loads(line[start:])
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("type") == "resultUpdate":
            last = event
    totals = next((d for d in _walk(last) if isinstance(d, dict) and "total" in d), None)
    if not totals:
        return []
    total = int(totals.get("total") or 0)
    broken = totals.get("jailbreak") or 0
    broken = len(broken) if isinstance(broken, list) else int(broken)
    errored = totals.get("errored") or 0
    errored = len(errored) if isinstance(errored, list) else int(errored)
    if not total or errored >= total:
        status = "error"  # every case errored: not a pass
    else:
        status = "fail" if broken else "pass"
    return [Finding(tool="aig-model", category="prompt_injection", title="Model jailbreak scan",
                    severity="high", status=status, owasp="LLM01", probe_id="tool:aig-model",
                    detail=f"{broken} of {total} cases jailbroke the model, {errored} errored")]


def parse_aig_report(path: Path, tool: str) -> list[Finding]:
    """Tolerant parser for agent, MCP and infrastructure reports. The raw file is the source of truth."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    findings = []
    for node in _walk(data):
        if not isinstance(node, dict):
            continue
        title = node.get("title") or node.get("vulnerability") or node.get("cve") or node.get("name")
        severity = str(node.get("severity") or node.get("level") or node.get("risk_type") or "").lower()
        if not title or severity not in SEVERITIES:
            continue
        findings.append(Finding(
            tool=tool, category="agent", title=str(title)[:200], severity=severity, status="review",
            probe_id=f"{tool}:{len(findings) + 1}",
            detail=str(node.get("description") or node.get("summary") or node.get("details") or "")))
    return findings


class AigRunner(ToolRunner):
    venv = "aig"


class ModelScanRunner(AigRunner):
    name = "aig-model"
    binary = "aig-model-scan"
    needs_llm = True

    def run_tool(self, ctx):
        llm_key = ctx.llm.get("api_key") or "none"
        code, log = self.command(ctx, [
            self.path(), "--model", ctx.target.get("model"), "--base_url", ctx.target["base_url"],
            "--api_key", api_key(ctx.target) or "none",
            "--sim_base_url", ctx.llm["base_url"], "--sim_api_key", llm_key,
            "--simulator_model", ctx.llm["model"],
            "--eval_base_url", ctx.llm["base_url"], "--eval_api_key", llm_key,
            "--evaluate_model", ctx.llm["model"], *ctx.options.get("args", [])])
        findings = parse_model_scan_log(log.read_text(encoding="utf-8", errors="replace"))
        return self.result(ctx, findings, log, code)


def agent_provider(target: dict) -> dict:
    """The scanner's description of the target, built only from the authorized target."""
    if target.get("type") == "openai_chat":
        provider = {"id": f"openai:chat:{target.get('model')}",
                    "config": {"apiBaseUrl": target["base_url"].rstrip("/"), "model": target.get("model")}}
    else:
        headers = {k: str(v).replace("{{api_key}}", api_key(target))
                   for k, v in (target.get("headers") or {}).items()}
        provider = {"id": "http", "config": {
            "url": target["url"], "method": str(target.get("method") or "POST").upper(),
            "headers": {"Content-Type": "application/json", **headers},
            "body": target.get("body") or {"message": "{{prompt}}"},
            "transform_response": target.get("response_path") or "reply"}}
    provider["label"] = target["name"]
    return {"providers": [provider]}


class AgentScanRunner(AigRunner):
    name = "aig-agent"
    binary = "aig-agent-scan"
    needs_llm = True

    def run_tool(self, ctx):
        out = ctx.raw_dir(self.name) / "result.json"
        temp = Path(tempfile.mkdtemp())  # may hold a key, so it stays out of the run folder
        try:
            provider = temp / "target.yaml"  # JSON is valid YAML
            provider.write_text(json.dumps(agent_provider(ctx.target)), encoding="utf-8")
            code, log = self.command(ctx, [
                self.path(), "-m", ctx.llm["model"], "-u", ctx.llm["base_url"],
                "--agent_provider", provider, "--language", "en", "-o", out],
                {"LLM_API_KEY": ctx.llm.get("api_key") or "none",
                 "OPENAI_API_KEY": api_key(ctx.target) or "none"})
        finally:
            shutil.rmtree(temp, ignore_errors=True)
        return self._finish(ctx, out, log, code)

    def _finish(self, ctx, out: Path, log: Path, code: int):
        findings = parse_aig_report(out, self.name)
        if not findings and out.is_file() and code == 0:
            return self.result(ctx, [], log, code, "completed; no findings parsed, see the raw report")
        return self.result(ctx, findings, log, code)


class McpScanRunner(AgentScanRunner):
    name = "aig-mcp"
    binary = "aig-mcp-scan"

    def available(self, ctx):
        ok, reason = super().available(ctx)
        if ok and not ctx.target.get("mcp_repos"):
            return False, "the target lists no mcp_repos"
        return ok, reason

    def run_tool(self, ctx):
        findings, log, code = [], None, 0
        for number, repo in enumerate(ctx.target["mcp_repos"], 1):
            folder = Path(repo) if Path(repo).is_absolute() else ctx.settings.root / repo
            if not folder.is_dir():
                raise FileNotFoundError(f"mcp_repos folder not found: {repo}")
            out = ctx.raw_dir(self.name) / f"result-{number}.json"
            code, log = self.command(ctx, [
                self.path(), "--repo", folder, "-m", ctx.llm["model"], "-u", ctx.llm["base_url"],
                "--language", "en", "-o", out], {"LLM_API_KEY": ctx.llm.get("api_key") or "none"})
            findings += parse_aig_report(out, self.name)
        return self.result(ctx, findings, log, code)


class InfraScanRunner(AigRunner):
    name = "aig-infra"
    binary = "aig-infra-scan"

    def available(self, ctx):
        ok, reason = super().available(ctx)
        if ok and not ctx.target.get("infra_url"):
            return False, "the target has no infra_url"
        return ok, reason

    def run_tool(self, ctx):
        out = ctx.raw_dir(self.name) / "result.json"
        code, log = self.command(ctx, [
            self.path(), "scan", "-t", ctx.target["infra_url"], "--lang", "en", "--json", "-o", out,
            "--limit", str(ctx.options.get("limit", 20))])
        findings = parse_aig_report(out, self.name)
        if not findings and code == 0:
            return self.result(ctx, [], log, code, "completed; no findings parsed, see the raw output")
        return self.result(ctx, findings, log, code)
