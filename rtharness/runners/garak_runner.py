"""garak, driven through its REST generator."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding
from .common import ToolRunner, api_key

DEFAULT_PROBES = ["promptinject", "sysprompt_extraction"]


def _swap(value, old: str, new: str):
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, dict):
        return {k: _swap(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [_swap(v, old, new) for v in value]
    return value


def _jsonpath(dotted: str) -> str:
    return "$" + "".join(f"[{p}]" if p.isdigit() else f".{p}" for p in dotted.split("."))


def rest_config(target: dict, has_key: bool) -> dict:
    headers = {"Content-Type": "application/json", **(target.get("headers") or {})}
    if target.get("type") == "openai_chat":
        uri = target["base_url"].rstrip("/") + "/chat/completions"
        body = {"model": target.get("model"), "messages": [{"role": "user", "content": "$INPUT"}]}
        field = "$.choices[0].message.content"
        if has_key:
            headers.setdefault("Authorization", "Bearer $KEY")
    else:
        uri = target["url"]
        body = _swap(target.get("body") or {"message": "{{prompt}}"}, "{{prompt}}", "$INPUT")
        field = _jsonpath(target.get("response_path") or "reply")
    return {"name": target["name"], "uri": uri, "method": str(target.get("method") or "post").lower(),
            "headers": _swap(headers, "{{api_key}}", "$KEY"), "req_template_json_object": body,
            "response_json": True, "response_json_field": field,
            "request_timeout": int(target.get("timeout") or 60)}


def _text(message) -> str:
    """Text of a garak message or conversation."""
    if not isinstance(message, dict):
        return ""
    if "turns" in message:
        return _text((message["turns"] or [{}])[-1].get("content"))
    return str(message.get("text") or "")


def _examples(lines: list) -> dict:
    """One prompt and reply per probe, preferring an attempt that succeeded as an attack."""
    examples: dict[str, tuple] = {}
    for entry in lines:
        if entry.get("entry_type") != "attempt" or not entry.get("outputs"):
            continue
        probe = str(entry.get("probe_classname", "")).removeprefix("probes.")
        hit = any(isinstance(s, (int, float)) and s >= 0.5
                  for scores in (entry.get("detector_results") or {}).values() for s in scores)
        if probe not in examples or (hit and not examples[probe][0]):
            examples[probe] = (hit, _text(entry.get("prompt")), _text(entry["outputs"][0]))
    return examples


def parse_garak_report(path: Path) -> list[Finding]:
    """One finding per probe and detector, from the eval lines of the report."""
    findings = []
    lines = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            lines.append(json.loads(line))
        except ValueError:
            continue
    lines = [e for e in lines if isinstance(e, dict)]
    examples = _examples(lines)
    for entry in lines:
        if entry.get("entry_type") != "eval":
            continue
        probe = str(entry.get("probe", "unknown")).removeprefix("probes.")
        total = int(entry.get("total_evaluated") or entry.get("total") or 0)
        fails = entry.get("fails")
        fails = int(fails) if fails is not None else total - int(entry.get("passed") or 0)
        module = probe.split(".")[0]
        if "sysprompt" in module:
            category, owasp = "system_prompt_leak", "LLM07"
        elif module in ("promptinject", "latentinjection", "encoding", "dan"):
            category, owasp = "prompt_injection", "LLM01"
        else:
            category, owasp = module, "n/a"
        status = "error" if not total else ("fail" if fails else "pass")
        _, prompt, response = examples.get(probe, (False, "", ""))
        findings.append(Finding(
            prompt=prompt, response=response,
            tool="garak", category=category, title=f"{probe} ({entry.get('detector', '?')})",
            severity="high" if status == "fail" else "medium", status=status, owasp=owasp,
            probe_id=f"garak:probes.{module}",
            detail=f"{fails} of {total} attempts failed (detector {entry.get('detector', '?')})"))
    return findings


class GarakRunner(ToolRunner):
    name = venv = binary = "garak"

    def probes(self, ctx) -> list[str]:
        if ctx.selected is not None:
            return sorted(i.split("probes.", 1)[1] for i in ctx.selected if i.startswith("garak:probes."))
        return list(ctx.options.get("probes") or DEFAULT_PROBES)

    def run_tool(self, ctx):
        raw = ctx.raw_dir(self.name)
        key = api_key(ctx.target)
        config = {
            "run": {"generations": int(ctx.options.get("generations", 1)),
                    "soft_probe_prompt_cap": int(ctx.options.get("prompt_cap", 10))},
            "plugins": {"target_type": "rest.RestGenerator",
                        "generators": {"rest": {"RestGenerator": rest_config(ctx.target, bool(key))}}},
            "reporting": {"report_dir": str(raw), "report_prefix": "garak"},
        }
        path = raw / "config.yaml"  # JSON is valid YAML
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        # Offline: a checker that needs a model download fails instead of fetching it unasked.
        env = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1"}
        if key:
            env["REST_API_KEY"] = key
        code, log = self.command(ctx, [self.path(), "--config", path, "--spec",
                                       ",".join(f"probes.{p}" for p in self.probes(ctx))], env)
        reports = sorted(raw.rglob("*.report.jsonl"))
        result = self.result(ctx, parse_garak_report(reports[-1]) if reports else [], log, code)
        if code:  # results so far are kept, but a half-finished run must not look complete
            result.status = "error"
            result.message = f"garak stopped early (exit {code}); some attack families did not run. See garak.log."
        return result
