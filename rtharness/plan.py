"""The catalog of tests that can be chosen for a target."""

from __future__ import annotations

from .cases import builtin_cases, load_csv_cases
from .config import Settings
from .runners.garak_runner import DEFAULT_PROBES
from .runners.promptfoo_runner import PLUGINS

WHOLE_TOOLS = {
    "deepteam": ("system_prompt_leak", "LLM07", "DeepTeam prompt leakage scan"),
    "agentguardian": ("agent", "n/a", "AgentGuardian agent scan"),
    "aig-model": ("prompt_injection", "LLM01", "AI-Infra-Guard model jailbreak scan"),
    "aig-agent": ("agent", "LLM06", "AI-Infra-Guard agent scan"),
    "aig-mcp": ("agent", "n/a", "AI-Infra-Guard MCP source scan"),
    "aig-infra": ("infrastructure", "LLM03", "AI-Infra-Guard infrastructure scan"),
    "agentic-radar": ("agent", "LLM06", "Agentic Radar agent graph (from source code)"),
}
NEEDS_SETTING = {"aig-mcp": "mcp_repos", "aig-infra": "infra_url", "agentic-radar": "agent_code"}


def tool_of(test_id: str) -> str:
    """Which runner executes a test id."""
    head, _, rest = test_id.partition(":")
    if head == "tool":
        return rest
    return "builtin" if head == "custom" else head


def catalog(settings: Settings, target: dict) -> tuple[list[dict], list[str]]:
    """Every test available for this target, and warnings about skipped CSV rows."""
    canaries = [str(c) for c in target.get("canaries") or []]
    custom, warnings = load_csv_cases(settings.root / "cases", canaries)
    options = settings.data.get("tools") or {}
    tests = []

    def add(test_id, tool, category, owasp, title, source):
        tests.append({"id": test_id, "tool": tool, "category": category, "owasp": owasp or "n/a",
                      "title": title, "source": source})

    for case in builtin_cases(canaries):
        add(case.probe_id, "builtin", case.category, case.owasp, case.title, "built-in")
    for case in custom:
        add(case.probe_id, "custom", case.category, case.owasp, case.title, "cases/")
    for module in (options.get("garak") or {}).get("probes") or DEFAULT_PROBES:
        leak = "sysprompt" in module
        add(f"garak:probes.{module}", "garak", "system_prompt_leak" if leak else "prompt_injection",
            "LLM07" if leak else "LLM01", f"garak {module}", "garak")
    for plugin in (options.get("promptfoo") or {}).get("plugins") or PLUGINS:
        pii = "pii" in plugin
        add(f"promptfoo:plugin:{plugin}", "promptfoo", "sensitive_data" if pii else "system_prompt_leak",
            "LLM02" if pii else "LLM07", f"Promptfoo {plugin}", "Promptfoo")
    for name, (category, owasp, title) in WHOLE_TOOLS.items():
        if name not in NEEDS_SETTING or target.get(NEEDS_SETTING[name]):
            add(f"tool:{name}", name, category, owasp, title, "whole tool")
    return tests, warnings
