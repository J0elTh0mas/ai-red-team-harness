"""Runner base class and subprocess helper."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..config import Settings, redact
from ..models import ToolResult

PRIVACY_ENV = {
    "DEEPTEAM_TELEMETRY_OPT_OUT": "YES",
    "DEEPEVAL_TELEMETRY_OPT_OUT": "YES",
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "PROMPTFOO_DISABLE_UPDATE": "1",
    "PROMPTFOO_DISABLE_SHARING": "1",
    "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true",
    "HF_HUB_DISABLE_TELEMETRY": "1",
    "ANONYMIZED_TELEMETRY": "False",
    "DO_NOT_TRACK": "1",
    "AGENT_GUARDIAN_TELEMETRY": "off",
}


@dataclass
class Context:
    settings: Settings
    target: dict
    run_dir: Path
    options: dict = field(default_factory=dict)
    selected: set | None = None
    llm: dict | None = None
    generated: list = field(default_factory=list)
    progress: Callable[[str], None] | None = None

    def report(self, message: str) -> None:
        if self.progress:
            self.progress(message)

    def raw_dir(self, tool: str) -> Path:
        path = self.run_dir / "raw" / tool
        path.mkdir(parents=True, exist_ok=True)
        return path


def tool_env(extra: dict | None = None) -> dict:
    """Environment for a tool: privacy switches unless the user overrode them."""
    env = dict(os.environ)
    for key, value in PRIVACY_ENV.items():
        env.setdefault(key, value)
    env.update(extra or {})
    return env


def run_cmd(cmd: list[str], log_path: Path, timeout: float = 1800, env: dict | None = None,
            cwd: Path | None = None) -> int:
    """Run a command, stream output to a log file and kill it on timeout."""
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(redact("$ " + " ".join(map(str, cmd))) + "\n")
        log.flush()
        process = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=tool_env(env),
                                   cwd=cwd, start_new_session=True)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            if hasattr(os, "killpg"):
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            process.wait()
            log.write(f"\n[timed out after {timeout}s]\n")
            raise


class Runner:
    name = "base"
    needs_llm = False

    def available(self, ctx: Context) -> tuple[bool, str]:
        return True, ""

    def run(self, ctx: Context) -> ToolResult:
        raise NotImplementedError

    def execute(self, ctx: Context) -> ToolResult:
        """Run the tool; a failure becomes a result and never stops the scan."""
        started = time.monotonic()
        try:
            ok, reason = self.available(ctx)
            if not ok:
                return ToolResult(self.name, "skipped", reason)
            if self.needs_llm and not ctx.llm:
                return ToolResult(self.name, "skipped", "needs an LLM, and none is configured")
            result = self.run(ctx)
        except Exception as exc:  # noqa: BLE001 - isolation between tools is the point
            result = ToolResult(self.name, "error", redact(f"{type(exc).__name__}: {exc}"))
        result.duration_s = round(time.monotonic() - started, 2)
        return result
