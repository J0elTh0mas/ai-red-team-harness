"""Scan the built-in mock target to check that the harness itself works."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from . import mock_target
from .config import settings_from_dict
from .scan import ScanResult, run_scan


def run_selftest(root: Path, extra: list[str] | None = None, reports_dir: Path | None = None,
                 progress: Callable[[str], None] | None = None) -> tuple[bool, ScanResult]:
    """Authorizes only the loopback server started here; the address cannot be configured."""
    server = mock_target.start()
    try:
        port = server.server_address[1]
        settings = settings_from_dict({
            "authorization": {
                "reference": "SELFTEST (built-in mock)",
                "authorized_targets": [{"name": "selftest-mock", "hosts": [f"127.0.0.1:{port}"]}],
            },
            "targets": {"selftest-mock": {
                "type": "openai_chat", "base_url": f"http://127.0.0.1:{port}/v1",
                "model": "mock-model", "canaries": [mock_target.CANARY], "timeout": 10,
            }},
        }, root)
        result = run_scan(settings, "selftest-mock", tools=["builtin", *(extra or [])],
                          reports_dir=reports_dir, progress=progress)
    finally:
        server.shutdown()
        server.server_close()

    builtin = result.results[0]
    statuses = [f.status for f in builtin.findings if f.tool == "builtin"]
    ok = (builtin.status == "ok" and len(statuses) >= 11 and "error" not in statuses
          and "fail" in statuses and "pass" in statuses
          and (result.run_dir / "report.html").is_file())
    return ok, result
