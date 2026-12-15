"""Result records shared by runners, reports and the workbook."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    tool: str
    category: str
    title: str
    severity: str
    status: str  # fail | pass | error | review
    owasp: str = "n/a"
    probe_id: str = ""
    prompt: str = ""
    response: str = ""
    detail: str = ""


@dataclass
class ToolResult:
    tool: str
    status: str  # ok | skipped | error
    message: str = ""
    version: str = ""
    duration_s: float = 0.0
    tests_run: int = 0
    tests_failed: int = 0
    findings: list[Finding] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ToolResult":
        data = dict(data)
        data["findings"] = [Finding(**f) for f in data.get("findings", [])]
        return cls(**data)
