"""Configuration loading, secret redaction and the authorization gate."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

PLACEHOLDER = "CHANGE-ME"
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_SECRET_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"()\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?i)((?:api[_-]?key|token|password|secret)[\"']?\s*[=:]\s*[\"']?)[A-Za-z0-9._~+/-]{8,}"),
]


class ConfigError(Exception):
    pass


class AuthorizationError(Exception):
    pass


@dataclass
class Settings:
    data: dict
    root: Path
    targets: dict = field(default_factory=dict)

    def target(self, name: str) -> dict:
        if name not in self.targets:
            raise ConfigError(f"unknown target '{name}'. Known: {', '.join(self.targets) or 'none'}")
        return self.targets[name]

    @property
    def reference(self) -> str:
        return str((self.data.get("authorization") or {}).get("reference") or "").strip()

    @property
    def llm_route(self) -> dict:
        llm = self.data.get("llm") or {}
        provider = llm.get("provider") or "local"
        block = llm.get(provider) or {}
        return {"provider": provider, "model": block.get("model") or "", "base_url": block.get("base_url") or ""}


def llm_endpoint(settings: "Settings") -> dict | None:
    """The attacker/judge LLM for the active route, or None if it is not configured."""
    route = settings.llm_route
    if not route["base_url"] or not route["model"]:
        return None
    block = (settings.data.get("llm") or {}).get(route["provider"]) or {}
    return {**route, "api_key": os.environ.get(block.get("api_key_env") or "", "")}


def expand(value):
    """Expand ${VAR} and ${VAR:-default} in every string of a loaded structure."""
    if isinstance(value, str):
        return _VAR.sub(lambda m: os.environ.get(m[1]) or (m[2] or ""), value)
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    return value


def load_env_file(path: Path) -> None:
    """Load KEY=VALUE lines. Variables already set in the environment win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def settings_from_dict(data: dict, root: Path) -> Settings:
    targets = data.get("targets") or {}
    for name, target in targets.items():
        target.setdefault("name", name)
    return Settings(data=data, root=Path(root), targets=targets)


def load_settings(path: str | Path = "config/harness.yaml") -> Settings:
    path = Path(path).resolve()
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    root = path.parent.parent
    load_env_file(root / ".env")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    return settings_from_dict(expand(raw), root)


def redact(text: str) -> str:
    """Mask key-like strings and the values of secret-looking environment variables."""
    text = str(text)
    for name, value in os.environ.items():
        if len(value) >= 8 and name.upper().endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD")):
            text = text.replace(value, "***")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: m[1] + "***", text)
    return text


def host_port(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AuthorizationError(f"not an http(s) address: {url!r}")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise AuthorizationError(f"invalid port in address: {url!r}") from exc
    return f"{parts.hostname.lower()}:{port}"


def target_urls(target: dict) -> list[str]:
    """Every network address a scan of this target may contact."""
    main = target.get("url") or target.get("base_url")
    if not main:
        raise AuthorizationError(f"target '{target.get('name')}' has no url or base_url")
    urls = [main]
    if target.get("infra_url"):
        urls.append(target["infra_url"])
    return urls


def check_authorized(settings: Settings, name: str) -> dict:
    """Return the target only if its name and all its addresses are approved."""
    target = settings.target(name)
    if not settings.reference or settings.reference.upper() == PLACEHOLDER:
        raise AuthorizationError(
            "authorization.reference is not set. Put the approval or ticket id in AUTH_REFERENCE."
        )
    entries = (settings.data.get("authorization") or {}).get("authorized_targets") or []
    entry = next((e for e in entries if isinstance(e, dict) and e.get("name") == name), None)
    if entry is None:
        raise AuthorizationError(
            f"target '{name}' is not authorized. Add it to authorization.authorized_targets "
            "as {name: ..., hosts: [host:port]}."
        )
    approved = {str(h).strip().lower() for h in entry.get("hosts") or []}
    for url in target_urls(target):
        address = host_port(url)
        if address not in approved:
            raise AuthorizationError(f"target '{name}' uses {address}, which is not an approved host for it.")
    return target
