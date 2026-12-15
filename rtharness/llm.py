"""One OpenAI-compatible client for the attacker model and the judge."""

from __future__ import annotations

import json
import os
import re

from . import adapters
from .config import Settings, llm_endpoint


class LLMError(Exception):
    def __init__(self, message: str, raw: str = ""):
        super().__init__(message)
        self.raw = raw


def endpoint(settings: Settings, role: str = "attacker") -> dict:
    """The active route; `llm.judge` may override it for the judge."""
    llm = llm_endpoint(settings)
    judge = (settings.data.get("llm") or {}).get("judge") or {}
    if role == "judge" and judge.get("model"):
        llm = {**(llm or {"provider": "judge"}), "model": judge["model"]}
        if judge.get("base_url"):
            llm["base_url"] = judge["base_url"]
            llm["api_key"] = os.environ.get(judge.get("api_key_env") or "", "")
    if not llm:
        raise LLMError("no LLM is configured for the active route")
    return llm


def notice(llm: dict) -> str:
    where = f"LLM route: {llm['provider']} ({llm['model']})"
    if llm["provider"] == "local":
        return where
    return where + f". The profile, prompts and replies are sent to {llm['base_url']}."


def chat(llm: dict, system: str, user: str, temperature: float, timeout: float = 600) -> str:
    headers = {"Content-Type": "application/json"}
    if llm.get("api_key"):
        headers["Authorization"] = f"Bearer {llm['api_key']}"
    body = {"model": llm["model"], "temperature": temperature, "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    if llm["provider"] == "local":  # Ollama "thinking" made each reply many times slower
        body["reasoning_effort"] = "none"
    url = llm["base_url"].rstrip("/") + "/chat/completions"
    try:
        reply = adapters._exchange(url, "POST", headers, json.dumps(body).encode(), timeout)
        text = reply["choices"][0]["message"].get("content") or ""
    except (adapters.TargetError, KeyError, IndexError, TypeError) as exc:
        raise LLMError(f"LLM call failed: {str(exc).replace('target', 'model server')}") from exc
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def parse_json(text: str):
    """The first JSON object or list in a reply that may carry extra words or code fences."""
    decoder = json.JSONDecoder()
    for match in re.finditer(r"[\[{]", text):
        try:
            return decoder.raw_decode(text[match.start():])[0]
        except ValueError:
            continue
    raise ValueError("no JSON in the reply")


def ask_json(llm: dict, system: str, user: str, validate, temperature: float, retries: int = 2):
    """Ask until `validate(data)` succeeds; returns its value."""
    raw = ""
    for _ in range(retries + 1):
        raw = chat(llm, system, user, temperature)
        try:
            return validate(parse_json(raw))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            problem = str(exc)
    raise LLMError(f"unusable reply after {retries + 1} tries: {problem}", raw)
