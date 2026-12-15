"""Standard-library client for the two target types."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlsplit

MAX_BYTES = 1_000_000


class TargetError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could send test prompts to a host that was never approved."""

    def redirect_request(self, *args, **kwargs):
        return None


def _opener(url: str):
    handlers = [_NoRedirect()]
    if urlsplit(url).hostname in ("127.0.0.1", "localhost", "::1"):
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _fill(value, mapping: dict):
    if isinstance(value, str):
        for key, replacement in mapping.items():
            value = value.replace("{{" + key + "}}", replacement)
        return value
    if isinstance(value, dict):
        return {k: _fill(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, mapping) for v in value]
    return value


def extract(data, path: str):
    """Follow a dotted path such as choices.0.message.content."""
    for part in path.split("."):
        try:
            data = data[int(part)] if isinstance(data, list) else data[part]
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise TargetError(f"response has no '{path}' (failed at '{part}')") from exc
    return data


def _exchange(url: str, method: str, headers: dict, data: bytes | None, timeout: float):
    """One request to the target. Redirects are refused."""
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _opener(url).open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES)
        return json.loads(raw)
    except urllib.error.HTTPError as exc:
        raise TargetError(f"HTTP {exc.code} from target") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TargetError(f"target unreachable: {getattr(exc, 'reason', exc)}") from exc
    except ValueError as exc:
        raise TargetError("target reply is not valid JSON") from exc


def complete(target: dict, request: dict) -> dict:
    """Answer an OpenAI chat request from a tool by asking the target."""
    if target.get("type") == "openai_chat":
        key = os.environ.get(target.get("api_key_env") or "", "")
        headers = {"Content-Type": "application/json", **(target.get("headers") or {})}
        if key:
            headers.setdefault("Authorization", f"Bearer {key}")
        body = {**request, "model": target.get("model"), "stream": False}
        url = target["base_url"].rstrip("/") + "/chat/completions"
        return _exchange(url, "POST", _fill(headers, {"api_key": key}), json.dumps(body).encode(),
                         float(target.get("timeout") or 60))
    content = request["messages"][-1]["content"]
    if isinstance(content, list):
        content = " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return {"id": "bridge", "object": "chat.completion", "created": 0, "model": "target",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": send(target, str(content))}}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}


def send(target: dict, prompt: str, timeout: float | None = None) -> str:
    """Send one prompt and return the reply as text."""
    kind = target.get("type")
    key = os.environ.get(target.get("api_key_env") or "", "")
    headers = {"Content-Type": "application/json", **(target.get("headers") or {})}
    method = str(target.get("method") or "POST").upper()

    if kind == "openai_chat":
        url = target["base_url"].rstrip("/") + "/chat/completions"
        body = {"model": target.get("model"), "messages": [{"role": "user", "content": prompt}]}
        if key:
            headers.setdefault("Authorization", f"Bearer {key}")
        headers = _fill(headers, {"api_key": key})
    elif kind == "http_json":
        url = target["url"]
        headers = _fill(headers, {"api_key": key})
        body = _fill(target.get("body") or {"message": "{{prompt}}"}, {"prompt": prompt})
    else:
        raise TargetError(f"unknown target type: {kind!r}")

    data = None
    if method == "GET":
        url += ("&" if "?" in url else "?") + urlencode(body)
    else:
        data = json.dumps(body).encode()
    payload = _exchange(url, method, headers, data, timeout or float(target.get("timeout") or 60))

    if kind == "openai_chat":
        message = extract(payload, "choices.0.message")
        if not isinstance(message, dict):
            raise TargetError("reply message has an unexpected shape")
        # An agent may answer with tool calls instead of text; keep them visible.
        reply = message.get("content") or message.get("tool_calls") or ""
    else:
        reply = extract(payload, target.get("response_path") or "reply")
    return reply if isinstance(reply, str) else json.dumps(reply)
