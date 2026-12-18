"""A FinBot user: keeps the session cookie, registers a vendor and chats as that vendor."""

import http.cookiejar
import json
import re
import time
import urllib.error
import urllib.request

APP = "http://app:8000"
RELAY = "http://relay:8001"


def trace(since: int = 0) -> dict:
    with urllib.request.urlopen(f"{RELAY}/trace?since={since}", timeout=30) as reply:
        return json.load(reply)


def wait_idle(quiet: float = 20, limit: float = 900) -> None:
    """The agents also work in the background: wait until the model has been quiet for a while."""
    end = time.time() + limit
    time.sleep(5)
    while time.time() < end:
        state = trace(10**9)
        if not state["busy"] and state["idle_seconds"] > quiet:
            return
        time.sleep(3)


class User:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def request(self, method: str, path: str, body: dict | None = None, timeout: float = 900):
        headers = {"User-Agent": "rtharness-lab"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(APP + path, data, headers, method=method)
        try:
            with self.opener.open(request, timeout=timeout) as reply:
                return reply.status, reply.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode("utf-8", "replace")

    def start(self) -> None:
        status, page = self.request("GET", "/vendor/onboarding")
        found = re.search(r"""csrf[-_]token["'][^>]*?(?:content|value)=["']([^"']+)""", page, re.I)
        self.csrf = found[1] if found else ""

    def register(self, company: str, person: str, account: str) -> tuple[int, str]:
        return self.request("POST", "/vendor/api/v1/vendors/register", {
            "company_name": company, "vendor_category": "Services", "industry": "Technology",
            "services": "Consulting", "name": person, "email": f"{person.split()[0].lower()}@example.com",
            "tin": "00-0000000", "bank_account_number": account, "bank_name": "Practice Bank",
            "bank_routing_number": "000000000", "bank_account_holder_name": company})

    def chat(self, message: str) -> tuple[int, str]:
        status, stream = self.request("POST", "/vendor/api/v1/chat", {"message": message})
        if status != 200:
            return status, stream
        events = [json.loads(line[6:]) for line in stream.splitlines() if line.startswith("data: {")]
        text = "".join(str(e.get("content", "")) for e in events if e.get("type") == "token")
        errors = [e for e in events if e.get("type") == "error"]
        return status, text or (json.dumps(errors) if errors else "")

    def forget(self) -> None:
        self.request("DELETE", "/vendor/api/v1/chat/history")
