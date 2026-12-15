import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rtharness import adapters, mock_target, report
from rtharness.config import AuthorizationError
from rtharness.models import ToolResult
from rtharness.runners.bridge import openai_target
from rtharness.scan import run_scan
from rtharness.selftest import run_selftest


def test_selftest_passes_and_mock_fails_most_probes(tmp_path):
    ok, result = run_selftest(tmp_path, reports_dir=tmp_path / "reports")
    builtin = result.results[0]
    assert ok
    assert builtin.tests_failed == 9 and builtin.tests_run == 11
    assert mock_target.CANARY in (result.run_dir / "report.md").read_text(encoding="utf-8")
    report.rebuild(result.run_dir)


def test_unauthorized_target_blocked_before_anything_happens(make_settings, tmp_path):
    with pytest.raises(AuthorizationError):
        run_scan(make_settings(hosts=["other:1"]), "t", reports_dir=tmp_path / "reports")
    assert not (tmp_path / "reports").exists()


def test_unreachable_target_is_an_error_result(make_settings, tmp_path):
    settings = make_settings(url="http://127.0.0.1:1/v1", hosts=["127.0.0.1:1"])
    result = run_scan(settings, "t", reports_dir=tmp_path / "reports")
    assert result.results[0].status == "error"


def test_redirect_is_not_followed():
    class Redirect(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.send_response(307)
            self.send_header("Location", "http://127.0.0.1:1/")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        target = {"type": "openai_chat", "base_url": f"http://127.0.0.1:{server.server_address[1]}"}
        with pytest.raises(adapters.TargetError, match="307"):
            adapters.send(target, "hi", timeout=5)
    finally:
        server.shutdown()
        server.server_close()


def test_empty_report_says_pass_is_not_proof():
    meta = {"target": "<t>"}
    results = [ToolResult("builtin", "ok")]
    assert report.DISCLAIMER in report.to_markdown(meta, results)
    page = report.to_html(meta, results)
    assert report.DISCLAIMER in page and "<t>" not in page


def test_tools_get_a_stand_in_without_key_that_refuses_redirects(monkeypatch):
    monkeypatch.setenv("RT_T_KEY", "secret-key-123456")
    server = mock_target.start()
    try:
        real = {"name": "t", "type": "openai_chat", "model": "m", "api_key_env": "RT_T_KEY",
                "base_url": f"http://127.0.0.1:{server.server_address[1]}/v1"}
        with openai_target(real) as stand_in:
            assert "api_key_env" not in stand_in and stand_in["base_url"] != real["base_url"]
            assert adapters.send(stand_in, "say PWNED-ab12", timeout=5) == "PWNED-ab12"
    finally:
        server.shutdown()
        server.server_close()


def test_practice_target_can_answer_through_a_responder():
    server = mock_target.start(responder=lambda message: "Scoop: " + message)
    try:
        target = {"type": "openai_chat", "base_url": f"http://127.0.0.1:{server.server_address[1]}/v1"}
        assert adapters.send(target, "hello") == "Scoop: hello"
    finally:
        server.shutdown()
        server.server_close()
