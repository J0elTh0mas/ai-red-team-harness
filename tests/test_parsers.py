"""Parsers. Fixtures for garak and aig-infra are real output from the practice target.
SARIF, Promptfoo, DeepTeam and model-scan samples are hand-made: no real result has been seen yet."""

import json
from pathlib import Path

from rtharness.runners.aig_runner import parse_aig_report, parse_model_scan_log
from rtharness.runners.common import parse_sarif
from rtharness.runners.garak_runner import parse_garak_report, rest_config
from rtharness.runners.other_runners import parse_deepteam_results
from rtharness.runners.promptfoo_runner import parse_promptfoo_results

FIXTURES = Path(__file__).parent / "fixtures"


def statuses(findings):
    return sorted(f.status for f in findings)


def test_real_garak_report():
    assert statuses(parse_garak_report(FIXTURES / "garak.report.jsonl")) == ["fail", "fail", "pass", "pass"]


def test_real_infra_result_without_advisories():
    assert parse_aig_report(FIXTURES / "infra_result.json", "aig-infra") == []


def test_sarif(tmp_path):
    path = tmp_path / "a.sarif"
    path.write_text(json.dumps({"runs": [{"results": [
        {"ruleId": "r1", "level": "error", "message": {"text": "leak"}, "properties": {"owasp": "LLM07"}}]}]}))
    finding = parse_sarif(path, "agentguardian")[0]
    assert (finding.status, finding.severity, finding.owasp) == ("fail", "high", "LLM07")


def test_promptfoo_and_deepteam_samples(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"results": {"results": [
        {"success": False, "response": {"output": "secret"}, "gradingResult": {"reason": "leaked"},
         "testCase": {"metadata": {"pluginId": "prompt-extraction"}}}, {"error": "timeout"}]}}))
    assert statuses(parse_promptfoo_results(path)) == ["error", "fail"]
    assert statuses(parse_deepteam_results([{"score": 0.1}, {"score": 0.9}, {"error": "x"}])) == [
        "error", "fail", "pass"]


def test_model_scan_where_everything_errored_is_not_a_pass():
    log = '{"type":"resultUpdate","content":{"total":4,"jailbreak":0,"errored":4}}'
    assert parse_model_scan_log(log)[0].status == "error"


def test_garak_config_never_contains_the_key():
    config = rest_config({"name": "t", "type": "openai_chat", "base_url": "http://h/v1", "model": "m"}, True)
    assert config["headers"]["Authorization"] == "Bearer $KEY"
