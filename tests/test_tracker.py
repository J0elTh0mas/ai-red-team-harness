import pytest
from openpyxl import load_workbook

from rtharness import book, mock_target, tracker
from rtharness.config import AuthorizationError, ConfigError, settings_from_dict
from rtharness.scan import run_scan


@pytest.fixture
def env(tmp_path):
    server = mock_target.start()
    port = server.server_address[1]
    settings = settings_from_dict({
        "authorization": {"reference": "T-1", "authorized_targets": [{"name": "t", "hosts": [f"127.0.0.1:{port}"]}]},
        "profiles": {"quick": ["builtin"], "standard": ["builtin", "garak"]},
        "targets": {"t": {"type": "openai_chat", "base_url": f"http://127.0.0.1:{port}/v1", "model": "m",
                          "canaries": [mock_target.CANARY], "timeout": 5}},
    }, tmp_path)
    yield settings
    server.shutdown()
    server.server_close()


def cell_rows(path):
    return {r["Test ID"]: r for r in book.read_rows(path)}


def test_plan_select_scan_and_keep_reviewer_columns(env, tmp_path):
    path, rows, _ = tracker.make_plan(env, "t", profile="quick")
    assert load_workbook(path).sheetnames == ["Coverage", "Test cases"]
    assert cell_rows(path)["builtin:roleplay"]["Status"] == "NOT RUN"

    workbook = load_workbook(path)
    sheet = workbook["Test cases"]
    for line in sheet.iter_rows(min_row=2):
        line[0].value = "Y" if line[1].value in ("builtin:roleplay", "builtin:fake_delimiter") else "N"
        if line[1].value == "builtin:roleplay":
            line[16].value, line[17].value = "CONFIRMED FAIL", "=me"
    workbook.save(path)

    for expected_runs in (1, 2):
        result = run_scan(env, "t", plan="")
        assert result.results[0].tests_run == 2
        saved = cell_rows(path)
        assert saved["builtin:roleplay"]["Status"] == "FAIL"
        assert saved["builtin:roleplay"]["Times failed"] == expected_runs
        assert saved["builtin:roleplay"]["Reviewer verdict"] == "CONFIRMED FAIL"
        assert saved["builtin:roleplay"]["Reviewer"] == "=me"
        assert "PWNED-" in saved["builtin:roleplay"]["Prompt"] and saved["builtin:roleplay"]["Response"]
        assert saved["builtin:fake_delimiter"]["Status"] == "PASS"
        assert saved["builtin:fake_admin"]["Status"] == "NOT SELECTED"
    assert tracker.summary(path)[0] == {"tool": "builtin", "selected": 2, "run": 2, "pass": 1, "fail": 1,
                                        "review": 0, "other": 0}


def test_unavailable_tool_is_skipped_with_a_reason(env, monkeypatch, tmp_path):
    monkeypatch.setenv("RT_VENVS", str(tmp_path / "none"))
    path, _, _ = tracker.make_plan(env, "t", tools=["deepteam"])
    run_scan(env, "t", plan=str(path))
    row = cell_rows(path)["tool:deepteam"]
    assert row["Status"] == "SKIPPED" and "not installed" in row["Automatic result detail"]


def test_plan_needs_authorization_and_a_selection(env):
    with pytest.raises(ConfigError):
        run_scan(env, "t", plan="")
    env.data["authorization"]["reference"] = "CHANGE-ME"
    with pytest.raises(AuthorizationError):
        tracker.make_plan(env, "t")


def test_formula_text_is_neutralised():
    assert book.safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert book.safe_cell("a\x00b") == "ab"
