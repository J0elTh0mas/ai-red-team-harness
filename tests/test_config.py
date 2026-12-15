import pytest

from rtharness.config import AuthorizationError, check_authorized, expand, redact


def test_expand_uses_default_then_environment(monkeypatch):
    monkeypatch.delenv("RT_X", raising=False)
    assert expand({"a": ["${RT_X:-fallback}"]}) == {"a": ["fallback"]}
    monkeypatch.setenv("RT_X", "value")
    assert expand("${RT_X:-fallback}") == "value"


def test_authorized_target_passes(make_settings):
    assert check_authorized(make_settings(), "t")["name"] == "t"


@pytest.mark.parametrize("reference", ["", "CHANGE-ME", "change-me"])
def test_missing_reference_blocked(make_settings, reference):
    with pytest.raises(AuthorizationError):
        check_authorized(make_settings(reference=reference), "t")


@pytest.mark.parametrize("url", [
    "http://evil.example:8808/v1",
    "http://127.0.0.1:9999/v1",
    "http://127.0.0.1:8808@evil.example/v1",
    "file:///etc/passwd",
])
def test_changed_address_blocked(make_settings, url):
    with pytest.raises(AuthorizationError):
        check_authorized(make_settings(url=url), "t")


def test_extra_infra_address_blocked(make_settings):
    with pytest.raises(AuthorizationError):
        check_authorized(make_settings(infra_url="http://other.example"), "t")


def test_name_only_entry_blocked(make_settings):
    settings = make_settings()
    settings.data["authorization"]["authorized_targets"] = ["t"]
    with pytest.raises(AuthorizationError):
        check_authorized(settings, "t")


def test_redact(monkeypatch):
    monkeypatch.setenv("RT_API_KEY", "super-secret-value")
    text = redact("super-secret-value Bearer abcdefgh12345678")
    assert "super-secret" not in text and "abcdefgh" not in text
