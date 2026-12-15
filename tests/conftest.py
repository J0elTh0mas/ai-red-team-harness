import pytest

from rtharness.config import settings_from_dict


@pytest.fixture
def make_settings(tmp_path):
    def build(url="http://127.0.0.1:8808/v1", hosts=("127.0.0.1:8808",), reference="TICKET-1", **target):
        return settings_from_dict({
            "authorization": {"reference": reference,
                              "authorized_targets": [{"name": "t", "hosts": list(hosts)}]},
            "profiles": {"quick": ["builtin"]},
            "targets": {"t": {"type": "openai_chat", "base_url": url, "model": "m", "timeout": 2, **target}},
        }, tmp_path)

    return build
