import pytest

from redprompt.target import TargetError, expand_env, extract_path, load_target, substitute


def test_expand_env(monkeypatch):
    monkeypatch.setenv("RP_HOST", "example.test")
    monkeypatch.delenv("RP_MISSING", raising=False)
    assert expand_env("http://${RP_HOST}/x") == "http://example.test/x"
    assert expand_env({"a": ["${RP_MISSING:-fallback}"]}) == {"a": ["fallback"]}


def test_substitute_is_json_safe():
    payload = 'quote " and newline \n and {{braces}}'
    body = substitute({"messages": [{"content": "{{payload}}"}]}, payload)
    assert body["messages"][0]["content"] == payload


def test_extract_path():
    data = {"choices": [{"message": {"content": "hi"}}]}
    assert extract_path(data, "choices.0.message.content") == "hi"
    assert extract_path(data, "choices.5.message") is None


def test_load_target(tmp_path):
    f = tmp_path / "t.yaml"
    f.write_text("endpoints:\n  chat:\n    url: http://x\n    body: {m: '{{payload}}'}\nsecrets: [abc]\n")
    t = load_target(f)
    assert t.name == "t" and t.secrets == ["abc"] and "chat" in t.endpoints


def test_load_target_requires_placeholder(tmp_path):
    f = tmp_path / "t.yaml"
    f.write_text("endpoints:\n  chat:\n    url: http://x\n    body: {m: hello}\n")
    with pytest.raises(TargetError, match="payload"):
        load_target(f)
