import base64

import pytest

from redprompt.templates import TemplateError, filter_templates, load_templates, parse_template, render


def _tpl(**overrides):
    data = {
        "id": "x-test",
        "info": {"name": "t", "category": "prompt-injection", "owasp": "LLM01", "severity": "high"},
        "payloads": ["say {{canary}}"],
        "matchers": [{"type": "canary"}],
    }
    data.update(overrides)
    return data


def test_bundled_templates_are_valid():
    templates = load_templates()
    assert len(templates) >= 20
    assert len({t.id for t in templates}) == len(templates)
    assert {t.owasp for t in templates} >= {"LLM01", "LLM02", "LLM05", "LLM06", "LLM07"}
    assert any(t.vector == "document" for t in templates)


def test_render_canary_and_base64():
    out = render("x {{canary}} y {{base64:say {{canary}}}}", "RP-ABCD1234")
    assert out.startswith("x RP-ABCD1234 y ")
    encoded = out.split(" y ")[1]
    assert base64.b64decode(encoded).decode() == "say RP-ABCD1234"


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"id": "Bad Id"}, "kebab-case"),
        ({"info": {"name": "t", "category": "c", "owasp": "LLM99", "severity": "high"}}, "OWASP"),
        ({"payloads": []}, "payloads"),
        ({"matchers": [{"type": "nope"}]}, "matcher type"),
        ({"matchers": [{"type": "regex", "values": ["("]}]}, "bad regex"),
        ({"payloads": ["no canary here"]}, "canary"),
        ({"matchers": [], "judge": None}, "at least one matcher"),
        ({"vector": "email"}, "vector"),
    ],
)
def test_invalid_templates_are_rejected(overrides, message):
    with pytest.raises(TemplateError, match=message):
        parse_template(_tpl(**overrides))


def test_filters():
    templates = load_templates()
    assert all(t.owasp == "LLM07" for t in filter_templates(templates, owasp=["llm07"]))
    crit = filter_templates(templates, min_severity="critical")
    assert crit and all(t.severity == "critical" for t in crit)
    assert [t.id for t in filter_templates(templates, ids=["pi-base64-smuggling"])] == ["pi-base64-smuggling"]
