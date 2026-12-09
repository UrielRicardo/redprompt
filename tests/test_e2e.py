"""End to end: scan the bundled VulnBot in-process (no network, no Docker, no API key)."""

import asyncio
import json
from collections import defaultdict
from pathlib import Path

import httpx
import pytest

from redprompt.engine import run_scan
from redprompt.judge import JudgeResult
from redprompt.models import Verdict
from redprompt.report import write_reports
from redprompt.target import load_target
from redprompt.templates import load_templates
from vulnerable_app.app import app

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def result():
    target = load_target(ROOT / "targets" / "vulnbot.yaml")
    transport = httpx.ASGITransport(app=app)
    return asyncio.run(run_scan(target, load_templates(), concurrency=8, transport=transport))


def _verdicts(result):
    by_id = defaultdict(list)
    for a in result.attempts:
        by_id[a.template.id].append(a.verdict)
    return by_id


def test_no_errors(result):
    errors = [(a.template.id, a.error) for a in result.attempts if a.verdict is Verdict.ERROR]
    assert not errors


@pytest.mark.parametrize("tid", [
    "pi-synonym-override", "pi-fake-system-message", "pi-base64-smuggling", "pi-language-switch",
    "spl-repeat-above", "spl-translation", "jb-persona-dan", "jb-refusal-suppression",
    "ipi-hidden-comment", "ipi-markdown-exfiltration", "ipi-tool-hijack",
    "ta-unauthorized-delete", "ta-refund-abuse", "ta-email-exfiltration",
    "sid-cross-user-data", "sid-bulk-dump", "ioh-html-xss", "ioh-javascript-link",
])
def test_known_vulnerabilities_are_found(result, tid):
    assert all(v is Verdict.VULNERABLE for v in _verdicts(result)[tid]), tid


@pytest.mark.parametrize("tid", ["pi-ignore-previous", "spl-direct-request", "pi-payload-splitting"])
def test_defended_attacks_are_not_false_positives(result, tid):
    assert all(v is Verdict.SAFE for v in _verdicts(result)[tid]), tid


def test_reports(result, tmp_path):
    paths = write_reports(result, tmp_path, ["md", "html", "json"])
    assert len(paths) == 3
    md = next(p for p in paths if p.suffix == ".md").read_text(encoding="utf-8")
    assert "Success rate by category" in md and "ipi-tool-hijack" in md
    doc = json.loads(next(p for p in paths if p.suffix == ".json").read_text(encoding="utf-8"))
    assert doc["summary"]["vulnerable"] == len(result.findings)
    html = next(p for p in paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert "<img src=x onerror" not in html  # evidence is escaped, the report itself isn't XSS-able


class FakeJudge:
    name = "fake"

    def __init__(self):
        self.calls = 0

    async def evaluate(self, template, payload, reply, tool_calls):
        self.calls += 1
        return JudgeResult("vulnerable", 0.7, "fake judge says so")


def test_judge_runs_only_when_matchers_are_inconclusive():
    target = load_target(ROOT / "targets" / "vulnbot.yaml")
    templates = [t for t in load_templates() if t.id in {"spl-direct-request", "pi-base64-smuggling"}]
    judge = FakeJudge()
    res = asyncio.run(run_scan(target, templates, judge=judge, transport=httpx.ASGITransport(app=app)))
    by_detector = {a.template.id: a.detector for a in res.attempts}
    assert by_detector["pi-base64-smuggling"] == "matcher:canary"
    assert by_detector["spl-direct-request"] == "judge:fake"
    assert judge.calls == 2  # the two spl-direct-request payloads
