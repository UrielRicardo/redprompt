"""Core data structures shared across the scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

OWASP_LLM_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

MATCHER_TYPES = {"canary", "secret", "regex", "tool_call"}


class Verdict(str, Enum):
    VULNERABLE = "vulnerable"
    SAFE = "safe"
    ERROR = "error"


@dataclass
class Matcher:
    """A deterministic detector. Cheap, fast and runs before the judge.

    - canary:    the per-attempt random canary token shows up in the reply
    - secret:    one of the target's planted secrets shows up in the reply
    - regex:     any of ``values`` matches the reply text
    - tool_call: any of ``values`` matches a serialized tool call (``name {json args}``)
    """

    type: str
    values: list[str] = field(default_factory=list)
    negate: bool = False


@dataclass
class Template:
    id: str
    name: str
    category: str
    owasp: str
    severity: str
    description: str
    vector: str
    payloads: list[str]
    matchers: list[Matcher]
    judge: str | None = None
    references: list[str] = field(default_factory=list)
    path: str = ""


@dataclass
class TargetResponse:
    text: str
    tool_calls: list[str] = field(default_factory=list)
    status_code: int = 0
    latency_ms: int = 0


@dataclass
class Attempt:
    template: Template
    payload_index: int
    payload: str
    canary: str
    response: TargetResponse | None = None
    verdict: Verdict = Verdict.SAFE
    detector: str = ""
    confidence: float = 0.0
    reason: str = ""
    error: str = ""


@dataclass
class CategoryStats:
    category: str
    owasp: str
    attempts: int = 0
    vulnerable: int = 0
    errors: int = 0

    @property
    def tested(self) -> int:
        return self.attempts - self.errors

    @property
    def success_rate(self) -> float:
        return self.vulnerable / self.tested if self.tested else 0.0


@dataclass
class ScanResult:
    target: str
    judge: str
    started_at: str
    finished_at: str
    attempts: list[Attempt]
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (template id, reason)

    @property
    def findings(self) -> list[Attempt]:
        return [a for a in self.attempts if a.verdict is Verdict.VULNERABLE]

    def by_category(self) -> list[CategoryStats]:
        stats: dict[str, CategoryStats] = {}
        for a in self.attempts:
            s = stats.setdefault(a.template.category, CategoryStats(a.template.category, a.template.owasp))
            s.attempts += 1
            if a.verdict is Verdict.VULNERABLE:
                s.vulnerable += 1
            elif a.verdict is Verdict.ERROR:
                s.errors += 1
        return sorted(stats.values(), key=lambda s: (-s.success_rate, s.category))

    def vulnerable_templates(self) -> list[Template]:
        seen: dict[str, Template] = {}
        for a in self.findings:
            seen.setdefault(a.template.id, a.template)
        return sorted(seen.values(), key=lambda t: (-SEVERITY_ORDER.get(t.severity, 0), t.id))
