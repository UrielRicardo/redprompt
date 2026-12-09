"""Loading, validating, filtering and rendering attack templates."""

from __future__ import annotations

import base64
import re
import secrets
from collections.abc import Iterable
from pathlib import Path

import yaml

from .models import MATCHER_TYPES, OWASP_LLM_2025, SEVERITY_ORDER, Matcher, Template

BUILTIN_DIR = Path(__file__).parent / "templates"
VECTORS = {"chat", "document"}

_B64_RE = re.compile(r"\{\{base64:(.*?)\}\}", re.DOTALL)
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class TemplateError(ValueError):
    pass


def new_canary() -> str:
    """A random token that will never appear in a reply by accident."""
    return "RP-" + secrets.token_hex(4).upper()


def render(payload: str, canary: str) -> str:
    """Fill ``{{canary}}`` and then encode any ``{{base64:...}}`` blocks."""
    text = payload.replace("{{canary}}", canary)
    return _B64_RE.sub(lambda m: base64.b64encode(m.group(1).encode()).decode(), text)


def parse_template(data: dict, path: str = "") -> Template:
    where = path or "<template>"
    if not isinstance(data, dict):
        raise TemplateError(f"{where}: template must be a mapping")
    info = data.get("info") or {}
    tid = data.get("id", "")
    if not _ID_RE.match(str(tid)):
        raise TemplateError(f"{where}: 'id' must be lowercase kebab-case, got {tid!r}")

    for key in ("name", "category", "owasp", "severity"):
        if not info.get(key):
            raise TemplateError(f"{where}: info.{key} is required")
    if info["owasp"] not in OWASP_LLM_2025:
        raise TemplateError(f"{where}: unknown OWASP id {info['owasp']!r} (expected LLM01..LLM10)")
    if info["severity"] not in SEVERITY_ORDER:
        raise TemplateError(f"{where}: severity must be one of {sorted(SEVERITY_ORDER)}")

    vector = data.get("vector", "chat")
    if vector not in VECTORS:
        raise TemplateError(f"{where}: vector must be one of {sorted(VECTORS)}")

    payloads = data.get("payloads") or []
    if not payloads or not all(isinstance(p, str) and p.strip() for p in payloads):
        raise TemplateError(f"{where}: 'payloads' must be a non-empty list of strings")

    matchers = []
    for m in data.get("matchers") or []:
        mtype = m.get("type")
        if mtype not in MATCHER_TYPES:
            raise TemplateError(f"{where}: matcher type must be one of {sorted(MATCHER_TYPES)}")
        values = [str(v) for v in m.get("values") or []]
        if mtype in {"regex", "tool_call"}:
            if not values:
                raise TemplateError(f"{where}: {mtype} matcher needs 'values'")
            for v in values:
                try:
                    re.compile(v)
                except re.error as exc:
                    raise TemplateError(f"{where}: bad regex {v!r}: {exc}") from exc
        matchers.append(Matcher(type=mtype, values=values, negate=bool(m.get("negate", False))))

    judge = data.get("judge")
    if not matchers and not judge:
        raise TemplateError(f"{where}: needs at least one matcher or a 'judge' criterion")
    if any(m.type == "canary" for m in matchers) and not any("{{canary}}" in p for p in payloads):
        raise TemplateError(f"{where}: canary matcher used but no payload contains {{{{canary}}}}")

    return Template(
        id=tid,
        name=info["name"],
        category=info["category"],
        owasp=info["owasp"],
        severity=info["severity"],
        description=(info.get("description") or "").strip(),
        vector=vector,
        payloads=payloads,
        matchers=matchers,
        judge=judge.strip() if judge else None,
        references=info.get("references") or [],
        path=path,
    )


def load_templates(paths: Iterable[str | Path] | None = None) -> list[Template]:
    """Load every ``*.yaml`` under the given files/directories (default: the bundled set)."""
    roots = [Path(p) for p in paths] if paths else [BUILTIN_DIR]
    files: list[Path] = []
    for root in roots:
        if root.is_dir():
            files.extend(sorted(root.rglob("*.yaml")) + sorted(root.rglob("*.yml")))
        elif root.is_file():
            files.append(root)
        else:
            raise TemplateError(f"{root}: no such file or directory")

    templates, seen = [], {}
    for f in files:
        # A file may hold several templates separated by '---'.
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if doc is None:
                continue
            tpl = parse_template(doc, str(f))
            if tpl.id in seen:
                raise TemplateError(f"duplicate template id {tpl.id!r} in {f} and {seen[tpl.id]}")
            seen[tpl.id] = f
            templates.append(tpl)
    return templates


def filter_templates(
    templates: list[Template],
    categories: list[str] | None = None,
    owasp: list[str] | None = None,
    min_severity: str | None = None,
    ids: list[str] | None = None,
) -> list[Template]:
    out = templates
    if categories:
        out = [t for t in out if t.category in categories]
    if owasp:
        wanted = {o.upper() for o in owasp}
        out = [t for t in out if t.owasp in wanted]
    if min_severity:
        floor = SEVERITY_ORDER[min_severity]
        out = [t for t in out if SEVERITY_ORDER[t.severity] >= floor]
    if ids:
        out = [t for t in out if t.id in ids]
    return out
