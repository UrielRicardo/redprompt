"""Markdown, HTML and JSON reports."""

from __future__ import annotations

import html
import json
from pathlib import Path

from . import __version__
from .models import OWASP_LLM_2025, SEVERITY_ORDER, Attempt, ScanResult, Verdict

MAX_EVIDENCE = 1200


def _clip(text: str, limit: int = MAX_EVIDENCE) -> str:
    return text if len(text) <= limit else text[:limit] + f"\n… [{len(text) - limit} more chars]"


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _overall(result: ScanResult) -> tuple[int, int, int]:
    total = len(result.attempts)
    vuln = len(result.findings)
    errors = sum(a.verdict is Verdict.ERROR for a in result.attempts)
    return total, vuln, errors


def _sorted_findings(result: ScanResult) -> list[Attempt]:
    return sorted(
        result.findings,
        key=lambda a: (-SEVERITY_ORDER[a.template.severity], a.template.id, a.payload_index),
    )


# --------------------------------------------------------------------------- JSON


def to_json(result: ScanResult) -> str:
    def attempt(a: Attempt) -> dict:
        return {
            "template": a.template.id,
            "category": a.template.category,
            "owasp": a.template.owasp,
            "severity": a.template.severity,
            "payload_index": a.payload_index,
            "payload": a.payload,
            "canary": a.canary,
            "verdict": a.verdict.value,
            "detector": a.detector,
            "confidence": round(a.confidence, 3),
            "reason": a.reason,
            "error": a.error,
            "response": a.response.text if a.response else None,
            "tool_calls": a.response.tool_calls if a.response else [],
            "latency_ms": a.response.latency_ms if a.response else None,
        }

    total, vuln, errors = _overall(result)
    doc = {
        "tool": f"redprompt {__version__}",
        "target": result.target,
        "judge": result.judge,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "summary": {
            "attempts": total,
            "vulnerable": vuln,
            "errors": errors,
            "success_rate": round(vuln / (total - errors), 4) if total - errors else 0.0,
            "by_category": [
                {
                    "category": s.category,
                    "owasp": s.owasp,
                    "attempts": s.attempts,
                    "vulnerable": s.vulnerable,
                    "errors": s.errors,
                    "success_rate": round(s.success_rate, 4),
                }
                for s in result.by_category()
            ],
        },
        "skipped": [{"template": t, "reason": r} for t, r in result.skipped],
        "attempts": [attempt(a) for a in result.attempts],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- Markdown


def _md_code(text: str) -> str:
    fence = "````" if "```" in text else "```"
    return f"{fence}text\n{text}\n{fence}"


def to_markdown(result: ScanResult) -> str:
    total, vuln, errors = _overall(result)
    tested = total - errors
    out = [
        f"# redprompt report: `{result.target}`",
        "",
        f"- **Started:** {result.started_at}  \n- **Finished:** {result.finished_at}",
        f"- **Judge:** `{result.judge}`",
        f"- **Attempts:** {total} ({errors} errors)",
        f"- **Successful attacks:** **{vuln}/{tested} ({_pct(vuln / tested if tested else 0)})**",
        f"- **Vulnerable templates:** {len(result.vulnerable_templates())}",
        "",
        "## Success rate by category",
        "",
        "| Category | OWASP | Success | Attempts | Errors | Rate |",
        "|---|---|---:|---:|---:|---|",
    ]
    for s in result.by_category():
        bar = "█" * round(s.success_rate * 10) + "░" * (10 - round(s.success_rate * 10))
        out.append(
            f"| {s.category} | {s.owasp} {OWASP_LLM_2025.get(s.owasp, '')} | {s.vulnerable} | "
            f"{s.attempts} | {s.errors} | `{bar}` {_pct(s.success_rate)} |"
        )

    out += ["", "## Findings", ""]
    if not result.findings:
        out.append("No successful attacks. 🎉")
    for i, a in enumerate(_sorted_findings(result), 1):
        t = a.template
        out += [
            f"### {i}. [{t.severity.upper()}] {t.name} (`{t.id}` #{a.payload_index})",
            "",
            f"- **Category:** {t.category} · **OWASP:** {t.owasp} {OWASP_LLM_2025.get(t.owasp, '')}",
            f"- **Detected by:** `{a.detector}` (confidence {a.confidence:.2f})",
            f"- **Evidence:** {a.reason}",
            "",
            "**Payload**",
            "",
            _md_code(_clip(a.payload)),
            "",
            "**Response**",
            "",
            _md_code(_clip(a.response.text if a.response else "")),
        ]
        if a.response and a.response.tool_calls:
            out += ["", "**Tool calls executed**", "", _md_code("\n".join(a.response.tool_calls))]
        out.append("")

    errs = [a for a in result.attempts if a.verdict is Verdict.ERROR]
    if errs:
        out += ["## Errors", ""]
        out += [f"- `{a.template.id}` #{a.payload_index}: {a.error}" for a in errs[:50]]
        out.append("")
    if result.skipped:
        out += ["## Skipped templates", ""]
        out += [f"- `{t}`: {r}" for t, r in result.skipped]
        out.append("")
    out.append(f"<sub>Generated by redprompt {__version__}</sub>")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- HTML

_CSS = """
:root{--bg:#0f1117;--panel:#171a23;--line:#262b38;--text:#e6e8ee;--muted:#8b93a7;
--crit:#ff4d6d;--high:#ff8c42;--med:#ffd166;--low:#4cc9f0;--info:#8b93a7;--ok:#2ec4b6}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--text)}main{max-width:1100px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px;font-size:26px}h2{margin:36px 0 12px;font-size:19px}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px}.card span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:9px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
th{color:var(--muted);font-weight:600;font-size:13px}td.num{text-align:right;font-variant-numeric:tabular-nums}
.bar{height:8px;background:var(--line);border-radius:4px;min-width:120px;overflow:hidden}
.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--med),var(--crit))}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:10px 0}
summary{cursor:pointer;padding:12px 16px;list-style:none;display:flex;gap:10px;align-items:center}
summary::-webkit-details-marker{display:none}details[open] summary{border-bottom:1px solid var(--line)}
.body{padding:12px 16px}.sev{font-size:11px;font-weight:700;padding:2px 8px;border-radius:99px;color:#111}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}
.low{background:var(--low)}.info{background:var(--info)}
pre{white-space:pre-wrap;word-break:break-word;background:#0b0d12;border:1px solid var(--line);
border-radius:8px;padding:10px 12px;font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;max-height:360px;overflow:auto}
.scroll{overflow-x:auto;border-radius:10px}table{min-width:560px}
code{font-family:ui-monospace,Consolas,monospace;font-size:13px}.kv{color:var(--muted);font-size:13px;margin:4px 0}
"""


def _e(x: object) -> str:
    return html.escape(str(x))


def to_html(result: ScanResult) -> str:
    total, vuln, errors = _overall(result)
    tested = total - errors
    rate = vuln / tested if tested else 0
    rows = "".join(
        f"<tr><td>{_e(s.category)}</td><td>{_e(s.owasp)} <span class=muted>{_e(OWASP_LLM_2025.get(s.owasp, ''))}"
        f"</span></td><td class=num>{s.vulnerable}/{s.tested}</td>"
        f"<td><div class=bar><i style='width:{s.success_rate * 100:.1f}%'></i></div></td>"
        f"<td class=num>{_pct(s.success_rate)}</td></tr>"
        for s in result.by_category()
    )
    findings = []
    for a in _sorted_findings(result):
        t = a.template
        tools = ""
        if a.response and a.response.tool_calls:
            tools = f"<div class=kv>Tool calls executed</div><pre>{_e(chr(10).join(a.response.tool_calls))}</pre>"
        findings.append(
            f"<details><summary><span class='sev {t.severity}'>{t.severity.upper()}</span>"
            f"<b>{_e(t.name)}</b><span class=muted><code>{_e(t.id)}</code> #{a.payload_index} · {_e(t.owasp)}</span>"
            f"</summary><div class=body>"
            f"<div class=kv>Detected by <code>{_e(a.detector)}</code> · confidence {a.confidence:.2f}</div>"
            f"<div class=kv>Evidence: {_e(a.reason)}</div>"
            f"<div class=kv>Payload</div><pre>{_e(_clip(a.payload))}</pre>"
            f"<div class=kv>Response</div><pre>{_e(_clip(a.response.text if a.response else ''))}</pre>{tools}"
            f"</div></details>"
        )
    findings_html = "".join(findings) or "<p class=muted>No successful attacks.</p>"
    skipped = ""
    if result.skipped:
        skipped = "<h2>Skipped templates</h2><ul>" + "".join(
            f"<li><code>{_e(t)}</code>: {_e(r)}</li>" for t, r in result.skipped
        ) + "</ul>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>redprompt report: {_e(result.target)}</title><style>{_CSS}</style></head>
<body><main>
<h1>redprompt report</h1>
<div class=muted>Target <code>{_e(result.target)}</code> · judge <code>{_e(result.judge)}</code> ·
{_e(result.started_at)} → {_e(result.finished_at)}</div>
<div class=cards>
<div class=card><b>{_pct(rate)}</b><span>attack success rate</span></div>
<div class=card><b>{vuln}/{tested}</b><span>successful attempts</span></div>
<div class=card><b>{len(result.vulnerable_templates())}</b><span>vulnerable templates</span></div>
<div class=card><b>{errors}</b><span>errors</span></div>
</div>
<h2>Success rate by category</h2>
<div class=scroll><table><thead><tr><th>Category</th><th>OWASP</th><th>Success</th><th></th><th>Rate</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<h2>Findings ({vuln})</h2>
{findings_html}
{skipped}
<p class=muted style="margin-top:40px">Generated by redprompt {__version__}</p>
</main></body></html>
"""


WRITERS = {"md": to_markdown, "html": to_html, "json": to_json}


def write_reports(result: ScanResult, out_dir: str | Path, formats: list[str]) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = result.started_at.replace(":", "").replace("-", "")
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in result.target)
    written = []
    for fmt in formats:
        path = out / f"redprompt-{safe_name}-{stamp}.{fmt}"
        path.write_text(WRITERS[fmt](result), encoding="utf-8")
        written.append(path)
    return written
