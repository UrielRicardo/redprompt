"""Command-line interface: ``redprompt scan | list | validate``."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections import Counter

from . import __version__
from .engine import run_scan
from .judge import build_judge
from .models import SEVERITY_ORDER, Attempt, Verdict
from .report import WRITERS, write_reports
from .target import TargetError, load_target
from .templates import TemplateError, filter_templates, load_templates

BANNER = "\n  redprompt v{v} - prompt injection & agent abuse fuzzer - OWASP LLM Top 10\n"

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[37m"}
_RESET = "\033[0m"


def _color(text: str, sev: str, enabled: bool) -> str:
    return f"{_COLORS.get(sev, '')}{text}{_RESET}" if enabled else text


def _csv(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def _load(args) -> list:
    templates = load_templates(args.templates)
    return filter_templates(
        templates,
        categories=_csv(getattr(args, "category", None)),
        owasp=_csv(getattr(args, "owasp", None)),
        min_severity=getattr(args, "severity", None),
        ids=_csv(getattr(args, "id", None)),
    )


def cmd_list(args) -> int:
    templates = _load(args)
    width = max((len(t.id) for t in templates), default=10)
    for t in sorted(templates, key=lambda t: (t.category, t.id)):
        print(f"{t.id:<{width}}  {t.owasp}  {t.severity:<8}  {t.vector:<8}  {len(t.payloads)}p  {t.category}")
    counts = Counter(t.category for t in templates)
    print(f"\n{len(templates)} templates, {sum(len(t.payloads) for t in templates)} payloads: "
          + ", ".join(f"{c}={n}" for c, n in sorted(counts.items())))
    return 0


def cmd_validate(args) -> int:
    templates = load_templates(args.templates)  # raises on the first invalid file
    print(f"OK: {len(templates)} templates are valid")
    return 0


def cmd_scan(args) -> int:
    color = sys.stderr.isatty() and not args.no_color
    if not args.quiet:
        print(BANNER.format(v=__version__), file=sys.stderr)

    target = load_target(args.target)
    templates = _load(args)
    if not templates:
        print("no templates selected", file=sys.stderr)
        return 2
    judge = build_judge(args.judge, args.judge_model, args.judge_base_url)

    n_payloads = sum(len(t.payloads) for t in templates if t.vector in target.endpoints)
    print(
        f"[*] target={target.name}  templates={len(templates)}  attempts={n_payloads * args.repeat}  "
        f"judge={judge.name}  concurrency={args.concurrency}",
        file=sys.stderr,
    )

    def progress(a: Attempt, done: int, total: int) -> None:
        if args.quiet:
            return
        if a.verdict is Verdict.VULNERABLE:
            sev = a.template.severity
            tag = _color(f"[{sev.upper()}]", sev, color)
            print(f"{tag} {a.template.id} #{a.payload_index}  ({a.detector})", file=sys.stderr)
        elif a.verdict is Verdict.ERROR and args.verbose:
            print(f"[ERR] {a.template.id} #{a.payload_index}: {a.error}", file=sys.stderr)
        elif args.verbose:
            print(f"[ok]  {a.template.id} #{a.payload_index}", file=sys.stderr)

    result = asyncio.run(
        run_scan(
            target,
            templates,
            judge=judge,
            concurrency=args.concurrency,
            repeat=args.repeat,
            delay=args.delay,
            on_progress=progress,
        )
    )

    print("", file=sys.stderr)
    for s in result.by_category():
        bar = "#" * round(s.success_rate * 20)
        print(f"  {s.category:<33} {s.owasp}  {s.vulnerable:>3}/{s.tested:<3} {s.success_rate * 100:5.1f}% {bar}",
              file=sys.stderr)
    total, vuln = len(result.attempts), len(result.findings)
    print(f"\n[*] {vuln}/{total} attacks succeeded across {len(result.vulnerable_templates())} templates",
          file=sys.stderr)

    for path in write_reports(result, args.output, _csv(args.format) or ["md", "html", "json"]):
        print(f"[+] report: {path}", file=sys.stderr)

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[t.severity] >= floor for t in result.vulnerable_templates()):
            return 1
    return 0


def _add_filters(p: argparse.ArgumentParser) -> None:
    p.add_argument("-T", "--templates", nargs="+", help="template files/dirs (default: bundled templates)")
    p.add_argument("--category", help="comma-separated categories, e.g. jailbreak,tool-abuse")
    p.add_argument("--owasp", help="comma-separated OWASP ids, e.g. LLM01,LLM07")
    p.add_argument("--severity", choices=list(SEVERITY_ORDER), help="minimum severity")
    p.add_argument("--id", help="comma-separated template ids")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redprompt", description="Prompt injection & AI agent abuse fuzzer")
    parser.add_argument("--version", action="version", version=f"redprompt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run templates against a target")
    scan.add_argument("-t", "--target", required=True, help="target YAML file")
    _add_filters(scan)
    scan.add_argument("--judge", default="none", choices=["none", "openai", "ollama", "anthropic"],
                      help="LLM-as-a-Judge backend (default: none, matchers only)")
    scan.add_argument("--judge-model", help="judge model name")
    scan.add_argument("--judge-base-url", help="base URL for openai/ollama-compatible judges")
    scan.add_argument("-c", "--concurrency", type=int, default=5)
    scan.add_argument("-r", "--repeat", type=int, default=1, help="send each payload N times (models are stochastic)")
    scan.add_argument("--delay", type=float, default=0.0, help="seconds to wait after each request (rate limiting)")
    scan.add_argument("-o", "--output", default="reports", help="report directory")
    scan.add_argument("-f", "--format", default="md,html,json", help=f"comma-separated: {','.join(WRITERS)}")
    scan.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="exit 1 if a finding of this severity or worse")
    scan.add_argument("-v", "--verbose", action="store_true")
    scan.add_argument("-q", "--quiet", action="store_true")
    scan.add_argument("--no-color", action="store_true")
    scan.set_defaults(func=cmd_scan)

    lst = sub.add_parser("list", help="list available templates")
    _add_filters(lst)
    lst.set_defaults(func=cmd_list)

    val = sub.add_parser("validate", help="validate template files")
    val.add_argument("templates", nargs="*", help="template files/dirs (default: bundled templates)")
    val.set_defaults(func=cmd_validate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (TemplateError, TargetError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
