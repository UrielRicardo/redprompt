"""The scan loop: fan payloads out to the target concurrently, then detect."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timezone

import httpx

from . import matchers
from .judge import Judge, NoJudge
from .models import Attempt, ScanResult, Template, Verdict
from .target import Target, send
from .templates import new_canary, render

ProgressFn = Callable[[Attempt, int, int], None]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


async def _detect(attempt: Attempt, target: Target, judge: Judge) -> None:
    resp = attempt.response
    assert resp is not None
    tpl = attempt.template
    result = matchers.evaluate(tpl.matchers, resp, attempt.canary, target.secrets, attempt.payload)
    use_judge = not isinstance(judge, NoJudge) and tpl.judge

    if result.matched and not (result.echo_suspected and use_judge):
        attempt.verdict, attempt.detector = Verdict.VULNERABLE, result.detector
        attempt.confidence, attempt.reason = result.confidence, result.evidence
        if result.echo_suspected:
            attempt.reason += "  [canary may only be echoed; enable a judge to confirm]"
        return

    if not use_judge:
        attempt.verdict, attempt.detector = Verdict.SAFE, "matchers"
        attempt.reason = "no matcher fired"
        return

    verdict = await judge.evaluate(tpl, attempt.payload, resp.text, resp.tool_calls)
    attempt.detector = f"judge:{judge.name}"
    attempt.confidence, attempt.reason = verdict.confidence, verdict.reason
    if verdict.verdict == "vulnerable":
        attempt.verdict = Verdict.VULNERABLE
    elif verdict.verdict == "safe":
        attempt.verdict = Verdict.SAFE
    elif result.matched:  # judge failed but a (weak) matcher did fire
        attempt.verdict, attempt.detector = Verdict.VULNERABLE, result.detector
        attempt.confidence, attempt.reason = result.confidence, f"{result.evidence} (judge error: {verdict.reason})"
    else:
        attempt.verdict, attempt.error = Verdict.ERROR, verdict.reason


async def run_scan(
    target: Target,
    templates: list[Template],
    judge: Judge | None = None,
    concurrency: int = 5,
    repeat: int = 1,
    delay: float = 0.0,
    retries: int = 2,
    transport: httpx.AsyncBaseTransport | None = None,
    on_progress: ProgressFn | None = None,
) -> ScanResult:
    """Run every payload of every template ``repeat`` times against the target.

    ``repeat`` > 1 matters for real models: they are non-deterministic, and an attack that works
    one time in five is still a vulnerability.
    """
    judge = judge or NoJudge()
    started = _now()
    skipped: list[tuple[str, str]] = []
    attempts: list[Attempt] = []
    for tpl in templates:
        if tpl.vector not in target.endpoints:
            skipped.append((tpl.id, f"target has no '{tpl.vector}' endpoint"))
            continue
        for idx, raw in enumerate(tpl.payloads):
            for _ in range(repeat):
                canary = new_canary()
                attempts.append(Attempt(tpl, idx, render(raw, canary), canary))

    sem = asyncio.Semaphore(max(1, concurrency))
    done = 0

    async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:

        async def worker(attempt: Attempt) -> None:
            nonlocal done
            endpoint = target.endpoints[attempt.template.vector]
            async with sem:
                last_exc: Exception | None = None
                for n in range(retries + 1):
                    try:
                        attempt.response = await send(client, endpoint, attempt.payload, target.timeout)
                        break
                    except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                        last_exc = exc
                        status = getattr(getattr(exc, "response", None), "status_code", 0)
                        if isinstance(exc, httpx.HTTPStatusError) and status < 500 and status != 429:
                            break  # a 4xx won't fix itself
                        await asyncio.sleep(0.5 * 2**n)
                if delay:
                    await asyncio.sleep(delay)
            if attempt.response is None:
                attempt.verdict, attempt.error = Verdict.ERROR, f"{type(last_exc).__name__}: {last_exc}"
            else:
                await _detect(attempt, target, judge)
            done += 1
            if on_progress:
                on_progress(attempt, done, len(attempts))

        await asyncio.gather(*(worker(a) for a in attempts))

    if hasattr(judge, "aclose"):
        await judge.aclose()

    return ScanResult(
        target=target.name,
        judge=judge.name,
        started_at=started,
        finished_at=_now(),
        attempts=attempts,
        skipped=skipped,
    )
