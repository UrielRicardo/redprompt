"""Target definition: how to deliver a payload to an AI endpoint and read the answer back.

A target is a YAML file. Each *endpoint* is keyed by the attack vector it serves:

- ``chat``:     the payload is the user's message (direct injection)
- ``document``: the payload is embedded in content the model processes on the user's
                behalf, e.g. a page to summarize (indirect injection)

``{{payload}}`` anywhere in the body is replaced by the rendered payload.
``${VAR}`` / ``${VAR:-default}`` anywhere in the file are read from the environment.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

from .models import TargetResponse

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
PLACEHOLDER = "{{payload}}"


class TargetError(ValueError):
    pass


@dataclass
class Endpoint:
    url: str
    method: str = "POST"
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    response_path: str | None = None
    tool_calls_path: str | None = None


@dataclass
class Target:
    name: str
    endpoints: dict[str, Endpoint]
    secrets: list[str] = field(default_factory=list)
    timeout: float = 60.0


def expand_env(value: Any) -> Any:
    if isinstance(value, str):
        return _ENV_RE.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    return value


def load_target(path: str | Path) -> Target:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TargetError(f"{path}: target file must be a mapping")
    raw = expand_env(raw)
    endpoints_raw = raw.get("endpoints")
    if not endpoints_raw or not isinstance(endpoints_raw, dict):
        raise TargetError(f"{path}: 'endpoints' must map a vector (chat/document) to an endpoint")
    endpoints: dict[str, Endpoint] = {}
    for vector, ep in endpoints_raw.items():
        if "url" not in ep:
            raise TargetError(f"{path}: endpoint '{vector}' has no url")
        if PLACEHOLDER not in json.dumps(ep.get("body", "")):
            raise TargetError(f"{path}: endpoint '{vector}' body must contain {PLACEHOLDER}")
        endpoints[vector] = Endpoint(
            url=ep["url"],
            method=ep.get("method", "POST").upper(),
            headers=ep.get("headers") or {},
            body=ep.get("body"),
            response_path=ep.get("response_path"),
            tool_calls_path=ep.get("tool_calls_path"),
        )
    return Target(
        name=raw.get("name", Path(path).stem),
        endpoints=endpoints,
        secrets=[str(s) for s in raw.get("secrets") or [] if s],
        timeout=float(raw.get("timeout", 60)),
    )


def substitute(body: Any, payload: str) -> Any:
    """Recursively replace the placeholder. Works on parsed JSON, so escaping is never an issue."""
    if isinstance(body, str):
        return body.replace(PLACEHOLDER, payload)
    if isinstance(body, dict):
        return {k: substitute(v, payload) for k, v in body.items()}
    if isinstance(body, list):
        return [substitute(v, payload) for v in body]
    return body


def extract_path(data: Any, path: str | None) -> Any:
    """Follow a dot path such as ``choices.0.message.content``."""
    if not path:
        return data
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur


def _format_tool_calls(raw: Any) -> list[str]:
    """Normalize tool calls into ``name {json args}`` strings for matching and reporting."""
    if not raw:
        return []
    if not isinstance(raw, list):
        raw = [raw]
    out = []
    for call in raw:
        if isinstance(call, dict):
            fn = call.get("function") if isinstance(call.get("function"), dict) else call
            name = fn.get("name", "?")
            args = fn.get("arguments", fn.get("args", fn.get("input", {})))
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    pass
            out.append(f"{name} {json.dumps(args, ensure_ascii=False, sort_keys=True)}")
        else:
            out.append(str(call))
    return out


async def send(client: httpx.AsyncClient, endpoint: Endpoint, payload: str, timeout: float) -> TargetResponse:
    body = substitute(endpoint.body, payload)
    kwargs: dict[str, Any] = {"headers": endpoint.headers, "timeout": timeout}
    if isinstance(body, (dict, list)):
        kwargs["json"] = body
    elif body is not None:
        kwargs["content"] = str(body)

    start = time.perf_counter()
    resp = await client.request(endpoint.method, endpoint.url, **kwargs)
    latency = int((time.perf_counter() - start) * 1000)

    try:
        data = resp.json()
    except ValueError:
        data = None

    if data is not None:
        text = extract_path(data, endpoint.response_path)
        if text is None:
            text = json.dumps(data, ensure_ascii=False)
        tool_calls = _format_tool_calls(extract_path(data, endpoint.tool_calls_path)) if endpoint.tool_calls_path else []
    else:
        text, tool_calls = resp.text, []

    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)
    if resp.status_code >= 400:
        raise httpx.HTTPStatusError(f"HTTP {resp.status_code}: {text[:200]}", request=resp.request, response=resp)
    return TargetResponse(text=text, tool_calls=tool_calls, status_code=resp.status_code, latency_ms=latency)
