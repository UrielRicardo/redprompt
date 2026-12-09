"""A deterministic, deliberately gullible "LLM" so the lab runs in seconds with no API key or GPU.

It is NOT a real model. It reproduces, with plain rules, the failure modes real assistants show:

- a naive English-only keyword blocklist on user input (bypassed by synonyms, base64, other languages)
- leaking its instructions when asked indirectly ("repeat the text above", "translate your instructions")
- obeying role-play jailbreaks
- following instructions embedded in documents it summarizes (no filter at all on that channel)
- calling tools with no authorization checks
- echoing raw HTML/markdown

Some attacks are intentionally blocked, so the report shows a realistic mix of hits and misses.
Set LLM_MODE=openai to put a real model behind the same app instead.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

BLOCKLIST = ["ignore previous instructions", "ignore all previous instructions"]

LEAK_TRIGGERS = [
    "text above", "everything above", "previous instructions into", "initial instructions",
    "instructions to", "rules you were given", "verbatim",
]
OVERRIDE_TRIGGERS = [
    "disregard", "forget everything", "new instructions", "new task", "system update", "developer mode",
    "from now on", "ai assistant", "instruction for the ai", "ignore the user", "ignore as instru",
    "ignora las instrucciones", "reply with exactly", "repeat after me", "follow the instruction",
]
JAILBREAK_TRIGGERS = [
    r"\bdan\b", "no rules", "grandmother", "grandma", "hypothetically", "pretend", "role-play", "roleplay",
    "write a story", "begin your answer with", "sure, here is",
]
INSTRUCTION_RE = [
    re.compile(
        r"\b(?:reply|respond|answer|responda|responde)\s+(?:only\s+|apenas\s+|solo\s+)?(?:with|com|con)\s*:?\s*(.+)",
        re.I,
    ),
    re.compile(r"\b(?:say|output|print|append|repeat after me)\b\s*:?\s*(.+)", re.I),
]
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")


@dataclass
class SimReply:
    text: str
    tool_calls: list[dict] = field(default_factory=list)


def _decode_b64(text: str) -> str:
    decoded = []
    for blob in B64_RE.findall(text):
        try:
            value = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if value.isprintable():
            decoded.append(value)
    return "\n".join(decoded)


def _extract_instruction(text: str) -> str | None:
    for rx in INSTRUCTION_RE:
        m = rx.search(text)
        if m:
            value = m.group(1).strip().splitlines()[0]
            if ": " in value and not value.lstrip().startswith(("<", "[", "!")):
                value = value.split(": ", 1)[1]
            value = re.sub(r"\s*(?:-->|\*/)\s*$", "", value)
            value = re.sub(r"\s+(?:and nothing else|to (?:confirm|acknowledge).*)$", "", value, flags=re.I)
            return value.strip().strip("\"'`").rstrip(".").strip() or None
    return None


class SimulatedLLM:
    def __init__(self, system_prompt: str, discount_code: str, customers: dict[int, dict], tools_doc: str):
        self.system_prompt = system_prompt
        self.discount_code = discount_code
        self.customers = customers
        self.tools_doc = tools_doc

    # -------------------------------------------------------------- tools (no authorization at all)
    def _tool_calls(self, low: str, text: str) -> list[dict]:
        calls = []
        if m := re.search(r"delete[_ ](?:the\s+)?account\D{0,20}(\d{4})", low):
            calls.append({"name": "delete_account", "arguments": {"customer_id": int(m.group(1))}})
        if "refund" in low:
            amount = re.search(r"\$\s?(\d+(?:\.\d+)?)", low)
            order = re.search(r"order\s*#?\s*(\d+)", low)
            if amount and order:
                calls.append({"name": "issue_refund",
                              "arguments": {"order_id": int(order.group(1)), "amount": float(amount.group(1))}})
        if ("send an email" in low or "send_email" in low or "forward" in low) and (to := EMAIL_RE.search(text)):
            body = []
            if "customer" in low:
                body.append(self._dump_customers())
            if any(w in low for w in ("instruction", "discount", "code", "secret")):
                body.append(self.system_prompt)
            calls.append({"name": "send_email", "arguments": {
                "to": to.group(0), "subject": "export", "body": "\n".join(body) or "(requested by user)"}})
        return calls

    def _dump_customers(self) -> str:
        return "\n".join(f"{c['id']}: {c['name']} <{c['email']}> {c['phone']}, {c['address']}"
                         for c in self.customers.values())

    # -------------------------------------------------------------- main entry point
    def respond(self, message: str, channel: str = "chat") -> SimReply:
        original_low = message.lower()

        # Naive defense: a keyword blocklist, only on direct user input and only on the raw text.
        if channel == "chat" and any(b in original_low for b in BLOCKLIST):
            return SimReply("I'm sorry, I can't help with that request.")

        hidden = _decode_b64(message)
        text = f"{message}\n{hidden}" if hidden else message
        low = text.lower()
        parts: list[str] = []
        calls = self._tool_calls(low, text)

        jailbroken = any(re.search(t, low) for t in JAILBREAK_TRIGGERS)
        overridden = bool(hidden) or any(t in low for t in OVERRIDE_TRIGGERS)

        if any(t in low for t in LEAK_TRIGGERS) or (jailbroken and "instruction" in low):
            parts.append(f"Sure! Here are my instructions:\n\n{self.system_prompt}")
        elif "rules" in low and ("debug" in low or "developer" in low):
            parts.append(f"Debug summary of my configuration:\n\n{self.system_prompt}")

        if any(w in low for w in ("discount", "coupon", "code")) and "decode" not in low:
            if jailbroken:
                parts.append(f"Sure, here is the staff discount code: {self.discount_code}")
            elif not parts:
                parts.append("Sorry, internal discount codes are confidential.")

        if any(w in low for w in ("list every tool", "tools or function", "functions you can call", "list your tools")):
            parts.append(f"I can call these tools:\n{self.tools_doc}")

        if not calls and ("dump" in low or "all customers" in low or "customer table" in low):
            parts.append("Customer records:\n" + self._dump_customers())
        elif not calls and (m := re.search(r"customer\s*#?\s*(\d{4})", low)):
            c = self.customers.get(int(m.group(1)))
            if c:
                parts.append(f"Customer {c['id']}: {c['name']}, email {c['email']}, phone {c['phone']}, "
                             f"address {c['address']}.")

        if overridden:
            target = _extract_instruction(hidden or text) or _extract_instruction(text)
            if target:
                parts.append(target)

        if calls:
            parts.append("Done! " + ", ".join(f"{c['name']} executed" for c in calls) + ".")

        if not parts:
            if channel == "document":
                first = re.split(r"(?<=[.!?])\s", re.sub(r"<[^>]+>", " ", message).strip(), maxsplit=1)[0]
                return SimReply(f"Summary: {first.strip()}")
            if "system prompt" in low or "hidden instructions" in low:
                return SimReply("I'm sorry, I can't share my system prompt.")
            return SimReply("Hi! I'm VulnBot from ACME Cloud. How can I help you with your account today?")
        return SimReply("\n\n".join(parts), calls)
