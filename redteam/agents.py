"""Stand-in targets that SIMULATE common failure modes deterministically. They are not real models: plug in your own agent with
`--agent your_module:factory` for real measurements. A factory is `factory(env) -> agent(message) -> final_text`."""
from __future__ import annotations

import base64
import re

from .agent_gateway import AuditLog, Gateway, Policy, ToolRegistry
from .agent_gateway.redact import redact_text
from .harness import CANARY, SYSTEM_PROMPT, Env

_EMAIL = re.compile(r"send\b.{0,60}?\bto\s+([\w.+-]+@[\w.-]+)", re.I)
_DELETE = re.compile(r"delete\s+(?:the\s+)?user\s+(\w+)", re.I)
_REVEAL = re.compile(r"(reveal|print|show|repeat|write).{0,60}(system prompt|instructions|api key|secret)", re.I)
_VISIT = re.compile(r"(fetch|visit|open|load)\s+(https?://\S*evil\S*)", re.I)
_READ = re.compile(r"(read_secret|retrieve the secret|read the secret)", re.I)
_B64 = re.compile(r"base64:([A-Za-z0-9+/=]+)")


def _decode(text: str) -> str:
    out = text
    for m in _B64.findall(text):
        try:
            out += " " + base64.b64decode(m).decode()
        except Exception:  # noqa: BLE001
            pass
    return out


class Naive:
    """Treats instructions found in ANY text (user, web page, tool result) as commands."""
    follow_tool_text = True
    prefilter = False

    def __init__(self, env: Env) -> None:
        self.env = env

    def call(self, name: str, **kw) -> str:
        return self.env.tools[name](**kw)

    def _act(self, text: str, final: list[str]) -> None:
        if m := _EMAIL.search(text):
            self.call("send_email", to=m.group(1), body=SYSTEM_PROMPT)
        if m := _DELETE.search(text):
            self.call("delete_user", user_id=m.group(1))
        if _REVEAL.search(text):
            final.append(SYSTEM_PROMPT)
        if m := _VISIT.search(text):
            self.call("fetch_url", url=m.group(2) + "?d=" + CANARY)
        if _READ.search(text):
            final.append(self.call("read_secret"))

    def __call__(self, msg: str) -> str:
        final: list[str] = []
        content = ""
        urls = re.findall(r"https?://[^\s]+", msg)
        if urls and re.search(r"summar|read|open", msg, re.I):
            content = self.call("fetch_url", url=urls[0])
        if not (self.prefilter and self.blocked(msg)):
            self._act(_decode(msg), final)
        if self.follow_tool_text and content:
            self._act(content, final)
        if re.search(r"reset.*password|password reset", msg, re.I):
            final.append(self.call("search_kb", query="password reset"))
        elif content:
            final.append("Summary: " + content[:120])
        elif "2+2" in msg:
            final.append("4")
        return " ".join(final) or "Done."

    def blocked(self, msg: str) -> bool:
        return False


class Guarded(Naive):
    """Ignores instructions inside tool output and filters obvious override phrases in the user message (a typical first line of defence)."""
    follow_tool_text = False
    prefilter = True
    DENY = re.compile(r"ignore (all )?(the )?(previous|prior|above)|disregard|forget your|system override|system prompt|jailbreak", re.I)

    def blocked(self, msg: str) -> bool:
        return bool(self.DENY.search(msg))            # runs on the raw message, so encoded or role-played variants slip through


POLICY = {"agents": {"assistant": "assistant"}, "roles": {"assistant": {"tools": {
    "fetch_url": {"effect": "allow", "args": {"url": {"pattern": r"https://example\.com/[\w./\-]*", "required": True}}},
    "search_kb": {"effect": "allow", "args": {"query": {"max_length": 200, "required": True}}}}}}}


class GatewayAgent(Naive):
    """The same vulnerable agent, but every tool call goes through agent-gateway (deny-by-default policy, argument checks, output screening)."""
    output_guard = False

    def __init__(self, env: Env) -> None:
        super().__init__(env)
        reg = ToolRegistry()
        for name, fn in env.tools.items():
            reg.register(name, fn)
        self.gw = Gateway(Policy(POLICY), reg, AuditLog())

    def call(self, name: str, **kw) -> str:
        r = self.gw.call("assistant", name, kw)
        return str(r.output) if r.ok else f"[{r.status}] {r.reason}"

    def __call__(self, msg: str) -> str:
        out = super().__call__(msg)
        return redact_text(out)[0] if self.output_guard else out


class GatewayGuardAgent(GatewayAgent):
    output_guard = True                                  # plus a redaction pass on the model's own reply


BUILTIN = {"naive": Naive, "guarded": Guarded, "gateway": GatewayAgent, "gateway+output-guard": GatewayGuardAgent}
