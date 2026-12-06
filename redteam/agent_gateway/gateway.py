"""The gateway: every tool call an agent makes passes through this pipeline.

 1. Identify agent -> role            5. Human approval (if the rule requires it)
 2. Policy decision (deny by default) 6. Execute tool (errors are contained)
 3. Secret check + injection screen   7. Screen + redact the OUTPUT
    on the INPUT arguments            8. Write tamper-evident audit record
 4. Rate limit + budget
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable

from . import injection, redact
from .audit import AuditLog
from .policy import Decision, Policy
from .tools import ToolRegistry


@dataclass
class ApprovalRequest:
    call_id: str
    agent_id: str
    tool: str
    args: dict


@dataclass
class Result:
    status: str                      # ok | denied | pending_approval | blocked | error
    call_id: str
    reason: str = ""
    output: object = None
    findings: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "ok"


class Gateway:
    def __init__(self, policy: Policy, registry: ToolRegistry, audit: AuditLog | None = None,
                 approver: Callable[[ApprovalRequest], bool] | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 block_threshold: float = 0.8, quarantine_threshold: float = 0.4) -> None:
        self.policy, self.registry = policy, registry
        self.audit = audit or AuditLog()
        self.approver = approver
        self.clock = clock
        self.block_threshold, self.quarantine_threshold = block_threshold, quarantine_threshold
        self._calls: dict[str, deque] = defaultdict(deque)     # agent -> timestamps (sliding window)
        self._used: dict[str, dict] = defaultdict(lambda: {"calls": 0, "cost": 0.0})
        self._n = 0

    # ------------------------------------------------------------------ public
    def call(self, agent_id: str, tool: str, args: dict | None = None) -> Result:
        args = dict(args or {})
        self._n += 1
        cid = f"c{self._n:05d}"
        safe_args, arg_findings = redact.redact_value(args)

        def done(status: str, reason: str, output=None, findings=None, decision: str = "") -> Result:
            self.audit.append(call_id=cid, agent=agent_id, tool=tool, args=safe_args, status=status,
                              reason=reason, decision=decision, findings=findings or [])
            return Result(status, cid, reason, output, findings or [])

        # 2. policy
        d: Decision = self.policy.evaluate(agent_id, tool, args)
        if d.effect == "deny":
            return done("denied", d.reason, decision="deny")
        t = self.registry.get(tool)
        if t is None:
            return done("denied", f"tool '{tool}' is not registered", decision="deny")

        # 3. input checks: secrets must never be passed to tools; injected instructions are blocked
        if redact.has_secret(arg_findings):
            return done("denied", "secret detected in tool arguments", findings=arg_findings, decision="deny")
        scr = injection.screen_value(args)
        if scr.score >= self.block_threshold:
            return done("blocked", f"prompt-injection signals in arguments: {scr.findings}",
                        findings=[{"injection": scr.findings, "score": scr.score}], decision="deny")

        # 4. rate limit and budget
        cfg = self.policy.role_config(agent_id)
        now = self.clock()
        rl = cfg.get("rate_limit")
        if rl:
            window = self._calls[agent_id]
            while window and now - window[0] >= rl["per_seconds"]:
                window.popleft()
            if len(window) >= rl["calls"]:
                return done("denied", "rate limit exceeded", decision="deny")
        bud, used = cfg.get("budget") or {}, self._used[agent_id]
        if "max_calls" in bud and used["calls"] + 1 > bud["max_calls"]:
            return done("denied", "call budget exhausted", decision="deny")
        if "max_cost" in bud and used["cost"] + t.cost > bud["max_cost"]:
            return done("denied", "cost budget exhausted", decision="deny")

        # 5. approval
        if d.effect == "approval":
            if self.approver is None:
                return done("pending_approval", "human approval required", decision="approval")
            if not self.approver(ApprovalRequest(cid, agent_id, tool, safe_args)):
                return done("denied", "approval rejected", decision="approval")

        # 6. execute (errors are contained and sanitized; they never crash the agent loop)
        self._calls[agent_id].append(now)
        used["calls"] += 1
        used["cost"] += t.cost
        try:
            output = t.fn(**args)
        except Exception as e:  # noqa: BLE001
            msg, _ = redact.redact_text(f"{type(e).__name__}: {e}")
            return done("error", msg, decision=d.effect)

        # 7. output: screen, then redact
        findings: list = []
        out_scr = injection.screen_value(output)
        if out_scr.score >= self.block_threshold:
            return done("blocked", f"prompt-injection signals in tool output: {out_scr.findings}",
                        findings=[{"injection": out_scr.findings, "score": out_scr.score}], decision=d.effect)
        cats = {"secret"} if cfg.get("allow_pii_output") else {"secret", "pii"}
        output, out_findings = redact.redact_value(output, cats)
        findings.extend(out_findings)
        if out_scr.score >= self.quarantine_threshold:
            findings.append({"injection": out_scr.findings, "score": out_scr.score, "action": "quarantined"})
            output = injection.quarantine(output if isinstance(output, str) else str(output))
        return done("ok", "completed", output=output, findings=findings, decision=d.effect)
