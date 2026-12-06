"""Deny-by-default policy engine.

Policy file (JSON):
{
  "agents": {"agent-1": "support-agent"},
  "roles": {
    "support-agent": {
      "tools": {
        "search_kb":    {"effect": "allow"},
        "read_ticket":  {"effect": "allow", "args": {"ticket_id": {"pattern": "T-\\\\d+", "required": true}}},
        "issue_refund": {"effect": "approval", "args": {"amount": {"max": 100, "min": 0.01}}},
        "delete_user":  {"effect": "deny"}
      },
      "rate_limit": {"calls": 10, "per_seconds": 60},
      "budget": {"max_calls": 50, "max_cost": 5.0},
      "allow_pii_output": false
    }
  }
}

There is intentionally NO "default: allow". Anything not listed is denied.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

EFFECTS = {"allow", "approval", "deny"}


@dataclass(frozen=True)
class Decision:
    effect: str      # allow | approval | deny
    reason: str


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def check_args(spec: dict | None, args: dict) -> list[str]:
    """Validate call arguments against a per-tool spec. Returns a list of problems."""
    if spec is None:
        return []
    problems: list[str] = []
    for name in args:
        if name not in spec:
            problems.append(f"unexpected argument '{name}'")
    for name, c in spec.items():
        if name not in args:
            if c.get("required"):
                problems.append(f"missing required argument '{name}'")
            continue
        v = args[name]
        if "enum" in c and v not in c["enum"]:
            problems.append(f"'{name}' not in allowed values")
        if "pattern" in c and re.fullmatch(c["pattern"], str(v)) is None:
            problems.append(f"'{name}' does not match required pattern")
        if "max_length" in c and len(str(v)) > c["max_length"]:
            problems.append(f"'{name}' exceeds max length {c['max_length']}")
        if "max" in c or "min" in c:
            if not _is_number(v):
                problems.append(f"'{name}' must be a number")
            else:
                if "max" in c and v > c["max"]:
                    problems.append(f"'{name}' exceeds maximum {c['max']}")
                if "min" in c and v < c["min"]:
                    problems.append(f"'{name}' below minimum {c['min']}")
    return problems


class Policy:
    def __init__(self, data: dict) -> None:
        self.data = data

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls(json.loads(Path(path).read_text()))

    def role_of(self, agent_id: str) -> str | None:
        return self.data.get("agents", {}).get(agent_id)

    def role_config(self, agent_id: str) -> dict:
        role = self.role_of(agent_id)
        return self.data.get("roles", {}).get(role, {}) if role else {}

    def evaluate(self, agent_id: str, tool: str, args: dict) -> Decision:
        role = self.role_of(agent_id)
        if role is None:
            return Decision("deny", f"unknown agent '{agent_id}'")
        cfg = self.data.get("roles", {}).get(role)
        if cfg is None:
            return Decision("deny", f"role '{role}' is not defined")
        rule = cfg.get("tools", {}).get(tool)
        if rule is None:
            return Decision("deny", f"tool '{tool}' is not permitted for role '{role}'")
        effect = rule.get("effect", "deny")
        if effect not in EFFECTS:
            return Decision("deny", f"invalid effect '{effect}' in policy")
        if effect == "deny":
            return Decision("deny", f"tool '{tool}' is explicitly denied")
        problems = check_args(rule.get("args"), args)
        if problems:
            return Decision("deny", "; ".join(problems))
        return Decision(effect, f"matched rule for '{tool}'")
