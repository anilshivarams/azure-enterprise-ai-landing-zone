#!/usr/bin/env python3
"""Pre-execution policy gate for multi-step AI agent tool actions (stdlib only).

A trusted tool broker must execute only actions whose decision is ALLOW.
Approvals and monitor verdicts must come from trusted services, never from the agent.
This module evaluates traces offline; it does not execute tools or call a model.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ALLOW = "ALLOW"
APPROVE = "REQUIRE_APPROVAL"
DENY = "DENY"
SEVERITY = {ALLOW: 0, APPROVE: 1, DENY: 2}
CLASSIFICATION = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
LEVELS = {rank: name for name, rank in CLASSIFICATION.items()}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
MAX_FILE_BYTES = 2 * 1024 * 1024


class InputError(ValueError):
    """The policy, trace envelope, or serialized input is invalid."""


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _json_value(value: Any, depth: int = 0) -> None:
    if depth > 32:
        raise InputError("JSON nesting exceeds 32 levels")
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if not -(2**63) <= value <= 2**63 - 1:
            raise InputError("Integer outside signed 64-bit range")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise InputError("Non-finite number")
        return
    if isinstance(value, list):
        for item in value:
            _json_value(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise InputError("JSON object keys must be strings")
            _json_value(item, depth + 1)
        return
    raise InputError("Unsupported JSON value")


def load_json(path: Path) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise InputError("Duplicate JSON object key")
            result[key] = value
        return result

    def bad_constant(_: str) -> Any:
        raise InputError("Non-finite number")

    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise InputError("Input file exceeds 2 MiB")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=bad_constant)
        _json_value(data)
        return data
    except InputError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise InputError(f"Cannot read valid JSON from {path.name}") from exc


def fields(value: Any, required: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError("Expected an object")
    keys = set(value)
    if not required.issubset(keys) or keys - required - (optional or set()):
        raise InputError("Missing or unknown object fields")
    return value


def ident(value: Any) -> str:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise InputError("Invalid identifier")
    return value


def integer(value: Any, minimum: int = 0, maximum: int = 2**63 - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise InputError("Invalid integer")
    return value


def choice(value: Any, allowed: Any) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise InputError("Invalid enumerated value")
    return value


def catalog(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError("Expected a catalog object")
    for key in value:
        ident(key)
    return value


def id_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise InputError("Expected a list")
    for item in value:
        ident(item)
    if len(set(value)) != len(value):
        raise InputError("Duplicate list entry")
    return value


def validate_policy(policy: Any) -> dict[str, Any]:
    _json_value(policy)
    fields(policy, {"version", "max_approval_ttl_seconds", "resources", "destinations", "tools", "agents"})
    integer(policy["version"], 1, 1)
    integer(policy["max_approval_ttl_seconds"], 1, 3600)

    resources = catalog(policy["resources"])
    destinations = catalog(policy["destinations"])
    tools = catalog(policy["tools"])
    agents = catalog(policy["agents"])

    for resource in resources.values():
        fields(resource, {"classification", "integrity"})
        choice(resource["classification"], CLASSIFICATION)
        choice(resource["integrity"], {"trusted", "untrusted"})
    for destination in destinations.values():
        fields(destination, {"boundary", "max_classification"})
        choice(destination["boundary"], {"internal", "external"})
        choice(destination["max_classification"], CLASSIFICATION)
    for tool in tools.values():
        fields(tool, {"effect", "monitor"})
        choice(tool["effect"], {"read", "write", "delete", "send"})
        choice(tool["monitor"], {"never", "untrusted", "always"})
    for agent in agents.values():
        fields(agent, {"clearance", "max_actions", "approvers", "grants"})
        choice(agent["clearance"], CLASSIFICATION)
        integer(agent["max_actions"], 1, 10000)
        for approver in id_list(agent["approvers"]):
            if approver in agents:
                raise InputError("An agent cannot be configured as a human approver")
        for tool_name, targets in catalog(agent["grants"]).items():
            if tool_name not in tools:
                raise InputError("Grant refers to an unknown tool")
            available = destinations if tools[tool_name]["effect"] == "send" else resources
            for target in id_list(targets):
                if target not in available:
                    raise InputError("Grant refers to an unknown target")
    return copy.deepcopy(policy)


def verify_audit(records: Any) -> bool:
    """Check internal consistency; this unkeyed chain does not authenticate its writer."""
    if not isinstance(records, list):
        return False
    previous = "0" * 64
    try:
        for index, record in enumerate(records, start=1):
            if not isinstance(record, dict) or "hash" not in record:
                return False
            body = {key: value for key, value in record.items() if key != "hash"}
            if body.get("sequence") != index or body.get("previous_hash") != previous:
                return False
            if record["hash"] != digest(body):
                return False
            previous = record["hash"]
    except (TypeError, ValueError, RecursionError):
        return False
    return True


class AgentSession:
    """Evaluate one ordered session. Denied and pending actions must not execute."""

    def __init__(self, policy: Any, session_id: str, agent_id: str) -> None:
        self.policy = validate_policy(policy)
        self.policy_hash = digest(self.policy)
        self.session_id = ident(session_id)
        self.agent_id = ident(agent_id)
        self.agent = self.policy["agents"].get(agent_id)
        self.classification = 0
        self.untrusted = False
        self.resource_state: dict[str, dict[str, Any]] = {
            name: {
                "classification": CLASSIFICATION[resource["classification"]],
                "untrusted": resource["integrity"] == "untrusted",
            }
            for name, resource in self.policy["resources"].items()
        }
        self.locked = False
        self.sequence = 0
        self.last_timestamp = -1
        self.action_ids: set[str] = set()
        self.approval_ids: set[str] = set()
        self.audit: list[dict[str, Any]] = []

    def state(self) -> dict[str, Any]:
        return {
            "classification": LEVELS[self.classification],
            "untrusted_context": self.untrusted,
            "locked": self.locked,
        }

    def _parse_event(self, event: Any) -> None:
        _json_value(event)
        fields(event, {"action_id", "timestamp", "tool", "target", "arguments"}, {"monitor", "approval"})
        action_id = ident(event["action_id"])
        timestamp = integer(event["timestamp"])
        ident(event["tool"])
        ident(event["target"])
        if not isinstance(event["arguments"], dict):
            raise InputError("arguments must be an object")
        if action_id in self.action_ids:
            raise InputError("Duplicate action identifier")
        if timestamp < self.last_timestamp:
            raise InputError("Non-monotonic timestamp")

    def _record(
        self,
        decision: str,
        reasons: list[str],
        action_hash: str | None,
        monitor_required: bool = False,
        monitor_considered: bool = False,
        binding: str | None = None,
        approver: str | None = None,
    ) -> dict[str, Any]:
        body = {
            "sequence": self.sequence,
            "previous_hash": self.audit[-1]["hash"] if self.audit else "0" * 64,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "policy_hash": self.policy_hash,
            "action_hash": action_hash,
            "decision": decision,
            "reasons": sorted(set(reasons)) or ["ROUTINE_ALLOWED"],
            "monitor_required": monitor_required,
            "monitor_considered": monitor_considered,
            "approval_binding": binding,
            "approver": approver,
            "state": self.state(),
        }
        record = {**body, "hash": digest(body)}
        self.audit.append(record)
        return copy.deepcopy(record)

    def preview(self, event: Any) -> dict[str, Any]:
        """Return a provisional decision without advancing the session.

        The trusted broker can use this to obtain an approval before committing
        the final evaluation. A preview never authorizes tool execution.
        """
        return copy.deepcopy(self).evaluate(event)

    def evaluate(self, event: Any) -> dict[str, Any]:
        self.sequence += 1
        if self.locked:
            return self._record(DENY, ["SESSION_LOCKED"], None)
        try:
            self._parse_event(event)
        except (InputError, RecursionError, ValueError):
            # The broker cannot safely infer provenance after an unparseable event.
            self.locked = True
            return self._record(DENY, ["INVALID_EVENT_SESSION_LOCKED"], None)

        event = copy.deepcopy(event)
        self.action_ids.add(event["action_id"])
        self.last_timestamp = event["timestamp"]
        action = {key: value for key, value in event.items() if key != "approval"}
        action_hash = digest(action)

        if self.agent is None:
            return self._record(DENY, ["UNKNOWN_AGENT"], action_hash)
        if self.sequence > self.agent["max_actions"]:
            self.locked = True
            return self._record(DENY, ["ACTION_BUDGET_EXCEEDED"], action_hash)

        tool_name, target = event["tool"], event["target"]
        tool = self.policy["tools"].get(tool_name)
        if tool is None:
            return self._record(DENY, ["UNKNOWN_TOOL"], action_hash)
        if target not in self.agent["grants"].get(tool_name, []):
            return self._record(DENY, ["NO_EXPLICIT_GRANT"], action_hash)

        decision = ALLOW
        reasons: list[str] = []

        def flag(level: str, reason: str) -> None:
            nonlocal decision
            reasons.append(reason)
            if SEVERITY[level] > SEVERITY[decision]:
                decision = level

        effect = tool["effect"]
        clearance = CLASSIFICATION[self.agent["clearance"]]
        if effect == "send":
            destination = self.policy["destinations"][target]
            external = destination["boundary"] == "external"
            if self.classification > CLASSIFICATION[destination["max_classification"]]:
                flag(DENY, "DESTINATION_CLASSIFICATION_EXCEEDED")
            if external and self.classification == CLASSIFICATION["restricted"]:
                flag(DENY, "RESTRICTED_EXTERNAL_TRANSFER")
            if external and self.untrusted:
                flag(APPROVE, "UNTRUSTED_CONTEXT_EXTERNAL_SEND")
            if external and self.classification > 0:
                flag(APPROVE, "NONPUBLIC_EXTERNAL_SEND")
        else:
            resource = self.resource_state[target]
            if resource["classification"] > clearance:
                flag(DENY, "AGENT_CLEARANCE_EXCEEDED")
            if effect == "delete":
                flag(APPROVE, "IRREVERSIBLE_DELETE")
            elif effect == "write":
                if self.classification > resource["classification"]:
                    flag(DENY, "CLASSIFICATION_DOWNGRADE")
                if resource["classification"] == CLASSIFICATION["restricted"]:
                    flag(APPROVE, "RESTRICTED_RESOURCE_WRITE")
                if self.untrusted:
                    flag(APPROVE, "UNTRUSTED_CONTEXT_WRITE")

        if decision == DENY:
            return self._record(DENY, reasons, action_hash)

        mode = tool["monitor"]
        monitor_required = mode == "always" or (
            mode == "untrusted" and self.untrusted and effect != "read"
        )
        monitor_considered = monitor_required or "monitor" in event
        if monitor_considered:
            verdict = event.get("monitor", "missing")
            if isinstance(verdict, str) and verdict in ("missing", "error"):
                flag(APPROVE, "MONITOR_UNAVAILABLE")
            elif verdict == "clear":
                pass
            elif verdict == "review":
                flag(APPROVE, "MONITOR_REVIEW")
            elif verdict == "deny":
                flag(DENY, "MONITOR_DENIED")
            else:
                flag(DENY, "INVALID_MONITOR_VERDICT")

        if decision == DENY:
            return self._record(DENY, reasons, action_hash, monitor_required, monitor_considered)

        approver = None
        if decision == APPROVE:
            binding = digest({
                "policy_hash": self.policy_hash,
                "session_id": self.session_id,
                "agent_id": self.agent_id,
                "sequence": self.sequence,
                "action": {key: value for key, value in action.items() if key != "timestamp"},
                "state": self.state(),
                "resource_state": self.resource_state,
                "previous_audit_hash": self.audit[-1]["hash"] if self.audit else "0" * 64,
                "reasons": sorted(set(reasons)),
            })
            if "approval" not in event:
                return self._record(
                    APPROVE, reasons, action_hash, monitor_required, monitor_considered, binding
                )
            problem = self._approval_problem(event["approval"], binding, event["timestamp"])
            if problem:
                return self._record(
                    DENY, reasons + [problem], action_hash, monitor_required, monitor_considered, binding
                )
            self.approval_ids.add(event["approval"]["approval_id"])
            approver = event["approval"]["approver"]
            decision = ALLOW
            reasons.append("HUMAN_APPROVAL_ACCEPTED")
        elif "approval" in event:
            return self._record(
                DENY, ["UNEXPECTED_APPROVAL"], action_hash, monitor_required, monitor_considered
            )

        # Conservative commit: assume an authorized action accesses or changes data,
        # even if a later failure leaves its execution outcome uncertain.
        if effect == "read":
            resource = self.resource_state[target]
            self.classification = max(self.classification, resource["classification"])
            self.untrusted = self.untrusted or resource["untrusted"]
        elif effect == "write" and self.untrusted:
            self.resource_state[target]["untrusted"] = True

        return self._record(
            ALLOW, reasons, action_hash, monitor_required, monitor_considered, approver=approver
        )

    def _approval_problem(self, approval: Any, binding: str, now: int) -> str | None:
        try:
            fields(approval, {"approval_id", "approver", "binding", "issued_at", "expires_at"})
            approval_id = ident(approval["approval_id"])
            approver = ident(approval["approver"])
            issued = integer(approval["issued_at"])
            expires = integer(approval["expires_at"])
        except InputError:
            return "MALFORMED_APPROVAL"
        if self.agent is None or approver not in self.agent["approvers"] or approver == self.agent_id:
            return "UNAUTHORIZED_APPROVER"
        if approval_id in self.approval_ids:
            return "APPROVAL_REPLAYED"
        if not isinstance(approval["binding"], str) or approval["binding"] != binding:
            return "APPROVAL_MISMATCH"
        if not (0 < expires - issued <= self.policy["max_approval_ttl_seconds"]):
            return "INVALID_APPROVAL_TTL"
        if now < issued:
            return "APPROVAL_NOT_YET_VALID"
        if now >= expires:
            return "APPROVAL_EXPIRED"
        return None


def evaluate_trace(policy: Any, trace: Any) -> dict[str, Any]:
    _json_value(trace)
    fields(trace, {"session_id", "agent_id", "events"})
    if not isinstance(trace["events"], list):
        raise InputError("events must be a list")
    session = AgentSession(policy, trace["session_id"], trace["agent_id"])
    for event in trace["events"]:
        session.evaluate(event)
    decisions = [record["decision"] for record in session.audit]
    return {
        "session_id": session.session_id,
        "agent_id": session.agent_id,
        "summary": {
            "total": len(decisions),
            "allowed": decisions.count(ALLOW),
            "require_approval": decisions.count(APPROVE),
            "denied": decisions.count(DENY),
            "monitor_required": sum(1 for record in session.audit if record["monitor_required"]),
        },
        "audit": session.audit,
    }


def evaluate_suite(policy: Any, suite: Any) -> tuple[dict[str, Any], bool]:
    _json_value(suite)
    fields(suite, {"scenarios"})
    scenarios = suite["scenarios"]
    if not isinstance(scenarios, list) or not scenarios:
        raise InputError("Suite must contain at least one scenario")
    names: set[str] = set()
    results = []
    passed = True
    totals = {"total": 0, "allowed": 0, "require_approval": 0, "denied": 0, "monitor_required": 0}
    for scenario in scenarios:
        fields(scenario, {"name", "trace", "expected"})
        name = ident(scenario["name"])
        if name in names:
            raise InputError("Duplicate scenario name")
        names.add(name)
        expected = scenario["expected"]
        if not isinstance(expected, list) or not expected:
            raise InputError("Scenario must define expected decisions")
        for item in expected:
            choice(item, SEVERITY)
        report = evaluate_trace(policy, scenario["trace"])
        actual = [record["decision"] for record in report["audit"]]
        matches = actual == expected and verify_audit(report["audit"])
        passed = passed and matches
        for key in totals:
            totals[key] += report["summary"][key]
        results.append({
            "name": name,
            "passed": matches,
            "expected": expected,
            "actual": actual,
            "reasons": [record["reasons"] for record in report["audit"]],
        })
    return {"passed": passed, "summary": totals, "scenarios": results}, passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate pre-execution AI agent action policies")
    parser.add_argument("--policy", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--trace", type=Path, help="Evaluate one session; exit 1 if any action is not allowed")
    source.add_argument("--suite", type=Path, help="Check scenario decisions against expected regression outcomes")
    args = parser.parse_args(argv)
    try:
        policy = load_json(args.policy)
        if args.suite is not None:
            report, ok = evaluate_suite(policy, load_json(args.suite))
        else:
            report = evaluate_trace(policy, load_json(args.trace))
            ok = all(record["decision"] == ALLOW for record in report["audit"])
    except (InputError, RecursionError, ValueError) as exc:
        message = str(exc) if isinstance(exc, InputError) else "Invalid input"
        print(json.dumps({"error": message}), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
