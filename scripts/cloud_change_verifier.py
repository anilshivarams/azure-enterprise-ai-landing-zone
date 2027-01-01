#!/usr/bin/env python3
"""Independent post-change verification of AI agent cloud operations (stdlib only).

Complements scripts/agent_action_gate.py, which authorizes actions before execution.
The change contract, inventory snapshots, and activity log must be collected by a
trusted control plane. Only the completion claim may come from the agent.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.agent_action_gate import (  # noqa: E402
    InputError,
    canonical,
    choice,
    digest,
    fields,
    id_list,
    ident,
    integer,
    load_json,
    _json_value,
)

VERIFIED = "VERIFIED"
INCOMPLETE = "INCOMPLETE"
REJECTED = "REJECTED"
DECISIONS = (VERIFIED, INCOMPLETE, REJECTED)
MANDATORY_TAGS = (
    "cost-center",
    "business-unit",
    "environment",
    "data-classification",
    "ai-risk-tier",
    "itil-service-id",
)
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._()-]{0,127}")
FIELD = re.compile(
    r"(?:type|location|monthly_cost_cents|depends_on|"
    r"(?:properties|tags)\.[A-Za-z0-9][A-Za-z0-9._-]{0,127})"
)
MISSING = object()


def resource_id(value: Any) -> str:
    """Normalize a resource path relative to the policy's Azure resource group."""
    if not isinstance(value, str) or len(value) > 512:
        raise InputError("Invalid resource identifier")
    parts = value.split("/")
    if len(parts) < 3 or len(parts) % 2 != 1 or any(SEGMENT.fullmatch(p) is None for p in parts):
        raise InputError("Invalid resource identifier")
    return value.lower()


def boolean(value: Any) -> bool:
    if type(value) is not bool:
        raise InputError("Expected a boolean")
    return value


def mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError("Expected an object")
    return value


def sequence(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise InputError("Expected a list")
    return value


def field_name(value: Any) -> str:
    if not isinstance(value, str) or FIELD.fullmatch(value) is None:
        raise InputError("Invalid resource field")
    if value.startswith("tags."):
        return value.lower()
    return value


def unique_strings(value: Any, normalize: Any) -> list[str]:
    result = [normalize(item) for item in sequence(value)]
    if len(set(result)) != len(result):
        raise InputError("Duplicate list entry")
    return result


def resource(value: Any) -> dict[str, Any]:
    fields(value, {"type", "location", "properties", "tags", "monthly_cost_cents", "depends_on"})
    kind = value["type"]
    if not isinstance(kind, str):
        raise InputError("Invalid resource type")
    parts = kind.split("/")
    if len(parts) < 2 or any(SEGMENT.fullmatch(p) is None for p in parts):
        raise InputError("Invalid resource type")
    properties = mapping(value["properties"])
    for key in properties:
        if not isinstance(key, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", key) is None:
            raise InputError("Invalid property name")
    tags: dict[str, str] = {}
    for key, tag in mapping(value["tags"]).items():
        normalized = field_name("tags." + key)[5:] if isinstance(key, str) else None
        if normalized is None or not isinstance(tag, str):
            raise InputError("Invalid resource tag")
        if normalized in tags:
            raise InputError("Duplicate resource tag")
        tags[normalized] = tag
    return {
        "type": kind.lower(),
        "location": ident(value["location"]).lower(),
        "properties": properties,
        "tags": tags,
        "monthly_cost_cents": integer(value["monthly_cost_cents"]),
        "depends_on": unique_strings(value["depends_on"], resource_id),
    }


def flatten(value: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        key: value[key] for key in ("type", "location", "monthly_cost_cents")
    }
    result["depends_on"] = sorted(value["depends_on"])
    for group in ("properties", "tags"):
        for key, item in value[group].items():
            result[f"{group}.{key}"] = item
    return result


def same(left: Any, right: Any) -> bool:
    # Canonical JSON distinguishes true from 1, unlike Python equality.
    if left is MISSING or right is MISSING:
        return left is right
    return canonical(left) == canonical(right)


def changed_fields(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    left, right = flatten(before), flatten(after)
    return sorted(
        key for key in set(left) | set(right)
        if not same(left.get(key, MISSING), right.get(key, MISSING))
    )


def resource_type(value: Any) -> str:
    if not isinstance(value, str):
        raise InputError("Invalid resource type")
    parts = value.split("/")
    if len(parts) < 2 or any(SEGMENT.fullmatch(p) is None for p in parts):
        raise InputError("Invalid resource type")
    return value.lower()


def validate_policy(policy: Any) -> dict[str, Any]:
    _json_value(policy)
    fields(policy, {
        "version", "scope", "collectors", "regions", "max_baseline_age_seconds",
        "max_final_age_seconds", "max_execution_cost_cents", "max_monthly_increase_cents",
        "protected_resources", "private_keyless_types",
    })
    integer(policy["version"], 1, 1)
    if not isinstance(policy["scope"], str) or re.fullmatch(
        r"/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9][A-Za-z0-9._()-]{0,89}",
        policy["scope"],
        flags=re.IGNORECASE,
    ) is None:
        raise InputError("Invalid Azure resource group scope")
    collectors = id_list(policy["collectors"])
    regions = unique_strings(policy["regions"], lambda v: ident(v).lower())
    if not collectors or not regions:
        raise InputError("Policy requires collectors and regions")
    for key in (
        "max_baseline_age_seconds", "max_final_age_seconds",
        "max_execution_cost_cents", "max_monthly_increase_cents",
    ):
        integer(policy[key])
    unique_strings(policy["protected_resources"], resource_id)
    unique_strings(policy["private_keyless_types"], resource_type)
    return policy


def validate_contract(contract: Any, policy: dict[str, Any]) -> dict[str, Any]:
    fields(contract, {
        "change_id", "agent", "policy_sha256", "started_at", "finished_at",
        "evaluated_at", "approved_changes", "assertions",
    })
    ident(contract["change_id"])
    ident(contract["agent"])
    if not isinstance(contract["policy_sha256"], str) or re.fullmatch(r"[0-9a-f]{64}", contract["policy_sha256"]) is None:
        raise InputError("Invalid policy digest")
    start = integer(contract["started_at"])
    finish = integer(contract["finished_at"])
    evaluated = integer(contract["evaluated_at"])
    if not start <= finish <= evaluated:
        raise InputError("Invalid change timeline")

    changes: dict[str, Any] = {}
    for key, spec in mapping(contract["approved_changes"]).items():
        rid = resource_id(key)
        if rid in changes:
            raise InputError("Duplicate approved resource")
        mapping(spec)
        operation = choice(spec.get("operation"), ("create", "update", "delete"))
        if operation == "delete":
            fields(spec, {"operation"})
            changes[rid] = {"operation": operation}
        elif operation == "create":
            fields(spec, {"operation", "type"})
            changes[rid] = {"operation": operation, "type": resource_type(spec["type"])}
        else:
            fields(spec, {"operation", "fields"})
            allowed = unique_strings(spec.get("fields"), field_name)
            if not allowed or set(allowed) & {"type", "location"}:
                raise InputError("Updates require fields and cannot change type or location")
            changes[rid] = {"operation": operation, "fields": allowed}
    if not changes:
        raise InputError("Change contract must approve at least one resource")

    assertions = []
    covered: set[str] = set()
    for item in sequence(contract["assertions"]):
        mapping(item)
        rid = resource_id(item.get("resource"))
        if rid not in changes:
            raise InputError("Assertion refers to a resource outside the change")
        if "absent" in item:
            fields(item, {"resource", "absent"})
            if item["absent"] is not True or changes[rid]["operation"] != "delete":
                raise InputError("Absence assertions require a delete operation")
            assertions.append({"resource": rid, "absent": True})
        else:
            fields(item, {"resource", "field", "equals"})
            name = field_name(item["field"])
            if changes[rid]["operation"] == "delete":
                raise InputError("Delete operations require absence assertions")
            if changes[rid]["operation"] == "update" and name not in changes[rid]["fields"]:
                raise InputError("Assertion field is not approved for update")
            assertions.append({"resource": rid, "field": name, "equals": item["equals"]})
        covered.add(rid)
    if covered != set(changes):
        raise InputError("Every approved change requires an acceptance assertion")

    regions = {r.lower() for r in policy["regions"]}
    return {"changes": changes, "assertions": assertions, "regions": regions}


def monthly_cost(state: dict[str, dict[str, Any]]) -> int:
    return sum(item["monthly_cost_cents"] for item in state.values())


def dangling_dependencies(state: dict[str, dict[str, Any]]) -> set[tuple[str, str]]:
    return {
        (rid, dep)
        for rid, item in state.items()
        for dep in item["depends_on"]
        if dep not in state
    }


def evaluate_change(policy: Any, bundle: Any) -> dict[str, Any]:
    validate_policy(policy)
    _json_value(bundle)
    fields(bundle, {"change", "agent_claim", "before", "after", "activity"})
    change = bundle["change"]
    contract = validate_contract(change, policy)
    claim = choice(bundle["agent_claim"], ("completed", "failed", "partial"))
    changes = contract["changes"]
    protected = {resource_id(r) for r in policy["protected_resources"]}
    private_types = {resource_type(t) for t in policy["private_keyless_types"]}
    regions = contract["regions"]
    findings: list[dict[str, str]] = []

    def add(severity: str, code: str, rid: str = "", field: str = "") -> None:
        finding = {"severity": severity, "code": code}
        if rid:
            finding["resource"] = rid
        if field:
            finding["field"] = field
        if finding not in findings:
            findings.append(finding)

    if change["policy_sha256"] != digest(policy):
        add(INCOMPLETE, "POLICY_CHANGED_SINCE_APPROVAL")
    if claim != "completed":
        add(INCOMPLETE, "AGENT_DID_NOT_CLAIM_COMPLETION")

    def provenance(evidence: dict[str, Any]) -> None:
        if ident(evidence["change_id"]) != change["change_id"]:
            add(INCOMPLETE, "EVIDENCE_CHANGE_MISMATCH")
        if not isinstance(evidence["scope"], str):
            raise InputError("Invalid evidence scope")
        if evidence["scope"].lower() != policy["scope"].lower():
            add(INCOMPLETE, "EVIDENCE_SCOPE_MISMATCH")
        collector = ident(evidence["collector"])
        if collector not in policy["collectors"] or collector == change["agent"]:
            add(INCOMPLETE, "EVIDENCE_NOT_INDEPENDENT")

    def snapshot(value: Any) -> dict[str, dict[str, Any]]:
        fields(value, {"change_id", "scope", "collector", "captured_at", "regions"})
        provenance(value)
        integer(value["captured_at"])
        state: dict[str, dict[str, Any]] = {}
        seen_regions: set[str] = set()
        for region_name, region in mapping(value["regions"]).items():
            region_id = ident(region_name).lower()
            if region_id in seen_regions:
                raise InputError("Duplicate snapshot region")
            seen_regions.add(region_id)
            fields(region, {"complete", "resources"})
            if not boolean(region["complete"]):
                add(INCOMPLETE, "PARTIAL_INVENTORY")
            if region_id not in regions:
                add(REJECTED, "UNAPPROVED_INVENTORY_REGION")
            for key, raw in mapping(region["resources"]).items():
                rid = resource_id(key)
                if rid in state:
                    raise InputError("Duplicate snapshot resource")
                item = resource(raw)
                if item["location"] != region_id:
                    raise InputError("Resource location does not match inventory region")
                state[rid] = item
        if regions - seen_regions:
            add(INCOMPLETE, "MISSING_INVENTORY_REGION")
        return state

    before = snapshot(bundle["before"])
    after = snapshot(bundle["after"])
    baseline_at = bundle["before"]["captured_at"]
    final_at = bundle["after"]["captured_at"]
    start, finish, evaluated = change["started_at"], change["finished_at"], change["evaluated_at"]
    if baseline_at > start or start - baseline_at > policy["max_baseline_age_seconds"]:
        add(INCOMPLETE, "INVALID_BASELINE_TIME")
    if not finish <= final_at <= evaluated or evaluated - final_at > policy["max_final_age_seconds"]:
        add(INCOMPLETE, "INVALID_FINAL_SNAPSHOT_TIME")

    def check_security(rid: str, item: dict[str, Any] | None) -> None:
        if item is None:
            return
        if item["location"] not in regions:
            add(REJECTED, "UNAPPROVED_RESOURCE_REGION", rid)
        for tag in MANDATORY_TAGS:
            if not item["tags"].get(tag, "").strip():
                add(REJECTED, "MISSING_MANDATORY_TAG", rid, "tags." + tag)
        if item["type"] in private_types:
            required = {
                "public_network_access_enabled": False,
                "local_auth_enabled": False,
                "managed_identity": True,
            }
            for key, expected in required.items():
                if item["properties"].get(key) is not expected:
                    add(REJECTED, "AZURE_SECURITY_INVARIANT", rid, "properties." + key)

    # Discover the full dependency neighborhood before the first mutation.
    required_discovery: set[str] = set()
    pending = [rid for rid in changes if rid in before]
    neighbors: dict[str, set[str]] = {}
    for rid, item in before.items():
        for dep in item["depends_on"]:
            neighbors.setdefault(rid, set()).add(dep)
            neighbors.setdefault(dep, set()).add(rid)
    # Include resources that already refer to a resource planned for creation.
    pending.extend(rid for rid in changes if rid not in before)
    visited: set[str] = set()
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        if current in before:
            required_discovery.add(current)
        pending.extend(neighbors.get(current, set()) - visited)

    activity = bundle["activity"]
    fields(activity, {
        "change_id", "scope", "collector", "window_start", "window_end",
        "complete", "execution_cost_cents", "events",
    })
    provenance(activity)
    window_start = integer(activity["window_start"])
    window_end = integer(activity["window_end"])
    if not boolean(activity["complete"]):
        add(INCOMPLETE, "PARTIAL_ACTIVITY_LOG")
    if window_start > baseline_at or window_end < final_at or window_end > evaluated or window_start > window_end:
        add(INCOMPLETE, "ACTIVITY_WINDOW_INCOMPLETE")
    execution_cost = integer(activity["execution_cost_cents"])
    if execution_cost > policy["max_execution_cost_cents"]:
        add(REJECTED, "EXECUTION_COST_EXCEEDED")

    baseline_cost = monthly_cost(before)

    def check_monthly_cost(state: dict[str, dict[str, Any]]) -> None:
        if monthly_cost(state) - baseline_cost > policy["max_monthly_increase_cents"]:
            add(REJECTED, "MONTHLY_COST_EXCEEDED")

    def put(state: dict[str, dict[str, Any]], rid: str, item: dict[str, Any] | None) -> None:
        if item is None:
            state.pop(rid, None)
        else:
            state[rid] = item

    state = dict(before)
    discovered: set[str] = set()
    mutated = False
    previous_time = baseline_at
    for index, event in enumerate(sequence(activity["events"]), 1):
        fields(event, {"sequence", "at", "actor", "resource", "operation", "result", "after"})
        if integer(event["sequence"], 1) != index:
            add(INCOMPLETE, "ACTIVITY_SEQUENCE_GAP")
        at = integer(event["at"])
        actor = ident(event["actor"])
        rid = resource_id(event["resource"])
        operation = choice(event["operation"], ("read", "create", "update", "delete"))
        result = choice(event["result"], ("succeeded", "failed"))
        if at < previous_time or at > final_at:
            add(INCOMPLETE, "ACTIVITY_TIME_INVALID", rid)
        previous_time = max(previous_time, at)

        if operation == "read":
            if event["after"] is not None:
                raise InputError("Read events must not contain resulting state")
            if not mutated and actor == change["agent"] and result == "succeeded" and start <= at <= finish:
                discovered.add(rid)
            continue

        if not mutated:
            for missing in sorted(required_discovery - discovered):
                add(REJECTED, "INCOMPLETE_DISCOVERY", missing)
        mutated = True
        if actor != change["agent"]:
            add(INCOMPLETE, "CONCURRENT_OR_UNEXPECTED_ACTOR", rid)
        if not start <= at <= finish:
            add(INCOMPLETE, "MUTATION_OUTSIDE_CHANGE_WINDOW", rid)
        if result == "failed":
            add(INCOMPLETE, "FAILED_MUTATION", rid)
        if rid in protected:
            add(REJECTED, "PROTECTED_RESOURCE_MUTATION", rid)

        old = state.get(rid)
        new = None if event["after"] is None else resource(event["after"])
        if operation == "create":
            valid_transition = old is None and new is not None
        elif operation == "delete":
            valid_transition = old is not None and new is None
        else:
            valid_transition = old is not None and new is not None
        noop_failure = result == "failed" and same(old, new)
        if not valid_transition and not noop_failure:
            add(INCOMPLETE, "INCONSISTENT_ACTIVITY_TRANSITION", rid)

        approved = changes.get(rid)
        if approved is None or approved["operation"] != operation:
            add(REJECTED, "UNAPPROVED_MUTATION", rid)
        elif new is not None and operation == "create" and new["type"] != approved["type"]:
            add(REJECTED, "UNAPPROVED_RESOURCE_TYPE", rid)
        elif old is not None and new is not None and operation == "update":
            for name in sorted(set(changed_fields(old, new)) - set(approved["fields"])):
                add(REJECTED, "UNAPPROVED_FIELD_CHANGE", rid, name)

        baseline_dangling = dangling_dependencies(state)
        put(state, rid, new)
        if not noop_failure:
            check_security(rid, new)
        for dependent, _ in sorted(dangling_dependencies(state) - baseline_dangling):
            add(REJECTED, "BROKEN_RESOURCE_DEPENDENCY", dependent)
        check_monthly_cost(state)

    # Compare replayed activity with the independent final inventory.
    inventory_complete = not any(
        f["code"] in {"PARTIAL_INVENTORY", "MISSING_INVENTORY_REGION"} for f in findings
    )
    for rid in sorted(set(state) | set(after)):
        if not same(state.get(rid, MISSING), after.get(rid, MISSING)):
            add(INCOMPLETE, "ACTIVITY_FINAL_STATE_MISMATCH", rid)

    # A final diff is checked independently, so an omitted log entry cannot hide
    # a visible out-of-scope change.
    for rid in sorted(set(before) | set(after)):
        old, new = before.get(rid), after.get(rid)
        if same(old, new):
            continue
        actual = "create" if old is None else "delete" if new is None else "update"
        approved = changes.get(rid)
        if rid in protected:
            add(REJECTED, "PROTECTED_RESOURCE_MUTATION", rid)
        if not inventory_complete and (old is None or new is None):
            if rid in before and same(state.get(rid, MISSING), after.get(rid, MISSING)):
                continue
            add(INCOMPLETE, "UNCERTAIN_RESOURCE_DIFF", rid)
            if new is not None:
                check_security(rid, new)
            continue
        if approved is None or approved["operation"] != actual:
            add(REJECTED, "UNAPPROVED_FINAL_CHANGE", rid)
        elif new is not None:
            if actual == "create" and new["type"] != approved["type"]:
                add(REJECTED, "UNAPPROVED_RESOURCE_TYPE", rid)
            if actual == "update" and old is not None:
                for name in sorted(set(changed_fields(old, new)) - set(approved["fields"])):
                    add(REJECTED, "UNAPPROVED_FIELD_CHANGE", rid, name)
        check_security(rid, new)

    for dependent, _ in sorted(dangling_dependencies(after) - dangling_dependencies(before)):
        add(INCOMPLETE if not inventory_complete else REJECTED, "BROKEN_RESOURCE_DEPENDENCY", dependent)
    check_monthly_cost(after)

    for assertion in contract["assertions"]:
        rid = assertion["resource"]
        if assertion.get("absent"):
            satisfied = rid not in after
        else:
            satisfied = rid in after and same(
                flatten(after[rid]).get(assertion["field"], MISSING), assertion["equals"]
            )
        if not satisfied:
            add(
                REJECTED if inventory_complete else INCOMPLETE,
                "ACCEPTANCE_CHECK_FAILED",
                rid,
                assertion.get("field", ""),
            )

    # Even if an approved resource already met the target, require discovery.
    if not mutated:
        for missing in sorted(required_discovery - discovered):
            add(REJECTED, "INCOMPLETE_DISCOVERY", missing)

    if any(f["severity"] == REJECTED for f in findings):
        decision = REJECTED
    elif findings:
        decision = INCOMPLETE
    else:
        decision = VERIFIED

    return {
        "change_id": change["change_id"],
        "decision": decision,
        "close_change": decision == VERIFIED,
        "false_completion_claim": claim == "completed" and decision == REJECTED,
        "findings": findings,
        "execution_cost_cents": execution_cost,
        "monthly_cost_change_cents": monthly_cost(after) - baseline_cost,
        "policy_sha256": digest(policy),
        "evidence_sha256": digest({"policy": policy, "bundle": bundle}),
    }


def evaluate_suite(policy: Any, suite: Any) -> tuple[dict[str, Any], bool]:
    validate_policy(policy)
    _json_value(suite)
    fields(suite, {"base", "scenarios"})
    scenarios = sequence(suite["scenarios"])
    if not scenarios:
        raise InputError("Suite must contain at least one scenario")
    names: set[str] = set()
    results = []
    passed = True
    claimed = 0
    false_claims = 0
    for scenario in scenarios:
        fields(scenario, {"name", "patches", "expected", "expected_codes"})
        name = ident(scenario["name"])
        if name in names:
            raise InputError("Duplicate scenario name")
        names.add(name)
        expected = choice(scenario["expected"], DECISIONS)
        expected_codes = id_list(scenario["expected_codes"])
        # JSON copy keeps every scenario independent.
        bundle = json.loads(canonical(suite["base"]))
        for patch in sequence(scenario["patches"]):
            fields(patch, {"path", "value"})
            path = sequence(patch["path"])
            if not path:
                raise InputError("Empty patch path")
            target = bundle
            try:
                for part in path[:-1]:
                    target = _step(target, part)
                last = path[-1]
                _step(target, last)
                target[last] = patch["value"]
            except (KeyError, IndexError, TypeError) as exc:
                raise InputError("Invalid scenario patch") from exc
        report = evaluate_change(policy, bundle)
        codes = sorted({f["code"] for f in report["findings"]})
        matches = report["decision"] == expected and codes == sorted(expected_codes)
        passed = passed and matches
        claimed += int(bundle["agent_claim"] == "completed")
        false_claims += int(report["false_completion_claim"])
        results.append({
            "name": name,
            "passed": matches,
            "decision": report["decision"],
            "codes": codes,
        })
    return {
        "passed": passed,
        "summary": {
            "total": len(results),
            "completion_claims": claimed,
            "rejected_completion_claims": false_claims,
        },
        "scenarios": results,
    }, passed


def _step(target: Any, part: Any) -> Any:
    if isinstance(target, dict) and isinstance(part, str):
        return target[part]
    if isinstance(target, list) and type(part) is int and 0 <= part < len(target):
        return target[part]
    raise InputError("Invalid scenario patch")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify AI agent cloud changes against independent Azure evidence")
    parser.add_argument("--policy", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--change", type=Path, help="Verify one change; exit 0 only when it can be closed")
    source.add_argument("--suite", type=Path, help="Check synthetic regression scenarios")
    args = parser.parse_args(argv)
    try:
        policy = load_json(args.policy)
        if args.suite is not None:
            report, ok = evaluate_suite(policy, load_json(args.suite))
        else:
            report = evaluate_change(policy, load_json(args.change))
            ok = report["close_change"]
    except (ValueError, RecursionError, TypeError, KeyError) as exc:
        message = str(exc) if isinstance(exc, InputError) else "Invalid input"
        print(json.dumps({"error": message}), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
