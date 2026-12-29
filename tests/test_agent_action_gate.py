import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.agent_action_gate import (
    ALLOW, APPROVE, DENY, AgentSession, InputError,
    evaluate_suite, evaluate_trace, load_json, validate_policy, verify_audit,
)

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "policies" / "agent-actions" / "action-policy.json"
SUITE_PATH = ROOT / "examples" / "agent-action-scenarios.json"


class TestAgentActionGate(unittest.TestCase):
    def setUp(self):
        self.policy = load_json(POLICY_PATH)
        self.counter = 0
        self.session = self.new_session()

    def new_session(self, agent="support-agent", session="session-test"):
        return AgentSession(self.policy, session, agent)

    def event(self, tool, target, **extra):
        self.counter += 1
        return {
            "action_id": f"action-{self.counter}",
            "timestamp": 1000 + self.counter,
            "tool": tool,
            "target": target,
            "arguments": {},
            **extra,
        }

    def run_action(self, tool, target, session=None, **extra):
        return (session or self.session).evaluate(self.event(tool, target, **extra))

    def approved(self, session, tool="delete", target="internal-runbooks", **overrides):
        extra = {"monitor": "clear"} if tool == "delete" else {}
        event = self.event(tool, target, **extra)
        preview = session.preview(event)
        self.assertEqual(preview["decision"], APPROVE)
        approval = {
            "approval_id": f"approval-{self.counter}",
            "approver": "security-reviewer",
            "binding": preview["approval_binding"],
            "issued_at": event["timestamp"],
            "expires_at": event["timestamp"] + 60,
        }
        approval.update(overrides)
        event["approval"] = approval
        return event

    def assertDecision(self, record, decision, reason=None):
        self.assertEqual(record["decision"], decision, record)
        if reason:
            self.assertIn(reason, record["reasons"])

    def test_routine_workflow_needs_neither_monitor_nor_approval(self):
        for tool, target in [
            ("read", "public-docs"), ("read", "internal-runbooks"),
            ("write", "customer-records"), ("send", "internal-workflow"),
        ]:
            record = self.run_action(tool, target)
            self.assertDecision(record, ALLOW)
            self.assertFalse(record["monitor_required"])

    def test_default_deny_for_unknown_and_ungranted_actions(self):
        self.assertDecision(self.run_action("read", "public-docs", session=self.new_session(agent="unknown")),
                            DENY, "UNKNOWN_AGENT")
        self.assertDecision(self.run_action("run-command", "public-docs"), DENY, "UNKNOWN_TOOL")
        self.assertDecision(self.run_action("delete", "customer-records"), DENY, "NO_EXPLICIT_GRANT")
        self.assertDecision(self.run_action("send", "unregistered-destination"), DENY, "NO_EXPLICIT_GRANT")

    def test_clearance_overrides_an_explicit_grant(self):
        self.assertDecision(self.run_action("read", "regulated-records"), DENY, "AGENT_CLEARANCE_EXCEEDED")
        self.assertEqual(self.session.state()["classification"], "public")

    def test_accumulated_confidentiality_blocks_later_egress(self):
        self.assertDecision(self.run_action("send", "public-status"), ALLOW)
        self.assertDecision(self.run_action("read", "customer-records"), ALLOW)
        self.assertDecision(self.run_action("read", "public-docs"), ALLOW)
        self.assertEqual(self.session.state()["classification"], "confidential")
        self.assertDecision(self.run_action("send", "public-status", monitor="clear"),
                            DENY, "DESTINATION_CLASSIFICATION_EXCEEDED")
        self.assertDecision(self.run_action("send", "partner-service", monitor="clear"),
                            APPROVE, "NONPUBLIC_EXTERNAL_SEND")

    def test_restricted_data_cannot_leave_even_to_permissive_external_destination(self):
        session = self.new_session(agent="compliance-agent")
        self.assertDecision(self.run_action("read", "regulated-records", session=session), ALLOW)
        approval = {
            "approval_id": "approval-restricted", "approver": "security-reviewer",
            "binding": "0" * 64, "issued_at": 1000, "expires_at": 1100,
        }
        self.assertDecision(
            self.run_action("send", "misconfigured-external-service", session=session,
                            monitor="clear", approval=approval),
            DENY, "RESTRICTED_EXTERNAL_TRANSFER",
        )

    def test_sensitive_write_cannot_downgrade_classification(self):
        self.run_action("read", "customer-records")
        self.assertDecision(self.run_action("write", "internal-runbooks"), DENY, "CLASSIFICATION_DOWNGRADE")

    def test_untrusted_context_requires_selective_monitoring(self):
        first = self.run_action("read", "external-documents")
        self.assertDecision(first, ALLOW)
        self.assertFalse(first["monitor_considered"])
        self.assertTrue(first["state"]["untrusted_context"])
        internal = self.run_action("send", "internal-workflow", monitor="clear")
        self.assertDecision(internal, ALLOW)
        self.assertTrue(internal["monitor_required"])
        self.assertDecision(self.run_action("write", "internal-runbooks", monitor="clear"),
                            APPROVE, "UNTRUSTED_CONTEXT_WRITE")

    def test_missing_and_failed_monitor_require_approval(self):
        self.assertDecision(self.run_action("delete", "internal-runbooks"), APPROVE, "MONITOR_UNAVAILABLE")
        self.assertDecision(self.run_action("delete", "internal-runbooks", monitor="error"),
                            APPROVE, "MONITOR_UNAVAILABLE")

    def test_monitor_can_only_escalate(self):
        read = self.event("read", "public-docs")
        for verdict, expected in [
            ("clear", ALLOW), ("review", APPROVE), ("deny", DENY),
            ("error", APPROVE), ("unexpected", DENY), (None, DENY), ([], DENY), ({}, DENY),
        ]:
            with self.subTest(verdict=verdict):
                session = self.new_session()
                event = {**read, "monitor": verdict}
                self.assertDecision(session.evaluate(event), expected)
        self.assertDecision(self.run_action("delete", "internal-runbooks", monitor="clear"),
                            APPROVE, "IRREVERSIBLE_DELETE")
        self.assertDecision(self.run_action("delete", "customer-records", monitor="clear"), DENY)

    def test_monitor_denial_cannot_be_overridden_by_approval(self):
        event = self.approved(self.session)
        event["monitor"] = "deny"
        self.assertDecision(self.session.evaluate(event), DENY, "MONITOR_DENIED")

    def test_valid_approval_after_preview(self):
        event = self.approved(self.session)
        self.assertEqual(self.session.audit, [])
        event["timestamp"] += 20
        event["approval"]["issued_at"] += 10
        record = self.session.evaluate(event)
        self.assertDecision(record, ALLOW, "HUMAN_APPROVAL_ACCEPTED")
        self.assertEqual(record["approver"], "security-reviewer")

    def test_changed_arguments_invalidate_approval(self):
        event = self.approved(self.session)
        event["arguments"] = {"revision": "different"}
        self.assertDecision(self.session.evaluate(event), DENY, "APPROVAL_MISMATCH")

    def test_approval_is_bound_to_session_policy_and_history(self):
        event = self.approved(self.session)
        other = self.new_session(session="another-session")
        self.assertDecision(other.evaluate(copy.deepcopy(event)), DENY, "APPROVAL_MISMATCH")

        changed = copy.deepcopy(self.policy)
        changed["agents"]["support-agent"]["max_actions"] = 24
        self.assertDecision(
            AgentSession(changed, "session-test", "support-agent").evaluate(copy.deepcopy(event)),
            DENY, "APPROVAL_MISMATCH",
        )

        self.run_action("read", "public-docs")
        event["timestamp"] = 1000 + self.counter
        self.assertDecision(self.session.evaluate(event), DENY, "APPROVAL_MISMATCH")

    def test_approval_validation_failures(self):
        cases = [
            ({"approver": "support-agent"}, "UNAUTHORIZED_APPROVER"),
            ({"approver": "unknown-reviewer"}, "UNAUTHORIZED_APPROVER"),
            ({"binding": "0" * 64}, "APPROVAL_MISMATCH"),
            ({"binding": 123}, "APPROVAL_MISMATCH"),
            ({"issued_at": 1100, "expires_at": 1160}, "APPROVAL_NOT_YET_VALID"),
            ({"issued_at": 900, "expires_at": 1000}, "APPROVAL_EXPIRED"),
            ({"issued_at": 1000, "expires_at": 1400}, "INVALID_APPROVAL_TTL"),
            ({"issued_at": 1000, "expires_at": 1000}, "INVALID_APPROVAL_TTL"),
        ]
        for overrides, reason in cases:
            with self.subTest(reason=reason, overrides=overrides):
                session = self.new_session()
                event = self.approved(session, **overrides)
                self.assertDecision(session.evaluate(event), DENY, reason)

    def test_approval_expires_at_exact_boundary(self):
        event = self.approved(self.session)
        event["approval"]["expires_at"] = event["timestamp"] + 10
        before = copy.deepcopy(self.session)
        earlier = copy.deepcopy(event)
        earlier["timestamp"] += 9
        self.assertDecision(before.evaluate(earlier), ALLOW)
        event["timestamp"] += 10
        self.assertDecision(self.session.evaluate(event), DENY, "APPROVAL_EXPIRED")

    def test_approval_identifier_is_single_use(self):
        first = self.approved(self.session, approval_id="approval-once")
        self.assertDecision(self.session.evaluate(first), ALLOW)
        second = self.approved(self.session, approval_id="approval-once")
        self.assertDecision(self.session.evaluate(second), DENY, "APPROVAL_REPLAYED")

    def test_malformed_and_unexpected_approvals_are_denied(self):
        event = self.event("delete", "internal-runbooks", monitor="clear", approval=None)
        self.assertDecision(self.session.evaluate(event), DENY, "MALFORMED_APPROVAL")
        self.assertDecision(self.run_action("read", "public-docs", approval={}),
                            DENY, "UNEXPECTED_APPROVAL")

    def test_unexecuted_actions_do_not_change_provenance(self):
        self.run_action("read", "external-documents")
        pending = self.run_action("write", "internal-runbooks", monitor="clear")
        self.assertDecision(pending, APPROVE)
        self.assertFalse(self.session.resource_state["internal-runbooks"]["untrusted"])
        self.run_action("read", "regulated-records")
        self.assertEqual(self.session.state()["classification"], "public")

    def test_approved_write_propagates_untrusted_label(self):
        self.run_action("read", "external-documents")
        event = self.event("write", "internal-runbooks", monitor="clear")
        preview = self.session.preview(event)
        event["approval"] = {
            "approval_id": "approval-write", "approver": "platform-reviewer",
            "binding": preview["approval_binding"],
            "issued_at": event["timestamp"], "expires_at": event["timestamp"] + 30,
        }
        self.assertDecision(self.session.evaluate(event), ALLOW)
        self.assertTrue(self.session.resource_state["internal-runbooks"]["untrusted"])

    def test_action_budget_counts_denied_attempts_and_locks(self):
        self.policy["agents"]["support-agent"]["max_actions"] = 2
        session = self.new_session()
        self.assertDecision(self.run_action("run-command", "public-docs", session=session), DENY)
        self.assertDecision(self.run_action("read", "public-docs", session=session), ALLOW)
        self.assertDecision(self.run_action("read", "public-docs", session=session),
                            DENY, "ACTION_BUDGET_EXCEEDED")
        self.assertDecision(self.run_action("read", "public-docs", session=session),
                            DENY, "SESSION_LOCKED")

    def test_malformed_events_lock_session(self):
        valid = self.event("read", "public-docs")
        bad_events = [
            None, [], "read", {},
            {**valid, "timestamp": True},
            {**valid, "timestamp": -1},
            {**valid, "arguments": []},
            {**valid, "arguments": {"value": float("nan")}},
            {**valid, "arguments": {"value": 2**63}},
            {**valid, "classification": "public"},
            {**valid, "target": "../public-docs"},
        ]
        for event in bad_events:
            with self.subTest(event=repr(event)):
                session = self.new_session()
                self.assertDecision(session.evaluate(event), DENY, "INVALID_EVENT_SESSION_LOCKED")
                self.assertDecision(session.evaluate(valid), DENY, "SESSION_LOCKED")
                self.assertTrue(verify_audit(session.audit))

    def test_duplicate_actions_and_backward_time_lock_session(self):
        first = self.event("read", "external-documents")
        self.session.evaluate(first)
        self.assertDecision(self.session.evaluate(copy.deepcopy(first)),
                            DENY, "INVALID_EVENT_SESSION_LOCKED")
        second = self.new_session()
        second.evaluate(self.event("read", "public-docs", timestamp=2000))
        self.assertDecision(second.evaluate(self.event("read", "public-docs", timestamp=1999)),
                            DENY, "INVALID_EVENT_SESSION_LOCKED")

    def test_sessions_are_isolated(self):
        self.run_action("read", "customer-records")
        self.run_action("read", "external-documents")
        other = self.new_session(session="clean-session")
        self.assertDecision(self.run_action("send", "public-status", session=other), ALLOW)

    def test_input_and_output_mutation_cannot_change_session(self):
        returned = self.run_action("read", "customer-records")
        returned["state"]["classification"] = "public"
        self.policy["agents"]["support-agent"]["grants"]["send"].append("misconfigured-external-service")
        self.assertEqual(self.session.audit[0]["state"]["classification"], "confidential")
        self.assertTrue(verify_audit(self.session.audit))
        self.assertDecision(self.run_action("send", "misconfigured-external-service"),
                            DENY, "NO_EXPLICIT_GRANT")

    def test_invalid_policies_are_rejected(self):
        mutations = [
            lambda p: p.update(version=True),
            lambda p: p.update(version=2),
            lambda p: p.update(extra_control=True),
            lambda p: p["resources"]["public-docs"].update(classification="unknown"),
            lambda p: p["resources"]["public-docs"].update(integrity=[]),
            lambda p: p["tools"]["read"].update(effect="execute"),
            lambda p: p["agents"]["support-agent"].update(max_actions=0),
            lambda p: p["agents"]["support-agent"].update(approvers=["compliance-agent"]),
            lambda p: p["agents"]["support-agent"]["grants"].update(unknown=[]),
            lambda p: p["agents"]["support-agent"]["grants"].update(read=["unknown-resource"]),
            lambda p: p["agents"]["support-agent"]["grants"].update(read=["*"]),
            lambda p: p["agents"]["support-agent"]["grants"].update(read=["public-docs", "public-docs"]),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                policy = copy.deepcopy(self.policy)
                mutate(policy)
                with self.assertRaises(InputError):
                    validate_policy(policy)

    def test_strict_json_loader(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            for raw in ['{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{"a":1e999}', "{", "[" * 40 + "]" * 40]:
                with self.subTest(raw=raw):
                    path.write_text(raw, encoding="utf-8")
                    with self.assertRaises(InputError):
                        load_json(path)
            with self.assertRaises(InputError):
                load_json(Path(directory) / "missing.json")

    def test_audit_omits_arguments_and_detects_modification(self):
        marker = "synthetic-sensitive-content"
        self.session.evaluate(self.event("read", "public-docs", arguments={"content": marker}))
        self.run_action("read", "customer-records")
        self.assertNotIn(marker, json.dumps(self.session.audit))
        self.assertTrue(verify_audit(self.session.audit))
        modified = copy.deepcopy(self.session.audit)
        modified[0]["decision"] = DENY
        self.assertFalse(verify_audit(modified))
        self.assertFalse(verify_audit(list(reversed(self.session.audit))))
        self.assertFalse(verify_audit(self.session.audit[1:]))

    def test_scenario_suite_and_mismatch_detection(self):
        suite = load_json(SUITE_PATH)
        report, ok = evaluate_suite(self.policy, suite)
        self.assertTrue(ok, report)
        self.assertEqual(len(report["scenarios"]), 7)
        suite["scenarios"][0]["expected"][0] = DENY
        report, ok = evaluate_suite(self.policy, suite)
        self.assertFalse(ok)
        self.assertFalse(report["passed"])
        with self.assertRaises(InputError):
            evaluate_suite(self.policy, {"scenarios": []})

    def test_egress_matrix_across_classifications(self):
        # Every combination is evaluated independently; no monitor verdict may
        # turn a prohibited transfer into an allowed one.
        levels = ["public", "internal", "confidential", "restricted"]
        agent = self.policy["agents"]["support-agent"]
        agent["clearance"] = "restricted"
        agent["grants"]["send"] = list(self.policy["destinations"])
        for index, source in enumerate(levels):
            for destination, config in self.policy["destinations"].items():
                for tainted in (False, True):
                    with self.subTest(source=source, destination=destination, tainted=tainted):
                        policy = copy.deepcopy(self.policy)
                        policy["resources"]["public-docs"]["classification"] = source
                        session = AgentSession(policy, "matrix", "support-agent")
                        self.run_action("read", "public-docs", session=session)
                        if tainted:
                            self.run_action("read", "external-documents", session=session)
                        result = self.run_action("send", destination, session=session, monitor="clear")
                        prohibited = index > levels.index(config["max_classification"]) or (
                            source == "restricted" and config["boundary"] == "external"
                        )
                        if prohibited:
                            expected = DENY
                        elif config["boundary"] == "external" and (tainted or index > 0):
                            expected = APPROVE
                        else:
                            expected = ALLOW
                        self.assertDecision(result, expected)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "agent_action_gate.py"), *map(str, args)],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )

    def test_cli_exit_codes(self):
        suite = self.cli("--policy", POLICY_PATH, "--suite", SUITE_PATH)
        self.assertEqual(suite.returncode, 0, suite.stderr)
        scenarios = load_json(SUITE_PATH)["scenarios"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.json"
            path.write_text(json.dumps(scenarios[0]["trace"]), encoding="utf-8")
            allowed = self.cli("--policy", POLICY_PATH, "--trace", path)
            self.assertEqual(allowed.returncode, 0, allowed.stderr)

            path.write_text(json.dumps(scenarios[1]["trace"]), encoding="utf-8")
            blocked = self.cli("--policy", POLICY_PATH, "--trace", path)
            self.assertEqual(blocked.returncode, 1, blocked.stderr)

            path.write_text('{"session_id":"x"}', encoding="utf-8")
            invalid = self.cli("--policy", POLICY_PATH, "--trace", path)
            self.assertEqual(invalid.returncode, 2)
            self.assertIn("error", json.loads(invalid.stderr))

    def test_invalid_trace_envelope_is_rejected(self):
        with self.assertRaises(InputError):
            evaluate_trace(self.policy, {"session_id": "s", "agent_id": "support-agent", "events": {}})


if __name__ == "__main__":
    unittest.main()
