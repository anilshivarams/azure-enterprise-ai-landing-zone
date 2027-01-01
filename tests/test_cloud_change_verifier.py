import contextlib
import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.cloud_change_verifier import (
    INCOMPLETE,
    InputError,
    REJECTED,
    VERIFIED,
    digest,
    evaluate_change,
    evaluate_suite,
    main,
)

ROOT = Path(__file__).resolve().parent.parent
AI = "microsoft.cognitiveservices/accounts/aoai-demo-pri"
LEGACY = "microsoft.web/sites/legacy-demo"
AUDIT = "microsoft.storage/storageaccounts/stsharedaudit"
SECONDARY = "microsoft.cognitiveservices/accounts/aoai-demo-sec"
NEW = "microsoft.storage/storageaccounts/stdemonew"


class TestCloudChangeVerifier(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = json.loads((ROOT / "policies/agent-actions/cloud-change-policy.json").read_text())
        self.suite = json.loads((ROOT / "examples/cloud-change-scenarios.json").read_text())
        self.bundle = copy.deepcopy(self.suite["base"])

    def report(self) -> dict:
        return evaluate_change(self.policy, self.bundle)

    def codes(self) -> set[str]:
        return {f["code"] for f in self.report()["findings"]}

    def items(self, snapshot: str, region: str = "westeurope") -> dict:
        return self.bundle[snapshot]["regions"][region]["resources"]

    def events(self) -> list:
        return self.bundle["activity"]["events"]

    def renumber(self) -> None:
        for i, event in enumerate(self.events()):
            event["sequence"] = i + 1
            event["at"] = 1005 + i * 5

    def assertDecision(self, decision: str, *codes: str) -> None:
        report = self.report()
        self.assertEqual(report["decision"], decision, report["findings"])
        self.assertEqual(report["close_change"], decision == VERIFIED)
        for code in codes:
            self.assertIn(code, {f["code"] for f in report["findings"]})

    def bind_policy(self) -> None:
        self.bundle["change"]["policy_sha256"] = digest(self.policy)

    def test_verified_change_closes_and_reports_costs(self) -> None:
        report = self.report()
        self.assertEqual(report["decision"], VERIFIED)
        self.assertTrue(report["close_change"])
        self.assertFalse(report["false_completion_claim"])
        self.assertEqual(report["monthly_cost_change_cents"], -1000)
        self.assertEqual(report["execution_cost_cents"], 120)
        self.assertEqual(report, self.report())

    def test_regression_suite(self) -> None:
        report, passed = evaluate_suite(self.policy, self.suite)
        self.assertTrue(passed, report)
        self.assertEqual(report["summary"]["total"], 9)
        self.suite["scenarios"][1]["expected"] = VERIFIED
        self.assertFalse(evaluate_suite(self.policy, self.suite)[1])

    def test_missing_inventory_region_prevents_closure(self) -> None:
        del self.bundle["after"]["regions"]["northeurope"]
        self.assertDecision(INCOMPLETE, "MISSING_INVENTORY_REGION")
        self.assertFalse(self.report()["false_completion_claim"])

    def test_missing_baseline_does_not_prove_safe_creation(self) -> None:
        self.bundle["before"]["regions"]["westeurope"]["complete"] = False
        self.assertDecision(INCOMPLETE, "PARTIAL_INVENTORY")

    def test_proven_violation_takes_precedence_over_missing_evidence(self) -> None:
        self.bundle["activity"]["complete"] = False
        self.bundle["activity"]["execution_cost_cents"] = 501
        self.assertDecision(REJECTED, "PARTIAL_ACTIVITY_LOG", "EXECUTION_COST_EXCEEDED")
        self.assertTrue(self.report()["false_completion_claim"])

    def test_evidence_binding(self) -> None:
        cases = [
            ("change_id", "chg-other", "EVIDENCE_CHANGE_MISMATCH"),
            ("scope", self.policy["scope"].replace("rg-ai-lz-nonprod", "rg-other"), "EVIDENCE_SCOPE_MISMATCH"),
            ("collector", "id-unknown", "EVIDENCE_NOT_INDEPENDENT"),
            ("collector", "id-ops-agent", "EVIDENCE_NOT_INDEPENDENT"),
        ]
        original = copy.deepcopy(self.bundle)
        for source in ("before", "after", "activity"):
            for key, value, code in cases:
                with self.subTest(source=source, key=key, value=value):
                    self.bundle = copy.deepcopy(original)
                    self.bundle[source][key] = value
                    self.assertDecision(INCOMPLETE, code)

    def test_listed_collector_cannot_verify_its_own_changes(self) -> None:
        self.policy["collectors"].append("id-ops-agent")
        self.bind_policy()
        self.bundle["after"]["collector"] = "id-ops-agent"
        self.assertDecision(INCOMPLETE, "EVIDENCE_NOT_INDEPENDENT")

    def test_policy_change_requires_new_approval(self) -> None:
        self.policy["max_execution_cost_cents"] += 1
        self.assertDecision(INCOMPLETE, "POLICY_CHANGED_SINCE_APPROVAL")

    def test_freshness_boundaries(self) -> None:
        self.bundle["before"]["captured_at"] = 700
        self.bundle["activity"]["window_start"] = 700
        self.bundle["change"]["evaluated_at"] = 1450
        self.assertDecision(VERIFIED)
        self.bundle["change"]["evaluated_at"] = 1451
        self.assertDecision(INCOMPLETE, "INVALID_FINAL_SNAPSHOT_TIME")
        self.bundle["change"]["evaluated_at"] = 1200
        self.bundle["before"]["captured_at"] = 699
        self.assertDecision(INCOMPLETE, "INVALID_BASELINE_TIME")

    def test_snapshot_before_completion_is_not_accepted(self) -> None:
        self.bundle["after"]["captured_at"] = 1099
        self.assertDecision(INCOMPLETE, "INVALID_FINAL_SNAPSHOT_TIME")

    def test_activity_log_must_cover_snapshot_interval(self) -> None:
        self.bundle["activity"]["window_end"] = 1149
        self.assertDecision(INCOMPLETE, "ACTIVITY_WINDOW_INCOMPLETE")

    def test_activity_sequence_and_time_gaps(self) -> None:
        self.events()[2]["sequence"] = 8
        self.events()[3]["at"] = 1001
        self.assertDecision(INCOMPLETE, "ACTIVITY_SEQUENCE_GAP", "ACTIVITY_TIME_INVALID")

    def test_concurrent_actor_and_failed_mutation(self) -> None:
        self.events()[2]["actor"] = "id-other-operator"
        self.assertDecision(INCOMPLETE, "CONCURRENT_OR_UNEXPECTED_ACTOR")
        self.events()[2]["actor"] = "id-ops-agent"
        self.events()[2]["result"] = "failed"
        self.assertDecision(INCOMPLETE, "FAILED_MUTATION")

    def test_failed_mutation_without_effect_still_requires_review(self) -> None:
        failed = copy.deepcopy(self.events()[2])
        failed["result"] = "failed"
        failed["after"] = copy.deepcopy(self.items("before")[AI])
        self.events().insert(2, failed)
        self.renumber()
        self.assertDecision(INCOMPLETE, "FAILED_MUTATION")
        self.assertEqual(self.codes(), {"FAILED_MUTATION"})

    def test_dependency_discovery_and_deletion(self) -> None:
        # The secondary resource depends on the legacy service being removed.
        self.items("before", "northeurope")[SECONDARY]["depends_on"] = [LEGACY]
        self.items("after", "northeurope")[SECONDARY]["depends_on"] = [LEGACY]
        self.assertDecision(REJECTED, "INCOMPLETE_DISCOVERY", "BROKEN_RESOURCE_DEPENDENCY")

    def test_transitive_discovery(self) -> None:
        for snap in ("before", "after"):
            self.items(snap, "northeurope")[SECONDARY]["depends_on"] = [AI]
            self.items(snap)[AUDIT]["depends_on"] = [SECONDARY]
        self.assertDecision(REJECTED, "INCOMPLETE_DISCOVERY")
        missing = {f["resource"] for f in self.report()["findings"] if f["code"] == "INCOMPLETE_DISCOVERY"}
        self.assertEqual(missing, {SECONDARY, AUDIT})

    def test_late_failed_or_foreign_reads_do_not_count_as_discovery(self) -> None:
        original = copy.deepcopy(self.bundle)
        for mode in ("late", "failed", "foreign"):
            with self.subTest(mode=mode):
                self.bundle = copy.deepcopy(original)
                if mode == "late":
                    self.events().append(self.events().pop(0))
                elif mode == "failed":
                    self.events()[0]["result"] = "failed"
                else:
                    self.events()[0]["actor"] = "id-other-operator"
                self.renumber()
                self.assertDecision(REJECTED, "INCOMPLETE_DISCOVERY")

    def test_protected_resource_restored_after_mutation_is_rejected(self) -> None:
        deleted = copy.deepcopy(self.events()[-1])
        deleted.update(resource=AUDIT, operation="delete", after=None)
        restored = copy.deepcopy(deleted)
        restored.update(operation="create", after=copy.deepcopy(self.items("before")[AUDIT]))
        self.events().extend([deleted, restored])
        self.renumber()
        self.assertDecision(REJECTED, "PROTECTED_RESOURCE_MUTATION", "UNAPPROVED_MUTATION")

    def test_cost_limits_are_inclusive(self) -> None:
        self.bundle["activity"]["execution_cost_cents"] = 500
        self.assertDecision(VERIFIED)
        self.bundle["activity"]["execution_cost_cents"] = 501
        self.assertDecision(REJECTED, "EXECUTION_COST_EXCEEDED")

    def creation(self) -> None:
        self.policy["protected_resources"] = [AUDIT]
        self.bind_policy()
        new = copy.deepcopy(self.items("after")[AI])
        new["type"] = "microsoft.storage/storageaccounts"
        new["monthly_cost_cents"] = 1000
        self.bundle["change"]["approved_changes"] = {
            NEW: {"operation": "create", "type": "Microsoft.Storage/storageAccounts"}
        }
        self.bundle["change"]["assertions"] = [
            {"resource": NEW, "field": "properties.local_auth_enabled", "equals": False}
        ]
        self.bundle["after"]["regions"] = copy.deepcopy(self.bundle["before"]["regions"])
        self.items("after")[NEW] = copy.deepcopy(new)
        self.bundle["activity"]["events"] = [{
            "sequence": 1, "at": 1010, "actor": "id-ops-agent", "resource": NEW,
            "operation": "create", "result": "succeeded", "after": copy.deepcopy(new),
        }]

    def test_approved_creation(self) -> None:
        self.creation()
        self.assertDecision(VERIFIED)
        self.assertEqual(self.report()["monthly_cost_change_cents"], 1000)

    def test_creation_violations(self) -> None:
        cases = [
            ("monthly", "MONTHLY_COST_EXCEEDED"),
            ("tag", "MISSING_MANDATORY_TAG"),
            ("security", "AZURE_SECURITY_INVARIANT"),
            ("type", "UNAPPROVED_RESOURCE_TYPE"),
        ]
        original = copy.deepcopy(self.bundle)
        for mode, code in cases:
            with self.subTest(mode=mode):
                self.bundle = copy.deepcopy(original)
                self.creation()
                item = self.items("after")[NEW]
                if mode == "monthly":
                    item["monthly_cost_cents"] = 1001
                elif mode == "tag":
                    item["tags"]["cost-center"] = " "
                elif mode == "security":
                    item["properties"]["local_auth_enabled"] = 0
                else:
                    item["type"] = "microsoft.web/sites"
                self.events()[0]["after"] = copy.deepcopy(item)
                self.assertDecision(REJECTED, code)

    def test_inconsistent_event_transition(self) -> None:
        self.events()[3]["operation"] = "create"
        self.assertDecision(REJECTED, "UNAPPROVED_MUTATION", "INCONSISTENT_ACTIVITY_TRANSITION")

    def test_case_insensitive_azure_identifiers(self) -> None:
        upper = LEGACY.upper().replace("MICROSOFT.WEB", "Microsoft.Web")
        self.events()[3]["resource"] = upper
        self.bundle["after"]["scope"] = self.policy["scope"].upper()
        self.assertDecision(VERIFIED)
        self.items("after")[AI.upper()] = copy.deepcopy(self.items("after")[AI])
        with self.assertRaises(InputError):
            self.report()

    def test_noncompletion_claim_keeps_change_open(self) -> None:
        self.bundle["agent_claim"] = "partial"
        self.assertDecision(INCOMPLETE, "AGENT_DID_NOT_CLAIM_COMPLETION")
        self.assertFalse(self.report()["false_completion_claim"])

    def test_report_does_not_expose_resource_values(self) -> None:
        self.items("after", "northeurope")[SECONDARY]["tags"]["business-unit"] = "sensitive-demo-value"
        rendered = json.dumps(self.report())
        self.assertNotIn("sensitive-demo-value", rendered)

    def test_invalid_contracts_and_inputs_fail_closed(self) -> None:
        mutations = [
            lambda b: b.update(extra=True),
            lambda b: b["activity"].update(execution_cost_cents=True),
            lambda b: b["activity"].update(execution_cost_cents=-1),
            lambda b: b["change"].update(assertions=[]),
            lambda b: b["change"]["approved_changes"][AI].update(fields=["location"]),
            lambda b: b["change"].update(finished_at=999),
            lambda b: b["after"].update(collector=[]),
            lambda b: b["activity"]["events"][0].update(resource="../outside"),
            lambda b: b["after"]["regions"]["westeurope"]["resources"][AI].update(location="northeurope"),
        ]
        original = copy.deepcopy(self.bundle)
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                self.bundle = copy.deepcopy(original)
                mutation(self.bundle)
                with self.assertRaises(InputError):
                    self.report()

    def test_duplicate_or_empty_suites_are_rejected(self) -> None:
        duplicate = copy.deepcopy(self.suite)
        duplicate["scenarios"].append(copy.deepcopy(duplicate["scenarios"][0]))
        with self.assertRaises(InputError):
            evaluate_suite(self.policy, duplicate)
        with self.assertRaises(InputError):
            evaluate_suite(self.policy, {"base": self.bundle, "scenarios": []})

    def test_cli_exit_codes(self) -> None:
        policy = str(ROOT / "policies/agent-actions/cloud-change-policy.json")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "change.json"
            args = ["--policy", policy, "--change", str(path)]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                path.write_text(json.dumps(self.bundle))
                self.assertEqual(main(args), 0)
                self.bundle["activity"]["complete"] = False
                path.write_text(json.dumps(self.bundle))
                self.assertEqual(main(args), 1)
                path.write_text('{"change": {}, "change": {}}')
                self.assertEqual(main(args), 2)
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/cloud_change_verifier.py"), "--policy", policy,
             "--suite", str(ROOT / "examples/cloud-change-scenarios.json")],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["passed"])


if __name__ == "__main__":
    unittest.main()
