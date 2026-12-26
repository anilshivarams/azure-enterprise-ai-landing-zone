import json
import unittest
from pathlib import Path

from scripts.ai_finops_chargeback import (
    UsageRecord,
    calculate_record_cost,
    evaluate_finops,
    load_usage,
    ptu_vs_payg_breakeven,
)

ROOT = Path(__file__).resolve().parent.parent


class TestAiFinOpsChargeback(unittest.TestCase):
    def setUp(self) -> None:
        self.config = json.loads((ROOT / "examples" / "team-budgets.json").read_text(encoding="utf-8"))
        self.records = load_usage(ROOT / "examples" / "sample-token-usage.csv")

    def test_record_cost_math(self) -> None:
        rec = UsageRecord("2026-12-01", "cc-test", "eng", "gpt-4o", "PAYG", 1_000_000, 500_000)
        cost = calculate_record_cost(rec, self.config["pricing_per_1m_tokens_usd"])
        # 1M * 2.50 + 0.5M * 10.00 = 7.50
        self.assertAlmostEqual(cost, 7.50, places=4)

    def test_chargeback_and_budget_statuses(self) -> None:
        report = evaluate_finops(self.records, self.config)
        by_cc = {row["cost_center"]: row for row in report["chargeback"]}

        self.assertEqual(len(by_cc), 3)
        self.assertEqual(by_cc["cc-4100-ai-platform"]["status"], "WARNING")
        self.assertEqual(by_cc["cc-4200-customer-ops"]["status"], "OK")
        self.assertEqual(by_cc["cc-4300-risk-analytics"]["status"], "HARD_CAP_BREACHED")

    def test_daily_anomaly_detection(self) -> None:
        report = evaluate_finops(self.records, self.config)
        self.assertEqual(len(report["anomalies"]), 1)
        anomaly = report["anomalies"][0]
        self.assertEqual(anomaly["date"], "2026-12-04")
        self.assertEqual(anomaly["cost_center"], "cc-4100-ai-platform")
        self.assertGreaterEqual(anomaly["ratio"], 3.0)

    def test_ptu_breakeven(self) -> None:
        breakeven, note = ptu_vs_payg_breakeven(monthly_ptu_cost_usd=2500.0, blended_payg_cost_per_1m_tokens_usd=5.0)
        self.assertEqual(breakeven, 500.0)
        self.assertIn("500.0M tokens/month", note)


if __name__ == "__main__":
    unittest.main()
