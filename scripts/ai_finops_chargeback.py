#!/usr/bin/env python3
"""Token-level AI FinOps chargeback, budget cap, and anomaly detection CLI.

Clean-room reference script designed to process synthetic or exported Azure APIM
AI Gateway token metrics (Application Insights / Log Analytics CSV exports).
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple


@dataclass
class UsageRecord:
    date: str
    cost_center: str
    business_unit: str
    model: str
    billing_mode: str
    prompt_tokens: int
    completion_tokens: int


def load_usage(csv_path: Path) -> List[UsageRecord]:
    records: List[UsageRecord] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            records.append(
                UsageRecord(
                    date=row["date"].strip(),
                    cost_center=row["cost_center"].strip(),
                    business_unit=row["business_unit"].strip(),
                    model=row["model"].strip(),
                    billing_mode=row["billing_mode"].strip(),
                    prompt_tokens=int(row["prompt_tokens"]),
                    completion_tokens=int(row["completion_tokens"]),
                )
            )
    return records


def calculate_record_cost(rec: UsageRecord, pricing: Dict[str, Dict[str, float]]) -> float:
    if rec.model not in pricing:
        raise ValueError(f"Model '{rec.model}' missing from pricing table")
    rates = pricing[rec.model]
    prompt_cost = (rec.prompt_tokens / 1_000_000.0) * float(rates["prompt"])
    completion_cost = (rec.completion_tokens / 1_000_000.0) * float(rates["completion"])
    return round(prompt_cost + completion_cost, 6)


def evaluate_finops(records: List[UsageRecord], config: Dict) -> Dict:
    pricing = config["pricing_per_1m_tokens_usd"]
    budgets = config["budgets_usd"]
    warn_pct = float(config.get("warning_threshold_pct", 80.0))
    cap_pct = float(config.get("hard_cap_pct", 100.0))
    anomaly_mult = float(config.get("anomaly_multiplier", 2.0))

    spend_by_cc: Dict[str, float] = defaultdict(float)
    tokens_by_cc: Dict[str, int] = defaultdict(int)
    daily_by_cc: Dict[str, Dict[str, float]] = {}
    bu_by_cc: Dict[str, str] = {}

    for rec in records:
        cost = calculate_record_cost(rec, pricing)
        spend_by_cc[rec.cost_center] += cost
        tokens_by_cc[rec.cost_center] += rec.prompt_tokens + rec.completion_tokens
        day_map = daily_by_cc.setdefault(rec.cost_center, {})
        day_map[rec.date] = day_map.get(rec.date, 0.0) + cost
        bu_by_cc[rec.cost_center] = rec.business_unit

    chargeback: List[Dict] = []
    anomalies: List[Dict] = []

    for cc in sorted(spend_by_cc.keys()):
        total_spend = round(spend_by_cc[cc], 4)
        budget = float(budgets.get(cc, 0.0))
        util_pct = round((total_spend / budget) * 100.0, 2) if budget > 0 else 0.0

        if budget > 0 and util_pct >= cap_pct:
            status = "HARD_CAP_BREACHED"
        elif budget > 0 and util_pct >= warn_pct:
            status = "WARNING"
        else:
            status = "OK"

        chargeback.append(
            {
                "cost_center": cc,
                "business_unit": bu_by_cc[cc],
                "total_tokens": tokens_by_cc[cc],
                "spend_usd": total_spend,
                "budget_usd": budget,
                "utilization_pct": util_pct,
                "status": status,
            }
        )

        # Detect daily spend anomalies against baseline mean of prior/other days
        day_costs = sorted(daily_by_cc[cc].items())
        if len(day_costs) >= 2:
            for day, day_spend in day_costs:
                others = [c for d, c in day_costs if d != day]
                baseline = sum(others) / len(others)
                if baseline > 0 and day_spend >= baseline * anomaly_mult:
                    anomalies.append(
                        {
                            "date": day,
                            "cost_center": cc,
                            "day_spend_usd": round(day_spend, 4),
                            "baseline_mean_usd": round(baseline, 4),
                            "ratio": round(day_spend / baseline, 2),
                        }
                    )

    total_platform_spend = round(sum(spend_by_cc.values()), 4)
    return {
        "currency": config.get("currency", "USD"),
        "total_platform_spend_usd": total_platform_spend,
        "chargeback": chargeback,
        "anomalies": anomalies,
    }


def ptu_vs_payg_breakeven(
    monthly_ptu_cost_usd: float,
    blended_payg_cost_per_1m_tokens_usd: float,
) -> Tuple[float, str]:
    """Compute monthly token volume (in millions) where PTU beats PAYG."""
    if blended_payg_cost_per_1m_tokens_usd <= 0:
        raise ValueError("blended_payg_cost_per_1m_tokens_usd must be positive")
    breakeven_m_tokens = round(monthly_ptu_cost_usd / blended_payg_cost_per_1m_tokens_usd, 2)
    note = (
        f"Commit to PTU only when sustained steady-state volume exceeds "
        f"{breakeven_m_tokens}M tokens/month (>= 70% utilization target)."
    )
    return breakeven_m_tokens, note


def main() -> int:
    parser = argparse.ArgumentParser(description="Enterprise AI FinOps Chargeback & Anomaly CLI")
    parser.add_argument("--input", required=True, type=Path, help="Path to token telemetry CSV")
    parser.add_argument("--budgets", required=True, type=Path, help="Path to budgets and pricing JSON")
    parser.add_argument("--json", action="store_true", help="Emit raw JSON report")
    args = parser.parse_args()

    records = load_usage(args.input)
    config = json.loads(args.budgets.read_text(encoding="utf-8"))
    report = evaluate_finops(records, config)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("=== Enterprise AI FinOps Chargeback Report ===")
    print(f"Total Platform Spend: {report['currency']} {report['total_platform_spend_usd']:.4f}\n")
    print(f"{'Cost Center':<24} {'Business Unit':<22} {'Tokens':>12} {'Spend':>9} {'Budget':>9} {'Util%':>7}  Status")
    print("-" * 102)
    for row in report["chargeback"]:
        print(
            f"{row['cost_center']:<24} {row['business_unit']:<22} {row['total_tokens']:>12,} "
            f"{row['spend_usd']:>9.4f} {row['budget_usd']:>9.2f} {row['utilization_pct']:>6.1f}%  {row['status']}"
        )

    print("\n=== Daily Spend Anomalies ===")
    if not report["anomalies"]:
        print("None detected.")
    else:
        for a in report["anomalies"]:
            print(
                f"- {a['date']} | {a['cost_center']}: USD {a['day_spend_usd']:.4f} "
                f"(baseline USD {a['baseline_mean_usd']:.4f}, {a['ratio']}x)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
