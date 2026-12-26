# AI FinOps & Token Chargeback Model

## 1. Why Cloud FinOps Must Evolve for AI Workloads
Traditional cloud FinOps optimizes static compute hours (VMs, AKS nodes, storage). Generative AI introduces three new cost dynamics:
1. **Asymmetric Token Pricing:** Completion (output) tokens typically cost 3x to 4x more than prompt (input) tokens. Unbounded prompts or verbose system instructions multiply spend rapidly.
2. **PTU vs PAYG Commitment Trade-Offs:** Provisioned Throughput Units (PTUs) deliver predictable latency and lower unit cost only when steady-state utilization stays high (typically >= 70%). Spiky or pilot workloads belong on Pay-As-You-Go (PAYG).
3. **Shared Gateway Attribution:** When 20 enterprise apps share one Azure OpenAI backend behind APIM, subscription-level billing hides who drove the spend. Attribution must happen at the gateway header and token-metric layer.

## 2. Three-Stage Maturity Path
1. **Visibility & Tagging (Week 1-2):** Enforce `require-ai-finops-tags.json` via Azure Policy and require `X-Cost-Center` + `X-Business-Unit` headers in APIM.
2. **Showback & Anomaly Alerts (Week 3-4):** Export APIM token metrics daily to Log Analytics and run `scripts/ai_finops_chargeback.py` to flag 80% budget warnings and >2x daily anomalies.
3. **Automated Chargeback & Hard Caps (Month 2+):** Allocate monthly AI spend back to business-unit cost centers, enforce per-subscription TPM caps in APIM, and migrate only steady-state high-volume workloads to PTUs using the break-even model (`ptu_vs_payg_breakeven`).

## 3. Sample Output Interpretation
Note: The `pricing_per_1m_tokens_usd` values in `examples/team-budgets.json` are illustrative, configurable sample rates for demonstration.

Running `scripts/ai_finops_chargeback.py` against `examples/sample-token-usage.csv` demonstrates three real executive scenarios:
- `cc-4100-ai-platform`: Triggers **WARNING** (>80% of budget) AND a **Daily Spend Anomaly** on `2026-12-04` (>3x baseline), prompting an immediate prompt/loop investigation.
- `cc-4200-customer-ops`: Uses `gpt-4o-mini` for high-volume operational tasks and stays cleanly **OK** despite processing over 10M tokens (proving model-tier right-sizing).
- `cc-4300-risk-analytics`: Hits **HARD_CAP_BREACHED** (>100% of budget), triggering an ITIL 4 P2 FinOps review before raising its quota.
