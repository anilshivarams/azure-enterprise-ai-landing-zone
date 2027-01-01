# Azure Enterprise AI Landing Zone & Governed AI Gateway

A clean-room reference implementation showing how a **Head of Cloud & DevSecOps** deploys, secures, governs, and controls costs for enterprise generative AI workloads on **Microsoft Azure**.

Instead of a toy chatbot wrapper, this repository provides the real platform control plane enterprises need to move AI workloads from pilot to production safely:
- **Zero Trust Terraform Landing Zone:** Private-first VNet, Private Endpoints, Key Vault (RBAC), Log Analytics, Azure API Management (APIM) AI Gateway, and Azure OpenAI / Foundry backend with Managed Identity authentication (zero API keys).
- **Governed AI Gateway (APIM XML Policy):** Per-team token rate limiting, token telemetry emission, multi-backend circuit breaker failover, prompt-size caps, and mandatory cost-center header enforcement.
- **Azure Policy-as-Code:** Custom JSON policy definitions denying public AI endpoints, denying local API-key auth, and enforcing FinOps/ITIL/AI-risk tags at deployment time.
- **ISO/IEC 42001 & ITIL 4 Control Mapping:** Direct traceability from every IaC module and gateway control to **ISO/IEC 42001:2023** Annex A controls and **ITIL 4** Change Enablement and Incident Management gates.
- **GitHub Copilot Enterprise Guardrails:** Repository-level `.github/copilot-instructions.md` paired with automated GitHub Actions CI validation so AI-assisted engineering ships faster without compromising security or governance.
- **Token-Level AI FinOps Engine (Python):** Executable chargeback, PTU vs PAYG unit-economics analysis, budget threshold alerts (80% warning / 100% hard-cap), and daily spend anomaly detection.
- **Agent Action Gate (Python):** Pre-execution tool policy that tracks data classification and untrusted context across an agent session, combines deterministic denials with selective monitoring, and binds human approvals to specific actions. See [ADR 001](docs/adr-001-agent-action-gate.md).
- **Cloud Change Verifier (Python):** Post-change verification that closes agent-operated Azure changes only after independent inventory and activity evidence confirm the final state, safety, and cost. See [ADR 002](docs/adr-002-cloud-change-verification.md).

## Architecture

```mermaid
flowchart LR
    APP[Enterprise Apps & Agents] -->|Entra ID Token + Cost-Center Header| APIM[Azure APIM AI Gateway<br/>Token Limits, Telemetry, Failover]
    APIM -->|Private Endpoint + Managed Identity| AOAI1[Azure OpenAI Primary<br/>Private Access Only]
    APIM -->|Circuit Breaker Failover| AOAI2[Azure OpenAI Secondary<br/>Private Access Only]
    APIM -->|Token Metrics & Audit Logs| LAW[Log Analytics & App Insights]
    LAW -->|Daily Export| FIN[Python AI FinOps Engine<br/>Chargeback & Anomaly Alerts]
    POL[Azure Policy-as-Code<br/>Deny Public / Deny Keys / Require Tags] -.->|Enforces at Deploy| AOAI1
    POL -.->|Enforces at Deploy| AOAI2
    GH[GitHub Copilot + Actions CI<br/>ISO/IEC 42001 & ITIL 4 Gates] -.->|Validates PRs| APIM
```

## Repository Structure

| Path | Purpose |
|---|---|
| `terraform/` | Modular Azure AI Landing Zone (`providers.tf`, `variables.tf`, `network.tf`, `ai_gateway.tf`, `openai.tf`, `observability.tf`, `outputs.tf`) |
| `policies/apim/ai-gateway-policy.xml` | Production-style APIM AI Gateway policy (Managed Identity, token rate limiting, token metric emission, circuit breaker, cost-center enforcement) |
| `policies/azure-policy/` | Custom Azure Policy JSON definitions (`deny-public-ai-endpoints.json`, `enforce-managed-identity-ai.json`, `require-ai-finops-tags.json`) |
| `scripts/ai_finops_chargeback.py` | CLI tool for token-level chargeback, budget cap checks, PTU vs PAYG break-even, and anomaly detection |
| `scripts/validate_repo.py` | Automated validator checking JSON policies, APIM XML structure, Terraform guardrails, and ISO/IEC 42001 traceability |
| `scripts/agent_action_gate.py` | Pre-execution evaluation of agent tool actions with session context and bound approvals |
| `scripts/cloud_change_verifier.py` | Independent post-change verification of agent-operated Azure cloud changes |
| `policies/agent-actions/cloud-change-policy.json` | Trusted collectors, scope, protected resources, and cost limits for change verification |
| `policies/agent-actions/action-policy.json` | Default-deny agent grants, resource labels, and destination limits |
| `examples/` | Synthetic token telemetry CSV and team budget JSON for deterministic local and CI testing |
| `tests/test_finops.py` | Unit test suite for chargeback math, budget alerts, and anomaly detection |
| `docs/architecture.md` | Network isolation, Zero Trust identity, multi-region failover, and threat model |
| `docs/iso-42001-itil-mapping.md` | Traceability matrix mapping controls to ISO/IEC 42001:2023 Annex A and ITIL 4 practices |
| `docs/finops-chargeback-model.md` | Token economics, PTU vs PAYG decision model, and showback-to-chargeback maturity path |
| `docs/copilot-governance.md` | Enterprise GitHub Copilot adoption guardrails and CI enforcement model |
| `docs/field-implementation-examples.md` | Four anonymized enterprise implementation case patterns (AI Gateway, ISO/IEC 42001 + ITIL 4, AI FinOps, GitHub Copilot) |
| `.github/copilot-instructions.md` | Repository-level GitHub Copilot engineering and security rules |
| `.github/workflows/ci.yml` | GitHub Actions workflow running policy, IaC, and FinOps tests on every push and PR |

## Quick Local Validation

```bash
# 1. Validate Azure Policies, APIM XML, Terraform guardrails, and governance traceability
python3 scripts/validate_repo.py

# 2. Run FinOps unit tests
python3 -m unittest discover -s tests -v

# 3. Run token-level FinOps chargeback and anomaly report on synthetic telemetry
python3 scripts/ai_finops_chargeback.py \
  --input examples/sample-token-usage.csv \
  --budgets examples/team-budgets.json
```

```bash
# 4. Run agent action policy regression scenarios
python3 scripts/agent_action_gate.py \
  --policy policies/agent-actions/action-policy.json \
  --suite examples/agent-action-scenarios.json
```

```bash
# 5. Verify agent-operated cloud changes against synthetic independent evidence
python3 scripts/cloud_change_verifier.py \
  --policy policies/agent-actions/cloud-change-policy.json \
  --suite examples/cloud-change-scenarios.json
```

## Governance Alignment Summary

- **ISO/IEC 42001:2023 (AIMS):** Technical controls mapped to Annex A (A.2 AI policy, A.5 AI system impact assessment, A.6 AI lifecycle, deployment, monitoring, and event logging, A.9 responsible use, A.10 suppliers and third-party governance).
- **ITIL 4:** Clear separation of `Standard` (pre-approved prompt/quota adjustments within budget), `Normal` (new model deployment, policy threshold changes), and `Emergency` (circuit-breaker override or abuse containment) changes, with incident severity playbooks.
- **GitHub Copilot Governance:** Standardized custom instructions plus automated CI gates so AI-assisted IaC and policy authoring adheres to Zero Trust and FinOps rules by default.

## Scope & Safety Notice

All configurations, resource names (`rg-ai-lz-nonprod`), and telemetry datasets in this repository are synthetic clean-room examples. No production credentials, private endpoints, or proprietary architectures are included. All views and reference patterns are personal, authored independently, and do not represent any employer.
