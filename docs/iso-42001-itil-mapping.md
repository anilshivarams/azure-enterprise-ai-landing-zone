# ISO/IEC 42001:2023 & ITIL 4 Control Mapping

Enterprise AI platforms fail audits when governance lives only in slide decks. This matrix maps every technical artifact in this repository to **ISO/IEC 42001:2023** (AI Management System, Annex A controls) and **ITIL 4** management practices.

## 1. Control Traceability Matrix

| Repository Artifact | Technical Control | ISO/IEC 42001:2023 Control | ITIL 4 Practice |
|---|---|---|---|
| `policies/azure-policy/deny-public-ai-endpoints.json` | Blocks public network access on Azure AI accounts | **A.6.2.5** (AI system deployment) | Information Security Management |
| `policies/azure-policy/enforce-managed-identity-ai.json` | Denies static API keys; enforces Entra ID Managed Identity | **A.6.2.5** (AI system deployment), **A.9.2** (Processes for responsible use of AI systems), **A.9.3** (Objectives for responsible use of AI system) | Information Security Management |
| `policies/azure-policy/require-ai-finops-tags.json` | Enforces `cost-center`, `ai-risk-tier`, `data-classification`, `itil-service-id` | **A.5.2** (AI system impact assessment & classification) | Service Configuration Management |
| `policies/apim/ai-gateway-policy.xml` | Token rate limits (TPM), payload caps, mandatory headers, Managed Identity auth | **A.6.2.6** (AI system operation and monitoring), **A.9.2** (Processes for responsible use of AI systems), **A.9.3** (Objectives for responsible use of AI system) | Capacity & Performance Management |
| `terraform/observability.tf` | 90-day Log Analytics retention + Application Insights telemetry | **A.6.2.8** (AI system event logging) | Monitoring & Event Management |
| `terraform/ai_gateway.tf` | Multi-region circuit breaker and failover backend | **A.6.2.6** (Availability & resilience controls) | Availability & Incident Management |
| `scripts/agent_action_gate.py` + `policies/agent-actions/action-policy.json` | Session-aware agent tool authorization, human approval, and decision audit log | **A.6.2.6** (AI system operation and monitoring), **A.6.2.8** (AI system event logging), **A.9.2** (Processes for responsible use of AI systems) | Information Security Management; Monitoring & Event Management |
| `scripts/cloud_change_verifier.py` + `policies/agent-actions/cloud-change-policy.json` | Independent verification of agent cloud changes: final state, intermediate safety, and cost | **A.6.2.5** (AI system deployment), **A.6.2.6** (AI system operation and monitoring), **A.6.2.8** (AI system event logging) | Change Enablement; Incident Management |
| `scripts/ai_finops_chargeback.py` | Cost-center chargeback, budget hard-caps, daily spend anomaly detection | **A.2.2** (AI policy alignment), **A.6.2.6** (Operational monitoring) | Service Financial Management |
| `.github/copilot-instructions.md` + `.github/workflows/ci.yml` | Guardrails for AI-assisted IaC/policy authoring + automated CI validation | **A.6.1.2** (Objectives for responsible development of AI system), **A.10.3** (Suppliers) | Change Enablement |

## 2. ITIL 4 Change Enablement Model for AI Platforms

| Change Type | Examples in This Platform | Approval Gate | Verification Required |
|---|---|---|---|
| **Standard Change** (Pre-approved, low risk) | Adjusting a team's TPM quota within its approved monthly budget; onboarding a pre-approved `tier-2-controlled` consumer app | Automated CI + Platform Engineer peer review | `validate_repo.py` + unit tests pass |
| **Normal Change** (Scheduled, CAB/peer assessed) | Deploying a new model version, changing APIM token limits globally, updating Azure Policy from `Audit` to `Deny` | Platform Lead + Security & ISO/IEC 42001 owner sign-off | Non-prod soak test + impact assessment update (ISO/IEC 42005) |
| **Emergency Change** (Urgent containment) | Revoking a compromised consumer subscription, tripping manual failover, tightening token caps during active abuse | On-call Platform Lead + Security Incident Lead | Post-implementation review (PIR) within 24 hours |

## 3. ITIL 4 Incident Severity & Escalation (AI Gateway)
- **P1 (Critical):** Both primary and secondary AI backends unavailable, or suspected data-classification breach. Immediate containment, disable affected APIM subscription, notify Security and Risk.
- **P2 (High):** Primary region failing over continuously, or single cost-center hits `HARD_CAP_BREACHED` (100% budget). Throttle non-critical callers and trigger FinOps review.
- **P3 (Medium):** Single-day spend anomaly (>2x baseline) or `WARNING` threshold (80% budget). Automated alert to business unit owner and FinOps lead.
