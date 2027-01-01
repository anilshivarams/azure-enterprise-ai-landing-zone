# Architecture & Threat Model

## 1. Design Goals
1. **Zero Public Exposure:** All Azure OpenAI / Foundry backends disable public network access and are reachable exclusively over Azure Private Endpoints inside a dedicated VNet.
2. **Keyless Identity (Zero Static API Keys):** APIM authenticates to Azure OpenAI using a System-Assigned Managed Identity scoped to the `Cognitive Services OpenAI User` Azure RBAC role. Local API-key authentication is disabled in Terraform and blocked by Azure Policy.
3. **Centralized Control Plane:** Every enterprise application and AI agent routes through Azure APIM so token rate limiting, cost-center tagging, payload caps, and audit logging are enforced uniformly.
4. **Regional Resilience:** Primary and secondary Azure OpenAI backends are paired with an APIM circuit breaker (trips on 3 consecutive 429/5xx errors within 1 minute for 2 minutes) and automatic retry failover.

## 2. Threat Model Summary

| Threat | Failure Mode Without Guardrail | Control in This Repository |
|---|---|---|
| **Static API key leakage** | Leaked key allows unbounded external inference spend | `local_auth_enabled = false` in Terraform + `enforce-managed-identity-ai.json` Azure Policy |
| **Public endpoint exposure** | Misconfigured account accepts direct internet requests, bypassing gateway | `public_network_access_enabled = false` + Private Endpoints + `deny-public-ai-endpoints.json` |
| **Runaway token / prompt-flooding cost** | Buggy loop or oversized prompt drains monthly AI budget in hours | APIM `validate-content` (128 KB cap) + `azure-openai-token-limit` (30,000 TPM per cost-center) |
| **Unattributed shadow AI spend** | Finance cannot charge back AI spend to business units | APIM mandatory `X-Cost-Center` and `X-Business-Unit` headers + `require-ai-finops-tags.json` + Python FinOps engine |
| **Regional quota exhaustion (429)** | Production AI feature goes down during peak load | APIM circuit breaker + automated failover to secondary regional Azure OpenAI backend |
| **Unreviewed AI-generated IaC PRs** | AI coding assistant introduces insecure defaults or missing tags | `.github/copilot-instructions.md` + GitHub Actions CI (`validate_repo.py`) |
| **Unsafe multi-step agent actions** | Untrusted content influences an agent to misuse legitimate tool permissions or transfer accumulated sensitive data | [Agent action gate](adr-001-agent-action-gate.md): default-deny tool grants, session context tracking, selective monitoring, and bound approvals |
| **False cloud-change completion claims** | Agent reports success while resources remain misconfigured or an unsafe intermediate action occurred | [Cloud change verifier](adr-002-cloud-change-verification.md): independent inventory, replayed activity, acceptance checks, and cost limits before change closure |
