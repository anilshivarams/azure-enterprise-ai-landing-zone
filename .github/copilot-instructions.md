# GitHub Copilot Repository Guardrails

These instructions govern AI-assisted code generation (including GitHub Copilot) in this repository. Every pull request, whether human-authored or Copilot-assisted, must pass automated CI checks and peer review before merge.

## 1. Cloud & Architecture Standards
- Target **Azure** as the primary cloud platform. Do not introduce third-party cloud provider resources in this repository.
- Enforce **private-first networking**: every PaaS/AI service must set `public_network_access_enabled = false` and expose Private Endpoints with Private DNS zones.
- Enforce **keyless authentication**: use System-Assigned or User-Assigned Managed Identities and Azure RBAC. Never generate hardcoded API keys, SAS tokens, or `local_auth_enabled = true`.

## 2. Mandatory FinOps & Governance Tags
Every taggable Terraform resource must include:
- `cost-center`
- `business-unit`
- `environment`
- `data-classification`
- `ai-risk-tier`
- `itil-service-id`

## 3. Compliance & Change Control
- Map any new security, telemetry, or quota control to **ISO/IEC 42001:2023** Annex A controls in `docs/iso-42001-itil-mapping.md`.
- Classify infrastructure, model-routing, and policy changes under **ITIL 4** Change Enablement (`Standard`, `Normal`, or `Emergency`).
- Never suppress security checks, disable TLS verification, or bypass token rate limits in APIM policies.

## 4. Verification Before Opening a PR
- Run `python3 scripts/validate_repo.py` and `python3 -m unittest discover -s tests -v`.
- Keep changes minimal, deterministic, and free of placeholder credentials or real organization identifiers.
