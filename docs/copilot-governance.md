# Enterprise GitHub Copilot Governance

Adopting **GitHub Copilot** across Cloud, Platform, and DevSecOps teams accelerates Terraform, Azure Policy, and Python automation delivery. Without engineering guardrails, however, AI coding assistants can introduce permissive network defaults, hardcoded secrets, or unmaintainable PR volume.

## 1. Three-Layer Enterprise Guardrail Model
1. **Authoring-Time Guardrails (`.github/copilot-instructions.md`):**
   - Gives GitHub Copilot explicit repository context: Azure-primary architecture, mandatory private endpoints, keyless Managed Identity auth, required FinOps/ITIL/AI-risk tags, and ISO/IEC 42001 traceability.
2. **Automated CI Verification (`.github/workflows/ci.yml` + `scripts/validate_repo.py`):**
   - Treats Copilot-assisted and human-authored code identically. Every PR must pass JSON policy schema validation, APIM XML structural checks, Terraform Zero Trust regex/brace checks, and Python unit tests.
3. **Human Accountability & Review Discipline (ITIL 4 Change Enablement):**
   - Engineers remain accountable for every line merged. PRs must stay small, link to an ITIL change classification (`Standard`, `Normal`, or `Emergency`), and never disable security checks to make a build green.

## 2. Metrics That Matter (Velocity Without Slop)
- **PR Lead Time & First-Pass CI Rate:** Measures whether Copilot instructions reduce rework rather than increasing reviewer burden.
- **Policy-as-Code Rejection Rate:** Tracks how often CI catches missing tags, public endpoints, or local-auth regressions before deployment.
- **Security Escapes:** Target zero critical misconfigurations reaching production environments.
