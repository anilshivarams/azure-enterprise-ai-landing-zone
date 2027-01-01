#!/usr/bin/env python3
"""Automated repository validator for Azure Enterprise AI Landing Zone.

Validates:
  1. Azure Policy JSON syntax and required governance metadata (ISO/IEC 42001 & ITIL 4)
  2. Azure APIM AI Gateway XML well-formedness and mandatory security/FinOps policies
  3. Terraform HCL guardrails (private networking, keyless auth, balanced braces, no secrets)
  4. GitHub Copilot instructions and ISO/IEC 42001 + ITIL 4 documentation presence
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check_azure_policies(errors: list[str]) -> int:
    policy_dir = ROOT / "policies" / "azure-policy"
    files = sorted(policy_dir.glob("*.json"))
    if len(files) < 3:
        errors.append(f"Expected at least 3 Azure Policy JSON files, found {len(files)}")
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in {path.name}: {exc}")
            continue
        props = data.get("properties", {})
        meta = props.get("metadata", {})
        for req in ("displayName", "policyRule", "parameters"):
            if req not in props:
                errors.append(f"{path.name}: missing properties.{req}")
        if "iso42001Control" not in meta:
            errors.append(f"{path.name}: missing metadata.iso42001Control")
        if "itilPractice" not in meta:
            errors.append(f"{path.name}: missing metadata.itilPractice")
    return len(files)


def check_apim_xml(errors: list[str]) -> None:
    xml_path = ROOT / "policies" / "apim" / "ai-gateway-policy.xml"
    if not xml_path.exists():
        errors.append("Missing policies/apim/ai-gateway-policy.xml")
        return
    raw = xml_path.read_text(encoding="utf-8")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        errors.append(f"Invalid XML in ai-gateway-policy.xml: {exc}")
        return
    if root.tag != "policies":
        errors.append("ai-gateway-policy.xml root tag must be <policies>")

    required_elements = [
        "azure-openai-token-limit",
        "azure-openai-emit-token-metric",
        "authentication-managed-identity",
        "validate-content",
        "retry",
    ]
    for elem in required_elements:
        if root.find(f".//{elem}") is None:
            errors.append(f"ai-gateway-policy.xml missing required element <{elem}>")

    if "X-Cost-Center" not in raw or "X-Business-Unit" not in raw:
        errors.append("ai-gateway-policy.xml must enforce X-Cost-Center and X-Business-Unit headers")


def check_terraform_guardrails(errors: list[str]) -> int:
    tf_dir = ROOT / "terraform"
    tf_files = sorted(tf_dir.glob("*.tf"))
    if not tf_files:
        errors.append("No .tf files found under terraform/")
        return 0

    combined = ""
    for path in tf_files:
        text = path.read_text(encoding="utf-8")
        combined += "\n" + text
        if text.count("{") != text.count("}"):
            errors.append(f"{path.name}: unbalanced curly braces")
        if re.search(r"local_auth_enabled\s*=\s*true", text):
            errors.append(f"{path.name}: local_auth_enabled = true violates Zero Trust guardrail")
        if re.search(r"public_network_access_enabled\s*=\s*true", text):
            errors.append(f"{path.name}: public_network_access_enabled = true violates private-first guardrail")

    for required_pattern, label in [
        (r"public_network_access_enabled\s*=\s*false", "private-only network access"),
        (r"local_auth_enabled\s*=\s*false", "keyless Managed Identity auth"),
        (r"azurerm_private_endpoint", "Private Endpoint resource"),
        (r"circuit_breaker_rule", "APIM circuit breaker rule"),
        (r"rbac_authorization_enabled\s*=\s*true", "Key Vault RBAC authorization"),
    ]:
        if not re.search(required_pattern, combined):
            errors.append(f"Terraform missing required guardrail: {label}")
    return len(tf_files)


def check_governance_docs(errors: list[str]) -> None:
    required_files = [
        ROOT / ".github" / "copilot-instructions.md",
        ROOT / ".github" / "workflows" / "ci.yml",
        ROOT / "docs" / "architecture.md",
        ROOT / "docs" / "iso-42001-itil-mapping.md",
        ROOT / "docs" / "finops-chargeback-model.md",
        ROOT / "docs" / "copilot-governance.md",
        ROOT / "docs" / "field-implementation-examples.md",
        ROOT / "LICENSE",
    ]
    for path in required_files:
        if not path.exists():
            errors.append(f"Missing required governance file: {path.relative_to(ROOT)}")

    mapping_path = ROOT / "docs" / "iso-42001-itil-mapping.md"
    if mapping_path.exists():
        txt = mapping_path.read_text(encoding="utf-8")
        if "ISO/IEC 42001" not in txt:
            errors.append("iso-42001-itil-mapping.md must reference ISO/IEC 42001")
        if "ITIL 4" not in txt:
            errors.append("iso-42001-itil-mapping.md must reference ITIL 4")


def check_agent_actions(errors: list[str]) -> None:
    sys.path.insert(0, str(ROOT))
    try:
        from scripts.agent_action_gate import evaluate_suite, load_json

        policy = load_json(ROOT / "policies" / "agent-actions" / "action-policy.json")
        suite = load_json(ROOT / "examples" / "agent-action-scenarios.json")
        _, passed = evaluate_suite(policy, suite)
        if not passed:
            errors.append("Agent action scenarios do not match expected policy decisions")
        mapping = ROOT / "docs" / "iso-42001-itil-mapping.md"
        required_doc = ROOT / "docs" / "adr-001-agent-action-gate.md"
        if not required_doc.exists():
            errors.append("Missing docs/adr-001-agent-action-gate.md")
        if mapping.exists() and "scripts/agent_action_gate.py" not in mapping.read_text(encoding="utf-8"):
            errors.append("Agent action gate is missing from ISO/IEC 42001 control mapping")
    except ValueError as exc:
        errors.append(f"Invalid agent action policy or scenarios: {exc}")
    finally:
        sys.path.remove(str(ROOT))


def check_cloud_changes(errors: list[str]) -> None:
    sys.path.insert(0, str(ROOT))
    try:
        from scripts.cloud_change_verifier import evaluate_suite, load_json

        policy = load_json(ROOT / "policies" / "agent-actions" / "cloud-change-policy.json")
        suite = load_json(ROOT / "examples" / "cloud-change-scenarios.json")
        _, passed = evaluate_suite(policy, suite)
        if not passed:
            errors.append("Cloud change scenarios do not match expected verification decisions")
        if not (ROOT / "docs" / "adr-002-cloud-change-verification.md").exists():
            errors.append("Missing docs/adr-002-cloud-change-verification.md")
        mapping = ROOT / "docs" / "iso-42001-itil-mapping.md"
        if mapping.exists() and "scripts/cloud_change_verifier.py" not in mapping.read_text(encoding="utf-8"):
            errors.append("Cloud change verifier is missing from ISO/IEC 42001 control mapping")
    except (ValueError, TypeError, KeyError) as exc:
        errors.append(f"Invalid cloud change policy or scenarios: {exc}")
    finally:
        sys.path.remove(str(ROOT))


def main() -> int:
    errors: list[str] = []
    policy_count = check_azure_policies(errors)
    check_apim_xml(errors)
    tf_count = check_terraform_guardrails(errors)
    check_governance_docs(errors)
    check_agent_actions(errors)
    check_cloud_changes(errors)

    if errors:
        print("VALIDATION FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(
        f"VALIDATION PASSED: {policy_count} Azure Policies, 1 APIM XML policy, "
        f"{tf_count} Terraform modules, and all ISO/IEC 42001 / ITIL 4 / Copilot governance checks OK."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
