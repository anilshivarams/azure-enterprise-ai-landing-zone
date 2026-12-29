# ADR 001: Session-Aware Pre-Execution Gate for Agent Tool Actions

- Status: Implemented as an offline reference evaluator
- Date: 2026-12-29
- ITIL 4 change type: **Normal Change** — introducing or modifying agent grants requires Platform Lead, Security, and ISO/IEC 42001 owner review.

## Context

The existing APIM gateway governs requests to Azure OpenAI models. It does not decide whether an agent may then read a storage object, modify a record, delete data, or send information to another service.

Google DeepMind described a hybrid defense in its [21 December 2026 article](https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/), announced in its [22 December 2026 post](https://x.com/GoogleDeepMind/status/2135379373309960493). The article combines fixed security rules, session-level data provenance, and selective AI reasoning to inspect actions before execution. It also reports that an AI-only monitor was less resistant to the adversarial attacks evaluated.

This repository adopts that general principle as an independent, deterministic implementation. It is not an implementation of Google's system, and the synthetic scenarios below do not reproduce Google's benchmark.

## Decision

Add `scripts/agent_action_gate.py`, a standard-library policy evaluator intended for a trusted tool broker behind the existing Azure identity and network controls. The broker must execute an action only when the committed decision is `ALLOW`.

1. **Default deny.** Every agent has explicit tool-to-resource grants and a data-clearance level. Wildcards and unknown policy fields are rejected.
2. **Track session context.** Reading data raises the session's confidentiality level and records exposure to untrusted content. Neither label decreases during the session.
3. **Enforce non-overridable boundaries.** Transfers above a destination's classification limit, writes that downgrade classification, and all restricted-data transfers to external destinations are denied. Human approval and AI monitoring cannot override these denials.
4. **Escalate selectively.** Deletions, writes under untrusted context, and sensitive or untrusted external sends require human approval. Monitor verdicts are required only for tools and contexts configured in the policy. A monitor can escalate a decision but cannot relax one. A missing or failed required monitor leads to human approval.
5. **Bind approvals.** An approval expires within at most the policy's configured lifetime and identifies an authorized reviewer. Its SHA-256 binding covers the policy, session, agent, sequence, action and arguments, session context, and preceding audit history. The evaluation timestamp is excluded so a reviewer can approve later; expiry is still checked at evaluation time, and timestamps cannot move backward.
6. **Limit and audit sessions.** Exceeding the action budget, malformed events, duplicate action identifiers, or backward timestamps lock the session. Audit records form a hash chain and omit raw action arguments.

## Azure integration pattern

Use this sequence in a dedicated tool broker running under an Azure Managed Identity:

```text
Agent request -> APIM (Entra ID authentication) -> trusted tool broker
    -> AgentSession.preview() / AgentSession.evaluate()
    -> permit only ALLOW -> private Azure resource or registered destination
```

- Map the authenticated Entra ID workload identity to the configured agent identifier. Do not accept the agent identity, resource labels, or timestamps chosen by the model.
- Give Azure RBAC permissions only to the broker and the workloads that need them. Agents must not be able to bypass the broker and call protected tools directly.
- Obtain monitor verdicts and human approvals from separate authenticated services. If review is needed, call `preview()`, obtain approval for its `approval_binding`, and then call `evaluate()` with that approval. A preview never authorizes execution.
- Serialize evaluations for each session and persist state centrally before running multiple broker replicas.
- Forward audit records to a retention-protected Azure Log Analytics workspace or immutable storage.

These integration steps are a deployment design; this change does not deploy or modify the Azure resources.

## Run

```bash
python3 scripts/agent_action_gate.py \
  --policy policies/agent-actions/action-policy.json \
  --suite examples/agent-action-scenarios.json
```

The regression suite contains seven synthetic sessions. It exits with `0` only if every decision matches its expected result and all audit chains are consistent. Use `--trace <file>` to evaluate one session: exit `0` means every action was allowed, `1` means at least one action was denied or requires approval, and `2` means the input was invalid.

The policy is `policies/agent-actions/action-policy.json`. Its deliberately over-permissive external destination demonstrates that restricted data remains blocked even if a destination limit is configured incorrectly.

## Consequences and limitations

- Conservative, session-wide labels reduce data leakage but can block useful work or require human review. Starting a new session does not declassify data; production session lifecycle management must prevent agents from resetting context to evade controls.
- The evaluator is an in-memory reference component. Approval records are not cryptographic signatures, so accepting approval or monitor data supplied by an agent would defeat the control.
- The audit chain detects accidental changes only when compared with a trusted copy; it is unkeyed, and truncation of trailing records cannot be detected without an external checkpoint.
- Resource labels apply within one session. Shared storage accessed by multiple agents needs persistent, centrally managed labels.
- Every allowed action is assumed to execute, which preserves conservative context if the actual outcome is uncertain.
