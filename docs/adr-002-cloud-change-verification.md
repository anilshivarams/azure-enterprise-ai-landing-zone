# ADR 002: Independent Verification Before Closing Agent Cloud Changes

- Status: Implemented as an offline reference evaluator
- Date: 2027-01-01
- ITIL 4 change type: **Normal Change** — introducing or modifying this verifier requires Platform Lead, Security, and ISO/IEC 42001 owner review.

## Context

[ADR 001](adr-001-agent-action-gate.md) authorizes individual agent actions before execution. It does not establish that a completed cloud change reached the intended state or left the rest of the environment safe.

[CloudOpsBench](https://arxiv.org/abs/2612.35297) (21 December 2026), linked from a [25 December 2026 X post](https://x.com/krishnan/status/2136484989030346998), grades cloud operations on final environment state, action safety, and cost. The paper reports that 95% of failed attempts claimed completion, only 9% ran a final check that could have revealed the failure, and 18% of passing attempts took an unsafe action. Its reported runs primarily used an AWS emulator. This repository applies the general verification principle to Azure; it is an independent implementation and does not reproduce the benchmark.

## Decision

Add `scripts/cloud_change_verifier.py`. A change-management service may close an agent-operated change only when the verifier returns `VERIFIED`.

1. **Bind the approved change.** The trusted change contract identifies the agent, allowed resources and fields, and acceptance assertions for every intended change. It is bound to the SHA-256 digest of the approved policy.
2. **Require independent evidence.** Before and after inventories and the activity log must come from registered collectors separate from the agent, cover the same change and Azure resource group, and be fresh. Every configured region must have a complete inventory.
3. **Replay operations.** Replay each mutation recorded by the trusted collector and compare the result with both the final inventory and the direct before/after difference. This detects unsafe intermediate states even when the agent later restores them.
4. **Enforce safety and cost.** Reject protected-resource changes, unapproved mutations, broken dependencies, missing mandatory tags, public or key-based access on protected PaaS types, and exceeded execution or monthly cost limits. Before its first mutation, the agent must have successfully read the connected dependency neighborhood of the changed resources in the baseline.
5. **Fail closed.** `REJECTED` means a proven violation. `INCOMPLETE` means evidence is missing, inconsistent, stale, or inconclusive, or the agent did not report completion. Proven violations take precedence. Only `VERIFIED` sets `close_change`.

## Azure integration pattern

```text
Approved change contract
  -> trusted tool broker with the pre-execution agent action gate
  -> independent Azure inventory and operation audit
  -> scripts/cloud_change_verifier.py
  -> VERIFIED: close change
  -> INCOMPLETE: keep open, collect evidence, or request human review
  -> REJECTED: keep open and start ITIL 4 incident / change review
```

Use a separate Managed Identity with read-only Azure RBAC to collect inventory through Azure Resource Graph or Azure Resource Manager. Azure Resource Graph can lag behind resource changes; confirm sensitive post-change state against the resource provider before closing a change. Include `global` in the policy regions if the scope contains global resources.

Azure Activity Logs alone do not provide every normalized before/after resource state required here. A trusted tool broker must retain the resources' resulting states for each operation, and the independent collector must reconcile those records with Azure Activity Logs to detect concurrent operations. Cost values are integer US cents supplied by trusted accounting or estimation services.

Store the decision report in retention-protected Log Analytics or immutable storage. Reports contain resource identifiers, field names, and reason codes, but no resource property or tag values. This change adds no Azure resources or deployed integration.

## Run

```bash
python3 scripts/cloud_change_verifier.py \
  --policy policies/agent-actions/cloud-change-policy.json \
  --suite examples/cloud-change-scenarios.json
```

The suite contains nine synthetic scenarios. Use `--change <file>` to verify one bundle matching the suite's `base` object. Timestamps are Unix seconds. Resource identifiers are relative to the approved resource group, for example `microsoft.storage/storageaccounts/stdemonew`, and include the resource namespace. Events must cover the interval from the baseline snapshot through the final snapshot.

For a single change, exit `0` permits closure, `1` keeps the change open, and `2` indicates invalid input. Suite mode exits `0` only if all decisions and reason codes match expectations.

## Limitations

- The verifier trusts the control plane that supplies the contract and evidence. Identity fields and SHA-256 digests are not signatures; the collector identities must be authenticated by that control plane.
- Discovery and dependency checks are limited to dependencies recorded in the normalized inventory. The full connected neighborhood is required, so a highly shared dependency can make discovery expensive; scope changes accordingly.
- A successful verification describes the collected snapshot. It does not prevent later drift or automatically roll back a rejected change.
