# Security Engine documentation

Use this index to distinguish the current source implementation from historical
research records. The repository root README describes the checked-in system;
dated reports and frozen artifacts describe particular builds and experiments,
not necessarily the current implementation or live service.

| Topic | Document |
| --- | --- |
| Current implementation and integration limits | [Current implementation](current-implementation.md) |
| Overall security architecture | [Security-first architecture](security-first-architecture.md) |
| Historical technical rebuild | [Custom detection rebuild guide](custom-detection-rebuild/capstone-technical-guide.md) |
| Conversion integration | [Security integration contract v1](security-integration-v1.md) |
| Integration validation | [Integration readiness report](security-integration-v1-readiness.md) |
| Research methodology and evidence | [Capstone evidence package](capstone-evidence-package.md) |
| Development decisions over time | [Development history](capstone-development-history.md) |
| Evaluation harness and dataset design | [Evaluation methodology](../evaluation/README.md) |
| Safe sample handling | [Malware sample-handling procedure](malware-sample-handling-procedure.md) |
| Demonstration and presentation | [Capstone demo runbook](capstone-demo-runbook.md) |

## Reading the research records

- A **finding** describes an observed indicator; a **verdict** summarizes the
  detected evidence and analysis coverage. Neither guarantees that a file is harmless.
- A conversion authorization is distinct from a verdict: the integration contract
  specifies when a verified receipt permits conversion, requires consent, or denies it.
- Compare benchmark results only with the associated engine commit, ruleset hash,
  dataset and evaluation conditions.
- Preserve frozen evidence, dated conclusions and acknowledgments as recorded.
  Current documentation may explain changes without rewriting the historical record.
