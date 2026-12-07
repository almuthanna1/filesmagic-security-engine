# Current Security Engine implementation

This guide describes the checked-in Unified Security Engine, not a claim about
which commit is deployed. It supplements the original
[integration contract](security-integration-v1.md) and
[handoff](security-integration-v1-handoff.md), whose historical branch references,
scanner counts and examples reflect earlier builds.

## How a scan works

1. The Security Lab or Conversion Engine obtains a short-lived, single-use scan
   token for an exact file hash and byte count.
2. The Security Engine verifies the token and checks the uploaded bytes against
   those claims.
3. A separate worker process runs the registered scanners and reports its
   isolation controls. When isolation is required, missing controls prevent
   analysis. Document content is inspected statically, without running macros
   or document actions.
4. Findings are correlated to account for overlapping evidence. A deterministic
   policy assigns a verdict from the findings, scanner status and coverage.
5. Eligible conversion requests receive a signed receipt. The Conversion Engine
   must verify that receipt against its own trusted configuration before acting.

## Scanner coverage

The nine registered scanners are defined in [the engine registry](../app/engine/__init__.py).

| Scanner | What it examines |
| --- | --- |
| `signatures` | Selected risk patterns in raw file bytes. |
| `office` | Office containers, macro source, external relationships and embedded objects. |
| `pdf` | PDF structure, active content and other document-level indicators. |
| `custom` | Independent PDF syntax and OOXML package checks. |
| `pdf-chains` | PDF action triggers, action sequences and associated attachment evidence. |
| `pdf-integrity` | Resolution and bounded decoding of PDF page-content streams using supported filters; not a general PDF validator. |
| `vba-chains` | Possible or demonstrated paths from macro entry points to risky operations. |
| `ooxml-links` | Office relationship targets and evidence of how they are used. |
| `word-fields` | Word field instructions, including nested instructions. |

The reference runtime and YARA-X runtime dependency have been retired. Historical
comparisons against reference scanners remain research evidence, not a description
of the current registry.

## Integration details

| Setting | Checked-in value |
| --- | --- |
| Readiness endpoint | `GET /health` |
| Scan endpoint | `POST /scan?engine=unified` |
| Supported engine | `unified` |
| Engine API maximum input | 25 MiB (26,214,400 bytes) |
| Security Lab browser maximum input | 10 MiB (10,485,760 bytes) |
| Scan-token signature | Ed25519; separate trusted public keys for Lab and Conversion Engine |
| Receipt signature | Ed25519; a separate signing key on the Security Engine |

The limits are defined in [the worker](../app/worker.py) and
[the Lab API client](../frontend/lib/api.ts). The browser limit is independent of
the backend limit. The health endpoint reports the backend limit, registered
scanners, engine version, commit and conversion readiness. Integrators should
verify the reported commit, roster, limit, readiness and receipt key against
their trusted configuration. A healthy process alone is not proof that
conversion is ready or that an individual scan completed safely.

## Interpreting results

| Verdict | Meaning |
| --- | --- |
| `MALICIOUS` | At least one high or critical finding was reported. |
| `SUSPICIOUS` | A low or medium finding was reported without a high or critical finding. |
| `UNABLE_TO_SCAN` | No applicable scanner completed, a scanner failed, or coverage was incomplete, without higher-priority risk findings. |
| `SAFE` | Applicable scanning completed with complete coverage and no finding above informational severity. |

These are evidence-based results, not guarantees that a file is harmless.
Conversion authorization is a separate decision: a signed receipt can express
`allow`, `consent_required` or `deny` under the
[authorization policy](../app/decision/__init__.py). Only specified document
limitations are eligible for explicit consent; operational failures are not.

For the complete API fields and receipt verification protocol, consult the
[integration contract](security-integration-v1.md), together with the current
[API implementation](../app/main.py) and [receipt implementation](../app/receipts.py).
For evaluation methodology and dated records, see the [documentation index](README.md).
