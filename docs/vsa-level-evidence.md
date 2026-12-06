# VSA level-evidence cross-validation

`verify-vsa` verifies that each SLSA level in `verifiedLevels` is backed by the
minimum evidence set for that level. A signed VSA is not sufficient by itself:
the referenced evidence must also be present, structurally valid, and not
reused to satisfy unrelated level requirements.

## Minimum evidence matrix

Evidence is read from `inputAttestations` (the standard VSA field) and from the
optional `evidence` / `evidenceItems` arrays. Every referenced evidence item
must have a non-empty digest.

| Track | Level | Minimum evidence |
| --- | --- | --- |
| BUILD | 1 | `provenance` |
| BUILD | 2 | `provenance`, `hosted_build` |
| BUILD | 3 | `provenance`, `hosted_build`, `build_isolation` |
| SOURCE | 1 | `provenance` |
| SOURCE | 2 | `provenance`, `hosted_source` |
| SOURCE | 3 | `provenance`, `hosted_source`, `source_isolation` |
| SOURCE | 4 | `provenance`, `hosted_source`, `source_isolation`, `two_party_review` |

The sets are cumulative. For example, a `SLSA_BUILD_LEVEL_3` declaration without
`build_isolation` evidence fails even if provenance and hosted-build evidence
are present.

Evidence types can be set explicitly with `type`, or inferred from `uri` using
keywords such as `provenance`, `hosted`, `isolation`, `hardened`, `review`, and
`source`.

## Report

Successful and failed validation both produce a table with one row per required
evidence item:

```text
声明级别-证据项-满足情况
| 声明级别 | 证据项 | 满足情况 |
| --- | --- | --- |
| SLSA_BUILD_LEVEL_3 | provenance | 满足 |
| SLSA_BUILD_LEVEL_3 | hosted_build | 满足 |
| SLSA_BUILD_LEVEL_3 | build_isolation | 缺失 |
```

Failures also produce an itemized `不符报告` and return a joined error. The
following error classes can be checked with `errors.Is`:

- `ErrorMissingLevelEvidence`
- `ErrorForgedLevelEvidence`
- `ErrorReusedLevelEvidence`
- `ErrorLevelDowngrade`
- `ErrorUnsupportedLevel`
- `ErrorLevelEvidenceMismatch` (always present for any mismatch)

Library callers can use `verifiers.VerifyVSAWithReport` to receive the report
directly, or `levelevidence.Validate` to validate levels and evidence without a
DSSE envelope.

## Boundary behavior

- A missing required item is reported as `缺失`.
- An item with no digest, an invalid digest, or `verified: false` is `伪造`.
- A declaration below the evidence-supported level is `降级`.
- The same evidence, or the same digest presented as multiple items, cannot
  satisfy independent level requirements and is reported as `复用`.
