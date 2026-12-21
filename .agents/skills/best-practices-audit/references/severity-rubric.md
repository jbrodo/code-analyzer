# Severity and confidence rubric

Every finding carries a **severity** (impact if real) and a **confidence** (how sure you are it is real). Report both; never inflate one to compensate for the other.

## Severity

| Level | Meaning | Typical examples |
|---|---|---|
| **critical** | Exploitable security flaw, data loss/corruption, or crash on a common path in production. Fix before merge/release. | SQL/command injection, auth bypass, hard-coded secret, unbounded `rm -rf`, use-after-free, race that corrupts persisted data |
| **high** | Wrong behaviour on a realistic path, resource leak under normal load, or a security weakness needing extra conditions. | Off-by-one on pagination, swallowed exception hiding failures, missing `await`, connection leak, missing authorization check on a secondary endpoint |
| **medium** | Bug on an edge case, performance issue that grows with data, maintainability problem likely to cause future bugs. | N+1 queries, unchecked `null` on rare input, quadratic loop over user data, God class, copy-pasted logic that has already diverged |
| **low** | Code smell, readability, minor deviation from idiom or convention. No behaviour change. | Naming, long function, magic number, missing docstring on public API |
| **info** | Observation or suggestion, not a defect. | "Consider a property-based test here" |

Adjust down one level when the code is clearly test-only, a prototype, or dead; adjust up one level when it handles money, auth, PII, or runs with elevated privileges.

## Confidence

| Level | Meaning |
|---|---|
| **confirmed** | Reproduced (test, run, or trace) or provable from the code alone with no assumptions. |
| **likely** | Follows from the code under a reasonable assumption you state explicitly (e.g. "assuming `user_id` comes from the request"). |
| **possible** | Pattern looks risky, but depends on context you could not see. Say what would confirm or rule it out. |

Rules:
- A `critical` or `high` finding with `possible` confidence must say exactly what to check to confirm it.
- Do not report `low`/`info` findings with `possible` confidence: they are noise.
- Prefer fewer, well-evidenced findings over long lists. When in doubt, cap the report at the top 10 by severity × confidence and mention how many were omitted.
