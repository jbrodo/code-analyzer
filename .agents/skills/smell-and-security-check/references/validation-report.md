# Validation report and quality gate

This extends `report-format.md` (same conventions: paths relative to the repository root with line numbers, minimal unified diffs, ordered by severity) with the four families and a gate verdict.

## Default quality gate

Use the project's gate if it has one (Sonar quality gate, CI thresholds, documented policy) and say so. Otherwise:

| Result | First matching row wins within scope |
|---|---|
| **FAIL** | an open security issue with severity `critical` or `high` · a `high`-priority hotspot with status `to-fix` · a hard-coded credential · an architectural smell rated `high` or `critical` · in diff mode: a **new** dependency cycle or layer violation, or a new code smell rated `high` or `critical` |
| **PASS WITH CONDITIONS** | Any remaining open issue or smell rated `medium` or higher, a hotspot still `to-review` or `to-fix`, or an incomplete requested check |
| **PASS** | Otherwise. Document accepted exceptions and their rationale. |

The gate judges what is in scope: in diff mode, pre-existing items do not fail the gate (list them separately).

## Template

```markdown
## Summary
<2–4 sentences: scope, gate result, the single most important action.>

**Gate:** FAIL | PASS WITH CONDITIONS | PASS — <conditions that decided it>
**Scope:** <files / dirs / PR / commit range>   **Mode:** diff | full   **Language(s):** <…>
**Tools run:** <tools and versions actually executed, or "none (static reading only)">   **Gate source:** default | <project gate>

| Family | critical | high | medium | low | Notes |
|---|---|---|---|---|---|
| Security issues | 0 | 1 | 0 | 0 | |
| Security hotspots | — | 2 to-fix · 1 to-review · 4 safe | | | by priority: 3 high, 4 low |
| Architectural smells | 0 | 1 | 2 | 0 | 1 cycle (3 modules) |
| Code smells | 0 | 0 | 3 | 5 | 5 low omitted |

## Security issues
### SI1 — <title> · <severity> · <confidence> · CWE-<id> · OWASP <Axx>:2021 / <Axx>:2025
- **Where:** `path:line` (function)
- **Source → sink:** `<source path:line>` → `<hop path:line>` → `<sink path:line>`
- **Trigger:** <concrete input and result>
- **Evidence:** <code excerpt ≤ 10 lines or tool output>
- **Fix:** <minimal diff>
- **Verify:** <regression test or command>

## Security hotspots
| Id | Where | Category | Priority | Status | Review answer |
|---|---|---|---|---|---|
| SH1 | `path:line` | Pseudo-random numbers | high | to-fix → SI2 | token for password reset built with `random.randint` |
| SH2 | `path:line` | Weak cryptography | low | safe | MD5 used as cache key only |
| SH3 | `path:line` | CORS | medium | to-review | is `api.example` returning private data? ask API owner |

## Architectural smells
### AS1 — <title> · <severity> · <confidence>
- **Modules:** `a` → `b` → `c` → `a`
- **Edges:** `a/x.py:3` imports `b` · `b/y.py:8` imports `c` · `c/z.py:1` imports `a`
- **Cost:** <what cannot be built/tested/changed independently; co-change evidence>
- **Restructure:** <dependency inversion, move type, split, merge>
- **Guard:** <architecture rule or CI check to prevent regression>

## Code smells
| Id | Where | Smell | Metric | Severity | Cost | Refactoring |
|---|---|---|---|---|---|---|
| CS1 | `path:10-140` | Long function / high complexity | 130 lines, CCN 24 | medium | 3 bug fixes in 6 months in this function | extract validation and pricing steps |

## Accepted / pre-existing
<Items accepted by an ADR or suppression, and pre-existing items in diff mode, one line each.>

## Not checked / limits
<Tools not available, dynamic imports invisible to the graph, configuration not in the repo, assumptions.>

## Next steps
<At most 5, ordered: security issues, high-priority hotspots, architectural smells, code smells.>
```

Conventions:
- Ids are per family: `SI`, `SH`, `AS`, `CS`, numbered by descending severity (hotspots by priority).
- A hotspot that turns out to be exploitable keeps its `SH` row with status `to-fix → SIn` and gets a full `SI` entry.
- For a PR comment keep only Summary, the counts table and the items that decide the gate.
