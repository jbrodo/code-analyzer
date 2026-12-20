---
name: smell-and-security-check
description: Assess code smells, dependency cycles, layer violations and application security hotspots. Use for architectural or code-level security review and Sonar-style quality gates.
---

# Smell and security check

Validate a codebase, module or change against four families of problems and give a **quality gate verdict**. The four families are kept apart because they need different evidence and different actions:

| Family | Question it answers | Action it asks for | Catalog |
|---|---|---|---|
| **Code smell** | Is this unit hard to change or likely to breed bugs? | Refactor | `references/code-smells.md` |
| **Architectural smell** | Do modules and dependencies have a shape that spreads change and blocks evolution? | Restructure | `references/architectural-smells.md` |
| **Security issue** | Is there an exploitable flaw: untrusted data reaches a dangerous sink, or a control is missing? | Fix | `references/security-issues.md` |
| **Security hotspot** | Is this security-sensitive code safe *in its context*? | Review, then mark Safe or Fix | `references/security-hotspots.md` |

Related skills: send confirmed bugs (not smells) to **code-analysis** for a full report, fixes to **fix-implementation**, a broad standards scorecard to **best-practices-audit**.

## Workflow

### 1. Fix the scope and the mode
- **Diff / PR mode** ("new code"): judge the changed lines and what they touch. Report smells and hotspots **introduced or worsened** by the change; pre-existing ones go in a separate short list, only if severity is `high`+. This is the default for a PR.
- **Full mode** (file, module, repository): judge everything in scope. For a large repository, sample entry points, code that handles untrusted input, the most-changed files (`git log --format= --name-only | sort | uniq -c | sort -rn | head -30`) and the largest modules, and say what you sampled.
- Write the scope, the mode and the gate criteria (step 7) in the report before you start.

### 2. Detect the stack and the project's rules
- Run `python3 scripts/detect_stack.py <repo-root>`; read only the guides in `references/languages/` for languages in scope (sections *Security pitfalls* and *High-signal bug patterns*). Unknown language: `references/languages/generic.md`.
- Look for the project's own rules: a declared architecture (ADRs, `docs/architecture*`, layer rules in ArchUnit, import-linter, dependency-cruiser, deptrac, Nx boundaries, Bazel visibility), quality gates (`sonar-project.properties`, `.codeclimate.yml`, Semgrep or CodeQL config), linter thresholds. Project thresholds override the defaults in the catalogs.

### 3. Run the tools that already exist
- Prefer what the project configured. Otherwise run tools that are installed and cheap; candidates per family are listed at the top of each catalog. Never install large toolchains, upload code to an external service, or run anything with side effects without asking.
- For architectural smells run `python3 scripts/dependency_graph.py <repo-root>` (stdlib only, read-only). It builds the module import graph for the common languages and prints dependency cycles, fan-in/fan-out, instability and candidate hubs. Add `--layers` with the project's layer order to check layer violations, and `--json` for raw data.
- Tool output is a lead, not a verdict: triage every item with steps 4–6. Group repeated warnings of the same rule into one item with a count.

### 4. Code smells pass
Use `references/code-smells.md`. For each candidate record the metric or the evidence (lines, parameters, complexity, duplicated blocks, callers). Report a smell only when it crosses the threshold **and** has a concrete cost: it already caused a bug, it diverged, it sits in a hotspot of change, or it blocks a test. Smells in generated, vendored or test-fixture code are out of scope.

### 5. Architectural smells pass
Use `references/architectural-smells.md` and the dependency graph. Check the declared architecture first, then the generic smells (cycles, hub-like and god components, unstable dependencies, layer violations, scattered concerns, leaky abstractions). Every architectural smell names the modules involved and the dependency edges, with one `file:line` import or call per edge as evidence.

### 6. Security issues and hotspots pass
Use `references/security-issues.md` and `references/security-hotspots.md`.
- **Security issue**: you can describe the source, the path and the sink (or the missing control) and the flaw is exploitable under conditions you state. Map it to a CWE and to its OWASP Top 10 category in both the 2021 and the 2025 edition (mapping in `references/security-issues.md`). Severity from `references/severity-rubric.md`.
- **Security hotspot**: the code uses a security-sensitive API or pattern (crypto, randomness, cookies, CORS, regex on input, deserialization, file upload, process execution, permissions, logging, debug flags) and whether it is safe depends on context. For each hotspot answer the review questions in the catalog and give a **review status**: `safe` (with the reason), `to-fix` (it is in fact an issue: move it to the issues list), or `to-review` (needs context you do not have: say exactly what to check). Give each hotspot a **review priority** (`high` / `medium` / `low`).
- Never call something a vulnerability without a trigger, and never leave a hotspot without a status.

### 7. Apply the quality gate
Use the project's documented gate when available. Otherwise apply the first matching row in `references/validation-report.md`. Report one verdict, its decisive evidence and any incomplete checks.

### 8. Report
Use `references/validation-report.md` (it extends `references/report-format.md`). Number items by family: `CS1…` code smells, `AS1…` architectural smells, `SI1…` security issues, `SH1…` hotspots. Every item has a location with a line number, evidence, impact and the action (refactor, restructure, fix, or the review answer). End with "Not checked / limits" and at most 5 next steps.

Do not edit files during the check. If the user asks for the fixes, continue with **fix-implementation**, starting from security issues, then high-priority hotspots, then architectural smells.

## Rules
- Never invent line numbers, metrics, CWE ids, CVEs or tool output. Quote what you measured or saw.
- A smell is a cost, not a style preference: no smell without its concrete cost. Do not report formatting or naming taste.
- Keep the families apart: a hotspot is not a vulnerability until you show the trigger; a smell is not a bug.
- Look for the guard before reporting: framework escaping, ORM parameters, middleware, type constraints, a caller's validation.
- Respect documented deviations (an ADR that accepts a cycle, a suppression with a reason) and list them as accepted, not as findings.
- Large result sets: report the top 10 per family by severity and give counts for the rest.
