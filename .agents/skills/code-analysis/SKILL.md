---
name: code-analysis
description: Find defects in a file, module, diff or repository and explain impact, evidence and suggested fixes. Use for general code review. For PR reviews and merge decisions prefer pr-review.
---

# Code analysis

Find real defects in code of any language and report them so a person (or another skill) can act on them. Accuracy beats volume: every finding needs evidence and a location.

Use the requested outcome to choose scope. A general PR review or merge verdict belongs to **pr-review**. For a specific symptom use **root-cause-analysis**, for a standards scorecard use **best-practices-audit**, and for an implementation request use **fix-implementation**. When only this skill is installed, deliver the requested analysis directly and state any limits. Suggestions alone do not authorize edits.

## Workflow

### 1. Fix the scope
- A diff, PR or commit range → analyse the changed lines **and** the code they call or that calls them. Pre-existing issues outside the change are reported separately and only if `high`+.
- Specific files → those files plus the direct callers/callees needed to judge them.
- A whole repository → do not read everything. Prioritise: entry points (HTTP handlers, CLI `main`, message consumers, public APIs), code handling untrusted input, auth/payment/persistence code, and hotspots (`git log --format= --name-only | sort | uniq -c | sort -rn | head -30` gives the most-changed files).
- Write down the scope; it goes in the report.

### 2. Detect the stack
Run `python3 scripts/detect_stack.py <repo-root>` (stdlib only, read-only). It lists languages, manifests, configured tools, test locations and suggested commands. Then read **only** the guides for languages in scope from `references/languages/` (index in `references/languages/README.md`). For languages without a guide use `references/languages/generic.md`.

### 3. Run the tools that already exist
- Prefer the project's own commands (package scripts, `Makefile`, CI workflow, pre-commit) over the generic suggestions.
- Run linters, type checkers and tests that are installed and cheap. Do not install large toolchains, change config, or run anything with side effects (deploys, migrations against real DBs, network calls to production) without asking.
- Tool output is a lead, not a finding: triage it. Drop style noise unless the user asked for style; group repeated warnings into one finding.
- If nothing can be run, say "static reading only" in the report.

### 4. Read the code in passes
Do separate passes; each pass looks for one family of problems, so nothing gets crowded out.
1. **Correctness** — logic errors, boundaries/off-by-one, null/absent values, wrong error handling, broken invariants, incorrect API usage, type confusions. Compare what the code does with what its names, comments, tests and docs say it should do.
2. **Security** — trace untrusted input (request params, files, env, messages, DB content written by users) to sinks: queries, commands, file paths, templates/HTML, deserializers, redirects, eval. Check authn/authz on every entry point, secrets in code, crypto and TLS settings. Language-specific sinks are in each guide's *Security pitfalls*.
3. **Reliability** — resource leaks, error paths, retries/timeouts, concurrency (shared state, races, deadlocks, async misuse), idempotency, partial failure.
4. **Performance** — N+1 I/O, work in loops, quadratic algorithms on user-sized data, unbounded memory, blocking in async/event-loop code. Only report when the input size makes it matter.
5. **Maintainability** — only issues likely to cause future bugs: duplicated logic that already diverged, misleading names, dead code, God objects, missing tests for risky logic. Pure style goes to **best-practices-audit**.

Use each language guide's *High-signal bug patterns* as a checklist during passes 1–4.

### 5. Validate every finding before reporting
For each candidate:
- Re-read the surrounding code: is the case already handled by a caller, a guard, a type, a framework feature (ORM escaping, template auto-escape, middleware)?
- Construct a concrete trigger: "input X at `file:line` leads to Y". If you cannot, lower the confidence or drop it.
- When cheap and safe, confirm by running: a one-off test, a REPL snippet, the failing tool. Confirmed findings are marked `confirmed`.
- Assign severity and confidence with `references/severity-rubric.md`.

### 6. Report
Use `references/report-format.md`. Order findings by severity, then confidence. Each finding has location with line number, impact, evidence, a fix (minimal diff when possible) and how to verify it. End with "Not checked / limits" and at most 5 next steps.

If the user wants the fixes applied, continue with the **fix-implementation** workflow; do not silently edit files during an analysis.

## Rules
- Never invent line numbers, APIs, CVEs or tool output. Quote what you saw.
- Distinguish "this is wrong" from "this is risky if…". State assumptions.
- Do not report a finding the code already prevents. Look for the guard first.
- Respect project conventions (`CONTRIBUTING`, linters config, `CLAUDE.md`/`AGENTS.md`) over generic preferences.
- Large result sets: report the top 10 and give counts per category for the rest.
- Generated, vendored and third-party code is out of scope unless asked.
