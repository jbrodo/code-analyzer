# Audit checklist

Mark each check Pass / Partial / Fail / N/A / Unassessed with evidence. Default category weights in brackets (sum 100); adjust to the project and say so.

## 1. Correctness & robustness [15]
- [ ] Inputs validated at trust boundaries (API, CLI, files, messages).
- [ ] Null/absent values modeled explicitly; no unchecked dereferences on external data.
- [ ] Errors handled at the right level; no swallowed exceptions; cause chains preserved.
- [ ] Resources released on all paths (scoped constructs used).
- [ ] Concurrency: shared mutable state protected or avoided; async used correctly.
- [ ] Numeric/time handling correct (money, rounding, overflow, time zones).

## 2. Security [20]
- [ ] No injection sinks fed by untrusted data (queries, commands, paths, templates, deserialization).
- [ ] Authentication and authorization enforced server-side on every entry point.
- [ ] No secrets in code/config/history; secrets loaded from a secret store/env.
- [ ] Modern crypto via vetted libraries; TLS verification on; CSPRNG for tokens.
- [ ] Dependencies free of known critical/high vulnerabilities; lock file present.
- [ ] Security-relevant events logged without sensitive data; secure defaults in config.

## 3. Design & architecture [12]
- [ ] Clear module boundaries/layers; dependencies point inward (domain does not depend on frameworks/I/O).
- [ ] Single responsibility respected in the main units; no God classes/modules.
- [ ] Dependencies injected (I/O, clock, randomness) for testability.
- [ ] No significant duplicated knowledge; abstractions earn their keep (no speculative generality).
- [ ] Domain modeled with types (enums/sealed types/value objects) rather than primitive obsession.

## 4. Readability & idioms [10]
- [ ] Naming consistent and intention-revealing; follows language conventions.
- [ ] Functions small, low complexity (CCN ≤ 10 for ≥ 90 % of functions), shallow nesting.
- [ ] Idiomatic use of the language (per language guide's checklist).
- [ ] No dead code, commented-out code, or untracked TODOs.
- [ ] Formatting automated and consistent.

## 5. Testing [15]
- [ ] Automated tests exist and pass.
- [ ] Critical/complex logic and past bugs covered; edge cases tested.
- [ ] Tests deterministic and isolated (no real clock/network/shared state without control).
- [ ] Appropriate mix of unit/integration/e2e; tests run in CI.
- [ ] Coverage known (line/branch) and reviewed for critical gaps.

## 6. Tooling & CI [10]
- [ ] Linter and formatter configured and enforced in CI.
- [ ] Type checking (static types, or type checker for dynamic languages) enforced.
- [ ] CI runs build, tests, lint and security scans (dependencies, secrets, SAST) on every change.
- [ ] Reproducible builds: pinned toolchain/runtime versions, lock files, `ci` installs.

## 7. Performance & scalability [6]
- [ ] No N+1 I/O or quadratic algorithms on user-sized data in hot paths.
- [ ] Timeouts, pagination/streaming for large data, bounded caches/queues.
- [ ] Blocking work kept off event loops/UI threads.

## 8. Observability & operations [6]
- [ ] Structured, leveled logging; no `print` debugging left; no secrets/PII in logs.
- [ ] Metrics/health checks/tracing for services; errors reported with context.
- [ ] Configuration externalized and validated at startup.

## 9. Documentation [6]
- [ ] README explains purpose, setup, run, test.
- [ ] Public APIs documented (docstrings/Javadoc/XML docs/rustdoc…).
- [ ] Key architectural decisions recorded (ADRs or docs); changelog for libraries.

## Measuring
| What | Commands (use the project's config) |
|---|---|
| Stack, configured tools | `python3 scripts/detect_stack.py .` |
| Complexity & function length (most languages) | `pip install lizard && lizard -C 10 -L 60 -w .` (warnings only) |
| Duplication (most languages) | `npx jscpd --min-lines 10 --reporters console .` |
| Lines of code by language | `cloc .` or `scc .` |
| Lint / types / tests / dependency audit | see `references/languages/<lang>.md` → *Toolchain* |
| Secrets | `gitleaks detect --no-banner` (includes history) |
| SAST, any language | `semgrep --config auto --error` |
| Churn hotspots | `git log --since=1.year --format= --name-only \| sort \| uniq -c \| sort -rn \| head -20` |
| Ownership / bus factor | `git shortlog -sn -- <path>` |

Install tools only with the user's agreement; if a tool is unavailable, assess by reading and mark evidence as "manual".
