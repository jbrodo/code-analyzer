# Generic guide (any language without a dedicated file)

Use this when the language is not covered by another guide (e.g. Scala, Dart, Elixir, Haskell, Lua, Perl, R, Julia, COBOL, Fortran, ABAP, Solidity, Terraform, PowerShell). Combine it with what you know of the language and with the project's own conventions.

## 1. Find the toolchain the project already uses
- Look for build files and configs (`build.sbt`, `pubspec.yaml`, `mix.exs`, `*.cabal`/`stack.yaml`, `rockspec`, `cpanfile`, `DESCRIPTION`, `Project.toml`, `foundry.toml`/`hardhat.config.*`, `*.tf`, `*.psd1`).
- Look at CI files and `Makefile`/task runners for the real lint/test commands; prefer those over generic ones.
- Common analyzers by ecosystem: Scala — scalafmt, scalafix, WartRemover; Dart — `dart analyze`, `dart fix`; Elixir — `mix format --check-formatted`, Credo, Dialyzer, Sobelow; Haskell — HLint, GHC `-Wall`; Lua — luacheck; Perl — Perl::Critic; R — lintr; Julia — JET.jl; Solidity — Slither, solhint, Mythril; Terraform — `terraform validate`, tflint, tfsec/Checkov, Trivy; PowerShell — PSScriptAnalyzer; COBOL/ABAP — vendor tools (SonarQube plugins, ABAP Test Cockpit).
- Cross-language: Semgrep (`semgrep --config auto`), CodeQL, gitleaks (secrets), Trivy/OSV-Scanner (dependencies), SonarQube.

## 2. Universal defect classes (check in every language)
| Class | What to look for |
|---|---|
| Input handling | Unvalidated external input, missing bounds/length checks, encoding assumptions |
| Error handling | Ignored return codes/exceptions, broad catch-alls, errors logged and continued as success, missing cleanup on error paths |
| Resource management | Files/sockets/locks/transactions not released on all paths |
| State & concurrency | Shared mutable state without synchronization, check-then-act races, non-idempotent retries |
| Numeric | Overflow, float for money, division by zero, rounding mode, unit mismatch (ms vs s) |
| Time | Time zones, DST, naive timestamps, clocks not injectable |
| Null/absent values | Unchecked optional/nil/undefined, sentinel values confused with real values |
| Boundaries | Off-by-one, empty collections, first/last element, max sizes |
| Injection | Any string concatenated into a query, command, path, template, regex, or eval |
| Secrets & crypto | Hard-coded credentials, weak algorithms, non-cryptographic RNG for tokens, disabled TLS verification |
| Dependencies | Unpinned versions, known-vulnerable packages, abandoned libraries |
| Performance | Work inside loops that could be hoisted, N+1 I/O, unbounded memory growth, quadratic algorithms on user-sized data |

## 3. Universal best practices
- Clear names; functions do one thing; small units with low cyclomatic complexity.
- Explicit error handling at the right layer; fail fast on programming errors, recover on expected conditions.
- Immutability by default; pure core, side effects at the edges.
- Dependency injection for I/O, time, randomness to make code testable.
- Automated formatting and linting in CI; tests for behaviour, including edge cases and regressions.
- Logging that is structured, leveled, and free of secrets/PII.
- Documentation for public APIs and non-obvious decisions (why, not what).

## 4. How to stay accurate in a language you know less well
- State the language version you assume; check the manifest for it.
- Prefer findings that are language-independent (logic, boundaries, injection) and mark language-specific claims as `likely` unless verified by running a tool or the docs.
- When you suggest an idiom, cite the official docs or the linter rule that enforces it.
