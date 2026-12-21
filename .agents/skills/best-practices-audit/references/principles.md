# Universal principles

Short definitions with the observable signal that a principle is violated. Apply with judgement: principles serve readability and correctness, not the other way round.

## Design
| Principle | Violation signals |
|---|---|
| **Single responsibility** (a unit has one reason to change) | Class/module names with "And", "Manager", "Utils"; methods mixing I/O, business rules and formatting; files > ~500 lines |
| **Open/closed** | Long `switch`/`if` chains on a type tag edited for every new case (prefer polymorphism or a table/map) |
| **Liskov substitution** | Subclasses throwing "not supported", overriding to do nothing, `instanceof` checks on the base type |
| **Interface segregation** | Interfaces with many methods, implementers leaving most empty |
| **Dependency inversion** | Business logic directly constructing DB clients, HTTP clients, clocks; hard to test without network |
| **DRY** (single source of truth for knowledge) | Copy-pasted blocks that already differ; same constant/regex/validation in several places. Note: similar-looking code with different reasons to change is *not* duplication |
| **KISS / YAGNI** | Abstractions with one implementation "for the future", configuration nobody sets, generic frameworks for one use |
| **Composition over inheritance** | Deep hierarchies (> 3 levels), inheritance used only to reuse helpers |
| **Law of Demeter** | Chains like `a.getB().getC().doX()` across module boundaries |
| **Separation of concerns / layering** | UI or controllers containing SQL; domain code importing framework or transport types |
| **Make illegal states unrepresentable** | Boolean flags combinations, stringly-typed status fields, nullable fields that are required in some states |

## Code clarity
- Intention-revealing names; consistent vocabulary with the domain.
- Functions short (guideline ≤ 40–60 lines), few parameters (≤ 4; otherwise a parameter object), cyclomatic complexity ≤ 10, nesting ≤ 3 (use guard clauses).
- No magic numbers/strings; named constants or enums.
- Comments explain *why*; no commented-out code; TODOs reference an issue.
- Consistent formatting enforced by a tool, not by review.

## Error handling
- Fail fast on programming errors; handle expected failures explicitly.
- Never swallow errors; preserve cause chains; add context when re-raising.
- Errors at boundaries mapped to user-safe messages; internals logged.
- Resources released on every path.

## Security (OWASP Top 10 as a checklist, 2025 and 2021 editions)
- **2025:** A01 Broken access control (includes SSRF) · A02 Security misconfiguration · A03 Software supply chain failures · A04 Cryptographic failures · A05 Injection · A06 Insecure design · A07 Authentication failures · A08 Software or data integrity failures · A09 Security logging and alerting failures · A10 Mishandling of exceptional conditions.
- **2021:** A01 Broken access control · A02 Cryptographic failures · A03 Injection · A04 Insecure design · A05 Security misconfiguration · A06 Vulnerable and outdated components · A07 Identification and authentication failures · A08 Software and data integrity failures · A09 Security logging and monitoring failures · A10 Server-side request forgery.
- When a finding maps to OWASP, cite both editions (e.g. `A03:2021 / A05:2025` for injection): many teams and compliance rules still reference 2021.
Plus: least privilege, secure defaults, validate all input at trust boundaries, no secrets in code or logs.

## Testing
- Test pyramid: many fast unit tests, fewer integration tests, few end-to-end tests.
- Tests are deterministic, isolated, readable (Arrange-Act-Assert), and test behaviour, not implementation details.
- Critical paths and bug fixes have tests; coverage is a signal, not a target (look at *what* is uncovered).
- Tests run in CI on every change.

## Operability
- Structured, leveled logging without secrets/PII; correlation/request ids.
- Metrics and health checks for services; timeouts and retries with backoff on remote calls.
- Configuration via environment/config files, validated at startup; no environment-specific code branches.

## Maintainability & process
- README with setup, run, test instructions; architecture notes / ADRs for key decisions.
- Dependencies pinned with a lock file, regularly updated, audited for vulnerabilities and licences.
- Automated formatting, linting, type checking, tests and secret scanning in CI; pre-commit hooks optional.
- Small, reviewed changes; conventional commit messages if the project uses them.
