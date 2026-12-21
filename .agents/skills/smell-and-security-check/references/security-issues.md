# Security issues catalog

A **security issue** (vulnerability) is a flaw you can show to be exploitable: untrusted data reaches a dangerous sink without the right neutralisation, or a required control is missing or broken. If safety depends on context you cannot see, it is a **hotspot** (`security-hotspots.md`), not an issue.

Every issue needs: **source** (where attacker-controlled data enters), **path** (the functions it flows through, with `path:line`), **sink** (the dangerous operation) or the **missing control**, the **condition** under which it is exploitable, a **CWE** id and the **OWASP Top 10** category in both editions, **2021** and **2025** (write them as `A03:2021 / A05:2025`). The two editions renumber and merge categories: use the mapping below, and report both until the project or its compliance rules ask for only one. Language-specific sinks are in each guide's *Security pitfalls* in `languages/`.

## Tools (use what is installed or configured)
- Multi-language SAST: Semgrep (`semgrep --config p/default` only if rules are available offline or the user agrees to the download), CodeQL (if the project has a workflow), SonarQube results already in the project.
- Python: `bandit`, `pip-audit`. JS/TS: `eslint-plugin-security`, `npm audit` / `pnpm audit`. Java/Kotlin: SpotBugs + find-sec-bugs, OWASP Dependency-Check. C#: Security Code Scan, `dotnet list package --vulnerable`. Go: `gosec`, `govulncheck`. Rust: `cargo audit`. PHP: Psalm taint analysis, `composer audit`. Ruby: Brakeman, `bundler-audit`. C/C++: compiler warnings, `cppcheck`, `flawfinder`, sanitizers. Shell: `shellcheck`.
- Secrets: `gitleaks`, `trufflehog` (working tree and, if asked, history). Dependencies and images: `osv-scanner`, `trivy`.
- Dependency audits may need network access; say so if you cannot run them.

## Catalog

| Class | CWE | OWASP 2021 | OWASP 2025 | Source → sink pattern | Default severity |
|---|---|---|---|---|---|
| SQL / NoSQL / LDAP / XPath injection | 89, 943, 90, 643 | A03 Injection | A05 Injection | request/user data concatenated or interpolated into a query | critical |
| OS command injection | 78 | A03 | A05 | user data in a shell command, `shell=True`, `exec` with a string | critical |
| Code injection / eval | 94, 95 | A03 | A05 | user data into `eval`, `exec`, `Function`, template compilation, expression languages (SpEL, OGNL) | critical |
| Cross-site scripting | 79 | A03 | A05 | user data rendered without encoding, `innerHTML`, `dangerouslySetInnerHTML`, the `safe` filter, `html_safe` | high (stored: critical) |
| Server-side template injection | 1336 | A03 | A05 | user data used as a template, not as a template variable | critical |
| Path traversal | 22 | A01 Broken Access Control | A01 Broken Access Control | user path joined to a base without normalisation + prefix check | high |
| Unsafe deserialization | 502 | A08 Integrity Failures | A08 Software or Data Integrity Failures | untrusted bytes into `pickle`, Java `ObjectInputStream`, `BinaryFormatter`, YAML full loader, PHP `unserialize` | critical |
| XML external entities | 611 | A05 Misconfiguration | A02 Security Misconfiguration | XML parser with DTD/external entities enabled on untrusted XML | high |
| Server-side request forgery | 918 | A10 SSRF | A01 (SSRF merged into Broken Access Control) | user-controlled URL fetched by the server without allow-list | high |
| Open redirect | 601 | A01 | A01 | user-controlled redirect target without allow-list | medium |
| Missing authentication | 306 | A07 Identification and Authentication Failures | A07 Authentication Failures | entry point that changes or returns protected data with no auth check | critical |
| Missing / broken authorization (IDOR) | 862, 863, 639 | A01 | A01 | object fetched by user-supplied id without ownership/role check | high–critical |
| CSRF | 352 | A01 | A01 | state-changing cookie-authenticated endpoint without CSRF token or SameSite | medium–high |
| Hard-coded credentials / secrets | 798, 259 | A07 | A07 | keys, passwords, tokens in source, config or tests that reach production | critical (if valid) |
| Broken or weak cryptography | 327, 328, 326 | A02 Cryptographic Failures | A04 Cryptographic Failures | MD5/SHA-1 for passwords or signatures, DES/RC4, ECB mode, static IV, short keys | high |
| Weak password storage | 916 | A02 | A04 | passwords hashed without a slow salted KDF (bcrypt, scrypt, Argon2, PBKDF2) | high |
| Insecure randomness for secrets | 330, 338 | A02 | A04 | `random`, `Math.random`, `rand()` for tokens, ids, reset codes | high |
| TLS verification disabled | 295 | A02 | A04 | `verify=False`, `InsecureSkipVerify`, trust-all managers | high |
| Sensitive data exposure | 200, 532, 209 | A02 / A09 | A04 / A09 / A10 (CWE-209) | secrets or PII in logs, error responses with stack traces, debug endpoints | medium–high |
| Mass assignment | 915 | A08 | A08 | binding request bodies straight to persisted models with privileged fields | high |
| Race conditions on security checks (TOCTOU) | 367 | A04 Insecure Design | A06 Insecure Design | check then use of files, balances, permissions without atomicity | medium–high |
| ReDoS / uncontrolled resource consumption | 1333, 400, 770 | A04 | A06 | catastrophic regex on input, unbounded upload/body/loop sizes | medium |
| Memory safety (C/C++, unsafe Rust) | 787, 125, 416, 190 | — | — | unchecked bounds, use-after-free, integer overflow in size calculations | critical |
| Vulnerable dependency | 1104, 937 | A06 Vulnerable and Outdated Components | A03 Software Supply Chain Failures | dependency with a known CVE **whose vulnerable code is reachable** | per advisory |
| Security misconfiguration | 16, 1188 | A05 | A02 | debug mode in production config, permissive CORS with credentials, default admin accounts, missing security headers | medium–high |
| Fail-open on errors / mishandled exceptional conditions | 636, 703, 754, 755 | — | A10 Mishandling of Exceptional Conditions | exception swallowed or error value ignored around a security check, so the request is allowed (`except: pass` around auth, default-allow on timeout, unchecked return of a verify call) | high |
| Missing security logging / alerting | 778, 223 | A09 Security Logging and Monitoring Failures | A09 Security Logging and Alerting Failures | failed logins, access denials or privilege changes not logged, or logged with no alert path | low–medium |

### OWASP Top 10 editions
- **2021:** A01 Broken Access Control · A02 Cryptographic Failures · A03 Injection · A04 Insecure Design · A05 Security Misconfiguration · A06 Vulnerable and Outdated Components · A07 Identification and Authentication Failures · A08 Software and Data Integrity Failures · A09 Security Logging and Monitoring Failures · A10 Server-Side Request Forgery.
- **2025:** A01 Broken Access Control (now includes SSRF) · A02 Security Misconfiguration · A03 Software Supply Chain Failures (extends 2021 A06 to build and distribution) · A04 Cryptographic Failures · A05 Injection · A06 Insecure Design · A07 Authentication Failures · A08 Software or Data Integrity Failures · A09 Security Logging and Alerting Failures · A10 Mishandling of Exceptional Conditions (new: improper error handling, logic errors, failing open).
- Source: https://owasp.org/Top10/2025/. Issues that fit only the new 2025 A10 have no 2021 category: write `—:2021 / A10:2025`.

## How to validate a security issue
1. **Find the source** and confirm it is attacker-controlled (request, file upload, message queue, headers, cookies, DB fields written by users, environment in multi-tenant contexts).
2. **Trace the path** to the sink and list every function hop with `path:line`.
3. **Look for neutralisation**: parameter binding, ORM, auto-escaping templates, allow-lists, type coercion (an `int` cannot inject SQL), framework middleware (CSRF, auth), sanitizers. If neutralisation exists and is correct, drop the candidate.
4. **Write the trigger**: the concrete input and the result ("`name=' OR '1'='1` at `GET /users?name=` returns all rows").
5. **Rate** severity with `severity-rubric.md` (raise for auth, money, PII, elevated privileges; lower for test-only or unreachable code) and confidence (`confirmed` only if reproduced or provable from code).
6. **Fix** at the right layer: parameterise, encode on output, validate with allow-lists, add the missing check in the server, replace the primitive. Give the regression test (the trigger as a test case).

Never paste real secrets into the report: show the file, line and the first 4 characters only, and recommend rotation.
