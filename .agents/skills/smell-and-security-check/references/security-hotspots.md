# Security hotspots catalog

A **security hotspot** is security-sensitive code whose safety depends on its context. It is not a vulnerability by default: it needs a review that ends in a decision. The value of a hotspot report is the **answered review question**, not the list of matches.

## Review status (every hotspot gets one)
- `safe` — the context makes it safe; write the reason in one sentence (e.g. "MD5 used only as a cache key, not for integrity").
- `to-fix` — the review found an exploitable flaw: move it to the security issues list with source, path, sink, CWE.
- `to-review` — needs context you cannot see (deployment config, threat model, caller outside the repo): write the exact question and who can answer it.
- `accepted` — the project documented the risk (comment, ADR, suppression with justification): cite it.

## Review priority
- `high` — reachable from untrusted input or in auth, crypto, payments, PII code.
- `medium` — reachable from authenticated or internal input only, or in a security-relevant config.
- `low` — test code, tooling, or a sensitive API used with constant arguments.

## Catalog

| Category | What to look for | Review questions | Safe when |
|---|---|---|---|
| **Weak cryptography** | MD5, SHA-1, DES, RC4, ECB, fixed IV/nonce, custom crypto | Is it used for a security property (integrity, confidentiality, passwords, signatures)? | Used only for non-security purposes (checksums, cache keys, legacy interop with a documented plan) |
| **Pseudo-random numbers** | `random`, `Math.random`, `java.util.Random`, `rand()` | Is the value a secret, token, id that must be unguessable, or a key/nonce? | Used for simulations, sampling, UI jitter |
| **Cookies** | cookie creation | Is `Secure`, `HttpOnly`, `SameSite` set for session/auth cookies? | Not an auth cookie, or flags set by framework config |
| **CORS** | `Access-Control-Allow-Origin: *`, reflected origin, `allow_credentials` | Does the endpoint return private data or accept credentials? | Public, read-only, no credentials |
| **CSRF protection disabled** | `csrf_exempt`, `csrf().disable()`, `[IgnoreAntiforgeryToken]` | Is the endpoint cookie-authenticated and state-changing? | Token/header-authenticated API only |
| **Authentication and authorization code** | custom login, token parsing, JWT verification, role checks, `permitAll`, `AllowAnonymous` | Algorithm pinned (`alg` not from token)? Expiry checked? Every route covered? | Uses a vetted library with secure defaults and tests |
| **Regular expressions on input** | nested quantifiers `(a+)+`, alternation with overlap, user-supplied patterns | Can input reach it, and is its length bounded? | Linear engine (RE2, Rust `regex`), or bounded input |
| **Deserialization and parsing** | `pickle`, `ObjectInputStream`, `yaml.load`, `XmlReader` settings, `JSON.parse` + `Object.assign` (prototype pollution) | Is the data trusted? Are types restricted? DTD disabled? | Trusted source with integrity check, safe loader |
| **Command and process execution** | `subprocess`, `Runtime.exec`, `child_process`, `system`, backticks | Do arguments contain external data? Is a shell involved? | Constant command, argument list without shell |
| **Dynamic code** | `eval`, `exec`, reflection by name, dynamic imports, template compilation | Can external data choose the code, class or template? | Values from a closed allow-list |
| **File system access** | paths built from input, uploads, temp files, archive extraction (zip slip) | Is the path normalised and confined? Are uploads checked for type and size and stored outside the web root? | Confinement check present, generated names |
| **Outbound requests** | HTTP clients with variable URLs, webhooks, URL previews | Can a user choose host or scheme? Are internal ranges blocked? | Fixed host or allow-list |
| **Redirects** | redirect to a variable target | Is the target validated against an allow-list or relative-only? | Relative paths only |
| **Permissions and privileges** | `chmod 777`, world-writable files, `setuid`, containers as root, broad IAM policies (`"*"`) | Is the broad permission needed? | Scoped to the minimum, documented |
| **Logging** | logs of requests, headers, user objects, exceptions | Can secrets, tokens or PII end up in logs? Can input forge log lines (CRLF)? | Fields filtered/masked, structured logging |
| **Debug and configuration** | `DEBUG=True`, verbose errors, actuator/admin endpoints, default credentials, disabled security headers | Is this config used in production? | Only in dev profiles, not shipped |
| **Hard-coded values that look like secrets** | strings named `key`, `secret`, `token`, `password`, high-entropy literals | Is it a real credential, and does it reach production? | Test fixture or public identifier (document it) |
| **Encryption in transit** | `http://` endpoints, plain sockets, `ws://`, disabled certificate checks | Does it carry sensitive data over a network you do not control? | Localhost or a trusted internal mesh with mTLS |
| **Concurrency on security state** | check-then-act on balances, quotas, files, sessions | Can two requests interleave between the check and the action? | Atomic operation, lock, or DB constraint |
| **Dependencies and supply chain** | unpinned versions, install scripts, piping `curl` into a shell in CI, unverified downloads, actions pinned by tag | Are versions pinned and integrity checked? | Lock file + checksums, actions pinned by SHA |
| **Infrastructure as code** | public buckets, open security groups (`0.0.0.0/0`), unencrypted storage, missing logging | Is public exposure intended? | Documented intentional exposure |

## How to review a hotspot
1. Locate it exactly (`path:line`, function) and quote the sensitive call.
2. Find where its inputs come from: constant, configuration, internal caller, or untrusted source.
3. Answer the review questions above in one or two sentences, with evidence.
4. Set status and priority. If `to-fix`, write it up as a security issue. If `to-review`, write the open question.
5. For `safe` and `accepted`, suggest a comment or suppression with justification so the next review does not start over.
