# JavaScript / TypeScript

## Toolchain
| Purpose | Tools |
|---|---|
| Lint | `npx eslint .` (flat config `eslint.config.*`, `typescript-eslint` with type-aware rules), `npx biome check .` |
| Types | `npx tsc --noEmit` with `"strict": true`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes` |
| Tests | `vitest`, `jest`, `node --test`, `playwright test` for E2E |
| Security | `npm audit --omit=dev`, `semgrep --config p/javascript`, `eslint-plugin-security` |
| Debugging | `node --inspect`, `--trace-warnings`, `--unhandled-rejections=strict`, source maps |

## High-signal bug patterns
- **Floating promises**: async call without `await`/`.catch` → unhandled rejection, ordering bugs (`@typescript-eslint/no-floating-promises`).
- **`await` in `forEach`**: `arr.forEach(async x => await f(x))` does not wait; use `for…of` or `Promise.all`.
- **`==` coercion**, `NaN` comparisons, `typeof null === "object"`.
- **`this` binding** lost when passing methods as callbacks.
- **Falsy-value bugs**: `if (count)` when 0 is valid; `x || default` when `""`/`0` are valid — use `??`.
- **Array mutation** in React state / Redux (`push`, `sort` mutate); `sort()` without comparator sorts as strings.
- **Floating-point money**: `0.1 + 0.2`; use integer cents or a decimal lib.
- **Dates**: `new Date("2024-01-02")` is UTC but `new Date(2024, 0, 2)` is local; months are 0-based.
- **Stale closures** in React hooks; missing `useEffect` dependencies; effects without cleanup (listeners, intervals, aborted fetch).
- **TypeScript escape hatches**: `any`, `as` casts, `!` non-null assertions, `// @ts-ignore` hiding real type errors.
- **Module issues**: ESM/CJS mixing (`require` of ESM, default-import interop), circular imports yielding `undefined`.
- **Event-loop blocking**: sync FS/crypto/JSON on large payloads in a Node server.
- **Memory leaks**: growing module-level caches/maps, listeners never removed.

## Security pitfalls
- XSS: `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `document.write` with user data; build DOM with `textContent`.
- Prototype pollution: deep-merge/`Object.assign` of user JSON into objects; keys `__proto__`/`constructor`.
- Injection: `child_process.exec` with interpolated strings (use `execFile`/`spawn` with args array); string-built SQL/NoSQL queries (`$where`, operator injection in Mongo).
- `eval`, `new Function`, `setTimeout(string)`.
- SSRF/open redirect from user-supplied URLs; missing `rel="noopener"` on `target="_blank"` (old browsers).
- JWT: `alg: none`, not verifying signature, secrets in frontend bundles; tokens in `localStorage`.
- ReDoS: catastrophic-backtracking regexes on user input.
- Missing `helmet`/CSP, permissive CORS (`origin: *` with credentials).

## Best practices checklist
- `strict` TypeScript; no `any` in public APIs (use `unknown` + narrowing); discriminated unions for state.
- `const` by default, `let` when reassigned, never `var`.
- `async/await` with explicit error handling; `AbortController` + timeouts on fetch.
- Validate external input at the boundary (`zod`, `valibot`, JSON schema).
- Immutable updates; pure functions for business logic, side effects at the edges.
- Lock file committed; `npm ci` in CI; minimal dependencies.
- Consistent module system (ESM preferred); explicit `exports` in `package.json` for libraries.
- Small components; hooks follow rules-of-hooks; keys stable (not array index) in lists.

## Idiomatic fixes
```ts
// before                                   // after
items.forEach(async i => await save(i));    await Promise.all(items.map(save));   // or for…of for sequential
const port = cfg.port || 3000;              const port = cfg.port ?? 3000;
el.innerHTML = `<b>${name}</b>`;            const b = document.createElement("b"); b.textContent = name; el.replaceChildren(b);
exec(`convert ${file} out.png`);            execFile("convert", [file, "out.png"]);
```

## Testing
- Test behaviour through public API; for UI use Testing Library queries by role/label.
- Fake timers for time-dependent code; MSW or nock for HTTP.
- Type-level tests (`expectTypeOf`, `tsd`) for library typings.
