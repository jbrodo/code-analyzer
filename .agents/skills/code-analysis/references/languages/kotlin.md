# Kotlin

## Toolchain
| Purpose | Tools |
|---|---|
| Lint / style | `detekt`, `ktlint` (or `ktfmt`), Android Lint for Android |
| Compiler | `allWarningsAsErrors = true`, `-Xexplicit-api=strict` for libraries |
| Tests | JUnit 5 / Kotest, MockK, `kotlinx-coroutines-test` (`runTest`) |
| Security | OWASP Dependency-Check, `semgrep --config p/kotlin`, MobSF for Android |

## High-signal bug patterns
- **`!!`** non-null assertions; platform types from Java (`String!`) treated as non-null.
- **`lateinit`** accessed before init (`UninitializedPropertyAccessException`).
- **Coroutines**: `GlobalScope.launch` (leaks, no cancellation); `runBlocking` on main/request threads; catching `CancellationException` and not rethrowing; blocking I/O on `Dispatchers.Default`/`Main`; `async` without `await` swallowing exceptions.
- **Structured concurrency** broken by creating new `CoroutineScope(Job())` ad hoc.
- **Flow**: collecting in `lifecycleScope` without `repeatOnLifecycle` (Android), cold flow collected multiple times causing duplicate work.
- **`data class` with `var`** used as map keys; `equals` ignoring body properties.
- **`==` vs `===`** confusion; comparing arrays with `==` (reference equality).
- **Scope functions** misuse (`let`/`also`/`apply`) making `it`/`this` ambiguous.
- **Android**: leaking `Context`/`Activity` in singletons or ViewModels; work on main thread.

## Security pitfalls
- Same JVM issues as Java: SQL concatenation, deserialization, XXE, weak crypto.
- Android: exported components without permissions, `WebView` with `setJavaScriptEnabled` + `addJavascriptInterface` on untrusted content, secrets in `BuildConfig`/resources, cleartext traffic.

## Best practices checklist
- Prefer `val`, immutable collections (`listOf`), `data class` for values, `sealed` types for state/results.
- Null-safety via types (`?`, `?.`, `?:`), not `!!`.
- Expression bodies and `when` with exhaustive `sealed` branches (no `else` so new cases fail to compile).
- Coroutines: inject dispatchers, use `viewModelScope`/`lifecycleScope`/supervised scopes, `withContext(Dispatchers.IO)` for blocking work.
- Extension functions for readability, not to hide side effects.
- `require`/`check`/`error` for preconditions.

## Idiomatic fixes
```kotlin
// before                                   // after
val name = user!!.name                      val name = user?.name ?: return Result.failure(MissingUser)
GlobalScope.launch { sync() }               viewModelScope.launch { sync() }
try { work() } catch (e: Exception) {}      try { work() } catch (e: CancellationException) { throw e } catch (e: IOException) { log.warn(e) }
```

## Testing
- `runTest` with `StandardTestDispatcher`; Turbine for Flow assertions.
- Kotest property testing for pure functions.
