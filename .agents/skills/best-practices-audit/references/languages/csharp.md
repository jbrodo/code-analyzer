# C# / .NET

## Toolchain
| Purpose | Tools |
|---|---|
| Analyzers | Roslyn analyzers (`<AnalysisLevel>latest-recommended</AnalysisLevel>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`), StyleCop.Analyzers, SonarAnalyzer.CSharp, Roslynator |
| Format | `dotnet format --verify-no-changes`, `.editorconfig` |
| Nullability | `<Nullable>enable</Nullable>` |
| Tests | xUnit / NUnit / MSTest, FluentAssertions, NSubstitute/Moq, `dotnet test --collect:"XPlat Code Coverage"` |
| Security | `dotnet list package --vulnerable --include-transitive`, Security Code Scan, CodeQL |
| Debugging | `dotnet-trace`, `dotnet-dump`, `dotnet-counters` |

## High-signal bug patterns
- **`async void`** (except event handlers) — exceptions crash the process; **sync-over-async** (`.Result`, `.Wait()`) → deadlocks in UI/legacy ASP.NET contexts and thread-pool starvation.
- Missing `ConfigureAwait(false)` in library code (context capture); un-awaited `Task`s.
- **`IDisposable` not disposed**: `HttpClient` created per request (socket exhaustion — use `IHttpClientFactory`), `DbContext` lifetime wrong (singleton `DbContext`).
- **NullReferenceException** where nullable annotations are off or suppressed with `!`.
- **LINQ**: multiple enumeration of `IEnumerable` (re-executes query), `First()` on possibly empty sequence, client-side evaluation in EF Core, N+1 with lazy loading.
- **Closures over loop variables** in old `for` loops captured by lambdas/tasks.
- **Struct copies**: mutating a struct returned from a property/collection does nothing.
- **DateTime**: `DateTime.Now` vs `UtcNow`, `Kind` unspecified; prefer `DateTimeOffset`, inject `TimeProvider`.
- **Exceptions**: `throw ex;` resets stack trace (use `throw;`); catching `Exception` broadly.
- **DI lifetimes**: scoped service captured by singleton (captive dependency).
- **Thread safety**: `Dictionary` shared across threads (use `ConcurrentDictionary`), `lock(this)`.

## Security pitfalls
- SQL via string interpolation in `FromSqlRaw`/ADO.NET (use `FromSqlInterpolated` or parameters).
- `BinaryFormatter`/`NetDataContractSerializer`, `TypeNameHandling.All` in Newtonsoft.Json.
- XXE in `XmlDocument`/`XmlReader` with DTD processing enabled (older frameworks).
- `Process.Start` with concatenated arguments; path traversal with `Path.Combine(base, userInput)` (absolute user input wins).
- ASP.NET Core: missing `[Authorize]`, `[AllowAnonymous]` too broad, anti-forgery disabled, secrets in `appsettings.json` (use user-secrets / Key Vault), detailed errors in production.
- `Random` for tokens (use `RandomNumberGenerator`).

## Best practices checklist
- Nullable reference types enabled; no `!` suppressions without a comment.
- `async` all the way; `CancellationToken` passed through public async APIs.
- `using`/`await using` declarations for disposables.
- Records for immutable data; `init` setters; `readonly struct` for small values.
- Options pattern (`IOptions<T>`) with validation; constructor injection; correct lifetimes.
- Structured logging with message templates (`logger.LogInformation("Order {OrderId}", id)`), `LoggerMessage` source generator for hot paths.
- Pattern matching and switch expressions for exhaustive handling.

## Idiomatic fixes
```csharp
// before                                       // after
var data = client.GetStringAsync(url).Result;   var data = await client.GetStringAsync(url, ct);
catch (Exception ex) { throw ex; }              catch (HttpRequestException ex) { _log.LogWarning(ex, "Fetch failed"); throw; }
db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'")
                                                db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}")
```

## Testing
- `WebApplicationFactory<T>` for ASP.NET integration tests; Testcontainers for DB.
- `TimeProvider`/`FakeTimeProvider` for time; Verify for snapshot tests.
