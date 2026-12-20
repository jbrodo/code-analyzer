# Go

## Toolchain
| Purpose | Tools |
|---|---|
| Built-in | `go vet ./...`, `gofmt -l .`, `go build ./...` |
| Lint | `golangci-lint run` (enable `errcheck`, `staticcheck`, `gosimple`, `govet`, `ineffassign`, `bodyclose`, `errorlint`, `gocritic`, `revive`, `contextcheck`) |
| Tests | `go test -race -count=1 ./...`, `go test -fuzz=FuzzX`, `-cover` |
| Security | `govulncheck ./...`, `gosec ./...` |
| Debugging | `pprof` (`net/http/pprof`), `go tool trace`, `GOTRACEBACK=all`, `dlv` |

## High-signal bug patterns
- **Ignored errors** (`_ = f()` or calling without checking); shadowed `err` in inner scope (`:=` inside `if`).
- **Nil pointer / nil map write** (`var m map[string]int; m["a"] = 1` panics).
- **Typed nil in interface**: returning a nil `*MyErr` as `error` makes `err != nil` true.
- **Loop variable capture** in goroutines/closures (fixed in Go 1.22 per-iteration semantics; still matters for older `go` directive in `go.mod`).
- **Goroutine leaks**: blocked sends/receives with no reader, missing `ctx.Done()` case, `time.After` in loops.
- **Data races**: maps accessed concurrently (fatal error), unsynchronized counters — run with `-race`.
- **`defer` in loops** (resources held until function returns); `defer resp.Body.Close()` before checking `err`.
- **HTTP**: not closing `resp.Body`; default `http.Client` with no timeout; `http.DefaultServeMux` exposure.
- **Slices**: `append` aliasing shared backing arrays; sub-slices keeping large arrays alive; range copying large structs.
- **`context`** not propagated, stored in structs, or `context.Background()` used inside request handlers.
- **Error wrapping**: `==` comparison on wrapped errors — use `errors.Is`/`errors.As`; `%v` instead of `%w`.
- **Integer conversion** overflow (`int64` → `int32`), `time.Duration` unit mistakes (`time.Sleep(5)` = 5ns).

## Security pitfalls
- SQL via `fmt.Sprintf` (use `db.QueryContext(ctx, q, args...)`).
- `exec.Command("sh", "-c", userInput)`; path traversal with `filepath.Join` (clean and check prefix, or use `os.Root` in Go 1.24+).
- `text/template` for HTML (use `html/template`); `InsecureSkipVerify: true`.
- `math/rand` for secrets (use `crypto/rand`); unbounded `io.ReadAll` on request bodies (use `http.MaxBytesReader`).

## Best practices checklist
- Handle every error once: either return it (wrapped with context `fmt.Errorf("load user %d: %w", id, err)`) or log it, not both.
- Accept interfaces, return structs; small interfaces defined by the consumer.
- `context.Context` first parameter of blocking/IO functions.
- Zero values useful; constructors only when needed; no `init()` side effects.
- Package names short, lower-case, no `util`/`common` grab-bags.
- Table-driven tests; `t.Helper()`, `t.Cleanup()`, `t.Parallel()` where safe.
- Structured logging with `log/slog`.
- Guard shared state with `sync.Mutex` close to the data, or communicate via channels — not both mixed.

## Idiomatic fixes
```go
// before
resp, err := http.Get(url)
defer resp.Body.Close()
if err != nil { return err }
// after
client := &http.Client{Timeout: 10 * time.Second}
req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
resp, err := client.Do(req)
if err != nil { return fmt.Errorf("get %s: %w", url, err) }
defer resp.Body.Close()

// before: if err == sql.ErrNoRows        // after: if errors.Is(err, sql.ErrNoRows)
```

## Testing
- Table-driven with subtests `t.Run(tc.name, ...)`; `-race` always in CI.
- Native fuzzing for parsers; `httptest.Server` for HTTP; `testing/synctest` (Go 1.25) for time-dependent concurrent code.
