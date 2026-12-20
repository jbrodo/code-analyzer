# Rust

## Toolchain
| Purpose | Tools |
|---|---|
| Lint | `cargo clippy --all-targets --all-features -- -D warnings` (consider `-W clippy::pedantic` selectively) |
| Format | `cargo fmt --check` |
| Tests | `cargo test`, `cargo nextest run`, `cargo +nightly miri test` for UB in `unsafe` |
| Security / supply chain | `cargo audit`, `cargo deny check`, `cargo geiger` (unsafe usage) |
| Debugging | `RUST_BACKTRACE=1`, `tokio-console`, `cargo flamegraph` |

## High-signal bug patterns
- **`unwrap()`/`expect()`** on fallible input paths → panics in production; indexing `v[i]` without bounds reasoning.
- **Integer overflow**: wraps silently in release builds; use `checked_*`/`saturating_*`/`wrapping_*` intentionally; `as` casts truncating.
- **`unsafe`** blocks without documented invariants (`// SAFETY:`), aliasing `&mut`, creating references to uninitialized memory, `transmute`.
- **Async**: holding a `std::sync::Mutex` guard across `.await` (deadlock / `!Send`), blocking calls in async tasks (use `spawn_blocking`), dropped `JoinHandle` hiding panics, cancellation safety in `select!`.
- **`Rc<RefCell<>>`** cycles leaking; `RefCell` double borrow panics at runtime.
- **Error handling**: `Box<dyn Error>` in libraries losing types; `?` converting errors and dropping context (add `.context()` with anyhow / custom error enums with thiserror).
- **`clone()` storms** to silence the borrow checker, hiding design problems and costing performance.
- **`Drop` order** and side effects relied upon implicitly; `mem::forget` leaks.
- **Iterator laziness**: `map` with side effects never consumed.

## Security pitfalls
- `unsafe` FFI boundaries: null/length checks, lifetimes of pointers passed to C.
- `std::process::Command` with `sh -c` and user input.
- Deserializing untrusted data into unbounded structures (`serde` with huge `Vec`) — set size limits.
- Panics as DoS on network services; `regex` is linear-time, but other regex crates may not be.
- Dependencies: yanked/advisory crates, build scripts (`build.rs`) and proc-macros run arbitrary code.

## Best practices checklist
- Make illegal states unrepresentable: enums, newtypes, builder/typestate.
- Libraries return `Result<T, MyError>` (thiserror); binaries can use `anyhow` with context.
- Borrow instead of own in parameters (`&str`, `&[T]`, `impl AsRef<Path>`); return owned values.
- Derive common traits (`Debug`, `Clone`, `PartialEq`, `Eq`, `Hash`, `Default`) where meaningful.
- `#[must_use]` on results/builders; `#![deny(unsafe_op_in_unsafe_fn)]`; minimize `unsafe` surface.
- Document public items (`#![warn(missing_docs)]`) with examples that run as doctests.
- Feature flags additive; MSRV declared in `Cargo.toml` (`rust-version`).

## Idiomatic fixes
```rust
// before                                      // after
let n: u32 = input.parse().unwrap();           let n: u32 = input.parse().with_context(|| format!("invalid count: {input}"))?;
let guard = state.lock().unwrap();             let value = { let g = state.lock().unwrap(); g.value.clone() };
do_io().await; // guard still held              do_io().await;  // guard dropped before await
let total = a * b;                             let total = a.checked_mul(b).ok_or(Error::Overflow)?;
```

## Testing
- Unit tests in `#[cfg(test)] mod tests`, integration tests in `tests/`.
- `proptest`/`quickcheck` for invariants; `cargo fuzz` for parsers; `loom` for lock-free code; Miri for `unsafe`.
