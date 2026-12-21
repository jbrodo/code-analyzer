# C / C++

## Toolchain
| Purpose | Tools |
|---|---|
| Compiler warnings | `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wnull-dereference -Wformat=2 -Werror` (GCC/Clang), `/W4 /WX /permissive-` (MSVC) |
| Static analysis | `clang-tidy` (checks `bugprone-*`, `cert-*`, `cppcoreguidelines-*`, `modernize-*`, `performance-*`), `cppcheck`, Clang Static Analyzer (`scan-build`), CodeQL, PVS-Studio |
| Runtime | AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer, MemorySanitizer (`-fsanitize=...`), Valgrind |
| Tests | GoogleTest, Catch2, doctest; `ctest`; libFuzzer/AFL++ |
| Hardening | `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now` |

## High-signal bug patterns
- **Memory safety**: buffer overflow (`strcpy`, `sprintf`, `gets`, off-by-one with `<=`), use-after-free, double free, dangling references to temporaries/locals, iterator invalidation (`push_back` during iteration).
- **Undefined behaviour**: signed overflow, uninitialized reads, strict-aliasing violations, shifting by ≥ width, null deref, data races, `memcpy` overlap.
- **Integer issues**: signed/unsigned comparison, `size_t` underflow (`len - 1` when `len == 0`), implicit narrowing.
- **Resource leaks**: raw `new`/`malloc` without matching free on every path (especially error paths); file descriptors.
- **C++ object model**: rule of 0/3/5 violations, missing `virtual` destructor in polymorphic base, slicing, `std::move` then use, `noexcept` move missing (vector falls back to copy).
- **Concurrency**: shared data without mutex/atomic, lock ordering deadlocks, `volatile` used for synchronization.
- **Format strings**: `printf(user)`; mismatched specifiers.
- **Macros** with side-effect arguments; missing parentheses.
- **ODR / headers**: non-inline definitions in headers, static init order fiasco.

## Security pitfalls
- All memory-safety bugs above are exploitable; treat as critical on untrusted input.
- `system()`/`popen()` with user data; TOCTOU on file checks (`access` then `open`).
- Missing length validation on network/protocol parsing; `alloca`/VLAs sized by input.
- `rand()` for security; hard-coded keys; not zeroing secrets (`explicit_bzero`/`SecureZeroMemory`).

## Best practices checklist
- C++: RAII for every resource; `std::unique_ptr` by default, `std::shared_ptr` only for shared ownership; no owning raw pointers.
- Use `std::array`, `std::vector`, `std::string_view`, `std::span` (C++20) instead of pointer+length; `.at()` or checked access at trust boundaries.
- `const` correctness; `[[nodiscard]]`; `enum class`; `constexpr` over macros; `override`/`final`.
- Follow C++ Core Guidelines; enable sanitizers in CI test jobs.
- C: check every return value (`malloc`, `fread`, `snprintf` truncation); single exit cleanup pattern (`goto cleanup`); bounded functions (`snprintf`, `strncpy` with explicit termination or `strlcpy`).
- Keep headers minimal; include what you use; forward declarations to cut compile times.

## Idiomatic fixes
```cpp
// before                                     // after
char buf[16]; strcpy(buf, name);              std::string buf = name;            // C: snprintf(buf, sizeof buf, "%s", name);
Widget* w = new Widget(); use(w); delete w;   auto w = std::make_unique<Widget>(); use(*w);
for (auto it = v.begin(); it != v.end(); ++it) if (bad(*it)) v.erase(it);
                                              std::erase_if(v, bad);   // C++20
for (int i = 0; i <= n; ++i) a[i] = 0;        for (size_t i = 0; i < n; ++i) a[i] = 0;
```

## Testing
- Run the full test suite under ASan+UBSan and separately under TSan.
- Fuzz every parser of external input (libFuzzer harness `LLVMFuzzerTestOneInput`).
