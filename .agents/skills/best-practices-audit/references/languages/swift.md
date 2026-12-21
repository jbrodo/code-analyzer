# Swift

## Toolchain
| Purpose | Tools |
|---|---|
| Lint / format | SwiftLint (`swiftlint --strict`), `swift-format lint` |
| Compiler | Swift 6 language mode with strict concurrency checking (`-strict-concurrency=complete`), treat warnings as errors |
| Tests | XCTest, Swift Testing (`@Test`, `#expect`), `swift test` / `xcodebuild test` |
| Runtime | Address/Thread Sanitizer in scheme, Instruments (Leaks, Allocations, Time Profiler) |
| Security | MobSF, review `Info.plist` ATS settings, `Package.resolved` audit |

## High-signal bug patterns
- **Force unwrap `!`**, `try!`, `as!` on external data → crashes.
- **Retain cycles**: closures capturing `self` strongly (use `[weak self]`), delegates not `weak`, timers/notification observers retaining targets.
- **Concurrency**: UI updates off the main actor; data races on shared mutable classes (make them `actor`s or `Sendable`); `Task {}` detached work never cancelled; `DispatchQueue.main.sync` from main (deadlock).
- **Value vs reference semantics** confusion: mutating a copy of a struct; class used where value semantics expected.
- **Optional chaining silently skipping** work (`delegate?.didFinish()` when delegate never set).
- **Codable**: decoding failures swallowed with `try?`; date/key strategies mismatched with the API.
- **Off-main heavy work** in SwiftUI `body` or `init`; `@State` initialized from props (stale state); `ObservableObject` publishing from background threads.
- **String indices**: `String.Index` misuse; counting characters vs UTF-16 for NSString interop.

## Security pitfalls
- Secrets in source/plist; storing tokens in `UserDefaults` (use Keychain).
- ATS disabled (`NSAllowsArbitraryLoads`), custom TLS validation accepting all certs.
- `WKWebView` loading untrusted content with JS bridges; URL scheme handlers not validating input.
- Logging PII with `print`/`NSLog` (use `Logger` with privacy: `.private`).

## Best practices checklist
- Prefer `let`, structs and enums; `final class` when inheritance not intended.
- Safe unwrapping with `guard let` / `if let`; typed errors with `throws` and `do/catch`.
- `async/await` and actors over callbacks and GCD for new code; `@MainActor` for UI types.
- Protocol-oriented design with small protocols; dependency injection for testability.
- Access control explicit (`private`, `fileprivate`, `internal`, `public`).
- Avoid massive view controllers / views: extract view models and subviews.

## Idiomatic fixes
```swift
// before                                      // after
let user = try! decoder.decode(User.self, from: data)
                                              do { let user = try decoder.decode(User.self, from: data) } catch { logger.error("decode failed: \(error)") }
timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in self.tick() }
                                              timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }
```

## Testing
- Swift Testing parameterized tests (`@Test(arguments:)`); protocol-based fakes instead of heavy mocking.
- Snapshot tests for UI; `XCTMemoryMetric` or weak-reference assertions for leaks.
