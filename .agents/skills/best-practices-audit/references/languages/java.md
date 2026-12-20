# Java

## Toolchain
| Purpose | Tools |
|---|---|
| Compiler checks | `javac -Xlint:all -Werror`, Error Prone (`-Xplugin:ErrorProne`), NullAway |
| Static analysis | SpotBugs (+ FindSecBugs), PMD, Checkstyle, SonarQube/SonarLint |
| Tests | JUnit 5, AssertJ, Mockito, Testcontainers; `mvn -q test` / `./gradlew test` |
| Security | OWASP Dependency-Check, `semgrep --config p/java`, CodeQL |
| Debugging | `jstack` (thread dumps), `jcmd <pid> GC.heap_dump`, JFR (`-XX:StartFlightRecording`), `-XX:+HeapDumpOnOutOfMemoryError` |

## High-signal bug patterns
- **`NullPointerException`** from unchecked returns (`Map.get`, JPA lookups); `Optional.get()` without check; `Optional` used as field/parameter.
- **`equals`/`hashCode`** not overridden together; mutable fields in hash keys; `==` on `String`/boxed `Integer` (works only in −128..127 cache).
- **Resource leaks**: streams, JDBC `Connection/Statement/ResultSet` not in try-with-resources.
- **Concurrency**: `HashMap`/`SimpleDateFormat` shared across threads; check-then-act on `ConcurrentHashMap` (use `computeIfAbsent`); double-checked locking without `volatile`; `synchronized` on a boxed/String literal.
- **Swallowed exceptions**: `catch (Exception e) {}` or `e.printStackTrace()`; catching `InterruptedException` without restoring the flag (`Thread.currentThread().interrupt()`).
- **Integer overflow** in `int` arithmetic (`a * b` before widening), `Math.abs(Integer.MIN_VALUE)`.
- **`BigDecimal`** built from `double` (`new BigDecimal(0.1)`) or compared with `equals` (scale matters) — use `valueOf` and `compareTo`.
- **ConcurrentModificationException** when removing in for-each (use `Iterator.remove` / `removeIf`).
- **JPA/Hibernate**: N+1 lazy loading, `LazyInitializationException` outside transaction, `@Transactional` on private/self-invoked methods (proxy not applied).
- **Spring**: field injection hiding dependencies; singleton beans holding request state.
- **Streams**: side effects in `map`, `parallelStream` on shared mutable state, `Collectors.toMap` throwing on duplicate keys.

## Security pitfalls
- SQL via string concatenation (`Statement.execute`), JPQL concatenation — use `PreparedStatement`/named parameters.
- Deserialization of untrusted data (`ObjectInputStream`, Jackson default typing, XStream).
- XXE: `DocumentBuilderFactory`/`SAXParserFactory` without disabling external entities.
- `Runtime.exec` with concatenated strings; path traversal in file downloads.
- Weak crypto (`MD5`, `SHA1`, `DES`, `ECB`), `new Random()` for tokens (use `SecureRandom`).
- Logging user input unsanitized (log injection; Log4Shell-era `${jndi:}` with old log4j).
- Spring Security: `permitAll` too broad, CSRF disabled for cookie-auth apps, actuator endpoints exposed.

## Best practices checklist
- Immutability: `final` fields, `record` for data carriers (Java 16+), `List.of`/`Map.of`.
- Constructor injection; small interfaces; composition over inheritance.
- `Optional` only for return types; annotate nullness (`@Nullable`/JSpecify) and enforce with NullAway.
- try-with-resources for every `AutoCloseable`.
- Checked exceptions for recoverable conditions, unchecked for programming errors; wrap with cause.
- `java.time` (never `Date`/`Calendar`); explicit `ZoneId`, `Clock` injected for testability.
- SLF4J with parameterized messages (`log.info("user {}", id)`), not string concatenation.
- Methods short and single-purpose; avoid static mutable state; packages by feature.

## Idiomatic fixes
```java
// before
Statement st = conn.createStatement();
ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
// after
try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?")) {
    ps.setString(1, name);
    try (ResultSet rs = ps.executeQuery()) { ... }
}

// before: race                                     // after
if (!cache.containsKey(k)) cache.put(k, load(k));   cache.computeIfAbsent(k, this::load);
```

## Testing
- JUnit 5 `@ParameterizedTest` for edge cases; AssertJ for readable assertions.
- Testcontainers for real DB/broker instead of mocks of the persistence layer.
- `jqwik` for property tests; `ArchUnit` to enforce layering rules.
