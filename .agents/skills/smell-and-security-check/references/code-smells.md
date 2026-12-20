# Code smells catalog

A code smell is a structure that makes code hard to understand, change or test, and that tends to breed bugs. It is not a defect by itself. Report one only when it crosses the threshold **and** you can name its cost (already diverged, caused a bug, sits in a frequently changed file, blocks a test).

Default thresholds are starting points; project linter settings override them. Severity follows `severity-rubric.md`: most smells are `low`/`medium`; a smell is `high` only when it already hides a defect or sits on security-, money- or data-critical code.

## Tools (use what is installed or configured)
- Multi-language: `lizard` (length, CCN, parameters), `jscpd` / PMD CPD (duplication), Semgrep rules, SonarQube/SonarCloud if the project already uses it (read existing results, do not upload code).
- Python: `ruff` (C90, PLR rules), `radon cc/mi`, `pylint`, `vulture` (dead code).
- JS/TS: `eslint` (`complexity`, `max-depth`, `max-params`, `max-lines-per-function`, sonarjs plugin), `knip`/`ts-prune` (dead exports).
- Java/Kotlin: PMD, Checkstyle, SpotBugs, `detekt` (Kotlin), IntelliJ inspections.
- C#: Roslyn analyzers (CA rules), ReSharper inspections. Go: `gocyclo`, `gocognit`, `dupl`, `staticcheck`. Rust: `clippy` (`cognitive_complexity`, `too_many_arguments`). PHP: PHPMD, PHPStan. Ruby: RuboCop Metrics, `reek`, `flay`. Swift: SwiftLint.

## Bloaters
| Smell | Detect | Default threshold | Typical cost | Refactoring |
|---|---|---|---|---|
| Long function | lines, statements | > 50 lines or > 30 statements | Mixed responsibilities, hard to test paths | Extract function, split by step |
| High complexity | cyclomatic (CCN) / cognitive complexity | CCN > 10, cognitive > 15 | Untested branches, bugs on rare paths | Guard clauses, extract, table/polymorphism |
| Deep nesting | max block depth | > 4 | Missed `else` paths | Early return, extract |
| Long parameter list | parameters | > 5 (constructors of value types excepted) | Argument order bugs, boolean flags | Parameter object, builder, split function |
| Large class / module (God class) | lines, methods, fields, distinct responsibilities | > 500 lines or > 20 public methods, or low cohesion (LCOM high) | Every change touches it, merge conflicts | Extract class by responsibility |
| Primitive obsession | strings/ints for ids, money, units, states | repeated validation of the same primitive | Mixed-up ids, unit errors, invalid states | Value object, enum, newtype |
| Data clumps | same 3+ fields passed together | ≥ 3 occurrences | Inconsistent updates | Introduce type |

## Object-orientation and abstraction abusers
| Smell | Detect | Cost | Refactoring |
|---|---|---|---|
| Switch on type / repeated conditionals | same `switch`/`if` chain on a kind field in ≥ 2 places | New case forgotten in one place | Polymorphism, exhaustive enum/sealed match |
| Refused bequest | subclass overrides to throw / no-op | Liskov violation, runtime surprises | Composition, split interface |
| Temporary field | field set only in some flows | Null/uninitialised use | Extract class, pass as argument |
| Speculative generality | abstractions with one implementation and no planned second | Indirection without value | Inline |
| Boolean / flag argument | boolean that selects behaviour | Callers unreadable, combined flags untested | Two functions, enum |

## Change preventers
| Smell | Detect | Cost | Refactoring |
|---|---|---|---|
| Divergent change | one unit changes for unrelated reasons (check `git log` of the file) | Conflicts, regressions | Split by reason to change |
| Shotgun surgery | one change needs edits in many units (co-change in `git log`) | Missed spots | Move behaviour together |
| Duplicated code | clones ≥ 10 lines or ≥ 50 tokens; worse when copies already differ | Fix applied to one copy only | Extract shared function; keep only intentional duplication |

## Couplers
| Smell | Detect | Cost | Refactoring |
|---|---|---|---|
| Feature envy | method uses another object's data more than its own | Logic in the wrong place | Move method |
| Inappropriate intimacy | access to another unit's internals (private via reflection, friend, `_private`) | Breaks on internal change | Narrow interface |
| Message chains | `a.b().c().d()` across ownership boundaries | Coupling to structure | Hide delegate |
| Middle man | class that only delegates | Indirection | Inline |
| Global mutable state / singletons | module-level mutable variables, static mutable fields | Order-dependent tests, races | Inject dependency |

## Dispensables and hygiene
| Smell | Detect | Cost |
|---|---|---|
| Dead code | unused functions/exports/branches (tool or no references) | Misleads readers, kept vulnerable |
| Commented-out code | blocks of code in comments | Noise, stale logic |
| Magic numbers / strings | literals with business meaning repeated | Inconsistent changes |
| Swallowed errors | empty `catch`/`except`, ignored error returns | Silent failure (usually a **bug**: report via code-analysis) |
| Inconsistent naming | same concept with different names | Wrong assumptions |
| Test smells | assertion-free tests, sleeps, shared state, mocks of the unit under test | False confidence |

## How to validate a code smell
1. Measure it (tool output or counted by hand) and quote the number with `path:line-line`.
2. Name the cost: link to a bug, a divergence between copies, the change frequency (`git log --oneline -- <file> | wc -l`), or a missing test it causes.
3. Check whether it is intended (generated code, framework requirement, documented exception, performance-critical code with a comment).
4. Propose the smallest refactoring that removes the cost, and the test that protects it.
