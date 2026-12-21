# Architectural smells catalog

An architectural smell is a property of the **dependency structure** between modules (packages, namespaces, directories, services, libraries): it spreads change, blocks reuse and testing, or erodes a declared architecture. It is always about two or more units and their edges.

Unit of analysis: use the language's module unit (Python package, Java/Kotlin package, C# namespace or project, Go package, Rust crate/module, JS/TS directory or workspace package, PHP namespace, Ruby/Rails component). State which one you used.

## Tools (use what is installed or configured)
- This skill: `python3 scripts/dependency_graph.py <repo-root>` (imports for Python, JS/TS, Java, Kotlin, C#, Go, Rust, PHP, Ruby, Swift, C/C++; cycles, fan-in/out, instability, hubs; `--layers` for layer rules; `--depth N` to group modules).
- Python: `import-linter`, `pydeps`. JS/TS: `dependency-cruiser`, `madge --circular`, Nx `enforce-module-boundaries`. Java/Kotlin: ArchUnit tests, `jdeps`, Gradle module graph. C#: NetArchTest, `dotnet list reference`. Go: `go list -deps`, `go mod graph`. PHP: `deptrac`. Rust: `cargo modules`, `cargo tree`. Multi-language: Arcan, Designite, Structure101, SonarQube architecture rules (read existing results only).
- Change coupling: `git log --format= --name-only` co-change analysis (files that always change together across module boundaries).

## Catalog

| Smell | Definition | Detect | Default threshold | Severity guide |
|---|---|---|---|---|
| **Cyclic dependency** | Two or more modules depend on each other directly or transitively | Strongly connected components in the import graph | Any cycle between modules (cycles inside one module are a code smell at most) | `medium`; `high` if it crosses layers or prevents separate build/deploy |
| **Layer violation** | A lower layer imports a higher one, or a layer is skipped against the rules (e.g. domain → infrastructure, UI → repository) | Edges against the declared layer order (`--layers`) | Any edge against a declared rule | `high` when the domain depends on frameworks/I/O; else `medium` |
| **Hub-like dependency** | A module with both high fan-in and high fan-out: everything passes through it | fan-in and fan-out both in the top 10 % or both > 10 | — | `medium` |
| **God component** | A module much larger than its peers with many unrelated responsibilities | size (LOC, files) > 3× median of modules and mixed concerns | — | `medium` |
| **Unstable dependency** | A stable module depends on a less stable one (instability I = Ce / (Ca + Ce)) | Edge A → B with I(B) > I(A) + 0.3 | difference > 0.3 | `low`/`medium` |
| **Scattered functionality / shotgun architecture** | One concern implemented across many modules | Co-change in git across ≥ 3 modules, or the same concern (auth checks, retries, serialization) reimplemented | ≥ 3 modules | `medium` |
| **Leaky abstraction / implementation exposure** | A module's public API exposes its internals (ORM entities, driver types, HTTP types) to callers | Public signatures returning framework/DB types across a boundary | — | `medium` |
| **Dependency on concretions** | High-level policy imports concrete adapters instead of interfaces/ports | Domain/service modules importing DB, HTTP, SDK packages | — | `medium` |
| **Shared mutable database / data coupling** | Several services or modules write the same tables or files directly | Same table names in writes across modules/services | — | `high` for services |
| **Ambiguous / bloated interface** | One interface used by many clients that each need a small part | Interface with > 15 members, clients use < 30 % | — | `low` |
| **Dense structure** | The whole graph is highly connected; no visible layering | Edges / possible edges high; many cycles | — | `medium` |
| **Microservice smells** (when services exist) | Synchronous call chains, shared libraries with domain logic, no API gateway/versioning, chatty services, shared DB | Service call graph, client libraries, deployment configs | — | `medium`–`high` |

## How to validate an architectural smell
1. Name the units and the edges. For each edge give one evidence `path:line` (import, call, configuration).
2. Check the declared architecture: is the edge allowed? An ADR that accepts it makes it an **accepted** item, not a finding.
3. Name the cost: what cannot be built, tested, deployed or changed independently; which past changes it made harder (co-change counts).
4. Propose the restructuring with the smallest blast radius: invert a dependency with an interface/port, move a type to the lower module, split a module, introduce an event, or merge two modules that are really one.
5. Propose a guard that prevents regression: an ArchUnit/import-linter/dependency-cruiser/deptrac rule, or `scripts/dependency_graph.py --fail-on-cycles` in CI.

## Reading `dependency_graph.py` output
- **Cycles** are listed as module lists; an edge with its first import location is shown for each step.
- **Instability** I = Ce / (Ca + Ce): 0 = stable (many depend on it, it depends on few), 1 = unstable. Stable modules should be abstract; dependencies should point towards stability.
- The script resolves imports by text, not by a compiler: dynamic imports, dependency injection by name and code generation are invisible to it, and aliases can be missed. Confirm each reported edge in the source before reporting it.
