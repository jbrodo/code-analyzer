#!/usr/bin/env python3
"""Detect the languages, build systems and analysis tools of a codebase.

Prints a short report that tells an agent which language guides to read and
which checks it can run. Standard library only; reads file names and a few
small manifest files, never executes project code.

Usage:
    python3 detect_stack.py [PATH] [--json] [--max-files N]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "out",
    "target",
    "bin",
    "obj",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".idea",
    ".vscode",
    "Pods",
    ".next",
    ".nuxt",
    "coverage",
    ".terraform",
    "third_party",
    "deps",
}

# extension -> language guide id (file name in references/languages/)
EXTENSIONS = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript-typescript",
    ".mjs": "javascript-typescript",
    ".cjs": "javascript-typescript",
    ".jsx": "javascript-typescript",
    ".ts": "javascript-typescript",
    ".tsx": "javascript-typescript",
    ".mts": "javascript-typescript",
    ".cts": "javascript-typescript",
    ".vue": "javascript-typescript",
    ".svelte": "javascript-typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".c": "c-cpp",
    ".h": "c-cpp",
    ".cc": "c-cpp",
    ".cpp": "c-cpp",
    ".cxx": "c-cpp",
    ".hpp": "c-cpp",
    ".hh": "c-cpp",
    ".hxx": "c-cpp",
    ".php": "php",
    ".rb": "ruby",
    ".rake": "ruby",
    ".swift": "swift",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
}

# language id for files we recognise but have no dedicated guide for
OTHER_EXTENSIONS = {
    ".scala": "Scala",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    ".hs": "Haskell",
    ".ml": "OCaml",
    ".fs": "F#",
    ".clj": "Clojure",
    ".lua": "Lua",
    ".pl": "Perl",
    ".pm": "Perl",
    ".r": "R",
    ".R": "R",
    ".jl": "Julia",
    ".m": "Objective-C/MATLAB",
    ".mm": "Objective-C++",
    ".groovy": "Groovy",
    ".vb": "VB.NET",
    ".ps1": "PowerShell",
    ".zig": "Zig",
    ".nim": "Nim",
    ".cob": "COBOL",
    ".cbl": "COBOL",
    ".f90": "Fortran",
    ".abap": "ABAP",
    ".sol": "Solidity",
    ".tf": "Terraform/HCL",
}

# marker file -> (language guide id, what it tells us)
MANIFESTS = {
    "pyproject.toml": ("python", "Python project (pyproject)"),
    "setup.py": ("python", "Python package (setup.py)"),
    "requirements.txt": ("python", "pip requirements"),
    "Pipfile": ("python", "Pipenv"),
    "poetry.lock": ("python", "Poetry"),
    "uv.lock": ("python", "uv"),
    "package.json": ("javascript-typescript", "npm package"),
    "tsconfig.json": ("javascript-typescript", "TypeScript"),
    "pnpm-lock.yaml": ("javascript-typescript", "pnpm"),
    "yarn.lock": ("javascript-typescript", "Yarn"),
    "bun.lockb": ("javascript-typescript", "Bun"),
    "deno.json": ("javascript-typescript", "Deno"),
    "pom.xml": ("java", "Maven"),
    "build.gradle": ("java", "Gradle (Groovy DSL)"),
    "build.gradle.kts": ("kotlin", "Gradle (Kotlin DSL)"),
    "go.mod": ("go", "Go module"),
    "Cargo.toml": ("rust", "Cargo"),
    "CMakeLists.txt": ("c-cpp", "CMake"),
    "Makefile": (None, "Make"),
    "meson.build": ("c-cpp", "Meson"),
    "conanfile.txt": ("c-cpp", "Conan"),
    "vcpkg.json": ("c-cpp", "vcpkg"),
    "composer.json": ("php", "Composer"),
    "Gemfile": ("ruby", "Bundler"),
    "Package.swift": ("swift", "Swift Package Manager"),
    "Podfile": ("swift", "CocoaPods"),
    "Dockerfile": (None, "Docker"),
    "docker-compose.yml": (None, "Docker Compose"),
}

MANIFEST_SUFFIXES = {
    ".csproj": ("csharp", ".NET project"),
    ".sln": ("csharp", ".NET solution"),
    ".fsproj": (None, "F# project"),
    ".xcodeproj": ("swift", "Xcode project"),
}

# config file -> tool name
TOOL_CONFIGS = {
    "ruff.toml": "ruff",
    ".ruff.toml": "ruff",
    "mypy.ini": "mypy",
    ".flake8": "flake8",
    ".pylintrc": "pylint",
    "pylintrc": "pylint",
    "pytest.ini": "pytest",
    "tox.ini": "tox",
    ".bandit": "bandit",
    "pyrightconfig.json": "pyright",
    ".eslintrc": "eslint",
    ".eslintrc.js": "eslint",
    ".eslintrc.cjs": "eslint",
    ".eslintrc.json": "eslint",
    ".eslintrc.yml": "eslint",
    "eslint.config.js": "eslint",
    "eslint.config.mjs": "eslint",
    "eslint.config.cjs": "eslint",
    "eslint.config.ts": "eslint",
    "biome.json": "biome",
    "biome.jsonc": "biome",
    ".prettierrc": "prettier",
    "jest.config.js": "jest",
    "jest.config.ts": "jest",
    "vitest.config.ts": "vitest",
    "vitest.config.js": "vitest",
    "playwright.config.ts": "playwright",
    "checkstyle.xml": "checkstyle",
    "pmd.xml": "pmd",
    "spotbugs-exclude.xml": "spotbugs",
    "detekt.yml": "detekt",
    ".editorconfig": "editorconfig",
    ".golangci.yml": "golangci-lint",
    ".golangci.yaml": "golangci-lint",
    ".golangci.toml": "golangci-lint",
    "clippy.toml": "clippy",
    "rustfmt.toml": "rustfmt",
    "deny.toml": "cargo-deny",
    ".clang-tidy": "clang-tidy",
    ".clang-format": "clang-format",
    "phpstan.neon": "phpstan",
    "phpstan.neon.dist": "phpstan",
    "psalm.xml": "psalm",
    "phpunit.xml": "phpunit",
    "phpunit.xml.dist": "phpunit",
    ".php-cs-fixer.php": "php-cs-fixer",
    ".rubocop.yml": "rubocop",
    ".swiftlint.yml": "swiftlint",
    ".sqlfluff": "sqlfluff",
    ".shellcheckrc": "shellcheck",
    ".semgrep.yml": "semgrep",
    ".pre-commit-config.yaml": "pre-commit",
    "sonar-project.properties": "sonarqube",
    ".gitleaks.toml": "gitleaks",
    "Directory.Build.props": "msbuild-props",
    ".globalconfig": "roslyn-analyzers",
    "stylecop.json": "stylecop",
}

CI_PATHS = [
    ".github/workflows",
    ".gitlab-ci.yml",
    "Jenkinsfile",
    ".circleci",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    ".travis.yml",
]

# Suggested commands per language guide. {tools} detected tools are used to
# prefer what the project already configured.
COMMANDS = {
    "python": {
        "lint": ["ruff check .", "pylint <pkg>"],
        "types": ["mypy .", "pyright"],
        "test": ["pytest -q"],
        "security": ["bandit -r . -q", "pip-audit"],
    },
    "javascript-typescript": {
        "lint": ["npx eslint .", "npx biome check ."],
        "types": ["npx tsc --noEmit"],
        "test": ["npm test", "npx vitest run", "npx jest"],
        "security": ["npm audit --omit=dev"],
    },
    "java": {
        "lint": ["mvn -q checkstyle:check pmd:check", "./gradlew check"],
        "types": ["mvn -q compile", "./gradlew compileJava"],
        "test": ["mvn -q test", "./gradlew test"],
        "security": ["mvn spotbugs:check", "mvn org.owasp:dependency-check-maven:check"],
    },
    "kotlin": {
        "lint": ["./gradlew detekt", "ktlint"],
        "types": ["./gradlew compileKotlin"],
        "test": ["./gradlew test"],
        "security": ["./gradlew dependencyCheckAnalyze"],
    },
    "csharp": {
        "lint": ["dotnet format --verify-no-changes", "dotnet build -warnaserror"],
        "types": ["dotnet build"],
        "test": ["dotnet test"],
        "security": ["dotnet list package --vulnerable --include-transitive"],
    },
    "go": {
        "lint": ["go vet ./...", "golangci-lint run", "staticcheck ./..."],
        "types": ["go build ./..."],
        "test": ["go test -race ./..."],
        "security": ["govulncheck ./...", "gosec ./..."],
    },
    "rust": {
        "lint": ["cargo clippy --all-targets -- -D warnings", "cargo fmt --check"],
        "types": ["cargo check --all-targets"],
        "test": ["cargo test"],
        "security": ["cargo audit", "cargo deny check"],
    },
    "c-cpp": {
        "lint": [
            "clang-tidy <files> -p build",
            "cppcheck --enable=warning,performance,portability .",
        ],
        "types": ["cmake --build build (with -Wall -Wextra -Werror)"],
        "test": ["ctest --test-dir build"],
        "security": ["build with -fsanitize=address,undefined and run tests"],
    },
    "php": {
        "lint": ["vendor/bin/php-cs-fixer fix --dry-run --diff", "php -l <file>"],
        "types": ["vendor/bin/phpstan analyse", "vendor/bin/psalm"],
        "test": ["vendor/bin/phpunit"],
        "security": ["composer audit"],
    },
    "ruby": {
        "lint": ["bundle exec rubocop"],
        "types": ["bundle exec srb tc", "bundle exec steep check"],
        "test": ["bundle exec rspec", "bundle exec rake test"],
        "security": ["bundle exec brakeman", "bundle audit check --update"],
    },
    "swift": {
        "lint": ["swiftlint"],
        "types": ["swift build"],
        "test": ["swift test"],
        "security": ["review Package.resolved against advisories"],
    },
    "sql": {
        "lint": ["sqlfluff lint ."],
        "types": [],
        "test": [],
        "security": ["grep for string-built queries in the host language"],
    },
    "shell": {
        "lint": ["shellcheck <files>", "shfmt -d ."],
        "types": [],
        "test": ["bats test/"],
        "security": [],
    },
}

CROSS_LANGUAGE = ["semgrep --config auto", "gitleaks detect --no-banner", "trivy fs ."]


def scan(root: Path, max_files: int) -> dict:
    lang_files: Counter[str] = Counter()
    other_files: Counter[str] = Counter()
    manifests: list[dict] = []
    tools: set[str] = set()
    test_dirs: set[str] = set()
    seen = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d in {".github", ".circleci"} or (d not in SKIP_DIRS and not d.startswith("."))
        ]
        rel_dir = Path(dirpath).relative_to(root)
        if any(p in {"test", "tests", "spec", "__tests__", "testing"} for p in rel_dir.parts):
            test_dirs.add(str(rel_dir.parts[0]) if rel_dir.parts else ".")
        for d in list(dirnames):
            for suf, (lang, desc) in MANIFEST_SUFFIXES.items():
                if d.endswith(suf):
                    manifests.append({"path": str(rel_dir / d), "language": lang, "kind": desc})
        for name in filenames:
            seen += 1
            if seen > max_files:
                truncated = True
                break
            rel = rel_dir / name
            ext = Path(name).suffix
            if ext in EXTENSIONS:
                lang_files[EXTENSIONS[ext]] += 1
            elif ext in OTHER_EXTENSIONS:
                other_files[OTHER_EXTENSIONS[ext]] += 1
            if name in MANIFESTS:
                lang, desc = MANIFESTS[name]
                manifests.append({"path": str(rel), "language": lang, "kind": desc})
            for suf, (lang, desc) in MANIFEST_SUFFIXES.items():
                if name.endswith(suf):
                    manifests.append({"path": str(rel), "language": lang, "kind": desc})
            if name in TOOL_CONFIGS:
                tools.add(TOOL_CONFIGS[name])
            if name == "pyproject.toml":
                tools.update(_pyproject_tools(Path(dirpath) / name))
            if name == "package.json":
                tools.update(_package_json_tools(Path(dirpath) / name))
        if truncated:
            break

    ci = [p for p in CI_PATHS if (root / p).exists()]
    languages = [
        {"id": lang, "files": n, "guide": f"references/languages/{lang}.md"}
        for lang, n in lang_files.most_common()
    ]
    other = [{"language": lang, "files": n} for lang, n in other_files.most_common()]
    commands = {}
    for entry in languages:
        cmds = COMMANDS.get(entry["id"], {})
        commands[entry["id"]] = {k: v for k, v in cmds.items() if v}
    candidates = {c.split()[0] for cmds in commands.values() for v in cmds.values() for c in v}
    candidates |= {c.split()[0] for c in CROSS_LANGUAGE}
    installed = sorted(c for c in candidates if shutil.which(c))
    return {
        "root": str(root),
        "languages": languages,
        "other_languages": other,
        "use_generic_guide": bool(other),
        "manifests": manifests,
        "configured_tools": sorted(tools),
        "test_locations": sorted(test_dirs),
        "ci": ci,
        "suggested_commands": commands,
        "cross_language_commands": CROSS_LANGUAGE,
        "executables_on_path": installed,
        "files_scanned": min(seen, max_files),
        "truncated": truncated,
    }


def _pyproject_tools(path: Path) -> set[str]:
    found = set()
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")[:200_000]
    except OSError:
        return found
    for tool in (
        "ruff",
        "mypy",
        "pytest",
        "black",
        "isort",
        "pylint",
        "pyright",
        "bandit",
        "coverage",
    ):
        if f"[tool.{tool}" in text:
            found.add(tool)
    return found


def _package_json_tools(path: Path) -> set[str]:
    found = set()
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except OSError, ValueError:
        return found
    deps = {}
    for key in ("dependencies", "devDependencies", "peerDependencies"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])
    for name in (
        "eslint",
        "typescript",
        "jest",
        "vitest",
        "mocha",
        "prettier",
        "@biomejs/biome",
        "playwright",
        "@playwright/test",
        "cypress",
        "react",
        "vue",
        "svelte",
        "next",
        "express",
        "fastify",
        "@nestjs/core",
        "@angular/core",
    ):
        if name in deps:
            found.add(name.split("/")[-1] if name.startswith("@") else name)
    return found


def to_markdown(info: dict) -> str:
    out = [f"# Stack report for `{info['root']}`", ""]
    if info["languages"]:
        out.append("## Languages (read these guides)")
        for entry in info["languages"]:
            out.append(f"- **{entry['id']}** — {entry['files']} files → `{entry['guide']}`")
    if info["other_languages"]:
        out.append("")
        out.append("## Other languages (use `references/languages/generic.md`)")
        for entry in info["other_languages"]:
            out.append(f"- {entry['language']} — {entry['files']} files")
    if info["manifests"]:
        out.append("")
        out.append("## Build / package manifests")
        for m in info["manifests"][:30]:
            out.append(f"- `{m['path']}` — {m['kind']}")
    out.append("")
    out.append("## Tools already configured by the project")
    out.append(", ".join(info["configured_tools"]) or "none detected")
    out.append("")
    out.append(
        f"**Tests:** {', '.join(info['test_locations']) or 'no test directory detected'}   "
        f"**CI:** {', '.join(info['ci']) or 'none detected'}"
    )
    out.append("")
    out.append("## Suggested checks (prefer the project's own scripts/config when present)")
    for lang, cmds in info["suggested_commands"].items():
        out.append(f"- **{lang}**")
        for kind, items in cmds.items():
            out.append(f"  - {kind}: " + " | ".join(f"`{c}`" for c in items))
    out.append(
        "- **any language:** " + " | ".join(f"`{c}`" for c in info["cross_language_commands"])
    )
    out.append("")
    out.append(
        "**Executables available on PATH:** "
        + (", ".join(info["executables_on_path"]) or "none of the suggested tools")
    )
    if info["truncated"]:
        out.append("")
        out.append(f"_Scan stopped after {info['files_scanned']} files; counts are partial._")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    parser.add_argument("--max-files", type=int, default=50_000)
    args = parser.parse_args(argv)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    info = scan(root, args.max_files)
    print(json.dumps(info, indent=2) if args.json else to_markdown(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
