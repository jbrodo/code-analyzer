# Shell (Bash / POSIX sh)

## Toolchain
| Purpose | Tools |
|---|---|
| Lint | `shellcheck -x script.sh` (follow its SC codes; they link to explanations) |
| Format | `shfmt -d -i 2 .` |
| Tests | `bats`, `shellspec` |
| Debugging | `bash -x script.sh`, `set -x` scoped, `PS4='+ ${BASH_SOURCE}:${LINENO}: '`, `trap 'echo "error at line $LINENO" >&2' ERR` |

## High-signal bug patterns
- **Unquoted variables** (`rm -rf $dir/*` → word splitting & globbing; empty `$dir` deletes `/*`). Quote everything: `"$var"`, `"${arr[@]}"`.
- **Missing strict mode**: no `set -euo pipefail` → failures ignored; but know its traps (`set -e` ignored in conditions, `local x=$(cmd)` masks exit status).
- **Parsing `ls`** output; `for f in $(find ...)` breaking on spaces — use `find -print0 | xargs -0` or `while IFS= read -r -d ''`.
- **`cd` without check** (`cd "$d" || exit 1`).
- **`[` vs `[[`**, `==` in POSIX `sh`, bashisms in `#!/bin/sh` scripts.
- **`read` without `-r`** mangling backslashes; missing `IFS=`.
- **Subshell variable loss**: `cmd | while read …; do count=…; done` (pipeline runs in subshell).
- **Temp files** with fixed names in `/tmp` (races) — use `mktemp` and `trap 'rm -f "$tmp"' EXIT`.
- **Arithmetic/string comparison** mix (`[ "$a" > "$b" ]` is redirection).
- **Exit codes** lost through pipes and `$(...)`.

## Security pitfalls
- `eval` with external data; building commands as strings — use arrays (`cmd=(git commit -m "$msg"); "${cmd[@]}"`).
- Secrets passed as CLI args (visible in `ps`) or echoed with `set -x`.
- `curl | bash` without checksum/signature verification.
- Running with `sudo` broadly; relying on `PATH` in privileged scripts (use absolute paths or set `PATH`).

## Best practices checklist
- Shebang matches the dialect (`#!/usr/bin/env bash`); `set -euo pipefail`; `IFS=$'\n\t'` when appropriate.
- Functions with `local` variables; `main "$@"` at the bottom.
- Use `"$(...)"` not backticks; `printf` over `echo` for portability.
- Validate arguments and print usage; meaningful exit codes; errors to stderr.
- Idempotent operations (`mkdir -p`, `ln -sfn`); dry-run flag for destructive scripts.
- If a script exceeds ~150 lines or needs data structures, consider Python.

## Idiomatic fixes
```bash
# before                         # after
rm -rf $BUILD_DIR/*              rm -rf -- "${BUILD_DIR:?BUILD_DIR not set}"/*
for f in $(ls *.log); do         for f in ./*.log; do [ -e "$f" ] || continue
cd $dir                          cd -- "$dir" || exit 1
tmp=/tmp/out.txt                 tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
```
