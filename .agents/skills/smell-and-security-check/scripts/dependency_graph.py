#!/usr/bin/env python3
"""Build the internal module dependency graph of a codebase and report
architectural smells: dependency cycles, hub-like modules, god components,
unstable dependencies and (with --layers) layer violations.

Standard library only; reads source files as text and never executes project
code. Imports are resolved by pattern matching, not by a compiler, so dynamic
imports, dependency injection by name and generated code are not seen:
confirm every reported edge in the source.

Languages: Python, JavaScript/TypeScript, Java, Kotlin, C#, Go, Rust, PHP,
Ruby, Swift, C/C++.

Usage:
    python3 dependency_graph.py [PATH] [--depth N] [--layers SPEC]
                                [--json] [--fail-on-cycles] [--max-files N]

Module unit: the declared package/namespace for Java, Kotlin, C# and PHP;
the directory (relative to PATH) for the other languages. --depth N keeps
only the first N segments, to look at coarser modules.

--layers lists layers from the outermost (may depend on everything below)
to the innermost (depends on nothing above), comma-separated. Each item is
`name` (matches modules having `name` as a path or package segment) or
`name=glob|glob` (fnmatch on the module name), e.g.
    --layers "api,service,domain"
    --layers "web=*controller*|*web*,app=*service*,domain=*domain*|*model*"
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from collections import defaultdict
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

LANG_BY_EXT = {
    ".py": "python",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mts": "js",
    ".cts": "js",
    ".vue": "js",
    ".svelte": "js",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".php": "php",
    ".rb": "ruby",
    ".swift": "swift",
    ".c": "c",
    ".h": "c",
    ".cc": "c",
    ".cpp": "c",
    ".cxx": "c",
    ".hpp": "c",
    ".hh": "c",
    ".hxx": "c",
}
STDLIB = set(getattr(sys, "stdlib_module_names", ()))
JS_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"]

RE = {
    "py_import": re.compile(r"^\s*import\s+([\w.]+(?:\s*,\s*[\w.]+)*)"),
    "py_from": re.compile(r"^\s*from\s+(\.*[\w.]*)\s+import\b"),
    "js": re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"]+)['"]"""),
    "jvm_pkg": re.compile(r"^\s*package\s+([\w.]+)"),
    "jvm_import": re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)(\.\*)?"),
    "cs_ns": re.compile(r"^\s*namespace\s+([\w.]+)"),
    "cs_using": re.compile(r"^\s*(?:global\s+)?using\s+(?:static\s+)?(?:\w+\s*=\s*)?([\w.]+)\s*;"),
    "go_single": re.compile(r'^\s*import\s+(?:[\w.]+\s+)?"([^"]+)"'),
    "go_block_item": re.compile(r'^\s*(?:[\w.]+\s+)?"([^"]+)"'),
    "go_mod": re.compile(r"^\s*module\s+(\S+)", re.M),
    "rust": re.compile(r"^\s*(?:pub(?:\([\w:]+\))?\s+)?use\s+(crate|super|self)((?:::\w+)*)"),
    "php_ns": re.compile(r"^\s*namespace\s+([\w\\]+)\s*[;{]"),
    "php_use": re.compile(r"^\s*use\s+(?:function\s+|const\s+)?([\w\\]+)"),
    "rb_rel": re.compile(r"""^\s*require_relative\s*\(?\s*['"]([^'"]+)['"]"""),
    "rb_req": re.compile(r"""^\s*require\s*\(?\s*['"]([^'"]+)['"]"""),
    "swift": re.compile(
        r"^\s*(?:@testable\s+)?import\s+(?:class\s+|struct\s+|enum\s+|func\s+)?(\w+)"
    ),
    "c_inc": re.compile(r'^\s*#\s*include\s*"([^"]+)"'),
}


def walk(root: Path, max_files: int) -> list[Path]:
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix in LANG_BY_EXT:
                files.append(p)
                if len(files) >= max_files:
                    return files
    return files


def read(p: Path) -> list[str]:
    try:
        return p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("//", "#!", "/*", "*", "--")) or (
        s.startswith("#") and not s.startswith("#include") and not s.startswith("# include")
    )


class Graph:
    def __init__(self, root: Path, depth: int | None):
        self.root = root
        self.depth = depth
        self.edges: dict[tuple[str, str], dict] = {}
        self.module_files: dict[str, set[str]] = defaultdict(set)
        self.module_lines: dict[str, int] = defaultdict(int)

    def cut(self, module: str) -> str:
        if not self.depth:
            return module
        sep = "/" if "/" in module else "."
        return sep.join(module.split(sep)[: self.depth])

    def add_file(self, module: str, rel: str, lines: int) -> None:
        m = self.cut(module)
        self.module_files[m].add(rel)
        self.module_lines[m] += lines

    def add_edge(self, src: str, dst: str, where: str) -> None:
        a, b = self.cut(src), self.cut(dst)
        if a == b:
            return
        e = self.edges.setdefault((a, b), {"count": 0, "where": where})
        e["count"] += 1


def dir_module(root: Path, p: Path) -> str:
    rel = p.parent.relative_to(root).as_posix()
    return rel if rel != "." else "(root)"


def build(root: Path, depth: int | None, max_files: int) -> tuple[Graph, int]:
    files = walk(root, max_files)
    g = Graph(root, depth)
    rels = {p: p.relative_to(root).as_posix() for p in files}
    contents = {p: read(p) for p in files}

    # --- indexes for resolution -------------------------------------------
    py_index: dict[str, Path] = {}  # dotted suffixes -> file
    jvm_pkgs: dict[str, set[Path]] = defaultdict(set)
    cs_ns: dict[str, set[Path]] = defaultdict(set)
    php_ns: dict[str, set[Path]] = defaultdict(set)
    declared: dict[Path, str] = {}
    path_set = {rels[p]: p for p in files}
    basename_index: dict[str, list[Path]] = defaultdict(list)
    for p in files:
        lang = LANG_BY_EXT[p.suffix]
        basename_index[p.name].append(p)
        if lang == "python":
            # dotted name relative to the package root (first ancestor without
            # __init__.py) and relative to the repository root
            pkg_root = p.parent
            while (pkg_root / "__init__.py").is_file() and pkg_root != root:
                pkg_root = pkg_root.parent
            for base in {pkg_root, root}:
                parts = list(p.relative_to(base).with_suffix("").parts)
                if parts and parts[-1] == "__init__":
                    parts = parts[:-1]
                if parts:
                    py_index.setdefault(".".join(parts), p)
        elif lang in ("java", "kotlin"):
            for line in contents[p][:80]:
                m = RE["jvm_pkg"].match(line)
                if m:
                    declared[p] = m.group(1)
                    jvm_pkgs[m.group(1)].add(p)
                    break
        elif lang == "csharp":
            for line in contents[p]:
                m = RE["cs_ns"].match(line)
                if m:
                    declared[p] = m.group(1)
                    cs_ns[m.group(1)].add(p)
                    break
        elif lang == "php":
            for line in contents[p][:80]:
                m = RE["php_ns"].match(line)
                if m:
                    declared[p] = m.group(1)
                    php_ns[m.group(1)].add(p)
                    break

    go_mods: list[tuple[str, Path]] = []
    for gm in root.rglob("go.mod"):
        if any(part in SKIP_DIRS for part in gm.relative_to(root).parts):
            continue
        m = RE["go_mod"].search(gm.read_text(encoding="utf-8", errors="replace"))
        if m:
            go_mods.append((m.group(1), gm.parent))

    def module_of(p: Path) -> str:
        return declared.get(p) or dir_module(root, p)

    def py_target(p: Path, spec: str) -> Path | None:
        if spec.startswith("."):
            level = len(spec) - len(spec.lstrip("."))
            base = p.parent
            for _ in range(level - 1):
                base = base.parent
            rest = spec.lstrip(".")
            cand = base.joinpath(*rest.split(".")) if rest else base
            for c in (cand.with_suffix(".py"), cand / "__init__.py"):
                if c in rels:
                    return c
            return None
        parts = spec.split(".")
        if parts[0] in STDLIB:
            return None
        for i in range(len(parts), 0, -1):
            hit = py_index.get(".".join(parts[:i]))
            if hit:
                return hit
        return None

    def js_target(p: Path, spec: str) -> Path | None:
        if not spec.startswith("."):
            return None
        base = (p.parent / spec).resolve()
        try:
            base.relative_to(root)
        except ValueError:
            return None
        cands = (
            [base]
            + [base.with_name(base.name + e) for e in JS_EXTS]
            + [base / ("index" + e) for e in JS_EXTS]
        )
        for c in cands:
            if c.is_file() and c in rels:
                return c
        return None

    total_edges_seen = 0
    for p in files:
        lang = LANG_BY_EXT[p.suffix]
        src_mod = module_of(p)
        lines = contents[p]
        g.add_file(src_mod, rels[p], len(lines))
        in_go_block = False

        def link(
            target_mod: str | None,
            n: int,
            *,
            src_mod: str = src_mod,
            rel: str = rels[p],
        ) -> None:
            nonlocal total_edges_seen
            if target_mod:
                total_edges_seen += 1
                g.add_edge(src_mod, target_mod, f"{rel}:{n}")

        for n, line in enumerate(lines, 1):
            if lang == "go":
                s = line.strip()
                if in_go_block:
                    if s.startswith(")"):
                        in_go_block = False
                        continue
                    m = RE["go_block_item"].match(line)
                elif s.startswith("import (") or s == "import(":
                    in_go_block = True
                    continue
                else:
                    m = RE["go_single"].match(line)
                if m:
                    imp = m.group(1)
                    for mod_path, mod_dir in go_mods:
                        if imp == mod_path or imp.startswith(mod_path + "/"):
                            d = mod_dir / imp[len(mod_path) :].lstrip("/")
                            if d.is_dir():
                                rel = d.relative_to(root).as_posix()
                                link(rel if rel != "." else "(root)", n)
                            break
                continue
            if is_comment(line):
                continue
            if lang == "python":
                m = RE["py_from"].match(line)
                specs = [m.group(1)] if m else []
                m2 = RE["py_import"].match(line)
                if m2 and not m:
                    specs = [s.strip() for s in m2.group(1).split(",")]
                if m and set(m.group(1)) == {"."}:
                    names = re.findall(r"\w+", line.split("import", 1)[1])
                    specs = [m.group(1) + nm for nm in names] or specs
                for spec in specs:
                    t = py_target(p, spec)
                    if t:
                        link(module_of(t), n)
            elif lang == "js":
                for spec in RE["js"].findall(line):
                    t = js_target(p, spec)
                    if t:
                        link(module_of(t), n)
            elif lang in ("java", "kotlin"):
                m = RE["jvm_import"].match(line)
                if m:
                    name = m.group(1)
                    if m.group(2) and name in jvm_pkgs:
                        link(name, n)
                    else:
                        parts = name.split(".")
                        for i in range(len(parts) - 1, 0, -1):
                            pkg = ".".join(parts[:i])
                            if pkg in jvm_pkgs:
                                link(pkg, n)
                                break
            elif lang == "csharp":
                m = RE["cs_using"].match(line)
                if m and m.group(1) in cs_ns:
                    link(m.group(1), n)
            elif lang == "php":
                m = RE["php_use"].match(line)
                if m:
                    parts = m.group(1).strip("\\").split("\\")
                    for i in range(len(parts) - 1, 0, -1):
                        ns = "\\".join(parts[:i])
                        if ns in php_ns:
                            link(ns, n)
                            break
            elif lang == "rust":
                m = RE["rust"].match(line)
                if m:
                    head, rest = m.group(1), [s for s in m.group(2).split("::") if s]
                    src_root = next((a for a in [p.parent, *p.parents] if a.name == "src"), None)
                    if head == "crate" and src_root:
                        base = src_root
                    elif head == "super":
                        base = p.parent.parent if p.name == "mod.rs" else p.parent
                    else:
                        base = (
                            p.parent
                            if p.name in ("mod.rs", "lib.rs", "main.rs")
                            else p.with_suffix("")
                        )
                    best = None
                    cur = base
                    for seg in rest:
                        cur = cur / seg
                        for c in (cur.with_suffix(".rs"), cur / "mod.rs"):
                            if c in rels:
                                best = c
                    if best:
                        link(module_of(best), n)
            elif lang == "ruby":
                m = RE["rb_rel"].match(line)
                if m:
                    c = (p.parent / m.group(1)).resolve()
                    c = c if c.suffix == ".rb" else c.with_name(c.name + ".rb")
                    if c in rels:
                        link(module_of(c), n)
                    continue
                m = RE["rb_req"].match(line)
                if m:
                    for base in (root / "lib", root / "app", root):
                        c = base / (m.group(1) + ".rb")
                        if c in rels:
                            link(module_of(c), n)
                            break
            elif lang == "swift":
                m = RE["swift"].match(line)
                if m:
                    d = root / "Sources" / m.group(1)
                    if d.is_dir():
                        link(d.relative_to(root).as_posix(), n)
            elif lang == "c":
                m = RE["c_inc"].match(line)
                if m:
                    inc = m.group(1)
                    c = (p.parent / inc).resolve()
                    if c in rels:
                        link(module_of(c), n)
                    elif inc in path_set:
                        link(module_of(path_set[inc]), n)
                    else:
                        hits = [
                            h
                            for h in basename_index.get(Path(inc).name, [])
                            if rels[h].endswith(inc)
                        ]
                        if len(hits) == 1:
                            link(module_of(hits[0]), n)
    return g, len(files)


# --- analysis -------------------------------------------------------------


def sccs(nodes: list[str], adj: dict[str, set[str]]) -> list[list[str]]:
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on: set[str] = set()
    stack: list[str] = []
    out: list[list[str]] = []
    counter = 0
    for start in nodes:
        if start in index:
            continue
        work = [(start, iter(sorted(adj.get(start, ()))))]
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on.add(start)
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(sorted(adj.get(w, ())))))
                    advanced = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    out.append(sorted(comp))
    return out


def shortest_cycle(comp: list[str], adj: dict[str, set[str]]) -> list[str]:
    members = set(comp)
    best: list[str] = []
    for start in comp:
        prev = {start: None}
        queue = [start]
        found = None
        while queue and not found:
            nxt = []
            for v in queue:
                for w in sorted(adj.get(v, ())):
                    if w not in members:
                        continue
                    if w == start:
                        found = v
                        break
                    if w not in prev:
                        prev[w] = v
                        nxt.append(w)
                if found:
                    break
            queue = nxt
        if found:
            path = [found]
            while prev[path[-1]] is not None:
                path.append(prev[path[-1]])
            path.reverse()
            if not best or len(path) < len(best):
                best = path
    return best + best[:1]


def parse_layers(spec: str) -> list[tuple[str, list[str] | None]]:
    layers = []
    for item in [s.strip() for s in spec.split(",") if s.strip()]:
        if "=" in item:
            name, globs = item.split("=", 1)
            layers.append((name.strip(), [g.strip() for g in globs.split("|") if g.strip()]))
        else:
            layers.append((item, None))
    return layers


def layer_of(module: str, layers: list[tuple[str, list[str] | None]]) -> int | None:
    segs = set(re.split(r"[/.\\]", module.lower()))
    for i, (name, globs) in enumerate(layers):
        if globs is None and name.lower() in segs:
            return i
        if globs and any(fnmatch.fnmatch(module.lower(), g.lower()) for g in globs):
            return i
    return None


def analyse(g: Graph, layers_spec: str | None) -> dict:
    nodes = sorted(set(g.module_files) | {a for a, _ in g.edges} | {b for _, b in g.edges})
    adj: dict[str, set[str]] = defaultdict(set)
    rev: dict[str, set[str]] = defaultdict(set)
    for a, b in g.edges:
        adj[a].add(b)
        rev[b].add(a)
    metrics = {}
    for n in nodes:
        ca, ce = len(rev[n]), len(adj[n])
        metrics[n] = {
            "files": len(g.module_files.get(n, ())),
            "lines": g.module_lines.get(n, 0),
            "fan_in": ca,
            "fan_out": ce,
            "instability": round(ce / (ca + ce), 2) if ca + ce else None,
        }

    cycles = []
    for comp in sccs(nodes, adj):
        path = shortest_cycle(comp, adj)
        cycles.append(
            {
                "modules": comp,
                "cycle": path,
                "edges": [
                    {"from": a, "to": b, "where": g.edges[(a, b)]["where"]}
                    for a, b in zip(path, path[1:], strict=False)
                ],
            }
        )

    connected = [m for m in metrics.values() if m["fan_in"] + m["fan_out"]]

    def pct(key: str) -> float:
        vals = sorted(m[key] for m in connected) or [0]
        return vals[int(0.9 * (len(vals) - 1))]

    hub_in, hub_out = max(5, pct("fan_in")), max(5, pct("fan_out"))
    hubs = [n for n, m in metrics.items() if m["fan_in"] >= hub_in and m["fan_out"] >= hub_out]

    sizes = sorted(m["lines"] for m in metrics.values() if m["lines"])
    median = sizes[len(sizes) // 2] if sizes else 0
    gods = [
        n for n, m in metrics.items() if len(sizes) >= 4 and m["lines"] >= max(3 * median, 1000)
    ]

    unstable = []
    for (a, b), e in sorted(g.edges.items()):
        ia, ib = metrics[a]["instability"], metrics[b]["instability"]
        if ia is not None and ib is not None and ib > ia + 0.3 and metrics[a]["fan_in"] >= 2:
            unstable.append({"from": a, "to": b, "I_from": ia, "I_to": ib, "where": e["where"]})

    violations = []
    unassigned = []
    if layers_spec:
        layers = parse_layers(layers_spec)
        lay = {n: layer_of(n, layers) for n in nodes}
        unassigned = [n for n, layer in lay.items() if layer is None]
        for (a, b), e in sorted(g.edges.items()):
            la, lb = lay[a], lay[b]
            if la is not None and lb is not None and lb < la:
                violations.append(
                    {
                        "from": a,
                        "from_layer": layers[la][0],
                        "to": b,
                        "to_layer": layers[lb][0],
                        "where": e["where"],
                        "count": e["count"],
                    }
                )

    return {
        "modules": metrics,
        "edges": [{"from": a, "to": b, **e} for (a, b), e in sorted(g.edges.items())],
        "cycles": cycles,
        "hubs": sorted(hubs),
        "hub_thresholds": {"fan_in": hub_in, "fan_out": hub_out},
        "god_components": sorted(gods),
        "median_module_lines": median,
        "unstable_dependencies": unstable,
        "layer_violations": violations,
        "modules_without_layer": unassigned,
    }


def print_report(root: Path, n_files: int, r: dict, top: int) -> None:
    mods = r["modules"]
    print(f"# Dependency graph: {root}")
    print(
        f"{n_files} source files, {len(mods)} modules, "
        f"{len(r['edges'])} internal dependency edges\n"
    )

    print(f"## Cycles ({len(r['cycles'])})")
    for i, c in enumerate(r["cycles"], 1):
        print(f"{i}. {len(c['modules'])} modules: {', '.join(c['modules'])}")
        for e in c["edges"]:
            print(f"   {e['from']} -> {e['to']}  ({e['where']})")
    if not r["cycles"]:
        print("none")

    if r["layer_violations"] or r["modules_without_layer"]:
        print(f"\n## Layer violations ({len(r['layer_violations'])})")
        for v in r["layer_violations"]:
            print(
                f"- {v['from']} [{v['from_layer']}] -> {v['to']} "
                f"[{v['to_layer']}]  ({v['where']}, {v['count']} imports)"
            )
        if r["modules_without_layer"]:
            print(f"modules matching no layer: {', '.join(r['modules_without_layer'][:20])}")

    t = r["hub_thresholds"]
    print(f"\n## Hub-like modules (fan-in >= {t['fan_in']} and fan-out >= {t['fan_out']})")
    print(
        "\n".join(
            f"- {h}: fan-in {mods[h]['fan_in']}, fan-out {mods[h]['fan_out']}" for h in r["hubs"]
        )
        or "none"
    )

    print(f"\n## God components (lines >= 3x median {r['median_module_lines']} and >= 1000)")
    print(
        "\n".join(
            f"- {gname}: {mods[gname]['lines']} lines in {mods[gname]['files']} files"
            for gname in r["god_components"]
        )
        or "none"
    )

    print(
        f"\n## Unstable dependencies ({len(r['unstable_dependencies'])}, "
        "stable module -> much less stable one)"
    )
    for u in r["unstable_dependencies"][:top]:
        print(f"- {u['from']} (I={u['I_from']}) -> {u['to']} (I={u['I_to']})  ({u['where']})")
    if not r["unstable_dependencies"]:
        print("none")

    print(f"\n## Modules by coupling (top {top})")
    print("| module | files | lines | fan-in | fan-out | instability |")
    print("|---|---|---|---|---|---|")
    ranked = sorted(mods.items(), key=lambda kv: -(kv[1]["fan_in"] + kv[1]["fan_out"]))
    for name, m in ranked[:top]:
        inst = "-" if m["instability"] is None else m["instability"]
        print(f"| {name} | {m['files']} | {m['lines']} | {m['fan_in']} | {m['fan_out']} | {inst} |")
    print(
        "\nEdges are found by pattern matching: confirm each one in the source before reporting it."
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--depth", type=int, default=None, help="keep only the first N module segments")
    ap.add_argument(
        "--layers", default=None, help="layers from outermost to innermost, comma-separated"
    )
    ap.add_argument("--json", action="store_true")
    ap.add_argument(
        "--fail-on-cycles",
        action="store_true",
        help="exit 1 if a cycle or layer violation is found",
    )
    ap.add_argument("--max-files", type=int, default=20000)
    ap.add_argument("--top", type=int, default=15)
    args = ap.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    g, n_files = build(root, args.depth, args.max_files)
    result = analyse(g, args.layers)
    if args.json:
        json.dump({"root": str(root), "files": n_files, **result}, sys.stdout, indent=2)
        print()
    else:
        print_report(root, n_files, result, args.top)
    if args.fail_on_cycles and (result["cycles"] or result["layer_violations"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
