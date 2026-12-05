#!/usr/bin/env python3
"""Coding rules that clippy cannot check, and the ratchet against the base branch.

What it does (design: Wiki "Rust のコーディング規約を機械で守らせる計画 / 規約と設定値"):

* Counts, in the tree it is run on and in the base commit:
  - lines over the limit per file, fields per struct, methods per type,
  - `#[expect(clippy::...)]` markers per governed lint,
  - files that contain `unsafe`.
  None of these may get worse than the base. There is no list of numbers to maintain:
  the base commit is the baseline.
* Counts what crosses a layer boundary (the tables under [layers] in rules.toml):
  - a workspace crate depending on a crate it is not allowed to (Cargo.toml, exact),
  - a dependency whose name is forbidden for that crate (Cargo.toml, exact),
  - a module referring to a layer it may not use, a forbidden path in a directory (text scan
    of the source without comments, strings and #[cfg(test)] items, with grouped `use`
    spelled out: aliases, glob imports, `super::` paths, macros and re-exports can slip through).
  The count may not grow either, and the tables may not be widened.
* Fails outright on anything that loosens the rules: a governed lint removed or allowed,
  a threshold raised, a member crate without `[lints] workspace = true`, a crate-level
  clippy.toml that drifts from the root one, `#[allow]` of a governed lint, a missing
  or altered test header.

Standard library only, so it runs anywhere in a second (no cargo, no build):

    python3 tools/rules/check.py --base origin/main

CI runs the copy from the base commit against the pull request's tree, so a pull request
cannot relax the checker for itself.
"""
from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# Lints the rules govern. The first group is switched on in [workspace.lints.clippy];
# `too_many_arguments` is on by default and only gets its threshold from clippy.toml.
REQUIRED_LINTS = (
    "too_many_lines",
    "excessive_nesting",
    "fn_params_excessive_bools",
    "struct_excessive_bools",
    "unwrap_used",
    "expect_used",
    "undocumented_unsafe_blocks",
    "dbg_macro",
    "todo",
    "print_stdout",
    "print_stderr",
)
GOVERNED_LINTS = REQUIRED_LINTS + ("too_many_arguments",)

# Test code is outside the rules, except for `dbg_macro` and `todo`. This exact list is what
# the header of a test target (and the `cfg_attr(test, ...)` line of a crate root) must allow.
TEST_ALLOWED = (
    "too_many_lines",
    "excessive_nesting",
    "too_many_arguments",
    "fn_params_excessive_bools",
    "struct_excessive_bools",
    "unwrap_used",
    "expect_used",
    "print_stdout",
    "print_stderr",
)
TEST_HEADER = "#![allow(" + ", ".join(f"clippy::{name}" for name in TEST_ALLOWED) + ")]"
ROOT_HEADER = "#![cfg_attr(test, allow(" + ", ".join(f"clippy::{name}" for name in TEST_ALLOWED) + "))]"

CLIPPY_KEYS = {
    "too_many_lines": "too-many-lines-threshold",
    "excessive_nesting": "excessive-nesting-threshold",
    "too_many_arguments": "too-many-arguments-threshold",
}
SIZE_KEYS = ("file_lines", "test_file_lines", "struct_fields", "type_methods")
TEST_DIRS = ("tests", "benches", "examples")
SKIP_DIRS = {"target", ".git", "node_modules"}


# ── Reading Rust source ─────────────────────────────────────────────────────────────────


def strip_code(src: str) -> str:
    """Blank out comments, string literals and char literals, keeping every newline.

    The result has the same length and line structure as the input, so offsets and line
    numbers still match. Lifetimes (`'a`) are kept as they are.
    """
    out = []
    i, n = 0, len(src)

    def blank(text: str) -> str:
        return "".join(c if c == "\n" else " " for c in text)

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(blank(src[i:j]))
            i = j
        elif c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(blank(src[i:j]))
            i = j
        elif c == '"' or (c in "rbc" and _raw_or_prefixed_string(src, i)):
            j = _string_end(src, i)
            out.append(blank(src[i:j]))
            i = j
        elif c == "'":
            j = _char_end(src, i)
            if j:
                out.append(blank(src[i:j]))
                i = j
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


_STRING_START = re.compile(r'(?:b|c)?r#*"|(?:b|c)"')


def _raw_or_prefixed_string(src: str, i: int) -> bool:
    if i and (src[i - 1].isalnum() or src[i - 1] == "_"):
        return False  # part of an identifier such as `attr"`
    return bool(_STRING_START.match(src, i))


def _string_end(src: str, i: int) -> int:
    n = len(src)
    m = re.compile(r'(?:b|c)?(r)(#*)"').match(src, i)
    if m:
        closing = '"' + m.group(2)
        j = src.find(closing, m.end())
        return n if j < 0 else j + len(closing)
    j = src.index('"', i) + 1
    while j < n:
        if src[j] == "\\":
            j += 2
        elif src[j] == '"':
            return j + 1
        else:
            j += 1
    return n


def _char_end(src: str, i: int) -> int:
    """End offset of the char literal starting at `i`, or 0 if it is a lifetime."""
    n = len(src)
    if i + 1 >= n:
        return 0
    if src[i + 1] == "\\":
        j = src.find("'", i + 3)
        return j + 1 if 0 < j <= i + 12 else 0
    if i + 2 < n and src[i + 2] == "'":
        return i + 3
    return 0


def match_close(code: str, open_at: int) -> int:
    """Offset just past the bracket that closes the one at `open_at`."""
    pairs = {"{": "}", "(": ")", "[": "]"}
    opener = code[open_at]
    closer = pairs[opener]
    depth = 0
    for j in range(open_at, len(code)):
        ch = code[j]
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return j + 1
    return len(code)


def split_top_level(body: str) -> list[str]:
    """Split on commas that are not inside brackets or generics."""
    parts, depth, start = [], 0, 0
    for j, ch in enumerate(body):
        if ch in "{([<":
            depth += 1
        elif ch in "})]":
            depth -= 1
        elif ch == ">" and j and body[j - 1] != "-" and body[j - 1] != "=":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(body[start:j])
            start = j + 1
    parts.append(body[start:])
    return [p for p in parts if p.strip()]


_STRUCT = re.compile(r"\bstruct\s+(\w+)")


def struct_fields(code: str) -> list[tuple[str, int]]:
    """(name, number of named fields) for every brace struct in already stripped code."""
    found = []
    for m in _STRUCT.finditer(code):
        j = m.end()
        while j < len(code) and code[j] not in "{;(":
            j += 1
        if j >= len(code) or code[j] != "{":
            continue  # unit or tuple struct
        end = match_close(code, j)
        found.append((m.group(1), len(split_top_level(code[j + 1 : end - 1]))))
    return found


_IMPL = re.compile(r"\bimpl\b")
_FN = re.compile(r"\bfn\s+\w+")


def inherent_methods(code: str) -> Counter:
    """Type name -> number of functions in its inherent `impl` blocks (trait impls skipped)."""
    counts: Counter = Counter()
    for m in _IMPL.finditer(code):
        before = code[: m.start()].rstrip()
        # An `impl` item starts a line of items; `impl Trait` in a type position does not.
        if before and before[-1] not in "};]{" and not before.endswith("unsafe"):
            continue
        open_at = code.find("{", m.end())
        if open_at < 0:
            continue
        header = code[m.end() : open_at]
        if re.search(r"\bfor\b(?!\s*<)", header):
            continue
        header = header.strip()
        if header.startswith("<"):
            header = header[_generics_end(header) :].strip()
        name = re.match(r"[\w:]+", header)
        if not name:
            continue
        end = match_close(code, open_at)
        body = code[open_at + 1 : end - 1]
        depth, methods = 0, 0
        for token in re.finditer(r"[{}]|\bfn\s+\w+", body):
            text = token.group(0)
            if text == "{":
                depth += 1
            elif text == "}":
                depth -= 1
            elif depth == 0:
                methods += 1
        counts[name.group(0).split("::")[-1]] += methods
    return counts


def _generics_end(text: str) -> int:
    depth = 0
    for j, ch in enumerate(text):
        if ch == "<":
            depth += 1
        elif ch == ">" and (j == 0 or text[j - 1] != "-"):
            depth -= 1
            if depth == 0:
                return j + 1
    return len(text)


@dataclass
class Attribute:
    line: int
    inner: bool  # `#![...]`
    cfg_test: bool  # wrapped in `cfg_attr(test, ...)`
    kind: str  # "allow" or "expect"
    lints: tuple[str, ...]  # clippy lint names, without the `clippy::` prefix
    text: str  # normalized source of the whole attribute


_ATTR = re.compile(r"#(!?)\[")
_LEVEL = re.compile(r"\b(allow|expect)\s*\(")


def lint_attributes(src: str, code: str) -> list[Attribute]:
    """Every `allow`/`expect` attribute naming a clippy lint. `code` is `strip_code(src)`."""
    found = []
    for m in _ATTR.finditer(code):
        open_at = m.end() - 1
        end = match_close(code, open_at)
        content = code[open_at + 1 : end - 1]
        cfg_test = bool(re.match(r"\s*cfg_attr\s*\(\s*test\s*,", content))
        for level in _LEVEL.finditer(content):
            args_end = match_close(content, level.end() - 1)
            names = tuple(re.findall(r"\bclippy::(\w+)", content[level.end() : args_end]))
            if names:
                found.append(
                    Attribute(
                        line=code.count("\n", 0, m.start()) + 1,
                        inner=bool(m.group(1)),
                        cfg_test=cfg_test,
                        kind=level.group(1),
                        lints=names,
                        text=" ".join(src[m.start() : end].split()),
                    )
                )
    return found


# ── Measuring a tree ────────────────────────────────────────────────────────────────────


@dataclass
class Tree:
    """Everything counted in one source tree."""

    files: dict[str, int] = field(default_factory=dict)  # path -> lines
    structs: dict[str, int] = field(default_factory=dict)  # path::Name -> fields
    types: Counter = field(default_factory=Counter)  # crate::Name -> methods
    expects: Counter = field(default_factory=Counter)  # lint -> markers
    unsafe_files: list[str] = field(default_factory=list)
    test_module_files: set[str] = field(default_factory=set)  # files behind `#[cfg(test)] mod name;`
    layers: Counter = field(default_factory=Counter)  # "kind: where -> what" -> occurrences
    errors: list[str] = field(default_factory=list)  # hard failures, independent of the base


def is_test_path(rel: str) -> bool:
    return any(part in TEST_DIRS for part in rel.split("/")[:-1])


def is_test_target_root(rel: str) -> bool:
    """`tests/x.rs`, `examples/x.rs`, `benches/x.rs`: each is the root of its own crate."""
    parts = rel.split("/")
    # A `tests` directory inside `src` holds modules of that crate, not targets of their own.
    return len(parts) >= 2 and parts[-2] in TEST_DIRS and "src" not in parts


def is_crate_root(rel: str) -> bool:
    parts = rel.split("/")
    if len(parts) >= 2 and parts[-2] == "src" and parts[-1] in ("lib.rs", "main.rs"):
        return True
    return len(parts) >= 3 and parts[-3] == "src" and parts[-2] == "bin"


def excluded(rel: str, excludes: list[str]) -> bool:
    return any(rel.startswith(prefix) for prefix in excludes)


def rust_files(root: Path, excludes: list[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not excluded(rel_dir + d + "/", excludes))
        for name in sorted(filenames):
            if name.endswith(".rs") and not excluded(rel_dir + name, excludes):
                yield rel_dir + name


def crate_dir(root: Path, rel: str) -> str:
    """Directory of the nearest Cargo.toml above the file (the crate it belongs to)."""
    parts = rel.split("/")[:-1]
    while parts:
        if (root / "/".join(parts) / "Cargo.toml").is_file():
            return "/".join(parts)
        parts.pop()
    return "."


_TEST_MODULE_FILE = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")


def test_module_prefixes(rel: str, code: str) -> list[str]:
    """Where the files of `#[cfg(test)] mod name;` declared in this file live: `<dir>/name`."""
    parts = rel.split("/")
    stem = parts[-1].removesuffix(".rs")
    base = parts[:-1] if stem in ("mod", "lib", "main") else parts[:-1] + [stem]
    return ["/".join(base + [name]) for name in _TEST_MODULE_FILE.findall(code)]


def measure(root: Path, excludes: list[str], layers: Layers | None = None) -> Tree:
    tree = Tree()
    if layers is not None:
        crate_violations(root, layers, tree)
    sources = {}
    test_modules: list[str] = []
    for rel in rust_files(root, excludes):
        src = (root / rel).read_text(encoding="utf-8", errors="replace")
        sources[rel] = (src, strip_code(src))
        test_modules += test_module_prefixes(rel, sources[rel][1])
    for rel, (src, code) in sources.items():
        tree.files[rel] = src.count("\n")
        for name, count in struct_fields(code):
            tree.structs[f"{rel}::{name}"] = count
        owner = crate_dir(root, rel)
        for name, count in inherent_methods(code).items():
            tree.types[f"{owner}::{name}"] += count
        if re.search(r"\bunsafe\b", code):
            tree.unsafe_files.append(rel)
        _check_attributes(tree, rel, lint_attributes(src, code))
        # A file behind `#[cfg(test)] mod name;` is test code, like an inline test module.
        if any(_under(rel, prefix) for prefix in test_modules):
            tree.test_module_files.add(rel)
        if layers is not None and not is_test_path(rel) and rel not in tree.test_module_files:
            source_violations(rel, code, layers, tree)
    return tree


def _check_attributes(tree: Tree, rel: str, attributes: list[Attribute]) -> None:
    """Count the `#[expect]` markers and enforce the rules about `#[allow]` and test headers."""
    header_seen = False
    for attr in attributes:
        governed = [name for name in attr.lints if name in GOVERNED_LINTS]
        if not governed:
            continue
        if attr.kind == "expect":
            for name in governed:
                tree.expects[name] += 1
            continue
        # rustfmt wraps the header over several lines, so compare what it allows, not its text.
        standard = attr.inner and sorted(attr.lints) == sorted(TEST_ALLOWED)
        if standard and not attr.cfg_test and is_test_target_root(rel):
            header_seen = True
        elif standard and attr.cfg_test and is_crate_root(rel):
            header_seen = True
        else:
            tree.errors.append(
                f"{rel}:{attr.line}: `allow` of a governed lint ({', '.join(governed)}). "
                "Fix the code, or mark it with #[expect(clippy::..., reason = \"...\")] so it is counted."
            )
    if is_test_target_root(rel) and not header_seen:
        tree.errors.append(f"{rel}: test target without the standard header:\n    {TEST_HEADER}")
    if is_crate_root(rel) and not is_test_path(rel) and not header_seen:
        tree.errors.append(f"{rel}: crate root without the standard test line:\n    {ROOT_HEADER}")


# ── Settings ────────────────────────────────────────────────────────────────────────────


@dataclass
class Rules:
    size: dict[str, int]
    exclude: list[str]
    clippy: dict[str, int]  # governed lint -> threshold
    nesting_override: dict[str, int]  # crate directory -> nesting threshold
    layers: Layers = field(default_factory=lambda: Layers())


def load_rules(root: Path) -> Rules | None:
    path = root / "rules.toml"
    if not path.is_file():
        return None
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    size = data.get("size", {})
    clippy = data.get("clippy", {})
    return Rules(
        size={key: int(size[key]) for key in SIZE_KEYS},
        exclude=list(size.get("exclude", [])),
        clippy={name: int(clippy[name]) for name in CLIPPY_KEYS},
        nesting_override={k.rstrip("/"): int(v) for k, v in clippy.get("nesting_override", {}).items()},
        layers=load_layers(data.get("layers", {})),
    )


def check_config(root: Path, rules: Rules) -> list[str]:
    """Settings that switch the lints on. Any drift here would silently turn the rules off."""
    errors = []
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    workspace = manifest.get("workspace", {})
    lints = workspace.get("lints", {}).get("clippy", {})
    for name in REQUIRED_LINTS:
        level = lints.get(name)
        level = level.get("level") if isinstance(level, dict) else level
        if level not in ("warn", "deny", "forbid"):
            errors.append(f"Cargo.toml: [workspace.lints.clippy] must set {name} = \"warn\" (found {level!r})")
    for name in GOVERNED_LINTS:
        level = lints.get(name)
        level = level.get("level") if isinstance(level, dict) else level
        if level == "allow":
            errors.append(f"Cargo.toml: [workspace.lints.clippy] allows {name}")

    for member in _workspace_members(root, workspace):
        member_manifest = tomllib.loads((root / member / "Cargo.toml").read_text(encoding="utf-8"))
        if member_manifest.get("lints", {}).get("workspace") is not True:
            errors.append(f"{member}/Cargo.toml: missing `[lints] workspace = true` (the workspace lints do not apply without it)")

    # clippy reads the nearest clippy.toml and does not merge it with the ones above,
    # so every copy has to carry all three thresholds.
    for conf in _clippy_confs(root, rules.exclude):
        where = conf.parent.relative_to(root).as_posix()
        values = tomllib.loads(conf.read_text(encoding="utf-8"))
        for name, key in CLIPPY_KEYS.items():
            want = rules.clippy[name]
            if name == "excessive_nesting" and where in rules.nesting_override:
                want = rules.nesting_override[where]
            if values.get(key) != want:
                shown = "clippy.toml" if where == "." else f"{where}/clippy.toml"
                errors.append(f"{shown}: {key} must be {want} (found {values.get(key)!r}; rules.toml is the reference)")
    if not (root / "clippy.toml").is_file():
        errors.append("clippy.toml: missing at the workspace root")
    for where in rules.nesting_override:
        if not (root / where / "clippy.toml").is_file():
            errors.append(f"{where}/clippy.toml: missing, but rules.toml gives this crate its own nesting threshold")
    return errors


def _workspace_members(root: Path, workspace: dict) -> list[str]:
    members = []
    for pattern in workspace.get("members", []):
        if any(ch in pattern for ch in "*?["):
            base = pattern.split("*")[0].rstrip("/")
            for entry in sorted((root / base).iterdir()) if (root / base).is_dir() else []:
                rel = entry.relative_to(root).as_posix()
                if fnmatch.fnmatch(rel, pattern) and (entry / "Cargo.toml").is_file():
                    members.append(rel)
        else:
            members.append(pattern.rstrip("/"))
    return members


def _clippy_confs(root: Path, excludes: list[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not excluded(rel_dir + d + "/", excludes)]
        for name in filenames:
            if name in ("clippy.toml", ".clippy.toml"):
                yield Path(dirpath) / name


def check_not_loosened(rules: Rules, base: Rules) -> list[str]:
    errors = []
    for key in SIZE_KEYS:
        if rules.size[key] > base.size[key]:
            errors.append(f"rules.toml: [size] {key} raised from {base.size[key]} to {rules.size[key]}")
    for name in CLIPPY_KEYS:
        if rules.clippy[name] > base.clippy[name]:
            errors.append(f"rules.toml: [clippy] {name} raised from {base.clippy[name]} to {rules.clippy[name]}")
    for where, value in rules.nesting_override.items():
        allowed = base.nesting_override.get(where, base.clippy["excessive_nesting"])
        if value > allowed:
            errors.append(f"rules.toml: nesting threshold of {where} raised from {allowed} to {value}")
    for prefix in rules.exclude:
        if prefix not in base.exclude:
            errors.append(f"rules.toml: [size] exclude gained {prefix!r} (code taken out of the rules)")
    return errors + layers_not_loosened(rules.layers, base.layers)


# ── Layers ──────────────────────────────────────────────────────────────────────────────


@dataclass
class Forbid:
    paths: list[str]
    allow_in: list[str]  # files (or directory prefixes) under the directory that may use the paths


@dataclass
class Layers:
    """The [layers] tables of rules.toml. Empty tables check nothing."""

    crates: dict[str, list[str]] = field(default_factory=dict)  # package -> workspace packages it may depend on
    forbid_deps: dict[str, list[str]] = field(default_factory=dict)  # package -> dependency name patterns
    modules: dict[str, dict[str, list[str]]] = field(default_factory=dict)  # source dir -> module -> modules it may use
    forbid: dict[str, Forbid] = field(default_factory=dict)  # directory or file -> paths that may not appear


def load_layers(data: dict) -> Layers:
    return Layers(
        crates={name: list(allowed) for name, allowed in data.get("crates", {}).items()},
        forbid_deps={name: list(patterns) for name, patterns in data.get("forbid_deps", {}).items()},
        modules={
            where.rstrip("/"): {module: list(allowed) for module, allowed in table.items()}
            for where, table in data.get("modules", {}).items()
        },
        forbid={
            where.rstrip("/"): Forbid(list(table.get("paths", [])), [p.rstrip("/") for p in table.get("allow_in", [])])
            for where, table in data.get("forbid", {}).items()
        },
    )


def _crate_name(name: str) -> str:
    return name.replace("-", "_")


def workspace_packages(root: Path) -> dict[str, dict]:
    """Package name -> manifest, for the root package (if any) and every workspace member."""
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    packages = {}
    if "package" in manifest:
        packages[manifest["package"]["name"]] = manifest
    for member in _workspace_members(root, manifest.get("workspace", {})):
        path = root / member / "Cargo.toml"
        if path.is_file():
            member_manifest = tomllib.loads(path.read_text(encoding="utf-8"))
            if "package" in member_manifest:
                packages[member_manifest["package"]["name"]] = member_manifest
    return packages


def dependencies(manifest: dict) -> set[str]:
    """Packages a crate is built with: [dependencies] and [build-dependencies], also per target.

    [dev-dependencies] are left out on purpose: tests may reach across layers.
    """
    names = set()
    tables = [manifest] + list(manifest.get("target", {}).values())
    for table in tables:
        for key in ("dependencies", "build-dependencies"):
            for name, spec in table.get(key, {}).items():
                names.add(spec.get("package", name) if isinstance(spec, dict) else name)
    return names


def crate_violations(root: Path, layers: Layers, tree: Tree) -> None:
    if not layers.crates and not layers.forbid_deps:
        return
    packages = workspace_packages(root)
    for name, manifest in sorted(packages.items()):
        deps = dependencies(manifest)
        if layers.crates:
            if name not in layers.crates:
                tree.errors.append(f"rules.toml: [layers.crates] has no entry for the crate {name}")
            else:
                for dep in sorted(deps & set(packages) - set(layers.crates[name]) - {name}):
                    tree.layers[f"crate: {name} -> {dep}"] += 1
        for pattern in layers.forbid_deps.get(name, []):
            for dep in sorted(deps):
                if fnmatch.fnmatch(_crate_name(dep), _crate_name(pattern)):
                    tree.layers[f"dependency: {name} -> {dep}"] += 1
    for name in list(layers.crates) + list(layers.forbid_deps):
        if name not in packages:
            tree.errors.append(f"rules.toml: [layers] names the crate {name}, which is not in the workspace")


_CFG_TEST = re.compile(r"#\[cfg\(\s*(?:test|all\(\s*test\b[^\]]*)\s*\)\s*\]")
_NEXT_ATTR = re.compile(r"\s*#\[")


def without_test_items(code: str) -> str:
    """Blank out every item behind `#[cfg(test)]` (works on the output of strip_code)."""
    out, at = [], 0
    for match in _CFG_TEST.finditer(code):
        if match.start() < at:
            continue
        i = match.end()
        while (attr := _NEXT_ATTR.match(code, i)) is not None:
            i = match_close(code, attr.end() - 1)
        brace, semi = code.find("{", i), code.find(";", i)
        if brace >= 0 and (semi < 0 or brace < semi):
            end = match_close(code, brace)
        else:
            end = len(code) if semi < 0 else semi + 1
        out.append(code[at:match.start()])
        out.append("".join(c if c == "\n" else " " for c in code[match.start():end]))
        at = end
    out.append(code[at:])
    return "".join(out)


_USE = re.compile(r"\buse\s+([^;]*);")


def _expand_use(tree: str) -> list[str]:
    """`a::{b, c::{d, self}}` -> [`a::b`, `a::c::d`, `a::c::self`]."""
    paths = []
    for item in split_top_level(tree):
        item = item.strip()
        brace = item.find("{")
        if brace < 0:
            if item:
                paths.append(item)
            continue
        close = match_close(item, brace)
        prefix = "".join(item[:brace].split())
        paths.extend(prefix + rest for rest in _expand_use(item[brace + 1:close - 1]))
    return paths


def flatten_uses(code: str) -> str:
    """Rewrite every `use` so that each imported path is spelled out in full.

    `use crate::{infra::{a, b}, types::C};` hides `crate::infra` from a text search; after this
    it reads `use crate::infra::a; use crate::infra::b; use crate::types::C;`.
    """
    return _USE.sub(lambda m: " ".join(f"use {path};" for path in _expand_use(m.group(1))), code)


def _path_pattern(path: str) -> re.Pattern:
    return re.compile(r"(?<![\w])" + r"\s*::\s*".join(re.escape(part) for part in path.split("::")) + r"(?![\w])")


def _under(rel: str, where: str) -> bool:
    # A module is its file and the directory of its child modules: `state.rs` also names `state/`.
    module_dir = where[:-3] + "/" if where.endswith(".rs") else where + "/"
    return rel == where or rel.startswith(module_dir) or rel == where + ".rs"


def source_violations(rel: str, code: str, layers: Layers, tree: Tree) -> None:
    relevant_modules = [(where, table) for where, table in layers.modules.items() if rel.startswith(where + "/")]
    relevant_forbid = [(where, rule) for where, rule in layers.forbid.items() if _under(rel, where)]
    if not relevant_modules and not relevant_forbid:
        return
    code = flatten_uses(without_test_items(code))
    for where, table in relevant_modules:
        inner = rel[len(where) + 1:]
        module = inner.split("/")[0].removesuffix(".rs")
        if module not in table:
            continue  # outside the layers: the composition root, shared helpers
        for other in table:
            if other == module or other in table[module]:
                continue
            hits = len(_path_pattern(f"crate::{other}").findall(code))
            if hits:
                tree.layers[f"module: {rel} -> {other}"] += hits
    for where, rule in relevant_forbid:
        if any(_under(rel, f"{where}/{allowed}") or _under(rel, allowed) for allowed in rule.allow_in):
            continue
        for path in rule.paths:
            hits = len(_path_pattern(path).findall(code))
            if hits:
                tree.layers[f"path: {rel} -> {path}"] += hits


def layers_not_loosened(layers: Layers, base: Layers) -> list[str]:
    """The tables may be tightened or extended to new places, never widened."""
    errors = []
    for name, allowed in base.crates.items():
        extra = sorted(set(layers.crates.get(name, allowed)) - set(allowed))
        if extra:
            errors.append(f"rules.toml: [layers.crates] {name} may now depend on {', '.join(extra)}")
    for name, patterns in base.forbid_deps.items():
        gone = sorted(set(patterns) - set(layers.forbid_deps.get(name, patterns)))
        if gone:
            errors.append(f"rules.toml: [layers.forbid_deps] {name} no longer forbids {', '.join(gone)}")
    for where, table in base.modules.items():
        if where not in layers.modules:
            errors.append(f"rules.toml: [layers.modules] lost the table for {where}")
            continue
        for module, allowed in table.items():
            if module not in layers.modules[where]:
                errors.append(f"rules.toml: [layers.modules] {where}: {module} was taken out of the layers")
                continue
            extra = sorted(set(layers.modules[where][module]) - set(allowed))
            if extra:
                errors.append(f"rules.toml: [layers.modules] {where}: {module} may now use {', '.join(extra)}")
    for where, rule in base.forbid.items():
        now = layers.forbid.get(where)
        if now is None:
            errors.append(f"rules.toml: [layers.forbid] lost the table for {where}")
            continue
        gone = sorted(set(rule.paths) - set(now.paths))
        if gone:
            errors.append(f"rules.toml: [layers.forbid] {where} no longer forbids {', '.join(gone)}")
        extra = sorted(set(now.allow_in) - set(rule.allow_in))
        if extra:
            errors.append(f"rules.toml: [layers.forbid] {where} now lets {', '.join(extra)} through")
    return errors


def compare_layers(head: Tree, base: Tree) -> list[str]:
    if sum(head.layers.values()) <= sum(base.layers.values()):
        return []
    new = head.layers - base.layers
    listed = "; ".join(f"{key} (+{count})" for key, count in sorted(new.items())[:10])
    return [
        f"layers: {sum(head.layers.values())} references cross a layer boundary, {sum(base.layers.values())} on the base. "
        f"New: {listed}. Depend on the inner layer's trait instead, or move the code to the layer it belongs to."
    ]


# ── Comparing with the base ─────────────────────────────────────────────────────────────


@dataclass
class Metric:
    name: str
    count: int  # items over the limit
    excess: int  # sum of what is over the limit
    worst: list[tuple[int, str]]


def size_metrics(tree: Tree, rules: Rules) -> list[Metric]:
    def metric(name: str, items: dict[str, int], limit_of) -> Metric:
        over = [(value, key) for key, value in items.items() if value > limit_of(key)]
        return Metric(name, len(over), sum(value - limit_of(key) for value, key in over), sorted(over, reverse=True))

    def file_limit(rel: str) -> int:
        is_test = is_test_path(rel) or rel in tree.test_module_files
        return rules.size["test_file_lines"] if is_test else rules.size["file_lines"]

    return [
        metric("file lines", tree.files, file_limit),
        metric("struct fields", tree.structs, lambda _key: rules.size["struct_fields"]),
        metric("type methods", dict(tree.types), lambda _key: rules.size["type_methods"]),
    ]


def compare(head: Tree, base: Tree, rules: Rules) -> list[str]:
    errors = []
    for now, before in zip(size_metrics(head, rules), size_metrics(base, rules)):
        if now.excess > before.excess:
            errors.append(
                f"{now.name}: the total over the limit grew from {before.excess} to {now.excess}. "
                "Move code out (the total is what counts, so trimming elsewhere in the same change is fine)."
            )
        elif now.count > before.count and now.excess >= before.excess:
            errors.append(
                f"{now.name}: {now.count} items are over the limit, {before.count} before, and the total over the limit did not shrink."
            )
    for name in GOVERNED_LINTS:
        if head.expects[name] > base.expects[name]:
            errors.append(
                f"#[expect(clippy::{name})]: {head.expects[name]} markers, {base.expects[name]} on the base. "
                "New code has to meet the rule; fix it instead of marking it."
            )
    if len(head.unsafe_files) > len(base.unsafe_files):
        new = sorted(set(head.unsafe_files) - set(base.unsafe_files))
        errors.append(f"unsafe: {len(head.unsafe_files)} files contain unsafe, {len(base.unsafe_files)} on the base (new: {', '.join(new)})")
    return errors + compare_layers(head, base)


def report(head: Tree, base: Tree | None, rules: Rules) -> None:
    def was(value) -> str:
        return "" if base is None else f"   (base {value})"

    print("Coding rules: what is still over the limit")
    base_metrics = size_metrics(base, rules) if base else [None] * 3
    for now, before in zip(size_metrics(head, rules), base_metrics):
        print(f"  {now.name:14s} {now.count:4d} over the limit, {now.excess:6d} in total{was(f'{before.count}, {before.excess}') if before else ''}")
        for value, key in now.worst[:8]:
            print(f"      {value:6d}  {key}")
    for name in GOVERNED_LINTS:
        if head.expects[name] or (base and base.expects[name]):
            print(f"  #[expect(clippy::{name})]: {head.expects[name]}{was(base.expects[name]) if base else ''}")
    print(f"  files containing unsafe: {len(head.unsafe_files)}{was(len(base.unsafe_files)) if base else ''}")
    if head.layers or (base and base.layers):
        print(f"  references across a layer boundary: {sum(head.layers.values())}{was(sum(base.layers.values())) if base else ''}")
        for key, count in sorted(head.layers.items())[:40]:
            print(f"      {count:6d}  {key}")


def export_tree(repo: Path, rev: str, into: Path) -> None:
    """Unpack the files of a commit, without touching the working tree or the index."""
    archive = into / "tree.tar"
    with open(archive, "wb") as out:
        subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", rev], stdout=out, check=True)
    with tarfile.open(archive) as tar:
        tar.extractall(into / "src", filter="data")
    archive.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=".", help="workspace root to check (default: current directory)")
    parser.add_argument("--base", help="commit to compare with (for example origin/main). Without it only the absolute checks run")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    rules = load_rules(root)
    if rules is None:
        print("rules.toml not found: this tree is not under the coding rules yet")
        return 0

    head = measure(root, rules.exclude, rules.layers)
    errors = list(head.errors) + check_config(root, rules)

    base = None
    if args.base:
        with tempfile.TemporaryDirectory() as tmp:
            export_tree(root, args.base, Path(tmp))
            base_root = Path(tmp) / "src"
            base_rules = load_rules(base_root)
            if base_rules is None:
                print(f"The base ({args.base}) has no rules.toml: nothing to compare with yet.\n")
            else:
                errors += check_not_loosened(rules, base_rules)
                base = measure(base_root, rules.exclude, rules.layers)
                errors += compare(head, base, rules)

    report(head, base, rules)
    if errors:
        print(f"\n{len(errors)} problem(s):")
        for message in errors:
            print(f"  - {message}")
        return 1
    print("\nOK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
