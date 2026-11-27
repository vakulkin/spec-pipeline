#!/usr/bin/env python3
"""Language-agnostic Repo Map: ranked compact table of source files + their most-referenced symbols.

Symbols come from universal-ctags (JS/TS, PHP, Python, Go, Ruby, Java, Rust, ...) with a regex fallback for
files ctags cannot parse (Vue/Svelte SFCs, templates). Files are ranked by how many other files reference their
symbols (PageRank-lite) with a boost for focus files (the stage's named files and Context Pack hits).
"""

from __future__ import annotations

import math
import re
from pathlib import Path

from _sp_common import list_repo_files
from _sp_symbols import load_tags

SRC_EXTS = (
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".vue", ".svelte", ".py", ".php", ".phtml", ".go", ".rb", ".java", ".kt", ".rs", ".cs",
)
SKIP_DIRS = {"node_modules", "vendor", "dist", "build", ".git", ".venv", "venv", "__pycache__", "coverage", "tests", "test", "__tests__", "docs", "storage", "migrations"}
TEST_NAME_RE = re.compile(r"\.(test|spec)\.[a-z]+$|(^|/)test_[^/]+\.py$|_test\.(py|go|rb)$|Test\.php$")
SHOW_KINDS = {"class", "function", "interface", "type", "enum", "trait", "struct", "constant", "func", "alias", "typedef"}
TOP_SCOPES = {"namespace", "module", "package"}
TOKEN_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{3,}")
TOP_RE = re.compile(
    r"^(?:export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|interface|type|enum|const|let)|(?:async\s+)?(?:function\*?|class|interface|enum|def|fn|func|struct|trait))\s+\$?([A-Za-z_][A-Za-z0-9_]*)"
)
GENERIC_FILE_SHARE = 0.25
MAX_FILE_BYTES = 300_000


def _source_files(repo: Path, repo_files: list[str] | None = None) -> list[str]:
    files = repo_files if repo_files is not None else list_repo_files(repo, skip_dirs=SKIP_DIRS)
    out = []
    for f in files:
        parts = set(f.split("/")[:-1])
        if f.endswith(SRC_EXTS) and not (parts & SKIP_DIRS) and not TEST_NAME_RE.search(f):
            out.append(f)
    return out


def _regex_symbols(text: str, exported_only: bool = False) -> list[str]:
    names: list[str] = []
    for line in text.splitlines():
        if exported_only and not line.startswith("export"):
            continue
        m = TOP_RE.match(line)  # column 0 only: top-level definitions
        if m and m.group(1) not in names:
            names.append(m.group(1))
    return names


def build_repomap(
    repo: Path,
    focus_paths: list[str] | None = None,
    budget: int = 2500,
    max_symbols: int = 6,
    tags: list[dict] | None = None,
    repo_files: list[str] | None = None,
) -> str:
    files = _source_files(repo, repo_files)
    if not files:
        return ""
    texts: dict[str, str] = {}
    token_files: dict[str, int] = {}
    for f in files:
        try:
            p = repo / f
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        texts[f] = txt
        for tok in set(TOKEN_RE.findall(txt)):
            token_files[tok] = token_files.get(tok, 0) + 1
    file_set = set(texts)
    symbols: dict[str, list[tuple[str, int]]] = {}
    tagged: set[str] = set()
    for t in (tags if tags is not None else load_tags(repo)):
        f = t["path"]
        top_level = not t.get("scope") or t.get("scopeKind") in TOP_SCOPES
        is_const = t.get("kind") in ("constant", "variable")
        exported = "export " in str(t.get("pattern", "")) or str(t["name"]).isupper()
        if f in file_set and t.get("kind") in SHOW_KINDS and len(t["name"]) > 3 and top_level and (exported or not is_const):
            tagged.add(f)
            symbols.setdefault(f, []).append((t["name"], 0))
    for f in file_set - tagged:
        sfc = f.endswith((".vue", ".svelte"))
        names = _regex_symbols(texts[f], exported_only=sfc)
        stem = Path(f).stem
        if sfc and stem not in names:
            names.insert(0, stem)
        if names:
            symbols[f] = [(n, 0) for n in names]
    focus = set(focus_paths or [])
    focus_dirs = {str(Path(p).parent) for p in focus}
    scored: list[tuple[float, str, list[str]]] = []
    generic_cut = max(8, int(GENERIC_FILE_SHARE * len(file_set)))
    for f, syms in symbols.items():
        ranked: list[tuple[str, int]] = []
        file_tokens = set(TOKEN_RE.findall(texts[f]))
        for name, _ in dict.fromkeys(syms):
            refs = max(0, token_files.get(name, 0) - (1 if name in file_tokens else 0))
            if token_files.get(name, 0) > generic_cut:
                continue  # generic identifiers (props, emit, items...) carry no orientation value
            ranked.append((name, refs))
        if not ranked:
            continue
        ranked.sort(key=lambda x: (-x[1], x[0]))
        score = sum(math.log1p(r) for _, r in ranked[:max_symbols])
        if f in focus:
            score += 100
        elif str(Path(f).parent) in focus_dirs:
            score += 5
        scored.append((score, f, [n for n, _ in ranked[:max_symbols]]))
    scored.sort(key=lambda x: (-x[0], x[1]))
    head = "## Repo Map (ranked by cross-file references; focus files first; symbols are definitions, use Context Pack for exact lines)\n"
    out, used, omitted = [], len(head), 0
    for _, f, names in scored:
        n_lines = texts[f].count("\n") + 1
        line = f"{f} ({n_lines}L): " + ", ".join(names)
        if used + len(line) + 1 > budget - 60:
            omitted += 1
            continue
        out.append(line)
        used += len(line) + 1
    tail = f"\n(+{omitted} files omitted for budget)" if omitted else ""
    return head + "\n".join(out) + tail
