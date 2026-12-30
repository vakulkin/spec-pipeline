#!/usr/bin/env python3
"""Optional external code-intelligence adapter: universal-ctags (definitions for JS/TS, PHP, Python, Go, Ruby, Java, Rust...)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from _sp_common import atomic_write_text, list_repo_files

# Regex fallback extractor (single source for `sp-audit-prep.py outline` and the Repo Map when ctags is unavailable
# or cannot parse a file): JS/TS functions/classes/methods/arrow exports, Vue/Svelte tags, Python, PHP, Go, generic.
SYMBOL_EXTS = (
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".py", ".php", ".phtml", ".go", ".rb", ".java", ".kt", ".kts", ".rs", ".cs",
    ".swift", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".dart", ".ex", ".exs", ".scala", ".zig", ".lua",
)
JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte")
SFC_EXTS = (".vue", ".svelte")
_ID = r"([A-Za-z_$][\w$]*)"
JS_FN_RE = re.compile(rf"^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\*?\s+{_ID}\s*[<(]")
JS_EXPORT_RE = re.compile(rf"^export\s+(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:const|let|var|type|interface|class|enum)\s+{_ID}")
JS_DECL_RE = re.compile(rf"^(?:declare\s+)?(?:abstract\s+)?(?:class|interface|type|enum)\s+{_ID}")
JS_METHOD_RE = re.compile(rf"^ {{2,4}}(?:async\s+)?{_ID}\s*\([^)]*\)\s*(?::[^{{=]+)?\{{")
JS_ASYNC_METHOD_RE = re.compile(rf"^ {{2,4}}async\s+{_ID}\s*\(")
JS_INNER_FN_RE = re.compile(rf"^  (?:async\s+)?function\s+{_ID}\s*[<(]")
JS_INNER_CONST_FN_RE = re.compile(rf"^  const\s+{_ID}\s*=\s*(?:async\s+)?\(")
VUE_TAG_RE = re.compile(r"^<(script|template|style)\b")
PY_SYM_RE = re.compile(r"^(?:async\s+def|def|class)\s+([A-Za-z_]\w*)")
PHP_SYM_RE = re.compile(r"^(?:\s*(?:public|protected|private|static|abstract|final)\s+)*(?:function|class|interface|trait|enum)\s+&?([A-Za-z_]\w*)")
GO_SYM_RE = re.compile(r"^(?:func\s+(?:\([^)]*\)\s+)?|type\s+)([A-Za-z_]\w*)")
GENERIC_SYM_RE = re.compile(
    r"^(?:(?:pub(?:\([^)]*\))?|public|private|protected|static|abstract|final|open|internal|sealed|async|unsafe|extern|case|local)\s+)*"
    r"(?:fn|defp?|defmodule|class|struct|record|trait|protocol|mixin|enum|interface|module|object|actor|func|function)\s+([A-Za-z_]\w*)"
)
SKIP_METHOD_NAMES = {"if", "for", "while", "switch", "catch", "else", "return", "try", "do"}


def scan_symbols(rel: str, lines: list[str]) -> list[dict]:
    """Definition anchors as {line, symbol, priority, top, exported, tag} (priority = exported/major definitions)."""
    ext = Path(rel).suffix.lower()
    found: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def add(lineno: int, raw: str, name: str, priority: bool = False, tag: bool = False) -> None:
        if (lineno, name) in seen:
            return
        seen.add((lineno, name))
        found.append({
            "line": lineno, "symbol": name, "priority": priority or raw.startswith("export"),
            "top": not raw[:1].isspace(), "exported": raw.startswith("export"), "tag": tag,
        })

    for idx, raw in enumerate(lines, start=1):
        if ext in JS_EXTS:
            if ext in SFC_EXTS and (vm := VUE_TAG_RE.match(raw)):
                add(idx, raw, f"<{vm.group(1)}>", priority=True, tag=True)
            elif (am := JS_ASYNC_METHOD_RE.match(raw)) and am.group(1) not in SKIP_METHOD_NAMES:
                add(idx, raw, am.group(1), priority=True)
            elif (m := JS_FN_RE.match(raw) or JS_EXPORT_RE.match(raw) or JS_DECL_RE.match(raw)):
                add(idx, raw, m.group(1))
            elif im := JS_INNER_FN_RE.match(raw) or JS_INNER_CONST_FN_RE.match(raw):
                add(idx, raw, im.group(1))
            elif (mm := JS_METHOD_RE.match(raw)) and mm.group(1) not in SKIP_METHOD_NAMES:
                add(idx, raw, mm.group(1))
            continue
        rx = PY_SYM_RE if ext == ".py" else PHP_SYM_RE if ext in (".php", ".phtml") else GO_SYM_RE if ext == ".go" else GENERIC_SYM_RE
        if (m := rx.match(raw)):
            add(idx, raw, m.group(1), priority=True)
    return found


def extract_symbols(rel: str, lines: list[str], max_symbols: int = 80) -> list[dict]:
    """Top-level and major method/section anchors `{line, symbol}`, budgeted so priority symbols always survive."""
    syms = [{"line": s["line"], "symbol": s["symbol"], "priority": s["priority"]} for s in scan_symbols(rel, lines)]
    if len(syms) > max_symbols:
        priority = [s for s in syms if s["priority"]]
        rest = [s for s in syms if not s["priority"]]
        budget = max(0, max_symbols - len(priority))
        picked = rest[:: max(1, len(rest) // budget)][:budget] if (budget > 0 and rest) else []
        syms = sorted(priority[:max_symbols] + picked, key=lambda x: x["line"])[:max_symbols]
    return [{"line": s["line"], "symbol": s["symbol"]} for s in syms]


def top_level_names(rel: str, text: str, exported_only: bool = False) -> list[str]:
    """Unique column-0 definition names (Repo Map fallback); `exported_only` keeps `export ...` lines (SFC scripts)."""
    names: list[str] = []
    for s in scan_symbols(rel, text.splitlines()):
        if s["tag"] or not s["top"] or (exported_only and not s["exported"]) or s["symbol"] in names:
            continue
        names.append(s["symbol"])
    return names

CTAGS_EXCLUDES = (
    "node_modules", "vendor", "dist", "build", ".git", ".venv", "venv", "__pycache__", "coverage",
    "playwright-report", "test-results", "target", ".next", ".nuxt", "storage", "var/cache",
    "Pods", "DerivedData", "_build", "zig-out",
)
CTAGS_LANG_OFF = "-Markdown,-JSON,-HTML,-CSS,-Iniconf,-Ant,-Maven2,-Diff,-Man,-XML,-YAML,-Ctags,-Cargo,-SQL"
DEF_KINDS = {
    "function", "class", "method", "interface", "constant", "variable", "member", "enum", "enumerator", "type",
    "typedef", "struct", "trait", "namespace", "module", "field", "property", "alias", "macro", "const", "func",
}
MAX_TAGS = 60000

_ctags_bin: str | None | bool = False


def ctags_bin() -> str | None:
    """Path to a *Universal* ctags (macOS /usr/bin/ctags is BSD and unusable)."""
    global _ctags_bin
    if _ctags_bin is not False:
        return _ctags_bin  # type: ignore[return-value]
    found: str | None = None
    for cand in (shutil.which("universal-ctags"), "/opt/homebrew/bin/ctags", "/usr/local/bin/ctags", shutil.which("ctags")):
        if not cand or not Path(cand).exists():
            continue
        try:
            out = subprocess.run([cand, "--version"], capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        if "Universal Ctags" in out:
            found = cand
            break
    _ctags_bin = found
    return found


def _tags_cache_key(repo: Path, binpath: str, candidates: list[str]) -> str:
    h = hashlib.sha1(f"{binpath}\0".encode("utf-8"))
    for rel in candidates:
        try:
            st = (repo / rel).stat()
            h.update(f"{rel}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        except OSError:
            h.update(f"{rel}:err\n".encode("utf-8"))
    return h.hexdigest()


def load_tags(repo: Path, timeout: int = 30, files: list[str] | None = None) -> list[dict]:
    """Definition tags for .gitignore-aware candidate files via universal-ctags; cached by file mtime/size."""
    binpath = ctags_bin()
    if not binpath:
        return []
    candidates = files if files is not None else list_repo_files(repo, skip_dirs=set(CTAGS_EXCLUDES))
    if not candidates:
        return []
    cache_path = Path(tempfile.gettempdir()) / f"sp-ctags-{hashlib.sha1(str(repo.resolve()).encode('utf-8')).hexdigest()[:12]}.json"
    cache_key = _tags_cache_key(repo, binpath, candidates)
    try:
        if cache_path.is_file():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(cached, dict) and cached.get("key") == cache_key and isinstance(cached.get("tags"), list):
                return cached["tags"]
    except (OSError, ValueError):
        pass
    argv = [binpath, "-L", "-", "--output-format=json", "--fields=+nKS", f"--languages={CTAGS_LANG_OFF}", "-f", "-"]
    try:
        proc = subprocess.run(
            argv, cwd=str(repo), input="\n".join(candidates), capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    tags: list[dict] = []
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            t = json.loads(line)
        except ValueError:
            continue
        if t.get("kind") in DEF_KINDS and t.get("name") and t.get("name") != "#":
            t["path"] = str(t.get("path", "")).removeprefix("./")
            tags.append(t)
            if len(tags) >= MAX_TAGS:
                break
    try:
        atomic_write_text(cache_path, json.dumps({"key": cache_key, "tags": tags}, ensure_ascii=False))
    except OSError:
        pass
    return tags
