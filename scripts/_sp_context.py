#!/usr/bin/env python3
"""Deterministic Context Pack: keywords -> fast `rg` index -> ranked `file:line` pointers (no LLM search turns).

Ranking: definition in source > usage in source > tests > docs. Pointers are advisory: the pack states how
sure it is (definition found / usage only / 0 hits) so agents know when a quick follow-up search is allowed.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from _sp_common import list_repo_files
from _sp_symbols import load_tags

BACKTICK_RE = re.compile(r"`([^`\n]{3,120})`")
PATH_RE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+\.(?:ts|tsx|vue|js|jsx|mjs|py|go|rb|php|phtml|twig|java|kt|rs|cs|css|scss|sql|md|json|html|sh|yml|yaml|toml))\b")
IDENT_RE = re.compile(r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+|[a-z]+(?:[A-Z][a-z0-9]+)+|[a-z0-9]+(?:_[a-z0-9]+)+|(?:BR|UI|DB|API|INV|NG|ADR)-\d{1,4})\b")
# `path:line` / `path:start-end` (optional trailing `:col`); group 1 = path, 2 = start, 3 = end.
PATH_LINE_RE = re.compile(PATH_RE.pattern + r":(\d+)(?:-(\d+))?(?::\d+)?(?![\w-])")
_PATH_LINE_TOKEN_RE = re.compile(r"(.+?):(\d+)(?:-(\d+))?(?::\d+)?")
STOP = {
    "node_modules", "package.json", "composer.json", "AGENTS.md", "PLAN.md", "docs/PLAN.md", "SPEC.md", "DECISIONS.md", "spec.html",
    "true", "false", "null", "none", "return", "const", "export", "import", "async", "await", "error", "status", "config",
    "index", "items", "value", "props", "state", "types", "utils",
}
RG_GLOBS = (
    "!node_modules", "!vendor", "!dist", "!build", "!.git", "!.venv", "!venv", "!__pycache__", "!docs/archive", "!storage/framework",
    "!*.lock", "!package-lock.json", "!pnpm-lock.yaml", "!composer.lock", "!*.min.*", "!*.sqlite*", "!coverage", "!*.map", "!*.pyc",
)
SKIP_PARTS = {"node_modules", "vendor", "dist", "build", ".git", "coverage", "__pycache__", ".venv", "venv"}
DEF_WINDOW = 40
MAX_KEYWORDS = 24
MAX_HIT_LINES = 400
RG_CHUNK = 8
TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|e2e|spec|specs)/|\.(test|spec)\.[a-z]+$|(^|/)test_[^/]+\.py$|_test\.(py|go|rb)$|Test\.php$|Spec\.rb$|Tests?\.(java|kt|cs)$"
)


def split_path_line(tok: str) -> tuple[str, str] | None:
    """`src/a.ts:120-180` -> (`src/a.ts`, `120-180`); None unless the left side is a real path token."""
    m = _PATH_LINE_TOKEN_RE.fullmatch(tok.strip())
    if not m or not PATH_RE.fullmatch(m.group(1)):
        return None
    return m.group(1), (f"{m.group(2)}-{m.group(3)}" if m.group(3) else m.group(2))


def extract_path_focus(text: str) -> dict[str, list[str]]:
    """Map each `path:line(-end)` mention in `text` to its ordered, de-duplicated focus ranges."""
    out: dict[str, list[str]] = {}
    for m in PATH_LINE_RE.finditer(text):
        rng = f"{m.group(2)}-{m.group(3)}" if m.group(3) else m.group(2)
        ranges = out.setdefault(m.group(1), [])
        if rng not in ranges:
            ranges.append(rng)
    return out


def extract_keywords(text: str, limit: int = MAX_KEYWORDS) -> list[str]:
    """Search anchors in priority order: paths, backticked tokens, CamelCase/snake_case, spec IDs."""
    found: list[str] = []

    def add(tok: str) -> None:
        tok = tok.strip().strip("`'\"()[],;:")
        if len(tok) < 4 or tok in STOP or tok in found or " " in tok or tok.startswith("-"):
            return
        found.append(tok)

    for m in PATH_RE.finditer(text):
        add(m.group(1))
    for m in BACKTICK_RE.finditer(text):
        tok = m.group(1)
        if " " not in tok and not tok.startswith(("npm", "npx", "git", "python")):
            pl = split_path_line(tok.strip("`'\"()[],;"))
            add(pl[0] if pl else tok)
    for m in IDENT_RE.finditer(text):
        add(m.group(1))
    return found[:limit]


Hit = tuple[str, int, str]  # (relative path, line, line text)


def _rg_batch(repo: Path, kws: list[str], ignore_case: bool = False) -> dict[str, list[Hit]]:
    """One `rg -F` per chunk of keywords; matched lines are mapped back to keywords in Python."""
    out: dict[str, list[Hit]] = {k: [] for k in kws}
    for start in range(0, len(kws), RG_CHUNK):
        chunk = kws[start : start + RG_CHUNK]
        argv = ["rg", "-F", "-n", "--no-heading", "--color", "never", "--sort", "path"]
        if ignore_case:
            argv.append("-i")
        for g in RG_GLOBS:
            argv += ["-g", g]
        for kw in chunk:
            argv += ["-e", kw]
        argv += ["--", "."]
        try:
            proc = subprocess.run(argv, cwd=str(repo), capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        needles = [(kw, kw.lower() if ignore_case else kw) for kw in chunk]
        for line in proc.stdout.splitlines():
            parts = line.split(":", 2)
            if len(parts) != 3 or not parts[1].isdigit():
                continue
            hay = parts[2].lower() if ignore_case else parts[2]
            for kw, needle in needles:
                if needle in hay and len(out[kw]) < MAX_HIT_LINES:
                    out[kw].append((parts[0].removeprefix("./"), int(parts[1]), parts[2][:200]))
    return out


def _py_hits(
    repo: Path, keywords: list[str], repo_files: list[str], ignore_case: bool = False
) -> dict[str, list[Hit]]:
    out: dict[str, list[Hit]] = {k: [] for k in keywords}
    needles = [(k, k.lower() if ignore_case else k) for k in keywords]
    for rel in repo_files:
        p = repo / rel
        try:
            if p.stat().st_size > 1_000_000:
                continue
            lines = p.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for i, ln in enumerate(lines, 1):
            hay = ln.lower() if ignore_case else ln
            for k, needle in needles:
                if len(out[k]) < MAX_HIT_LINES and needle in hay:
                    out[k].append((rel, i, ln[:200]))
    return out


def _loc(path: Path) -> int:
    try:
        with path.open("rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def _kind(path: str) -> str:
    if path.startswith("docs/") or path.endswith(".md") or path == "AGENTS.md":
        return "docs"
    if TEST_RE.search(path):
        return "tests"
    return "src"


def _is_definition(kw: str, text: str) -> bool:
    """Regex fallback (used when universal-ctags has no tag): JS/TS, PHP, Python, Go, Ruby, Rust, Java-like."""
    k = re.escape(kw)
    pats = (
        rf"\b(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?|class|interface|trait|type|enum|const|let|var|def|fn|func|struct|module|namespace)\s+(?:\([^)]*\)\s*)?\$?{k}\b",
        rf"^\s*(?:(?:public|protected|private|static|abstract|final|async|readonly|override)\s+)*(?:function|def|fn|func)\s+&?{k}\s*[(<\[]",
        rf"^\s*(?:public |private |static |async |readonly )*{k}\s*(?:[:=]|\(.*\)\s*(?:[:{{]|=>))",
        rf"^{k}\s*=",
        rf"\bdefineComponent\b.*\bname:\s*['\"]{k}['\"]",
    )
    return any(re.search(p, text) for p in pats)


def _stem_file(repo_files: list[str], kw: str) -> str | None:
    """File whose basename stem equals the keyword (Vue SFC / component / PHP class file / module defined by filename)."""
    if "/" in kw or "." in kw:
        return None
    prefix = kw + "."
    for f in repo_files:
        if f.rsplit("/", 1)[-1].startswith(prefix) and _kind(f) == "src":
            return f
    return None


def _describe(
    kw: str,
    hits: list[Hit],
    fallback_ci: bool,
    stem_file: str | None = None,
    stem_loc: int = 0,
    tag_defs: list[dict] | None = None,
) -> str:
    if not hits and not stem_file and not tag_defs:
        return f"- `{kw}`: 0 hits. New symbol or renamed: ONE quick `rg -i` on its stem is allowed before creating."
    by_kind: dict[str, list[Hit]] = {"src": [], "tests": [], "docs": []}
    for h in hits:
        by_kind[_kind(h[0])].append(h)
    counts = f"src {len(by_kind['src'])}, tests {len(by_kind['tests'])}, docs {len(by_kind['docs'])}"
    capped = " (capped)" if len(hits) >= MAX_HIT_LINES else ""
    ci = " [case-insensitive match only]" if fallback_ci else ""
    parts: list[str] = []
    if stem_file and not (tag_defs and any(t["path"] == stem_file for t in tag_defs)):
        parts.append(f"DEF-FILE {stem_file} ({stem_loc} L, defined by filename)")
    def_loc: tuple[str, int] | None = None
    ranked = sorted(
        (t for t in (tag_defs or []) if _kind(t["path"]) != "docs"),
        key=lambda t: (_kind(t["path"]) != "src", str(t.get("kind")) in ("variable", "field", "member"), t["path"], t.get("line", 0)),
    )
    if ranked:
        t = ranked[0]
        def_loc = (t["path"], int(t.get("line", 1)))
        parts.append(f"DEF[{t.get('kind')}] {def_loc[0]}:{max(1, def_loc[1] - 3)}-{def_loc[1] + DEF_WINDOW}" + (f" (+{len(ranked) - 1} more defs)" if len(ranked) > 1 else ""))
    else:
        defs = [h for kind in ("src", "tests") for h in by_kind[kind] if _is_definition(kw, h[2])]
        if defs:
            f, n, _ = defs[0]
            def_loc = (f, n)
            parts.append(f"DEF {f}:{max(1, n - 3)}-{n + DEF_WINDOW}")
        elif by_kind["src"] and not stem_file:
            parts.append("no definition line found (usage only, treat as unconfirmed)")
    src_files: dict[str, list[int]] = {}
    for f, n, _ in by_kind["src"]:
        if not (def_loc and f == def_loc[0]) and f != stem_file:
            src_files.setdefault(f, []).append(n)
    top = sorted(src_files.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:3]
    if top:
        parts.append("used in " + ", ".join(f"{f}:{','.join(str(x) for x in ns[:3])}" for f, ns in top))
    if not by_kind["src"] and not stem_file and not def_loc:
        other = (by_kind["tests"] or by_kind["docs"])[0]
        parts.append(f"only in {_kind(other[0])}: {other[0]}:{other[1]}")
    return f"- `{kw}` [{counts}{capped}]{ci}: " + "; ".join(parts)


def build_context_pack(
    repo: Path,
    text: str,
    extra_keywords: list[str] | None = None,
    budget: int = 3500,
    tags: list[dict] | None = None,
    repo_files: list[str] | None = None,
) -> str:
    """Return a ranked pointer map (<= budget chars, whole lines only)."""
    focus = extract_path_focus(text)
    clean_kws: list[str] = []
    for kw in (extra_keywords or []) + extract_keywords(text):
        pl = split_path_line(kw)
        if pl:  # never send `path:line` to `rg -F`; keep the range as stage focus instead
            ranges = focus.setdefault(pl[0], [])
            if pl[1] not in ranges:
                ranges.append(pl[1])
            kw = pl[0]
        clean_kws.append(kw)
    kws = list(dict.fromkeys(clean_kws))[:MAX_KEYWORDS]
    if not kws:
        return ""
    if repo_files is None:
        repo_files = list_repo_files(repo, skip_dirs=SKIP_PARTS)
    use_rg = shutil.which("rg") is not None
    py_map = {} if use_rg else _py_hits(repo, kws, repo_files)
    tags_by_name: dict[str, list[dict]] = {}
    for t in (tags if tags is not None else load_tags(repo)):
        if t["name"] in kws:
            tags_by_name.setdefault(t["name"], []).append(t)
    lines: list[str] = []
    stage_files: list[str] = []
    search_kws: list[str] = []
    for kw in kws:
        if PATH_RE.fullmatch(kw) and (repo / kw).is_file():
            note = f"; stage focus {', '.join(focus[kw])}" if focus.get(kw) else ""
            stage_files.append(f"- `{kw}` ({_loc(repo / kw)} L, exists{note})")
        elif "/" in kw and PATH_RE.fullmatch(kw):
            stage_files.append(f"- `{kw}` (new file to create)")
        else:
            search_kws.append(kw)
    hits_map = _rg_batch(repo, search_kws) if use_rg else {k: py_map.get(k, []) for k in search_kws}
    ci_kws: set[str] = set()
    missing = [k for k in search_kws if not hits_map[k]]
    if missing:
        ci_kws = set(missing)
        if use_rg:
            hits_map.update(_rg_batch(repo, missing, ignore_case=True))
        else:
            hits_map.update(_py_hits(repo, missing, repo_files, ignore_case=True))
    new_paths = [s.split("`")[1] for s in stage_files if s.endswith("(new file to create)")]
    for kw in search_kws:
        hits, ci = hits_map[kw], kw in ci_kws
        sf = _stem_file(repo_files, kw)
        if not hits and not sf and kw not in tags_by_name and any(kw in p for p in new_paths):
            continue  # fragment of a path the stage creates: absence is expected, not a gap
        lines.append(_describe(kw, hits, ci, sf, _loc(repo / sf) if sf else 0, tags_by_name.get(kw)))
    head = "## Context Pack (deterministic `rg` index; DEF = definition, read that window; usage lines are exact; search only if a pointer is missing or marked unconfirmed)\n"
    if stage_files:
        head += "Files named by stage (read these, large ones by window):\n" + "\n".join(stage_files) + "\n"
    head += "Keyword locations:\n"
    out, used, omitted = [], len(head), 0
    for ln in lines:
        if used + len(ln) + 1 > budget - 40:
            omitted += 1
            continue
        out.append(ln)
        used += len(ln) + 1
    tail = f"\n(+{omitted} keywords omitted for budget)" if omitted else ""
    return head + "\n".join(out) + tail
