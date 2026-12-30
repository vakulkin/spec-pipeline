#!/usr/bin/env python3
"""Deterministic Context Pack: keywords -> fast `rg` index -> ranked `file:line` pointers (no LLM search turns).

Ranking: definition in source > usage in source > tests > docs. Pointers are advisory: the pack states how
sure it is (definition found / usage only / 0 hits) so agents know when a quick follow-up search is allowed.
"""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
from pathlib import Path

from _sp_common import _keep_repo_path, find_ast_grep, list_repo_files
from _sp_repomap import build_repomap
from _sp_symbols import load_tags

BACKTICK_RE = re.compile(r"`([^`\n]{3,120})`")
PATH_RE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+\.(?:ts|tsx|vue|svelte|astro|js|jsx|mjs|cjs|py|go|rb|php|phtml|twig|java|kt|kts|rs|cs|swift|c|h|cc|cpp|cxx|hpp|dart|ex|exs|scala|zig|lua|css|scss|sql|md|json|html|sh|yml|yaml|toml|xml|tf|proto|graphql))\b")
IDENT_RE = re.compile(
    r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+|"
    r"[a-z]+(?:[A-Z][a-z0-9]+)+|"
    r"[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+|"
    r"[a-z0-9]+(?:_[a-z0-9]+)+|"
    r"[a-z][a-z0-9]+(?:-[a-z0-9]+)+|"
    r"(?:BR|UI|DB|API|INV|NG|SEC|ADR)-\d{1,4})\b"
)
SPEC_ID_FULL_RE = re.compile(r"^(?:BR|UI|DB|API|INV|NG|SEC|ADR)-\d{1,4}$")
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
    "!Pods", "!DerivedData", "!_build", "!zig-out", "!go.sum", "!Package.resolved",
    "!*.lock", "!package-lock.json", "!pnpm-lock.yaml", "!composer.lock", "!*.min.*", "!*.sqlite*", "!coverage", "!*.map", "!*.pyc",
)
SKIP_PARTS = {"node_modules", "vendor", "dist", "build", ".git", "coverage", "__pycache__", ".venv", "venv", "Pods", "DerivedData", "_build", "zig-out"}
DEF_WINDOW = 40
MAX_KEYWORDS = 24
MAX_HIT_LINES = 400
RG_CHUNK = 8
TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|e2e|spec|specs)/|\.(test|spec)\.[a-z0-9]+$|(^|/)test_[^/]+\.py$|_test\.(py|go|rb|dart|exs|rs)$|Tests?\.(php|java|kt|cs|swift)$|Spec\.(rb|scala|kt)$"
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


def _is_latin(tok: str) -> bool:
    """True when token is ASCII-only and contains at least one Latin letter (skips Cyrillic/non-Latin words)."""
    return tok.isascii() and any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in tok)


def extract_keywords(text: str, limit: int = MAX_KEYWORDS) -> list[str]:
    """Search anchors in priority order: paths, backticked tokens, CamelCase/snake_case, spec IDs."""
    found: list[str] = []

    def add(tok: str) -> None:
        tok = tok.strip().strip("`'\"()[],;:")
        if len(tok) < 4 or tok in STOP or tok in found or " " in tok or tok.startswith("-") or not _is_latin(tok):
            return
        found.append(tok)

    for m in PATH_RE.finditer(text):
        add(m.group(1))
    for m in BACKTICK_RE.finditer(text):
        tok = m.group(1)
        if " " not in tok and not tok.startswith(("npm", "npx", "git", "python")):
            pl = split_path_line(tok.strip("`'\"()[],;"))
            add(pl[0] if pl else tok)
    ident_text = PATH_RE.sub(" ", text)
    for m in IDENT_RE.finditer(ident_text):
        add(m.group(1))
    return found[:limit]


NL_WORD_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9]{3,}\b")
NL_STOP = {
    "should", "would", "could", "because", "though", "through", "about", "after", "before", "where", "which", "there",
    "their", "other", "another", "something", "nothing", "everything", "doesn", "didn", "wasn", "isn", "working", "works",
    "still", "maybe", "again", "please", "change", "changes", "changed", "reload", "problem", "issue", "button", "click",
    "this", "that", "with", "from", "have", "will", "what", "when", "into", "make", "move", "just", "more", "some", "only",
    "also", "very", "been", "were", "does", "dont", "cant", "wont", "need", "want", "like", "check", "show", "open", "file",
    "files", "code", "line", "lines", "test", "tests", "work", "item", "data", "list", "page", "view", "user", "next", "step",
    "mode", "here", "then", "than", "them", "they", "your", "each", "much", "many", "most", "such", "over", "back", "find",
    "keep", "same", "look", "used", "uses", "using", "made", "give", "take", "stage",
}
NL_MIN_KEYWORDS = 2
NL_MAX_WORDS = 6
PLAIN_MAX_FILE_SHARE = 0.25  # plain word is "too common" when it appears in > 25% of repo files
PLAIN_MIN_FILES = 3  # ...but never below this many files (tiny repos)
PLAIN_TOP_FILES = 5


def extract_plain_words(text: str, limit: int = NL_MAX_WORDS) -> list[str]:
    """Fallback anchors for prose-only text: distinct lowercase words >= 6 chars (identifier-free symptom descriptions)."""
    found: list[str] = []
    for m in NL_WORD_RE.finditer(text):
        w = m.group(0).lower()
        if w not in NL_STOP and w not in STOP and w not in found:
            found.append(w)
    return found[:limit]


def _match(needle: str, hay: str) -> bool:
    """Substring match with identifier word boundaries (`useUser` must not match `useUserStore`)."""
    start = hay.find(needle)
    while start != -1:
        end = start + len(needle)
        left_ok = not (needle[0].isalnum() or needle[0] == "_") or start == 0 or not (hay[start - 1].isalnum() or hay[start - 1] == "_")
        right_ok = not (needle[-1].isalnum() or needle[-1] == "_") or end == len(hay) or not (hay[end].isalnum() or hay[end] == "_")
        if left_ok and right_ok:
            return True
        start = hay.find(needle, start + 1)
    return False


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
                if len(out[kw]) < MAX_HIT_LINES and _match(needle, hay):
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
                if len(out[k]) < MAX_HIT_LINES and _match(needle, hay):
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
        rf"\b(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?|class|interface|trait|type|enum|const|let|var|def|defp|defmodule|record|protocol|mixin|actor|fn|func|struct|module|namespace)\s+(?:\([^)]*\)\s*)?\$?{k}\b",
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


def _spec_doc_rank(path: str, line_text: str, kw: str) -> tuple[int, int, str]:
    is_spec_file = 0 if (path.startswith("docs/specs/") or path in ("docs/SPEC.md", "docs/DECISIONS.md")) else (2 if path == "docs/PLAN.md" else 1)
    k = re.escape(kw)
    is_def_line = 0 if re.search(rf"^(?:\s*[-*]\s+\*\*`?{k}`?|#{1,6}\s+`?{k}`?\b|\|\s*`?{k}`?\s*\|)", line_text) else 1
    return (is_spec_file, is_def_line, path)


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
    is_spec_id = bool(SPEC_ID_FULL_RE.fullmatch(kw))
    if not by_kind["src"] and not stem_file and not def_loc:
        if is_spec_id and by_kind["docs"]:
            best = min(by_kind["docs"], key=lambda h: (_spec_doc_rank(h[0], h[2], kw), h[1]))
            label = "ADR-DEF" if kw.startswith("ADR-") else "SPEC-DEF"
            parts.append(f"{label} {best[0]}:{max(1, best[1] - 2)}-{best[1] + 25}")
            if by_kind["tests"]:
                parts.append(f"tests: {by_kind['tests'][0][0]}:{by_kind['tests'][0][1]}")
        else:
            other = (by_kind["tests"] or by_kind["docs"])[0]
            parts.append(f"only in {_kind(other[0])}: {other[0]}:{other[1]}")
    return f"- `{kw}` [{counts}{capped}]{ci}: " + "; ".join(parts)


def _rank_plain_files(words: list[str], hits_map: dict[str, list[Hit]], repo_files: list[str], top: int = PLAIN_TOP_FILES) -> list[tuple[str, float]]:
    """IDF-style ranking relative to repo size: rarer words weigh more; words in > share of files are ignored; name match = 2x."""
    n = max(1, len(repo_files))
    limit = max(PLAIN_MIN_FILES, PLAIN_MAX_FILE_SHARE * n)
    scores: dict[str, float] = {}
    for w in words:
        by_hits = {h[0] for h in hits_map.get(w, [])}
        by_name = {f for f in repo_files if w in f.rsplit("/", 1)[-1].lower() and _kind(f) == "src"}
        df = len(by_hits | by_name)
        if df == 0 or df > limit:
            continue
        idf = math.log(1 + n / df)
        for f in by_hits:
            scores[f] = scores.get(f, 0.0) + idf * (1.0 if _kind(f) == "src" else 0.4)
        for f in by_name:
            scores[f] = scores.get(f, 0.0) + 2 * idf
    return sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:top]


def _git_changed(repo: Path, limit: int = 8) -> list[str]:
    """Working-tree changes (`git status --porcelain`): modified/untracked first-party files, source before tests/docs."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "status", "--porcelain", "-uall"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    paths: list[str] = []
    for ln in proc.stdout.splitlines():
        rel = ln[3:].split(" -> ")[-1].strip().strip('"')
        if rel and rel != "docs/PLAN.md" and _keep_repo_path(rel, SKIP_PARTS) and (repo / rel).is_file():
            paths.append(rel)
    paths.sort(key=lambda p: (_kind(p) != "src", p))
    return paths[:limit]


def _detect_ast_grep() -> str | None:
    return find_ast_grep()


def _sg_ast_hits(repo: Path, kws: list[str], limit: int = 4) -> list[str]:
    """Run optional scoped ast-grep (`sg`) lookup for identifier keywords; skip cleanly if absent or failing."""
    exe = _detect_ast_grep()
    if not exe or not kws:
        return []
    hits: list[str] = []
    seen: set[str] = set()
    for kw in kws[:3]:
        if "/" in kw or "." in kw:
            continue
        try:
            proc = subprocess.run(
                [exe, "run", "--pattern", kw, "--json", "."],
                cwd=str(repo),
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        raw = proc.stdout.strip()
        if not raw:
            continue
        try:
            loaded = json.loads(raw)
        except ValueError:
            continue
        items = loaded if isinstance(loaded, list) else (loaded.get("matches") or [] if isinstance(loaded, dict) else [])
        parsed: list[tuple[str, int, str]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            rel = str(it.get("file") or it.get("path") or "").removeprefix("./").replace("\\", "/")
            if not rel:
                continue
            rng = it.get("range") if isinstance(it.get("range"), dict) else {}
            start = rng.get("start") if isinstance(rng.get("start"), dict) else {}
            lineno = (int(start.get("line") or 0) + 1) if "line" in start else int(it.get("line") or 0)
            ptr = f"{rel}:{lineno}" if lineno > 0 else rel
            parsed.append((rel, lineno, ptr))
        parsed.sort(key=lambda t: (t[0], t[1], t[2]))
        for _, _, ptr in parsed:
            if ptr not in seen:
                seen.add(ptr)
                hits.append(ptr)
            if len(hits) >= limit:
                return hits
    return hits


def _normalize_focus(repo: Path, focus_files: list[str]) -> list[str]:
    """User-open/attached files -> existing repo-relative paths (absolute inputs outside the repo are dropped)."""
    out: list[str] = []
    for raw in focus_files:
        p = Path(raw)
        try:
            rel = p.resolve().relative_to(repo.resolve()).as_posix() if p.is_absolute() else p.as_posix()
        except ValueError:
            continue
        if (repo / rel).is_file() and rel not in out:
            out.append(rel)
    return out


def build_context_pack(
    repo: Path,
    text: str,
    extra_keywords: list[str] | None = None,
    budget: int = 3500,
    tags: list[dict] | None = None,
    repo_files: list[str] | None = None,
    focus_files: list[str] | None = None,
    git_signals: bool = False,
    report_confidence: bool = False,
    fallback_repomap: bool = False,
) -> str:
    """Return a ranked pointer map (<= budget chars, whole lines only).

    Signals by strength: user-focused files (open/attached) > explicit keywords > working-tree changes > prose words.
    With `report_confidence`, the pack ends with `Confidence: CONFIDENT|WEAK|NONE` so callers ask for a hint instead of widening."""
    focus = extract_path_focus(text)
    clean_kws: list[str] = []
    for kw in (extra_keywords or []) + extract_keywords(text):
        if not _is_latin(kw):
            continue
        pl = split_path_line(kw)
        if pl:  # never send `path:line` to `rg -F`; keep the range as stage focus instead
            ranges = focus.setdefault(pl[0], [])
            if pl[1] not in ranges:
                ranges.append(pl[1])
            kw = pl[0]
        clean_kws.append(kw)
    kws = list(dict.fromkeys(clean_kws))[:MAX_KEYWORDS]
    plain: set[str] = set()
    if len(kws) < NL_MIN_KEYWORDS:  # prose-only symptom: add rare plain words as weak anchors
        for w in extract_plain_words(text):
            if w not in kws:
                kws.append(w)
                plain.add(w)
    focused = _normalize_focus(repo, focus_files or [])
    changed = _git_changed(repo) if git_signals else []
    if not kws and not focused and not changed and not fallback_repomap:
        return ""
    if repo_files is None:
        repo_files = list_repo_files(repo, skip_dirs=SKIP_PARTS)
    loaded_tags = tags if tags is not None else load_tags(repo)
    if not kws and not focused and not changed:
        repomap = build_repomap(repo, focus_paths=[], budget=min(1200, budget), tags=loaded_tags, repo_files=repo_files)
        if not repomap:
            return ""
        head = "## Context Pack (no exact keyword anchors; compact Repo Map fallback)\n"
        conf = (
            "\nConfidence: NONE. Ask the user for one hint (component, screen or file) instead of widening the search."
            " (Compact Repo Map appended below; up to 1 scoped rg on a candidate is allowed before asking.)"
            if report_confidence
            else ""
        )
        return f"{head}{repomap}{conf}"
    use_rg = shutil.which("rg") is not None
    py_map = {} if use_rg else _py_hits(repo, kws, repo_files)
    tags_by_name: dict[str, list[dict]] = {}
    for t in loaded_tags:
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
        if kw in plain:
            continue  # prose words are ranked together below (size-relative IDF), not described one by one
        sf = _stem_file(repo_files, kw)
        if not hits and not sf and kw not in tags_by_name and any(kw in p for p in new_paths):
            continue  # fragment of a path the stage creates: absence is expected, not a gap
        lines.append(_describe(kw, hits, ci, sf, _loc(repo / sf) if sf else 0, tags_by_name.get(kw)))
    if plain:
        ranked = _rank_plain_files([w for w in search_kws if w in plain], hits_map, repo_files)
        if ranked:
            lines.append("- prose words, files ranked by rarity (name match weighs 2x): " + ", ".join(f"{f}" for f, _ in ranked))
    ast_hits = _sg_ast_hits(repo, [k for k in search_kws if k not in plain])
    if ast_hits:
        lines.append("- AST hints (sg): " + ", ".join(ast_hits))
    head = "## Context Pack (deterministic `rg` index; DEF = definition, read that window; usage lines are exact; search only if a pointer is missing or marked unconfirmed)\n"
    if focused:
        head += "Files focused by the user (open in editor / attached; read these first, large ones by window):\n"
        head += "\n".join(f"- `{f}` ({_loc(repo / f)} L)" for f in focused) + "\n"
    if changed:
        head += "Working-tree changes (git status): " + ", ".join(f"`{c}`" for c in changed) + "\n"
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
    keyword_files = {h[0] for kw in search_kws if kw not in plain for h in hits_map.get(kw, [])}
    strong = bool(focused) or any(" 0 hits" not in ln and " only in " not in ln for ln in lines if ln.startswith("- `") and "prose words" not in ln) or bool(changed and keyword_files & set(changed))
    repomap_block = ""
    if fallback_repomap and not strong:
        repomap = build_repomap(repo, focus_paths=focused or changed, budget=1200, tags=loaded_tags, repo_files=repo_files)
        if repomap:
            repomap_block = f"\n\n{repomap}"
    if report_confidence:
        if strong:
            level = "CONFIDENT"
        elif any("prose words" in ln for ln in lines) or changed:
            level = "WEAK"
        else:
            level = "NONE"
        tail += f"\nConfidence: {level}."
        if level != "CONFIDENT":
            tail += " Ask the user for one hint (component, screen or file) instead of widening the search."
            if repomap_block:
                tail += " (Compact Repo Map appended below; up to 1 scoped rg on a candidate is allowed before asking.)"
    return head + "\n".join(out) + tail + repomap_block
