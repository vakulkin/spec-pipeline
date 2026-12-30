#!/usr/bin/env python3
"""Deterministic read-only audit pre-scanner & CLI for /sp-sync (outline | crosscut | anchors | dead-code | digest)."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_audit_tools import run_dead_code, run_external_scanners  # noqa: E402
from _sp_common import (  # noqa: E402
    QUOTED_STR_RE,
    SCAN_EXTS,
    WALK_SKIP_DIRS,
    find_ast_grep,
    list_prod_files,
    list_repo_files,
    resolve_repo_root,
    safe_read_text,
    strip_fenced_blocks,
)
from _sp_symbols import SYMBOL_EXTS, extract_symbols  # noqa: E402

JS_TS_SEMGREP_EXTS = {".ts", ".tsx", ".js", ".jsx"}
REACT_SEMGREP_EXTS = {".tsx", ".jsx"}
OPTIONAL_MANIFEST_PATHS = (
    "AGENTS.md",
    "README.md",
    "spec.html",
    "docs/SPEC.md",
    "docs/specs",
    "docs/DECISIONS.md",
    "docs/PLAN.md",
)

# Spec outline patterns
MD_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
MD_CONTRACT_RE = re.compile(
    r"^(?:\s*[-*]\s+\*\*`?((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})`?(?:\s*[—:-]|\*\*)"
    r"|#{1,6}\s+`?((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})`?\b"
    r"|\|\s*`?((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})`?\s*\|)"
)
HTML_SEC_ID_RE = re.compile(r"""\bid\s*:\s*["'](sec-[A-Za-z0-9_-]+)["']""")
HTML_CONTRACT_ID_RE = re.compile(r"""\bid\s*:\s*["']((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})["']""")
HTML_FIELD_RE = re.compile(r"""\b(?:title|label|text|acceptance)\s*:\s*["']([^"']{1,160})""")
HTML_SQL_CODE_START_RE = re.compile(r"^\s*sqlAndCode\s*:\s*\{")
HTML_SQL_CODE_KEY_RE = re.compile(r"^\s{4,10}([A-Za-z_][A-Za-z0-9_]*)\s*:\s*\{")

# Cross-cut deterministic scan patterns (project-agnostic)
RPC_CALL_RE = re.compile(r"\b(?:[A-Za-z_$][\w$]*(?:Rpc|Api|Client)\.[A-Za-z_$][\w$]*|postMessage)\s*\(")
CATCH_RE = re.compile(r"\bcatch\b(?:\s*\([^)]*\))?\s*\{")
VOID_ASYNC_RE = re.compile(r"\bvoid\s+([A-Za-z_$][\w$]*\.[A-Za-z_$][\w$.]*)\s*\(")
MAGIC_CONST_RE = re.compile(r"\b(?:const|let)\s+(MAX_[A-Z0-9_]+|[A-Z_]+_LIMIT)\s*=\s*(\d[\d_]*)\b")
LEGACY_COMMENT_RE = re.compile(
    r"(?://|/\*|<!--).*?(?:\bPhase\s+\d+(?:\.\d+)?\b|\bStage-\d+\b|\bQ0\d\b|\blegacy\b|\bretired\b|\bremoved\s+(?:feature|field|tab)\b)",
    re.IGNORECASE,
)
SEMGREP_SEC_SURFACE_RE = re.compile(r"\beval\s*\(|\bnew\s+Function\b|\binnerHTML\b|\bouterHTML\b|\bdocument\.write\s*\(")
SEC_SURFACE_EXTRA_RE = re.compile(
    r"\bv-html\b|"
    r"\bunserialize\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|\bproc_open\s*\(|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9]{20,}|"
    r"ghp_[A-Za-z0-9]{36}|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"
)
REACT_XSS_RE = re.compile(r"\bdangerouslySetInnerHTML\b")
PERF_RESOURCE_RE = re.compile(r"\b(?:setInterval|ResizeObserver|URL\.createObjectURL|(?:window|document)\.addEventListener)\b")
PERF_CLEANUP_RE = re.compile(
    r"\b(?:onBeforeUnmount|onUnmounted|clearInterval|removeEventListener|disconnect|revokeObjectURL|AbortController)\b"
    r"|\b(?:abort|dispose|destroy)\s*\(|\breturn\s*\(\s*\)\s*=>"
)
OPTIONAL_TOOLS = ("rg", "semgrep", "sg", "jscpd", "gitleaks", "knip", "eslint", "ruff")

# Risk-first text order + caps for noisy sections so DIGEST_CAPS["crosscut"] never truncates sec/perf hits.
CROSSCUT_PRINT_ORDER = (
    "sec_surfaces",
    "swallowed_catch",
    "perf_leak_candidates",
    "unawaited_void",
    "legacy_echoes",
    "magic_limits",
    "rpc_ipc_calls",
)
RPC_FILES_CAP = 12
MAGIC_GROUPS_CAP = 12

# Spec anchor patterns
C_COMMENT_SPEC_RE = re.compile(r"(?:^|\s)(?://|/\*)\s*@spec\s+([A-Za-z0-9_.:/-]+)")
HASH_COMMENT_SPEC_RE = re.compile(r"(?:^|\s)#\s*@spec\s+([A-Za-z0-9_.:/-]+)")
HTML_COMMENT_SPEC_RE = re.compile(r"<!--\s*@spec\s+([A-Za-z0-9_.:/-]+)")
DATA_SPEC_RE = re.compile(r"""\bdata-spec\s*=\s*["']([A-Za-z0-9_.:/-]+)["']""")
HASH_EXTS = {".py", ".rb", ".sh", ".ex", ".exs", ".yml", ".yaml", ".toml"}
HTML_EXTS = {".html", ".vue", ".svelte", ".astro", ".twig", ".phtml", ".erb"}
C_EXTS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".css", ".scss", ".php", ".go", ".sql", ".rs", ".java", ".kt", ".kts",
    ".cs", ".swift", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".dart", ".scala", ".zig",
}


def _extract_spec_outline(repo_root: Path) -> dict[str, Any]:
    """Extract section and contract/invariant ID line anchors from Markdown or HTML SSOT specs."""
    sections: list[dict[str, Any]] = []
    invariants: list[dict[str, Any]] = []
    code_blocks: list[dict[str, Any]] = []
    sources: list[str] = []

    md_files: list[tuple[str, Path]] = []
    if (repo_root / "docs" / "SPEC.md").is_file():
        md_files.append(("docs/SPEC.md", repo_root / "docs" / "SPEC.md"))
    specs_dir = repo_root / "docs" / "specs"
    if specs_dir.is_dir():
        for p in sorted(specs_dir.glob("*.md")):
            md_files.append((f"docs/specs/{p.name}", p))

    for rel, path in md_files:
        text, _ = safe_read_text(path)
        if text is None:
            continue
        sources.append(rel)
        for lineno, line in strip_fenced_blocks(text.splitlines()):
            hm = MD_HEADING_RE.match(line)
            if hm:
                sections.append({"file": rel, "line": lineno, "id": "", "title": hm.group(2)[:100]})
            cm = MD_CONTRACT_RE.match(line)
            if cm:
                cid = next(g for g in cm.groups() if g is not None)
                snippet = re.sub(r"\s+", " ", line.strip())[:120]
                invariants.append({"file": rel, "line": lineno, "id": cid, "summary": snippet})

    html_spec = repo_root / "spec.html"
    if html_spec.is_file():
        text, _ = safe_read_text(html_spec)
        if text is not None:
            sources.append("spec.html")
            lines = text.splitlines()
            in_sql_code = False
            sql_depth = 0
            seen_inv: set[str] = set()
            for idx, line in enumerate(lines):
                lineno = idx + 1
                if not in_sql_code and HTML_SQL_CODE_START_RE.match(line):
                    in_sql_code = True
                    sql_depth = line.count("{") - line.count("}")
                    continue
                if in_sql_code:
                    if sql_depth == 1:
                        km = HTML_SQL_CODE_KEY_RE.match(line)
                        if km:
                            code_blocks.append({"file": "spec.html", "line": lineno, "key": km.group(1)})
                    sql_depth += line.count("{") - line.count("}")
                    if sql_depth <= 0:
                        in_sql_code = False
                    continue

                sm = HTML_SEC_ID_RE.search(line)
                if sm:
                    sec_id = sm.group(1)
                    if not re.search(r"-i\d+[a-z]?$", sec_id):
                        window = " ".join(lines[idx : min(len(lines), idx + 4)])
                        tm = HTML_FIELD_RE.search(window)
                        title = tm.group(1).strip() if tm else sec_id
                        sections.append({"file": "spec.html", "line": lineno, "id": sec_id, "title": title[:90]})

                cm = HTML_CONTRACT_ID_RE.search(line)
                if cm:
                    cid = cm.group(1)
                    if cid not in seen_inv:
                        seen_inv.add(cid)
                        window = " ".join(lines[idx : min(len(lines), idx + 4)])
                        fm = HTML_FIELD_RE.search(window)
                        summary = fm.group(1).strip() if fm else cid
                        invariants.append({"file": "spec.html", "line": lineno, "id": cid, "summary": summary[:110]})

    return {"sources": sources, "sections": sections, "invariants": invariants, "codeBlocks": code_blocks}


def _detect_optional_tools(repo_root: Path) -> dict[str, bool]:
    nm_bin = repo_root / "node_modules" / ".bin"
    return {
        tool: (bool(find_ast_grep(repo_root)) if tool == "sg" else bool(shutil.which(tool) or (nm_bin / tool).is_file()))
        for tool in OPTIONAL_TOOLS
    }


def cmd_outline(repo_root: Path, monolith_loc: int, prefix: str, as_json: bool, compact: bool = False) -> int:
    present: list[str] = []
    absent: list[str] = []
    for rel in OPTIONAL_MANIFEST_PATHS:
        (present if (repo_root / rel).exists() else absent).append(rel)

    spec_outline = _extract_spec_outline(repo_root)
    monoliths: list[dict[str, Any]] = []
    for rel, fp in list_prod_files(repo_root, prefix):
        if Path(rel).suffix.lower() not in SYMBOL_EXTS:
            continue
        text, _ = safe_read_text(fp)
        if text is None:
            continue
        lines = text.splitlines()
        if len(lines) > monolith_loc:
            monoliths.append({"file": rel, "loc": len(lines), "symbols": extract_symbols(rel, lines)})

    monoliths.sort(key=lambda m: (-m["loc"], m["file"]))
    payload = {
        "repo": repo_root.name,
        "manifest": {"present": present, "absent": absent},
        "spec": spec_outline,
        "monoliths": monoliths,
        "optionalTools": _detect_optional_tools(repo_root),
    }
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(f"sp-audit-prep outline ({repo_root.name}, monolith>{monolith_loc} LOC)")
    print(f"Manifest Present: {', '.join(present) or 'none'}")
    print(f"Manifest Absent:  {', '.join(absent) or 'none'}")
    tools_ok = [k for k, v in payload["optionalTools"].items() if v]
    if compact:
        if monoliths:
            print(f"\nMonolith Symbol Index ({len(monoliths)} files > {monolith_loc} LOC):")
            for m in monoliths:
                sym_list = ", ".join(f"{s['symbol']}:{s['line']}" for s in m["symbols"][:12])
                more = f" (+{len(m['symbols']) - 12})" if len(m["symbols"]) > 12 else ""
                print(f"  {m['file']} ({m['loc']} LOC): {sym_list}{more}")
        print(f"\nDetected Optional CLI Tools: {', '.join(tools_ok) or 'none'}")
        if spec_outline["sources"]:
            by_file: dict[str, int] = {}
            for inv in spec_outline["invariants"]:
                by_file[inv["file"]] = by_file.get(inv["file"], 0) + 1
            file_counts = ", ".join(f"{f}:{c}" for f, c in by_file.items()) or "none"
            print(
                f"SSOT Summary ({len(spec_outline['sources'])} files): "
                f"Invariants={len(spec_outline['invariants'])} ({file_counts}); "
                f"Sections={len(spec_outline['sections'])}; CodeBlocks={len(spec_outline['codeBlocks'])}"
            )
        return 0
    if spec_outline["sources"]:
        print(f"\nSSOT Spec Index ({', '.join(spec_outline['sources'])}):")
        if spec_outline["invariants"]:
            print("  Invariants:")
            for inv in spec_outline["invariants"]:
                print(f"    {inv['id']} ({inv['file']}:{inv['line']}): {inv['summary']}")
        if spec_outline["sections"]:
            sec_str = ", ".join(f"{s['id'] or s['title']}:{s['line']}" for s in spec_outline["sections"][:35])
            print(f"  Sections: {sec_str}")
        if spec_outline["codeBlocks"]:
            cb_str = ", ".join(f"{b['key']}:{b['line']}" for b in spec_outline["codeBlocks"][:30])
            print(f"  CodeBlocks: {cb_str}")
    if monoliths:
        print(f"\nMonolith Symbol Index ({len(monoliths)} files > {monolith_loc} LOC):")
        for m in monoliths:
            sym_list = ", ".join(f"{s['symbol']}:{s['line']}" for s in m["symbols"])
            print(f"  {m['file']} ({m['loc']} LOC): {sym_list}")
    print(f"\nDetected Optional CLI Tools: {', '.join(tools_ok) or 'none'}")
    return 0


def _is_swallowed_catch(lines: list[str], idx: int) -> bool:
    """Return True if a catch { ... } block starting at lines[idx] has an empty or comment-only body."""
    line = lines[idx]
    m = CATCH_RE.search(line)
    if not m:
        return False
    after = line[m.end() :]
    body_parts: list[str] = []
    closed = False
    if "}" in after:
        body_parts.append(after.split("}", 1)[0])
        closed = True
    else:
        body_parts.append(after)
        for nxt in lines[idx + 1 : min(len(lines), idx + 6)]:
            if "}" in nxt:
                body_parts.append(nxt.split("}", 1)[0])
                closed = True
                break
            body_parts.append(nxt)
    if not closed:
        return False
    joined = re.sub(r"/\*[\s\S]*?\*/", "", "\n".join(body_parts))
    joined = re.sub(r"//.*", "", joined)
    return joined.strip() == ""


def cmd_crosscut(
    repo_root: Path,
    lens: str,
    prefix: str,
    as_json: bool,
    run_external: bool = True,
    only_files: set[str] | None = None,
) -> int:
    files = list_prod_files(repo_root, prefix)
    if only_files is not None:
        files = [(rel, fp) for rel, fp in files if rel in only_files]
    lens_norm = lens.strip().lower()
    want_arch = lens_norm in ("all", "arch", "refactor")
    want_sec = lens_norm in ("all", "sec")
    want_perf = lens_norm in ("all", "perf")

    external_results = (
        run_external_scanners(repo_root, lens_norm, prefix, SCRIPT_DIR.parent, only_files) if run_external else []
    )
    semgrep_verified = any(r.get("tool") == "semgrep" and r.get("status") == "VERIFIED" for r in external_results)

    by_category: dict[str, list[dict[str, Any]]] = {
        "rpc_ipc_calls": [],
        "swallowed_catch": [],
        "unawaited_void": [],
        "magic_limits": [],
        "legacy_echoes": [],
        "sec_surfaces": [],
        "perf_leak_candidates": [],
    }

    const_limit_map: dict[str, list[str]] = {}

    for rel, fp in files:
        text, _ = safe_read_text(fp)
        if text is None:
            continue
        ext = Path(rel).suffix.lower()
        if ext in (".css", ".scss"):
            continue
        lines = text.splitlines()
        has_perf_res = False
        perf_first_line = 0
        skip_semgrep_js = semgrep_verified and ext in JS_TS_SEMGREP_EXTS
        skip_react_xss = semgrep_verified and ext in REACT_SEMGREP_EXTS  # sp-ts-react-xss already reports it

        for idx, line in enumerate(lines):
            lineno = idx + 1
            if want_arch and RPC_CALL_RE.search(line):
                by_category["rpc_ipc_calls"].append({"file": rel, "line": lineno, "snippet": line.strip()[:100]})
            if (want_arch or want_sec) and not skip_semgrep_js and CATCH_RE.search(line) and _is_swallowed_catch(lines, idx):
                by_category["swallowed_catch"].append({"file": rel, "line": lineno, "snippet": line.strip()[:100]})
            if want_arch and not skip_semgrep_js and VOID_ASYNC_RE.search(line):
                by_category["unawaited_void"].append({"file": rel, "line": lineno, "snippet": line.strip()[:100]})
            if want_arch:
                if (mm := MAGIC_CONST_RE.search(line)):
                    const_limit_map.setdefault(f"{mm.group(1)}={mm.group(2)}", []).append(f"{rel}:{lineno}")
                if LEGACY_COMMENT_RE.search(line):
                    by_category["legacy_echoes"].append({"file": rel, "line": lineno, "snippet": line.strip()[:100]})
            if want_sec:
                hit_extra = SEC_SURFACE_EXTRA_RE.search(line) or (not skip_react_xss and REACT_XSS_RE.search(line))
                hit_sg = (not skip_semgrep_js) and SEMGREP_SEC_SURFACE_RE.search(line)
                if hit_extra or hit_sg:
                    by_category["sec_surfaces"].append({"file": rel, "line": lineno, "snippet": line.strip()[:100]})
            if want_perf and not has_perf_res and PERF_RESOURCE_RE.search(line):
                has_perf_res = True
                perf_first_line = lineno

        if want_perf and has_perf_res and not PERF_CLEANUP_RE.search(text):
            by_category["perf_leak_candidates"].append({
                "file": rel,
                "line": perf_first_line,
                "snippet": "resource/listener registered with no unmount/cleanup call in file",
            })

    if want_arch:
        for key, locs in sorted(const_limit_map.items()):
            if len(locs) >= 2:
                by_category["magic_limits"].append({"kind": key, "count": len(locs), "locations": locs})

    payload = {
        "repo": repo_root.name,
        "lens": lens_norm,
        "scannedFiles": len(files),
        "hits": by_category,
        "externalScanners": external_results,
        "optionalTools": _detect_optional_tools(repo_root),
    }
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(f"sp-audit-prep crosscut ({repo_root.name}, lens={lens_norm}, files={len(files)})")
    if external_results:
        print("\n[external_scanners]:")
        for res in external_results:
            tool, st = res["tool"], res["status"]
            if st != "VERIFIED":
                print(f"  {tool}: {st} ({res.get('reason', '')})")
                continue
            if tool == "jscpd":
                pct = "scoped" if res["percentage"] is None else f"{res['percentage']}%"
                print(f"  jscpd: VERIFIED (clones={res['clones']}, dupLines={res['duplicatedLines']}, pct={pct})")
                for cl in res.get("topClones", [])[:10]:
                    print(f"    {cl['lines']:>3}L | {cl['fileA']} <-> {cl['fileB']}")
            elif tool == "gitleaks":
                print(f"  gitleaks: VERIFIED (secrets={res['count']})")
                for f in res.get("findings", [])[:10]:
                    print(f"    {f['file']}:{f['line']} [{f['ruleId']}] {f['description']}")
            elif tool == "semgrep":
                sc = res.get("severityCounts") or {}
                i_cnt = sc.get("INFO", 0)
                print(f"  semgrep: VERIFIED (findings={res['count']}: {sc.get('ERROR', 0)} ERROR, {sc.get('WARNING', 0)} WARNING, {i_cnt} INFO)")
                for f in [x for x in res.get("findings", []) if x.get("severity") != "INFO"][:20]:
                    print(f"    {f['file']}:{f['line']} [{f['severity']}/{f['ruleId']}] {f['message']}")
                if i_cnt:
                    print(f"    (+{i_cnt} INFO finding(s) collapsed; run with --json for full list)")
            elif tool == "sg":
                print(f"  sg: VERIFIED (matches={res['count']})")
                for f in res.get("findings", [])[:20]:
                    print(f"    {f['file']}:{f['line']} [{f['ruleId']}] {f['message']}")

    for cat in CROSSCUT_PRINT_ORDER:
        items = by_category[cat]
        if not items:
            continue
        if cat == "rpc_ipc_calls":
            grouped: dict[str, list[int]] = {}
            for it in items:
                grouped.setdefault(it["file"], []).append(it["line"])
            print(f"\n[{cat}] ({len(items)} calls across {len(grouped)} files):")
            for fpath, lns in sorted(grouped.items())[:RPC_FILES_CAP]:
                ln_str = ",".join(str(x) for x in lns[:12]) + (f"+{len(lns)-12}" if len(lns) > 12 else "")
                print(f"  {fpath}: L{ln_str}")
            if len(grouped) > RPC_FILES_CAP:
                print(f"  (+{len(grouped) - RPC_FILES_CAP} more; --json)")
        elif cat == "magic_limits":
            print(f"\n[{cat}] ({len(items)} groups):")
            for it in items[:MAGIC_GROUPS_CAP]:
                locs = ", ".join(it["locations"][:8]) + (f" (+{len(it['locations'])-8})" if len(it["locations"]) > 8 else "")
                print(f"  {it['kind']} (x{it['count']}): {locs}")
            if len(items) > MAGIC_GROUPS_CAP:
                print(f"  (+{len(items) - MAGIC_GROUPS_CAP} more; --json)")
        else:
            print(f"\n[{cat}] ({len(items)} hits):")
            for it in items[:40]:
                print(f"  {it['file']}:{it['line']} | {it['snippet']}")
            if len(items) > 40:
                print(f"  ... (+{len(items) - 40} more; run with --json for full list)")
    return 0


def _clean_anchor_id(raw_id: str) -> str:
    return re.sub(r"-{2,}$", "", raw_id.rstrip(".,;:)"))


def _collect_anchor_index(repo_root: Path) -> dict[str, list[str]]:
    """Scan lightweight comment `@spec` and HTML `data-spec` anchors deterministically without duplicates."""
    index: dict[str, list[str]] = {}
    seen_pairs: set[tuple[str, str]] = set()

    for rel in list_repo_files(repo_root, skip_dirs=WALK_SKIP_DIRS):
        if not any(rel.endswith(ext) for ext in SCAN_EXTS) or rel.endswith((".min.js", ".min.css")):
            continue
        fpath = repo_root / rel
        ext = fpath.suffix.lower()
        text, _ = safe_read_text(fpath)
        if text is None:
            continue

        comment_res: list[re.Pattern[str]] = []
        if ext in HASH_EXTS:
            comment_res.append(HASH_COMMENT_SPEC_RE)
        if ext in C_EXTS:
            comment_res.append(C_COMMENT_SPEC_RE)
        if ext in HTML_EXTS:
            comment_res.append(HTML_COMMENT_SPEC_RE)

        for lineno, line in enumerate(text.splitlines(), start=1):
            if "@spec" not in line and "data-spec" not in line:
                continue
            loc = f"{rel}:{lineno}"
            if "@spec" in line and comment_res:
                stripped_str = QUOTED_STR_RE.sub('""', line)
                for rx in comment_res:
                    for m in rx.finditer(stripped_str):
                        aid = _clean_anchor_id(m.group(1))
                        if aid and (aid, loc) not in seen_pairs:
                            seen_pairs.add((aid, loc))
                            index.setdefault(aid, []).append(loc)
            if "data-spec" in line and ext in HTML_EXTS:
                for m in DATA_SPEC_RE.finditer(line):
                    aid = _clean_anchor_id(m.group(1))
                    if aid and (aid, loc) not in seen_pairs:
                        seen_pairs.add((aid, loc))
                        index.setdefault(aid, []).append(loc)
    return index


def cmd_anchors(repo_root: Path, as_json: bool, index: dict[str, list[str]] | None = None) -> int:
    index = _collect_anchor_index(repo_root) if index is None else index
    if as_json:
        print(json.dumps({"totalIds": len(index), "anchors": index}, ensure_ascii=False, indent=2))
    else:
        print(f"sp-audit-prep anchors: {len(index)} unique ID(s)")
        for aid in sorted(index):
            print(f"  {aid}: {', '.join(index[aid])}")
    return 0


DIGEST_CAPS = {"verify": 1200, "dead-code": 1200, "outline": 2500, "crosscut": 3500, "anchors": 1200}


def _capture(fn: Any, *fn_args: Any) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*fn_args)
    return rc, buf.getvalue().strip()


def cmd_digest(repo_root: Path, lens: str, prefix: str) -> int:
    """One invocation: sp-verify --full-scan + dead-code + outline + crosscut (+ anchors for sync/all), each bounded."""
    lens_norm = lens.strip().lower()
    results: list[tuple[str, int, str]] = []
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_DIR / "sp-verify.py"), str(repo_root), "--full-scan"],
            capture_output=True, text=True, timeout=60, check=False,
        )
        results.append(("verify", proc.returncode, (proc.stdout or proc.stderr).strip()))
    except (OSError, subprocess.TimeoutExpired) as exc:
        results.append(("verify", -1, str(exc)))
    results.append(("dead-code", *_capture(run_dead_code, repo_root, False)))
    results.append(("outline", *_capture(cmd_outline, repo_root, 500, prefix, False, True)))
    results.append(("crosscut", *_capture(cmd_crosscut, repo_root, lens_norm, prefix, False)))
    if lens_norm in ("sync", "all") and (anchor_index := _collect_anchor_index(repo_root)):  # empty index: section omitted
        results.append(("anchors", *_capture(cmd_anchors, repo_root, False, anchor_index)))
    print(f"sp-audit-prep digest ({repo_root.name}, lens={lens_norm})")
    for name, rc, text in results:
        cap = DIGEST_CAPS[name]
        body = text if len(text) <= cap else text[:cap] + f"\n... (+{len(text) - cap} chars; run `sp-audit-prep.py {name}` for full)"
        print(f"\n=== {name} (exit={rc}) ===\n{body}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic /sp-sync pre-scanner: outline, crosscut, anchors, dead-code, digest.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dg = sub.add_parser("digest", help="Run verify, dead-code, outline, crosscut (+anchors for sync/all) in one bounded report")
    p_dg.add_argument("repo_root", nargs="?", default=".")
    p_dg.add_argument("--lens", default="all", choices=["all", "arch", "db", "sec", "qa", "ui", "perf", "sync", "refactor"])
    p_dg.add_argument("--prefix", default="")

    p_out = sub.add_parser("outline", help="Build compact monolith symbol index, SSOT spec anchors & file manifest")
    p_out.add_argument("repo_root", nargs="?", default=".")
    p_out.add_argument("--monolith-loc", type=int, default=500)
    p_out.add_argument("--prefix", default="")
    p_out.add_argument("--json", action="store_true")

    p_cc = sub.add_parser("crosscut", help="Run deterministic repo-wide cross-cut risk pre-scan grouped by file")
    p_cc.add_argument("repo_root", nargs="?", default=".")
    p_cc.add_argument("--lens", default="all", choices=["all", "arch", "db", "sec", "qa", "ui", "perf", "sync", "refactor"])
    p_cc.add_argument("--prefix", default="")
    p_cc.add_argument("--json", action="store_true")
    p_cc.add_argument("--no-external", action="store_true", help="Skip optional external CLI scanners (jscpd/gitleaks/semgrep)")
    p_cc.add_argument("--files", default="", help="Comma-separated relative paths: restrict hits and external findings to these files")

    p_an = sub.add_parser("anchors", help="Index lightweight comment @spec and HTML data-spec anchors")
    p_an.add_argument("repo_root", nargs="?", default=".")
    p_an.add_argument("--json", action="store_true")

    p_dc = sub.add_parser("dead-code", help="Run deterministic static dead-code/unused-symbol checks across detected repo languages")
    p_dc.add_argument("repo_root", nargs="?", default=".")
    p_dc.add_argument("--json", action="store_true")
    p_dc.add_argument("--require-verified", action="store_true")

    args = parser.parse_args()
    repo_root = resolve_repo_root(Path(args.repo_root))
    if not repo_root.is_dir():
        print(f"FAIL: repo root not found: {repo_root}", file=sys.stderr)
        return 1
    if args.cmd == "outline":
        return cmd_outline(repo_root, max(100, args.monolith_loc), args.prefix, args.json)
    if args.cmd == "digest":
        return cmd_digest(repo_root, args.lens, args.prefix)
    if args.cmd == "crosscut":
        scoped = {f.strip().replace("\\", "/").removeprefix("./") for f in args.files.split(",") if f.strip()} if args.files else None
        return cmd_crosscut(repo_root, args.lens, args.prefix, args.json, run_external=not args.no_external, only_files=scoped)
    if args.cmd == "anchors":
        return cmd_anchors(repo_root, args.json)
    if args.cmd == "dead-code":
        return run_dead_code(repo_root, args.json, args.require_verified)
    return 1


if __name__ == "__main__":
    sys.exit(main())
