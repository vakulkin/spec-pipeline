#!/usr/bin/env python3
"""Deterministic Spec Pipeline repository memory, contract, cohesion & diff-hygiene verifier."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import (  # noqa: E402
    CHECK_RE,
    CODE_EXTS,
    GOD_FILE_LOC_WARN,
    QUOTED_STR_RE,
    SHARD_FILE_CAP,
    SHARD_INDEX_CAP,
    SINGLE_SPEC_CAP,
    STAGE_HEADING_RE,
    STATIC_BUDGETS,
    WALK_SKIP_DIRS,
    check_markdown_tables,
    is_prod_code_path,
    list_prod_files,
    list_repo_files,
    parse_project_code,
    resolve_repo_root,
    safe_read_text,
    strip_fenced_blocks,
    strip_inline_code,
)

SPEC_DEF_RE = re.compile(
    r"^(?:\s*[-*]\s+\*\*`?((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})`?(?:\s*[—:-]|\*\*)"
    r"|#{1,6}\s+`?((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})`?\b"
    r"|\|\s*`?((?:BR|UI|DB|API|INV|NG|SEC)-\d{1,3})`?\s*\|)"
)
ADR_DEF_RE = re.compile(
    r"^(?:\|\s*`?(ADR-\d{1,3})`?\s*\|"
    r"|\s*[-*]\s+\*\*`?(ADR-\d{1,3})`?(?:\s*[—:-]|\*\*)"
    r"|#{1,6}\s+`?(ADR-\d{1,3})`?\b)"
)
HEADING_RE = re.compile(r"^#{1,6}\s+")
RETIRED_MARKER_RE = re.compile(r"(?:\[RETIRED\]|\*\*RETIRED\*\*|\bRETIRED\s*:)")
PLACEHOLDER_RE = re.compile(r"\bTBD\b|\bTODO\s*:|\bFIXME\s*:|\[(?:TODO|TBD|FIXME)\]")
RANGE_RE = re.compile(
    r"\b(BR|UI|DB|API|INV|NG|SEC|ADR)-(\d{1,3})\s*\.\.\s*(?:(BR|UI|DB|API|INV|NG|SEC|ADR)-)?(\d{1,3})\b"
)
SINGLE_ID_RE = re.compile(r"\b(BR|UI|DB|API|INV|NG|SEC|ADR)-(\d{1,3})\b")
TRACKER_REPO_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Repo(?::\*\*|\*\*:)|Tracker-Repo:)\s*`?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`?"
)
TRACKER_DEPLOY_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Deploy(?::\*\*|\*\*:)|Tracker-Deploy:)\s*`?([A-Za-z0-9_-]+)`?"
)
GITHUB_ORIGIN_RE = re.compile(
    r"(?i)^(?:(?:ssh://)?git@github\.com[:/]|https?://(?:[^@/]+@)?github\.com/)[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$"
)
PLAN_TASK_ID_RE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:#\s*Task\s+Plan\s*:|(?:\*\*Task(?:\s+ID)?(?::\*\*|\*\*:)|Task(?:\s+ID)?:))\s*`?#(\d+)`?"
)
GATE_LABEL_RE = re.compile(r"(?i)^\s*(?:[-*]\s*)?(?:\*\*|`)?(Gate-Fast|Gate-Full)(?:\*\*|`)?\s*:?\s*(?:\*\*)?(.*)$")
BACKTICK_SNIP_RE = re.compile(r"`[^`]+`")
HTML_REF_FILES = ("docs/PLAN.md", "docs/DECISIONS.md")  # files whose Spec-ID citations are checked against spec.html

CONFLICT_RE = re.compile(r"^(?:<<<<<<<|=======|>>>>>>>|\|\|\|\|\|\|\|)(?:\s|$)")
PHP_DUMP_RE = re.compile(r"\b(?:var_dump|dd)\s*\(")
JS_DEBUGGER_RE = re.compile(r"\bdebugger\s*;")
COMMENT_TODO_RE = re.compile(r"(?://|#|/\*)\s*(?:TODO|FIXME)\b")
JS_LIKE_EXTS = (".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte")
JS_STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')  # left-to-right: first opener wins
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
VALIDATOR_TOOL_RE = re.compile(
    r"\b(?:phpstan|psalm|phan|phpcs|php-cs-fixer|eslint|tsc|vue-tsc|typescript|knip|biome|"
    r"oxlint|ruff|flake8|pylint|mypy|pyright|vulture|golangci-lint|go\s+vet|"
    r"staticcheck|clippy|rubocop|stylelint|shellcheck)\b",
    re.IGNORECASE,
)


def check_placeholders(rel_path: str, active_lines: list[tuple[int, str]]) -> list[str]:
    """Find unresolved TBD/TODO:/FIXME: markers outside code blocks and inline backticks."""
    errors: list[str] = []
    for lineno, raw in active_lines:
        cleaned = strip_inline_code(raw)
        if (m := PLACEHOLDER_RE.search(cleaned)):
            errors.append(f"{rel_path}:{lineno} unresolved placeholder '{m.group(0)}'")
    return errors


def parse_specs(spec_sources: list[tuple[str, list[tuple[int, str]]]]) -> tuple[set[str], list[str]]:
    """Extract Spec IDs across SPEC.md / specs/*.md, check duplicates and Acceptance clauses."""
    errors: list[str] = []
    defined: set[str] = set()

    for rel_path, active_lines in spec_sources:
        defs_with_idx: list[tuple[int, int, str, str]] = []
        for pos, (lineno, raw) in enumerate(active_lines):
            m = SPEC_DEF_RE.match(raw)
            if not m:
                continue
            spec_id = next(g for g in m.groups() if g is not None)
            if spec_id in defined:
                errors.append(f"{rel_path}:{lineno} duplicate Spec ID {spec_id}")
            defined.add(spec_id)
            defs_with_idx.append((pos, lineno, spec_id, raw))

        for i, (pos, lineno, spec_id, raw) in enumerate(defs_with_idx):
            if not spec_id.startswith(("BR-", "INV-", "SEC-")) or RETIRED_MARKER_RE.search(raw):
                continue
            end_pos = defs_with_idx[i + 1][0] if i + 1 < len(defs_with_idx) else len(active_lines)
            block_lines = []
            for j in range(pos + 1, end_pos):
                _, line = active_lines[j]
                if HEADING_RE.match(line):
                    break
                block_lines.append(line)
            if not re.search(r"(?:\*\*Acceptance:\*\*|Acceptance:)", "\n".join([raw] + block_lines)):
                errors.append(f"{rel_path}:{lineno} {spec_id} missing Acceptance check")

    return defined, errors


def parse_adrs(active_lines: list[tuple[int, str]]) -> tuple[set[str], list[str]]:
    """Extract ADR-### IDs and flag duplicate definitions."""
    errors: list[str] = []
    defined: set[str] = set()
    for lineno, raw in active_lines:
        m = ADR_DEF_RE.match(raw)
        if not m:
            continue
        adr_id = next(g for g in m.groups() if g is not None)
        if adr_id in defined:
            errors.append(f"docs/DECISIONS.md:{lineno} duplicate ADR ID {adr_id}")
        defined.add(adr_id)
    return defined, errors


def extract_cited_ids(active_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Collect all concrete IDs and expanded ID ranges cited in non-fenced text."""
    cited: list[tuple[int, str]] = []
    for lineno, raw in active_lines:
        seen_on_line: set[str] = set()
        for m in RANGE_RE.finditer(raw):
            p1, n1, p2, n2 = m.groups()
            if p2 and p2 != p1:
                continue
            start, end = int(n1), int(n2)
            if 0 <= start <= end <= 999:
                for n in range(start, end + 1):
                    item = f"{p1}-{n:0{len(n1)}d}"
                    if item not in seen_on_line:
                        cited.append((lineno, item))
                        seen_on_line.add(item)
        for m in SINGLE_ID_RE.finditer(raw):
            item = f"{m.group(1)}-{m.group(2)}"
            if item not in seen_on_line:
                cited.append((lineno, item))
                seen_on_line.add(item)
    return cited


def scan_code_line(rel_path: str, lineno: int, text: str) -> list[str]:
    """Check one production code line for conflict markers, debug dumps, or TODO comments."""
    hits: list[str] = []
    if CONFLICT_RE.match(text) and (not text.startswith("=======") or text.strip() == "======="):
        hits.append(f"{rel_path}:{lineno} merge conflict marker")
    if rel_path.endswith(".php") and PHP_DUMP_RE.search(text):
        hits.append(f"{rel_path}:{lineno} debug dump (var_dump/dd)")
    if rel_path.endswith((".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte")) and JS_DEBUGGER_RE.search(text):
        hits.append(f"{rel_path}:{lineno} debug dump (debugger)")
    if COMMENT_TODO_RE.search(_strip_string_literals(rel_path, text)):
        hits.append(f"{rel_path}:{lineno} comment TODO/FIXME marker")
    return hits


def _strip_string_literals(rel_path: str, text: str) -> str:
    """Blank `"..."`/`'...'` (plus JS/TS backtick templates, incl. an unterminated one) so quoted `// TODO` is not a comment."""
    if not rel_path.endswith(JS_LIKE_EXTS):
        return QUOTED_STR_RE.sub('""', text)
    out = JS_STRING_RE.sub('""', text)
    return out.split("`", 1)[0] if "`" in out else out


def _scan_unified_diff(diff_text: str) -> list[str]:
    """Parse git unified=0 diff safely without letting added `+++ ` lines hijack file tracking."""
    issues: list[str] = []
    current_file: str | None = None
    current_line = 0
    hunk_remaining = 0

    for raw in diff_text.splitlines():
        if hunk_remaining > 0:
            if raw.startswith("+"):
                if current_file is not None:
                    issues.extend(scan_code_line(current_file, current_line, raw[1:]))
                current_line += 1
                hunk_remaining -= 1
                continue
            if raw.startswith(" "):
                current_line += 1
                hunk_remaining -= 1
                continue
            if raw.startswith("-") or raw.startswith("\\"):
                continue
            hunk_remaining = 0

        if raw.startswith("diff --git "):
            current_file = None
            continue
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current_file = None
            elif target.startswith("b/"):
                cand = target[2:]
                current_file = cand if is_prod_code_path(cand) else None
            else:
                current_file = target if is_prod_code_path(target) else None
            continue
        if raw.startswith("@@ "):
            if (m := HUNK_RE.match(raw)):
                current_line = int(m.group(1))
                hunk_remaining = int(m.group(2)) if m.group(2) is not None else 1
    return issues


def _scan_prod_file(
    rel: str, fpath: Path, issues: list[str], god_warnings: list[str], *, warn_read_err: bool = False
) -> bool:
    """Read one prod file, check GOD_FILE_LOC_WARN, and scan each line for hygiene issues."""
    text, read_err = safe_read_text(fpath)
    if text is None:
        if warn_read_err and read_err:
            god_warnings.append(f"Skipped {rel}: {read_err}")
        return False
    lines = text.splitlines()
    if len(lines) > GOD_FILE_LOC_WARN:
        god_warnings.append(f"{rel} is {len(lines)} LOC (> {GOD_FILE_LOC_WARN} LOC cohesion threshold)")
    for idx, line in enumerate(lines, start=1):
        issues.extend(scan_code_line(rel, idx, line))
    return True


def check_code_hygiene(
    repo_root: Path, full_scan: bool = False, only_files: list[str] | None = None
) -> tuple[bool, str, list[str], list[str]]:
    """Scan git diff + untracked, --files scope, or all prod files on --full-scan / non-git; report >800 LOC warnings."""
    is_git = False
    try:
        inside = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        is_git = inside.returncode == 0 and inside.stdout.strip() == "true"
    except (OSError, subprocess.TimeoutExpired):
        is_git = False

    issues: list[str] = []
    god_warnings: list[str] = []
    if only_files is not None and not full_scan:
        repo_res = repo_root.resolve()
        seen_files: set[str] = set()
        checked = 0
        for raw in only_files:
            try:
                cand = Path(raw)
                resolved = (cand if cand.is_absolute() else (repo_root / raw.replace("\\", "/").lstrip("./"))).resolve()
                rel = resolved.relative_to(repo_res).as_posix()
            except (OSError, ValueError, RuntimeError):
                continue
            if rel in seen_files or not is_prod_code_path(rel) or not (repo_root / rel).is_file():
                continue
            seen_files.add(rel)
            if _scan_prod_file(rel, repo_root / rel, issues, god_warnings):
                checked += 1
        return is_git, f"scoped-files ({checked} prod files)", issues, god_warnings

    if full_scan or not is_git:
        prod_files = list_prod_files(repo_root, is_git=is_git)
        for rel, fpath in prod_files:
            _scan_prod_file(rel, fpath, issues, god_warnings, warn_read_err=True)
        return is_git, f"full-scan ({len(prod_files)} prod files)", issues, god_warnings

    try:
        has_head = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        has_head = False

    base_git = [
        "git", "-c", "core.quotePath=false", "-c", "diff.mnemonicPrefix=false",
        "-c", "diff.noprefix=false", "-C", str(repo_root),
    ]
    diff_cmds = (
        [base_git + ["diff", "HEAD", "--no-ext-diff", "--no-color", "--unified=0", "--", "."]]
        if has_head
        else [
            base_git + ["diff", "--cached", "--no-ext-diff", "--no-color", "--unified=0", "--", "."],
            base_git + ["diff", "--no-ext-diff", "--no-color", "--unified=0", "--", "."],
        ]
    )
    seen_hits: set[str] = set()
    loc_checked: set[str] = set()  # git-diff mode reads only changed + untracked prod files (6s Stop-hook budget)
    for cmd in diff_cmds:
        try:
            diff_proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            if diff_proc.returncode == 0:
                for hit in _scan_unified_diff(diff_proc.stdout):
                    if hit not in seen_hits:
                        issues.append(hit)
                        seen_hits.add(hit)
        except (OSError, subprocess.TimeoutExpired) as exc:
            god_warnings.append(f"git diff skipped: {exc}")

    try:
        untracked = subprocess.run(
            base_git + ["ls-files", "--others", "--exclude-standard", "-z"],
            capture_output=True, timeout=5, check=False,
        )
        if untracked.returncode == 0 and untracked.stdout:
            for raw_rel in untracked.stdout.decode("utf-8", errors="replace").split("\0"):
                if not raw_rel or not is_prod_code_path(raw_rel):
                    continue
                fpath = repo_root / raw_rel
                if not fpath.is_file():
                    continue
                text, _ = safe_read_text(fpath)
                if text is not None:
                    loc_checked.add(raw_rel)
                    lines = text.splitlines()
                    if len(lines) > GOD_FILE_LOC_WARN:
                        god_warnings.append(f"{raw_rel} is {len(lines)} LOC (> {GOD_FILE_LOC_WARN} LOC cohesion threshold)")
                    for idx, line in enumerate(lines, start=1):
                        issues.extend(scan_code_line(raw_rel, idx, line))
    except (OSError, subprocess.TimeoutExpired):
        pass

    name_cmds = (
        [base_git + ["diff", "HEAD", "--name-only", "--diff-filter=d", "--no-ext-diff", "--", "."]]
        if has_head
        else [
            base_git + ["diff", "--cached", "--name-only", "--diff-filter=d", "--no-ext-diff", "--", "."],
            base_git + ["diff", "--name-only", "--diff-filter=d", "--no-ext-diff", "--", "."],
        ]
    )
    for cmd in name_cmds:
        try:
            names = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        for rel in (names.stdout.splitlines() if names.returncode == 0 else []):
            rel = rel.strip()
            if not rel or rel in loc_checked or not is_prod_code_path(rel) or not (repo_root / rel).is_file():
                continue
            loc_checked.add(rel)
            text, _ = safe_read_text(repo_root / rel)
            if text is not None and len(text.splitlines()) > GOD_FILE_LOC_WARN:
                god_warnings.append(f"{rel} is {len(text.splitlines())} LOC (> {GOD_FILE_LOC_WARN} LOC cohesion threshold)")

    return True, "git-diff", issues, god_warnings


def is_repo_code_path(rel_path: str) -> bool:
    rel = rel_path.replace("\\", "/").lstrip("./")
    if not any(rel.endswith(ext) for ext in CODE_EXTS) or rel.endswith((".min.js", ".min.css")):
        return False
    return not any(part in WALK_SKIP_DIRS or part.startswith(".") for part in rel.split("/")[:-1])


def repo_has_code_files(repo_root: Path, is_git: bool) -> bool:
    return any(is_repo_code_path(rel) for rel in list_repo_files(repo_root, skip_dirs=WALK_SKIP_DIRS, is_git=is_git))


def check_validator_registration(repo_root: Path, agents_path: Path, is_git: bool) -> str | None:
    if not agents_path.is_file() or not repo_has_code_files(repo_root, is_git):
        return None
    text, _ = safe_read_text(agents_path)
    if text is None or VALIDATOR_TOOL_RE.search(text):
        return None
    return (
        "AGENTS.md lists no traditional static/unused-code validator command "
        "(e.g. tsc/vue-tsc/knip/eslint, phpstan/phpcs, pyright/ruff, golangci-lint, clippy)"
    )


def check_completed_plan(plan_lines: list[tuple[int, str]]) -> str | None:
    marks = [cm.group(1) for _, line in plan_lines if STAGE_HEADING_RE.match(line) and (cm := CHECK_RE.search(line))]
    if marks and all(s.lower() == "x" for s in marks):
        return f"docs/PLAN.md has all {len(marks)} stage(s) marked [x] — run /sp-ship to archive/delete it"
    return None


def check_agents_gate_syntax(agents_lines: list[tuple[int, str]]) -> list[str]:
    warns: list[str] = []
    for lineno, raw in agents_lines:
        if (m := GATE_LABEL_RE.match(raw)) and not BACKTICK_SNIP_RE.search(m.group(2)):
            label = m.group(1)
            warns.append(
                f"AGENTS.md:{lineno} {label} has no inline backticked command "
                f"(sp-wave-runner requires single-line commands like {label}: `cmd`)"
            )
    return warns


def check_project_code(agents_file: Path) -> str | None:
    _, err = parse_project_code(agents_file)
    return err


def _has_github_origin(repo_root: Path | None) -> bool:
    if repo_root is None or not repo_root.is_dir():
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "remote", "get-url", "origin"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and bool(GITHUB_ORIGIN_RE.match(proc.stdout.strip()))


def check_tracker_plan_header(
    agents_lines: list[tuple[int, str]],
    plan_lines: list[tuple[int, str]],
    repo_root: Path | None = None,
) -> str | None:
    reason = ""
    for _, raw in agents_lines:
        if (m := TRACKER_REPO_RE.match(raw)):
            reason = f"Tracker-Repo ({m.group(1)})"
            break
        if not reason and (m := TRACKER_DEPLOY_RE.match(raw)):
            reason = f"Tracker-Deploy ({m.group(1)})"
    if not reason and _has_github_origin(repo_root):
        reason = "GitHub origin remote"
    if not reason:
        return None
    for _, raw in plan_lines[:25]:
        if PLAN_TASK_ID_RE.match(raw):
            return None
    return f"Repo uses GitHub tracker ({reason}) but docs/PLAN.md has no 'Task: #<N>' header (single-task plan convention)"


def run_git_status(repo_root: Path) -> str:
    try:
        proc = subprocess.run(["git", "-C", str(repo_root), "status", "--short", "--branch"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"git error: {exc}"
    if proc.returncode != 0:
        return "not a git repository"
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return "clean"
    return f"{lines[0].lstrip('# ').strip()} ({len(lines) - 1} changed)"


def verify_repository(
    raw_input: Path, strict_budgets: bool, full_scan: bool = False, only_files: list[str] | None = None
) -> tuple[int, list[str]]:
    """Run all deterministic repository memory, contract, cohesion & diff-hygiene checks."""
    if not raw_input.exists():
        return 1, [f"FAIL: repo path not found: {raw_input}"]
    repo_root = resolve_repo_root(raw_input)
    if not repo_root.is_dir():
        return 1, [f"FAIL: repo root not found: {repo_root}"]

    failures: list[str] = []
    warnings: list[str] = []

    specs_dir = repo_root / "docs" / "specs"
    shard_paths = sorted(specs_dir.glob("*.md")) if specs_dir.is_dir() else []
    is_sharded = len(shard_paths) > 0
    has_html_spec = (repo_root / "spec.html").is_file()

    budget_map: list[tuple[str, Path, int]] = [(rel_path, repo_root / rel_path, cap) for rel_path, cap in STATIC_BUDGETS.items()]
    spec_path = repo_root / "docs" / "SPEC.md"
    if spec_path.is_file():
        budget_map.insert(1, ("docs/SPEC.md", spec_path, SHARD_INDEX_CAP if is_sharded else SINGLE_SPEC_CAP))
    for sp in shard_paths:
        budget_map.append((f"docs/specs/{sp.name}", sp, SHARD_FILE_CAP))

    budget_parts: list[str] = []
    for rel_path, path, cap in budget_map:
        if path.is_file():
            size = path.stat().st_size
            if size <= cap:
                budget_parts.append(f"{rel_path}={size}/{cap}B(OK)")
            elif strict_budgets or size > int(cap * 1.25):
                budget_parts.append(f"{rel_path}={size}/{cap}B(OVER)")
                failures.append(f"{rel_path} exceeds budget ({size} > {cap} bytes)")
            else:
                budget_parts.append(f"{rel_path}={size}/{cap}B(SOFT-OVER)")
                warnings.append(f"{rel_path} soft-over budget ({size} > {cap} bytes; --strict-budgets will fail)")

    target_files: list[tuple[str, Path]] = []
    agents_file = repo_root / "AGENTS.md"
    if agents_file.is_file():
        target_files.append(("AGENTS.md", agents_file))
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        for p in sorted(docs_dir.glob("*.md")):
            target_files.append((f"docs/{p.name}", p))
    for sp in shard_paths:
        target_files.append((f"docs/specs/{sp.name}", sp))

    file_active_lines: dict[str, list[tuple[int, str]]] = {}
    table_issues = 0
    placeholder_issues = 0
    for rel_path, path in target_files:
        text, read_err = safe_read_text(path)
        if text is None:
            failures.append(f"{rel_path}: {read_err}")
            continue
        raw_lines = text.lstrip("\ufeff").splitlines()
        if rel_path == "AGENTS.md" and raw_lines and raw_lines[0].strip() == "---":
            failures.append("AGENTS.md:1 YAML frontmatter is forbidden in AGENTS.md")
        active = strip_fenced_blocks(raw_lines)
        file_active_lines[rel_path] = active

        t_errs = check_markdown_tables(rel_path, active)
        table_issues += len(t_errs)
        failures.extend(t_errs)

        p_errs = check_placeholders(rel_path, active)
        placeholder_issues += len(p_errs)
        failures.extend(p_errs)

    if "docs/PLAN.md" in file_active_lines and (pw := check_completed_plan(file_active_lines["docs/PLAN.md"])):
        warnings.append(pw)
    if "AGENTS.md" in file_active_lines:
        warnings.extend(check_agents_gate_syntax(file_active_lines["AGENTS.md"]))
        if (pc_err := check_project_code(agents_file)):
            failures.append(pc_err)
    if "docs/PLAN.md" in file_active_lines:
        if (tw := check_tracker_plan_header(file_active_lines.get("AGENTS.md", []), file_active_lines["docs/PLAN.md"], repo_root)):
            warnings.append(tw)

    spec_sources = [(rel, lines) for rel, lines in file_active_lines.items() if rel == "docs/SPEC.md" or rel.startswith("docs/specs/")]
    has_md_spec = len(spec_sources) > 0
    has_decisions = "docs/DECISIONS.md" in file_active_lines
    defined_specs: set[str] = set()
    defined_adrs: set[str] = set()
    if has_md_spec:
        defined_specs, spec_errs = parse_specs(spec_sources)
        failures.extend(spec_errs)
    if has_decisions:
        defined_adrs, adr_errs = parse_adrs(file_active_lines["docs/DECISIONS.md"])
        failures.extend(adr_errs)

    html_specs: set[str] = set()  # spec.html as active SSOT: contract IDs it defines (ranges expanded, ADRs excluded)
    if not has_md_spec and has_html_spec:
        html_text, _ = safe_read_text(repo_root / "spec.html")
        if html_text:
            html_lines = list(enumerate(html_text.splitlines(), start=1))
            html_specs = {i for _, i in extract_cited_ids(html_lines) if not i.startswith("ADR-")}
    check_specs = has_md_spec or bool(html_specs)
    known_specs = defined_specs if has_md_spec else html_specs
    missing_refs = 0
    for rel_path, active in file_active_lines.items():
        for lineno, ref_id in extract_cited_ids(active):
            if ref_id.startswith("ADR-"):
                if has_decisions and ref_id not in defined_adrs:
                    failures.append(f"{rel_path}:{lineno} undefined ADR reference {ref_id}")
                    missing_refs += 1
            elif check_specs and ref_id not in known_specs and (has_md_spec or rel_path in HTML_REF_FILES):
                failures.append(f"{rel_path}:{lineno} undefined Spec ID reference {ref_id}")
                missing_refs += 1

    is_git, hygiene_mode, diff_issues, god_warnings = check_code_hygiene(repo_root, full_scan=full_scan, only_files=only_files)
    failures.extend(diff_issues)
    warnings.extend(god_warnings)
    if only_files is None and (validator_warn := check_validator_registration(repo_root, agents_file, is_git)):
        warnings.append(validator_warn)

    verdict = "PASS" if not failures else "FAIL"
    spec_mode = "sharded-md" if is_sharded else ("single-md" if has_md_spec else ("html-ssot (spec.html)" if has_html_spec else "none"))
    spec_label = f"{len(defined_specs)}" if has_md_spec else (f"spec.html({len(html_specs)})" if has_html_spec else "0")

    lines_out = [
        f"sp-verify: {verdict} ({repo_root.name}, spec={spec_mode})",
        "Budgets: " + (", ".join(budget_parts) if budget_parts else "no memory files"),
        f"Tables: {table_issues} pipe errors · Placeholders: {placeholder_issues} markers",
        f"IDs & Acceptance: Spec={spec_label} · ADRs={len(defined_adrs)} · BrokenRefs={missing_refs}",
        f"CodeHygiene ({hygiene_mode}): {len(diff_issues)} issues · CohesionWarnings: {len(god_warnings)}",
        f"Git: {run_git_status(repo_root)}",
    ]
    lines_out.extend(f"WARN: {w}" for w in warnings)
    lines_out.extend(f"ERR: {f}" for f in failures)
    return (0 if not failures else 1), lines_out


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Spec Pipeline repo memory, cohesion & hygiene.")
    parser.add_argument("repo_root", nargs="?", default=".", help="Target repository root or subpath")
    parser.add_argument("--strict-budgets", action="store_true", help="Strict mode used by release and wave gates (memory budget caps always fail)")
    parser.add_argument("--full-scan", action="store_true", help="Scan all production files for code hygiene even on a clean git tree")
    parser.add_argument("--files", nargs="*", default=None, help="Scope code hygiene scan to specific repo-relative/absolute files (skips full-repo walk)")
    args = parser.parse_args()
    code, lines_out = verify_repository(Path(args.repo_root), args.strict_budgets, full_scan=args.full_scan, only_files=args.files)
    for ln in lines_out:
        print(ln)
    return code


if __name__ == "__main__":
    sys.exit(main())
