#!/usr/bin/env python3
"""Optional external CLI scanners (jscpd, gitleaks, offline semgrep) and dead-code runners for sp-audit-prep.py."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from _sp_common import KNIP_CONFIG_NAMES, find_ast_grep, has_files_with_ext, needs_phpstan_debug_retry, resolve_ts_configs, safe_read_text, scaled_timeout

DEFAULT_IGNORES = (
    "**/node_modules/**",
    "**/vendor/**",
    "**/dist/**",
    "**/build/**",
    "**/.venv/**",
    "**/venv/**",
    "**/coverage/**",
    "**/__pycache__/**",
    "**/tests/**",
    "**/test/**",
    "**/__tests__/**",
    "**/mock-fixtures/**",
    "**/support/**",
    "**/.git/**",
)
SEMGREP_EXCLUDES = ("node_modules", "vendor", "dist", "build", ".venv", "venv", "coverage", "__pycache__", ".git", "tests", "support")
GITLEAKS_CONFIG = (
    "[extend]\nuseDefault = true\n\n[allowlist]\n"
    "paths = ['''(^|/)(node_modules|vendor|dist|build|\\.venv|venv|coverage|__pycache__|\\.git)/''']\n"
)

SEMGREP_SEVERITY_RANK = {"ERROR": 0, "WARNING": 1, "INFO": 2}


def _find_binary(name: str, repo_root: Path) -> str | None:
    local_bin = repo_root / "node_modules" / ".bin" / name
    if local_bin.is_file():
        return str(local_bin)
    return shutil.which(name)


def _resolve_target(repo_root: Path, prefix: str) -> Path:
    """Explicit existing prefix, else the whole repo root (never silently narrowed to `src/`)."""
    norm = prefix.strip().replace("\\", "/").lstrip("./")
    if norm:
        cand = (repo_root / norm).resolve()
        if cand.exists():
            return cand
    return repo_root


def _rel_path(raw_path: str, repo_root: Path, target: Path) -> str:
    p = Path(raw_path)
    root_res = repo_root.resolve()
    candidates = [p] if p.is_absolute() else [repo_root / p, target / p]
    for cand in candidates:
        try:
            resolved = cand.resolve()
            if resolved.exists():
                return str(resolved.relative_to(root_res)).replace("\\", "/")
        except (OSError, ValueError):
            continue
    return raw_path.replace("\\", "/")


def run_jscpd(repo_root: Path, prefix: str = "", only_files: set[str] | None = None) -> dict[str, Any]:
    """Run jscpd copy-paste detector if installed; return compact top-clones summary."""
    exe = _find_binary("jscpd", repo_root)
    if not exe:
        return {"tool": "jscpd", "status": "SKIPPED", "reason": "not installed"}
    target = _resolve_target(repo_root, prefix)
    with tempfile.TemporaryDirectory(prefix="sp-jscpd-") as td:
        cmd = [
            exe,
            "--min-lines", "10",
            "--min-tokens", "70",
            "--silent",
            "--reporters", "json",
            "--output", td,
            "--ignore", ",".join(DEFAULT_IGNORES),
            str(target),
        ]
        try:
            proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=scaled_timeout(25, repo_root), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"tool": "jscpd", "status": "ERROR", "reason": str(exc)}
        report_file = Path(td) / "jscpd-report.json"
        if not report_file.is_file():
            return {
                "tool": "jscpd",
                "status": "ERROR",
                "reason": (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:200],
            }
        try:
            data = json.loads(report_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return {"tool": "jscpd", "status": "ERROR", "reason": f"invalid JSON: {exc}"}

    tot = (data.get("statistics") or {}).get("total") or {}
    dups = data.get("duplicates") or []
    if only_files is not None:
        dups = [
            d for d in dups
            if any(_rel_path(str((d.get(k) or {}).get("name") or ""), repo_root, target) in only_files for k in ("firstFile", "secondFile"))
        ]
        tot = {"clones": len(dups), "duplicatedLines": sum(int(d.get("lines") or 0) for d in dups), "percentage": None}
    top_clones: list[dict[str, Any]] = []
    for dup in sorted(dups, key=lambda x: -int(x.get("lines") or 0))[:15]:
        a = dup.get("firstFile") or {}
        b = dup.get("secondFile") or {}
        top_clones.append({
            "lines": int(dup.get("lines") or 0),
            "fileA": f"{_rel_path(str(a.get('name') or ''), repo_root, target)}:{a.get('start')}-{a.get('end')}",
            "fileB": f"{_rel_path(str(b.get('name') or ''), repo_root, target)}:{b.get('start')}-{b.get('end')}",
        })
    pct = tot.get("percentage")
    return {
        "tool": "jscpd",
        "status": "VERIFIED",
        "clones": int(tot.get("clones") or 0),
        "duplicatedLines": int(tot.get("duplicatedLines") or 0),
        "percentage": None if pct is None else round(float(pct or 0.0), 2),
        "topClones": top_clones,
    }


def run_gitleaks(repo_root: Path, prefix: str = "", only_files: set[str] | None = None) -> dict[str, Any]:
    """Run gitleaks secret scanner on working directory without printing raw secret values."""
    exe = _find_binary("gitleaks", repo_root)
    if not exe:
        return {"tool": "gitleaks", "status": "SKIPPED", "reason": "not installed"}
    target = _resolve_target(repo_root, prefix)
    with tempfile.TemporaryDirectory(prefix="sp-gitleaks-") as td:
        report_file = Path(td) / "gitleaks.json"
        config_file = Path(td) / "gitleaks.toml"
        config_file.write_text(GITLEAKS_CONFIG, encoding="utf-8")
        cmd = [
            exe,
            "dir",
            str(target),
            "--config", str(config_file),
            "--report-format", "json",
            "--report-path", str(report_file),
            "--exit-code", "0",
            "--no-banner",
            "--redact",
        ]
        try:
            proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=scaled_timeout(25, repo_root), check=False)
            if proc.returncode != 0 and not report_file.is_file():
                cmd = [
                    exe,
                    "detect",
                    "--no-git",
                    "--source", str(target),
                    "--config", str(config_file),
                    "--report-format", "json",
                    "--report-path", str(report_file),
                    "--exit-code", "0",
                    "--no-banner",
                    "--redact",
                ]
                proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=scaled_timeout(25, repo_root), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"tool": "gitleaks", "status": "ERROR", "reason": str(exc)}

        if not report_file.is_file():
            return {
                "tool": "gitleaks",
                "status": "ERROR",
                "reason": (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:200],
            }
        try:
            raw = report_file.read_text(encoding="utf-8").strip()
            items = json.loads(raw) if raw else []
        except (OSError, ValueError) as exc:
            return {"tool": "gitleaks", "status": "ERROR", "reason": f"invalid JSON: {exc}"}

    findings: list[dict[str, Any]] = []
    for it in (items if isinstance(items, list) else []):
        if not isinstance(it, dict):
            continue
        rel = _rel_path(str(it.get("File") or ""), repo_root, target)
        if only_files is not None and rel not in only_files:
            continue
        findings.append({
            "ruleId": str(it.get("RuleID") or "secret"),
            "file": rel,
            "line": int(it.get("StartLine") or 0),
            "description": str(it.get("Description") or "")[:100],
        })
    findings = findings[:30]
    return {"tool": "gitleaks", "status": "VERIFIED", "count": len(findings), "findings": findings}


def parse_semgrep_results(
    raw_results: list[Any], repo_root: Path, target: Path, only_files: set[str] | None = None
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Normalize semgrep results, compute full severityCounts, and prioritize ERROR/WARNING before slicing."""
    counts: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    normalized: list[dict[str, Any]] = []
    for res in raw_results:
        if not isinstance(res, dict):
            continue
        extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
        start = res.get("start") if isinstance(res.get("start"), dict) else {}
        severity = str(extra.get("severity") or "INFO").upper()
        rel = _rel_path(str(res.get("path") or ""), repo_root, target)
        if only_files is not None and rel not in only_files:
            continue
        counts[severity] = counts.get(severity, 0) + 1
        rule_id = str(res.get("check_id") or "").split(".")[-1]
        normalized.append({
            "ruleId": rule_id,
            "severity": severity,
            "file": rel,
            "line": int(start.get("line") or 0),
            "message": str(extra.get("message") or "")[:110],
        })
    prioritized = sorted(
        normalized,
        key=lambda f: (SEMGREP_SEVERITY_RANK.get(f["severity"], 3), f["file"], f["line"]),
    )
    return prioritized[:40], counts


def run_semgrep(repo_root: Path, prefix: str, rules_path: Path, only_files: set[str] | None = None) -> dict[str, Any]:
    """Run offline Semgrep with plugin-local YAML rules (zero network/telemetry, sandbox-safe)."""
    exe = _find_binary("semgrep", repo_root)
    if not exe:
        return {"tool": "semgrep", "status": "SKIPPED", "reason": "not installed"}
    if not rules_path.is_file():
        return {"tool": "semgrep", "status": "SKIPPED", "reason": f"missing rules file {rules_path.name}"}
    target = _resolve_target(repo_root, prefix)
    targets = [str(target)]
    if only_files is not None:
        targets = sorted(f for f in only_files if (repo_root / f).is_file())
        if not targets:
            return {"tool": "semgrep", "status": "VERIFIED", "count": 0, "severityCounts": {"ERROR": 0, "WARNING": 0, "INFO": 0}, "findings": []}
    with tempfile.TemporaryDirectory(prefix="sp-semgrep-") as td:
        env = os.environ.copy()
        env["HOME"] = td
        env["SEMGREP_SEND_METRICS"] = "off"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        env["XDG_CONFIG_HOME"] = td
        cmd = [exe, "scan", "--config", str(rules_path), "--metrics=off", "--json", "--quiet"]
        for ex in SEMGREP_EXCLUDES:
            cmd += ["--exclude", ex]
        cmd += targets
        try:
            proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=scaled_timeout(45, repo_root), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"tool": "semgrep", "status": "ERROR", "reason": str(exc)}
    if not proc.stdout.strip():
        return {
            "tool": "semgrep",
            "status": "ERROR",
            "reason": (proc.stderr or f"exit {proc.returncode}").strip()[:200],
        }
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        return {"tool": "semgrep", "status": "ERROR", "reason": f"invalid JSON: {exc}"}

    raw_results = data.get("results") or []
    findings, counts = parse_semgrep_results(raw_results, repo_root, target, only_files)
    return {
        "tool": "semgrep",
        "status": "VERIFIED",
        "count": sum(counts.values()),
        "severityCounts": counts,
        "findings": findings,
    }


AST_GREP_RULES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("sg-js-eval", "javascript", "eval($$$)", (".js", ".jsx", ".mjs", ".ts", ".tsx")),
    ("sg-py-eval", "python", "eval($$$)", (".py",)),
)


def _parse_ast_grep_output(
    raw_stdout: str, rule_id: str, repo_root: Path, target: Path, only_files: set[str] | None
) -> list[dict[str, Any]]:
    text = raw_stdout.strip()
    if not text:
        return []
    loaded = json.loads(text)
    if isinstance(loaded, dict):
        items = loaded.get("matches") or loaded.get("findings") or loaded.get("results") or []
    elif isinstance(loaded, list):
        items = loaded
    else:
        items = []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rel = _rel_path(str(item.get("file") or item.get("path") or ""), repo_root, target)
        if only_files is not None and rel not in only_files:
            continue
        rng = item.get("range") if isinstance(item.get("range"), dict) else {}
        start = rng.get("start") if isinstance(rng.get("start"), dict) else {}
        if "line" in start:
            lineno = int(start.get("line") or 0) + 1
        else:
            lineno = int(item.get("line") or 0)
        msg = str(item.get("message") or item.get("text") or "").strip().replace("\n", " ")[:110]
        out.append({"ruleId": str(item.get("ruleId") or rule_id), "file": rel, "line": lineno, "message": msg})
    return out


def run_ast_grep(repo_root: Path, prefix: str = "", only_files: set[str] | None = None) -> dict[str, Any]:
    """Run optional scoped ast-grep (`sg`) checks when installed; skip cleanly when absent (BR-014)."""
    exe = find_ast_grep(repo_root)
    if not exe:
        return {"tool": "sg", "status": "SKIPPED", "reason": "not installed"}
    target = _resolve_target(repo_root, prefix)
    if only_files is not None:
        scoped_paths = sorted(f for f in only_files if (repo_root / f).is_file())
        if not scoped_paths:
            return {"tool": "sg", "status": "VERIFIED", "count": 0, "findings": []}
    else:
        scoped_paths = [str(target)]

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for rule_id, lang, pattern, exts in AST_GREP_RULES:
        if only_files is not None:
            rule_targets = [f for f in scoped_paths if Path(f).suffix.lower() in exts]
            if not rule_targets:
                continue
        else:
            if not has_files_with_ext(target if target.is_dir() else repo_root, exts):
                continue
            rule_targets = scoped_paths
        cmd = [exe, "run", "--lang", lang, "--pattern", pattern, "--json", *rule_targets]
        try:
            proc = subprocess.run(
                cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=scaled_timeout(20, repo_root), check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"tool": "sg", "status": "ERROR", "reason": str(exc)}
        if proc.returncode not in (0, 1) and not proc.stdout.strip():
            return {
                "tool": "sg",
                "status": "ERROR",
                "reason": (proc.stderr or f"exit {proc.returncode}").strip()[:200],
            }
        try:
            parsed = _parse_ast_grep_output(proc.stdout, rule_id, repo_root, target, only_files)
        except ValueError as exc:
            return {"tool": "sg", "status": "ERROR", "reason": f"invalid JSON: {exc}"}
        for f in parsed:
            key = (f["ruleId"], f["file"], f["line"])
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return {"tool": "sg", "status": "VERIFIED", "count": len(findings), "findings": findings[:40]}


def run_external_scanners(
    repo_root: Path, lens: str, prefix: str, plugin_root: Path, only_files: set[str] | None = None
) -> list[dict[str, Any]]:
    """Invoke applicable installed off-the-shelf CLI tools without breaking zero-dep portability."""
    lens_norm = lens.strip().lower()
    out: list[dict[str, Any]] = []
    if lens_norm in ("all", "arch", "refactor"):
        out.append(run_jscpd(repo_root, prefix, only_files))
    if lens_norm in ("all", "sec"):
        out.append(run_gitleaks(repo_root, prefix, only_files))
    if lens_norm in ("all", "arch", "sec", "refactor"):
        out.append(run_semgrep(repo_root, prefix, plugin_root / "config" / "semgrep-rules.yml", only_files))
        out.append(run_ast_grep(repo_root, prefix, only_files))
    return out


PHP_ANALYZER_RE = re.compile(r"phpstan|psalm|analy[sz]e|phpcs")
PHP_MUTATING_TOKENS = {"fix", "fixer", "cbf", "phpcbf"}


def _is_mutating_php_script(key: str, body: str) -> bool:
    """Fixer scripts (`fix`, `cbf`, `phpcbf`) rewrite files; allow them only when the body is a `--dry-run`."""
    if "--dry-run" in body:
        return False
    return bool(PHP_MUTATING_TOKENS & set(re.split(r"[^a-z0-9]+", f"{key} {body}".lower())))


def _php_dead_code_cmds(repo_root: Path) -> list[tuple[str, list[str]]]:
    """Detect PHP static analyzers: all read-only composer scripts first, then local vendor/bin binaries."""
    composer_json = repo_root / "composer.json"
    has_php = composer_json.is_file() or has_files_with_ext(repo_root, (".php",))
    if not has_php:
        return []
    scripted: list[tuple[str, list[str]]] = []
    if composer_json.is_file() and shutil.which("composer"):
        text, _ = safe_read_text(composer_json)
        try:
            loaded = json.loads(text) if text else {}
        except ValueError:
            loaded = {}
        c_scripts = loaded.get("scripts") if isinstance(loaded, dict) else None
        if isinstance(c_scripts, dict):
            for key, val in c_scripts.items():
                body = " ".join(str(v) for v in val) if isinstance(val, list) else str(val)
                if not (PHP_ANALYZER_RE.search(str(key).lower()) or PHP_ANALYZER_RE.search(body.lower())):
                    continue
                if _is_mutating_php_script(str(key), body):
                    continue
                scripted.append((f"composer:{key}", ["composer", "run-script", str(key), "--no-interaction"]))
    if scripted:
        return scripted
    found: list[tuple[str, list[str]]] = []
    for name, extra in (("phpstan", ["analyse", "--no-progress"]), ("psalm", ["--no-progress"]), ("phpcs", [])):
        exe = repo_root / "vendor" / "bin" / name
        if exe.is_file():
            found.append((name, [str(exe), *extra]))
    return found


def _run_analyzer(name: str, argv: list[str], repo_root: Path) -> subprocess.CompletedProcess[str]:
    """Run one analyzer; retry phpstan once with `--debug` on sandbox worker/socket failures."""
    proc = subprocess.run(argv, cwd=str(repo_root), capture_output=True, text=True, timeout=scaled_timeout(45, repo_root), check=False)
    if proc.returncode != 0 and needs_phpstan_debug_retry(argv, proc.stdout + "\n" + proc.stderr, name):
        proc = subprocess.run([*argv, "--debug"], cwd=str(repo_root), capture_output=True, text=True, timeout=scaled_timeout(45, repo_root), check=False)
    return proc


def run_dead_code(repo_root: Path, as_json: bool, require_verified: bool = False) -> int:
    """Run deterministic mechanical dead-code tools without false-green solution-tsconfig passes."""
    pkg: dict[str, Any] = {}
    pkg_json = repo_root / "package.json"
    if pkg_json.is_file():
        text, _ = safe_read_text(pkg_json)
        if text:
            try:
                loaded = json.loads(text)
                if isinstance(loaded, dict):
                    pkg = loaded
            except ValueError:
                pkg = {}

    pkg_scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    deps: dict[str, Any] = {}
    for dep_key in ("dependencies", "devDependencies"):
        if isinstance(pkg.get(dep_key), dict):
            deps.update(pkg[dep_key])

    cmds: list[tuple[str, list[str]]] = []
    has_knip = any((repo_root / name).is_file() for name in KNIP_CONFIG_NAMES) or "knip" in pkg_scripts or "knip" in pkg
    if has_knip and shutil.which("npx"):
        cmds.append(("knip", ["npx", "--no-install", "knip"]))

    ts_configs = resolve_ts_configs(repo_root)
    if ts_configs and shutil.which("npx"):
        use_vue_tsc = "vue-tsc" in deps or any("vue-tsc" in str(v) for v in pkg_scripts.values())
        bin_name = "vue-tsc" if use_vue_tsc else "tsc"
        for cfg in ts_configs:
            rel_cfg = str(cfg.relative_to(repo_root))
            cmds.append((
                f"{bin_name}:{rel_cfg}",
                ["npx", "--no-install", bin_name, "-p", rel_cfg, "--noEmit", "--noUnusedLocals", "--noUnusedParameters"],
            ))

    has_py = has_files_with_ext(repo_root, (".py",))
    if has_py and shutil.which("ruff"):
        cmds.append(("ruff-unused", ["ruff", "check", "--select", "F401,F841", "."]))

    cmds.extend(_php_dead_code_cmds(repo_root))
    if (repo_root / "go.mod").is_file() and shutil.which("go"):
        cmds.append(("go-vet", ["go", "vet", "./..."]))
    if (repo_root / "Cargo.toml").is_file() and shutil.which("cargo"):
        cmds.append(("cargo-check", ["cargo", "check", "--all-targets"]))
    pubspec = repo_root / "pubspec.yaml"
    if pubspec.is_file():
        pub_text, _ = safe_read_text(pubspec)
        if shutil.which("flutter") and pub_text and ("\n  flutter:" in pub_text or "flutter:" in pub_text):
            cmds.append(("flutter-analyze", ["flutter", "analyze"]))
        elif shutil.which("dart"):
            cmds.append(("dart-analyze", ["dart", "analyze"]))
    if (repo_root / "Gemfile").is_file() and shutil.which("rubocop"):
        cmds.append(("rubocop", ["rubocop", "--format", "simple"]))
    if (repo_root / "Package.swift").is_file() and shutil.which("swiftlint"):
        cmds.append(("swiftlint", ["swiftlint", "lint", "--quiet"]))

    if not cmds:
        payload = {
            "status": "UNVERIFIED",
            "reason": "No runnable dead-code analyzer (knip/tsc/vue-tsc/ruff/phpstan/psalm/phpcs/go vet/cargo check/dart analyze/rubocop/swiftlint) detected",
            "checks": [],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2) if as_json else "sp-audit-prep dead-code: UNVERIFIED (no runnable analyzer)")
        return 1 if require_verified else 0

    results: list[dict[str, Any]] = []
    any_failed = False
    for name, argv in cmds:
        try:
            proc = _run_analyzer(name, argv, repo_root)
            out = (proc.stdout + "\n" + proc.stderr).strip()
            ok = proc.returncode == 0
            if not ok:
                any_failed = True
            results.append({"tool": name, "exitCode": proc.returncode, "passed": ok, "output": out})
        except (OSError, subprocess.TimeoutExpired) as exc:
            any_failed = True
            results.append({"tool": name, "exitCode": -1, "passed": False, "output": str(exc)})

    if as_json:
        print(json.dumps({"status": "FAIL" if any_failed else "PASS", "checks": results}, ensure_ascii=False, indent=2))
    else:
        print(f"sp-audit-prep dead-code: {'FAIL' if any_failed else 'PASS'}")
        for r in results:
            print(f"  [{r['tool']}] exit={r['exitCode']}")
            if r["output"]:
                print(r["output"])
    return 1 if any_failed else 0
