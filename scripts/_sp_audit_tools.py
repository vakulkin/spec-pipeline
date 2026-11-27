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

from _sp_common import safe_read_text

DEFAULT_IGNORES = (
    "**/node_modules/**",
    "**/dist/**",
    "**/build/**",
    "**/tests/**",
    "**/test/**",
    "**/__tests__/**",
    "**/mock-fixtures/**",
    "**/support/**",
    "**/.git/**",
)

KNIP_CONFIG_NAMES = (
    "knip.json", "knip.jsonc", "knip.ts", "knip.js",
    "knip.config.ts", "knip.config.js", "knip.config.mjs",
)

SEMGREP_SEVERITY_RANK = {"ERROR": 0, "WARNING": 1, "INFO": 2}


def _find_binary(name: str, repo_root: Path) -> str | None:
    local_bin = repo_root / "node_modules" / ".bin" / name
    if local_bin.is_file():
        return str(local_bin)
    return shutil.which(name)


def _resolve_target(repo_root: Path, prefix: str) -> Path:
    norm = prefix.strip().replace("\\", "/").lstrip("./")
    if norm:
        cand = (repo_root / norm).resolve()
        if cand.exists():
            return cand
    src_dir = repo_root / "src"
    return src_dir if src_dir.is_dir() else repo_root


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


def run_jscpd(repo_root: Path, prefix: str = "") -> dict[str, Any]:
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
            proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=25, check=False)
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
    top_clones: list[dict[str, Any]] = []
    for dup in sorted(dups, key=lambda x: -int(x.get("lines") or 0))[:15]:
        a = dup.get("firstFile") or {}
        b = dup.get("secondFile") or {}
        top_clones.append({
            "lines": int(dup.get("lines") or 0),
            "fileA": f"{_rel_path(str(a.get('name') or ''), repo_root, target)}:{a.get('start')}-{a.get('end')}",
            "fileB": f"{_rel_path(str(b.get('name') or ''), repo_root, target)}:{b.get('start')}-{b.get('end')}",
        })
    return {
        "tool": "jscpd",
        "status": "VERIFIED",
        "clones": int(tot.get("clones") or 0),
        "duplicatedLines": int(tot.get("duplicatedLines") or 0),
        "percentage": round(float(tot.get("percentage") or 0.0), 2),
        "topClones": top_clones,
    }


def run_gitleaks(repo_root: Path, prefix: str = "") -> dict[str, Any]:
    """Run gitleaks secret scanner on working directory without printing raw secret values."""
    exe = _find_binary("gitleaks", repo_root)
    if not exe:
        return {"tool": "gitleaks", "status": "SKIPPED", "reason": "not installed"}
    target = _resolve_target(repo_root, prefix)
    with tempfile.TemporaryDirectory(prefix="sp-gitleaks-") as td:
        report_file = Path(td) / "gitleaks.json"
        cmd = [
            exe,
            "dir",
            str(target),
            "--report-format", "json",
            "--report-path", str(report_file),
            "--exit-code", "0",
            "--no-banner",
            "--redact",
        ]
        try:
            proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=25, check=False)
            if proc.returncode != 0 and not report_file.is_file():
                cmd = [
                    exe,
                    "detect",
                    "--no-git",
                    "--source", str(target),
                    "--report-format", "json",
                    "--report-path", str(report_file),
                    "--exit-code", "0",
                    "--no-banner",
                    "--redact",
                ]
                proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=25, check=False)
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
    for it in (items if isinstance(items, list) else [])[:30]:
        if not isinstance(it, dict):
            continue
        findings.append({
            "ruleId": str(it.get("RuleID") or "secret"),
            "file": _rel_path(str(it.get("File") or ""), repo_root, target),
            "line": int(it.get("StartLine") or 0),
            "description": str(it.get("Description") or "")[:100],
        })
    return {"tool": "gitleaks", "status": "VERIFIED", "count": len(findings), "findings": findings}


def parse_semgrep_results(raw_results: list[Any], repo_root: Path, target: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Normalize semgrep results, compute full severityCounts, and prioritize ERROR/WARNING before slicing."""
    counts: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    normalized: list[dict[str, Any]] = []
    for res in raw_results:
        if not isinstance(res, dict):
            continue
        extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
        start = res.get("start") if isinstance(res.get("start"), dict) else {}
        severity = str(extra.get("severity") or "INFO").upper()
        counts[severity] = counts.get(severity, 0) + 1
        rule_id = str(res.get("check_id") or "").split(".")[-1]
        normalized.append({
            "ruleId": rule_id,
            "severity": severity,
            "file": _rel_path(str(res.get("path") or ""), repo_root, target),
            "line": int(start.get("line") or 0),
            "message": str(extra.get("message") or "")[:110],
        })
    prioritized = sorted(
        normalized,
        key=lambda f: (SEMGREP_SEVERITY_RANK.get(f["severity"], 3), f["file"], f["line"]),
    )
    return prioritized[:40], counts


def run_semgrep(repo_root: Path, prefix: str, rules_path: Path) -> dict[str, Any]:
    """Run offline Semgrep with plugin-local YAML rules (zero network/telemetry, sandbox-safe)."""
    exe = _find_binary("semgrep", repo_root)
    if not exe:
        return {"tool": "semgrep", "status": "SKIPPED", "reason": "not installed"}
    if not rules_path.is_file():
        return {"tool": "semgrep", "status": "SKIPPED", "reason": f"missing rules file {rules_path.name}"}
    target = _resolve_target(repo_root, prefix)
    with tempfile.TemporaryDirectory(prefix="sp-semgrep-") as td:
        env = os.environ.copy()
        env["HOME"] = td
        env["SEMGREP_SEND_METRICS"] = "off"
        env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        env["XDG_CONFIG_HOME"] = td
        cmd = [
            exe,
            "scan",
            "--config", str(rules_path),
            "--metrics=off",
            "--json",
            "--quiet",
            "--exclude", "node_modules",
            "--exclude", "dist",
            "--exclude", "tests",
            "--exclude", "support",
            str(target),
        ]
        try:
            proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=45, check=False)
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
    findings, counts = parse_semgrep_results(raw_results, repo_root, target)
    return {
        "tool": "semgrep",
        "status": "VERIFIED",
        "count": sum(counts.values()),
        "severityCounts": counts,
        "findings": findings,
    }


def run_external_scanners(repo_root: Path, lens: str, prefix: str, plugin_root: Path) -> list[dict[str, Any]]:
    """Invoke applicable installed off-the-shelf CLI tools without breaking zero-dep portability."""
    lens_norm = lens.strip().lower()
    out: list[dict[str, Any]] = []
    if lens_norm in ("all", "arch"):
        out.append(run_jscpd(repo_root, prefix))
    if lens_norm in ("all", "sec"):
        out.append(run_gitleaks(repo_root, prefix))
    if lens_norm in ("all", "arch", "sec"):
        out.append(run_semgrep(repo_root, prefix, plugin_root / "config" / "semgrep-rules.yml"))
    return out


def _resolve_ts_configs(repo_root: Path) -> list[Path]:
    """Detect real TS project configs, expanding solution-style `files: []` + `references`."""
    root_cfg = repo_root / "tsconfig.json"
    if not root_cfg.is_file():
        return []
    text, _ = safe_read_text(root_cfg)
    if text is None:
        return []
    cleaned = re.sub(r"(?m)^\s*//.*$", "", text)
    try:
        data = json.loads(cleaned)
    except ValueError:
        return [root_cfg]
    if not isinstance(data, dict):
        return []
    if data.get("files") == [] and isinstance(data.get("references"), list):
        resolved: list[Path] = []
        for ref in data["references"]:
            if isinstance(ref, dict) and isinstance(ref.get("path"), str):
                cand = (repo_root / ref["path"]).resolve()
                if cand.is_dir():
                    cand = cand / "tsconfig.json"
                if cand.is_file():
                    resolved.append(cand)
        return resolved
    return [root_cfg]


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

    ts_configs = _resolve_ts_configs(repo_root)
    if ts_configs and shutil.which("npx"):
        use_vue_tsc = "vue-tsc" in deps or any("vue-tsc" in str(v) for v in pkg_scripts.values())
        bin_name = "vue-tsc" if use_vue_tsc else "tsc"
        for cfg in ts_configs:
            rel_cfg = str(cfg.relative_to(repo_root))
            cmds.append((
                f"{bin_name}:{rel_cfg}",
                ["npx", "--no-install", bin_name, "-p", rel_cfg, "--noEmit", "--noUnusedLocals", "--noUnusedParameters"],
            ))

    has_py = any(repo_root.glob("*.py")) or (repo_root / "scripts").is_dir() or (repo_root / "src").is_dir()
    if has_py and shutil.which("ruff"):
        cmds.append(("ruff-unused", ["ruff", "check", "--select", "F401,F841", "."]))

    if not cmds:
        payload = {"status": "UNVERIFIED", "reason": "No runnable dead-code analyzer (knip/tsc/vue-tsc/ruff) detected", "checks": []}
        print(json.dumps(payload, ensure_ascii=False, indent=2) if as_json else "sp-audit-prep dead-code: UNVERIFIED (no runnable analyzer)")
        return 1 if require_verified else 0

    results: list[dict[str, Any]] = []
    any_failed = False
    for name, argv in cmds:
        try:
            proc = subprocess.run(argv, cwd=str(repo_root), capture_output=True, text=True, timeout=45, check=False)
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
