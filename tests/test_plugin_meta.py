#!/usr/bin/env python3
"""Domain regression tests split from tests/test_scripts.py (Stage-6)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _test_helpers import (  # noqa: E402, F401
    FAKE_SCANNER,
    PLAN_ONE,
    PLUGIN_ROOT,
    SCRIPTS_DIR,
    _fake_bin_dir,
    _git,
    _init_feature_repo,
    _load_script,
    _logging_exe,
    _make_agent,
    _make_ignore_repo,
    _run_runner,
    _semgrep_rule_structure,
    _write_exe,
    parse_semgrep_results,
    run_script,
    waves,
)


class TestPluginMetaAndCohesion(unittest.TestCase):
    def test_v4_structure_budgets_and_stale_ref_hygiene(self) -> None:
        pj = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(pj.get("version"), "5.3.0")
        self.assertNotIn("dashboard", pj.get("description", "").lower())
        self.assertNotIn("ui://spec-pipeline", pj.get("description", ""))
        self.assertLessEqual(len(pj.get("suggestedPrompts", [])), 3)
        self.assertFalse((PLUGIN_ROOT / ".DS_Store").exists())

        skills = {p.name for p in (PLUGIN_ROOT / "skills").iterdir() if p.is_dir()}
        self.assertEqual(
            skills,
            {"sp-blueprint", "sp-build", "sp-debug", "sp-discover", "sp-plan", "sp-ship", "sp-sync", "sp-tasks", "sp-update"},
        )
        agents = {p.name for p in (PLUGIN_ROOT / "agents").iterdir() if p.is_file()}
        self.assertEqual(agents, {"sp-cold-eyes.md", "sp-wave-worker.md"})
        scripts = {p.name for p in (PLUGIN_ROOT / "scripts").glob("*.py")}
        self.assertEqual(
            scripts,
            {
                "_sp_audit_tools.py", "_sp_common.py", "_sp_context.py", "_sp_harness_audit.py", "_sp_radar.py", "_sp_repomap.py",
                "_sp_session_hooks.py", "_sp_shell.py", "_sp_symbols.py", "_sp_tasks_gh.py", "_sp_update_report.py",
                "_sp_wave_prompts.py", "_sp_waves.py",
                "sp-audit-prep.py", "sp-context.py", "sp-guard.py", "sp-handoff.py", "sp-preflight.py",
                "sp-tasks.py", "sp-trim.py", "sp-update.py", "sp-verify.py", "sp-wave-runner.py",
            },
        )
        self.assertEqual(len(scripts), 23)

        # Stage-2, Stage-3 & Stage-4 SSoT regex/LOC checks
        for name, cap in (
            ("_sp_common.py", 600),
            ("sp-guard.py", 660),
            ("_sp_session_hooks.py", 685),
            ("sp-verify.py", 605),
            ("_sp_harness_audit.py", 650),
            ("sp-update.py", 580),
            ("_sp_radar.py", 680),
            ("_sp_waves.py", 670),
            ("sp-tasks.py", 580),
        ):
            loc = len((PLUGIN_ROOT / "scripts" / name).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, cap, f"{name} is {loc} LOC (> {cap})")
        for sp_file in (PLUGIN_ROOT / "scripts").glob("*.py"):
            loc = len(sp_file.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, 700, f"{sp_file.name} is {loc} LOC (> 700 Pass 1 target)")
        hooks_src = (PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8")
        verify_src = (PLUGIN_ROOT / "scripts" / "sp-verify.py").read_text(encoding="utf-8")
        audit_src = (PLUGIN_ROOT / "scripts" / "_sp_harness_audit.py").read_text(encoding="utf-8")
        tasks_src = (PLUGIN_ROOT / "scripts" / "sp-tasks.py").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"^(?:FENCE_RE|MCP_LINE_RE)\s*=", hooks_src, re.MULTILINE))
        self.assertIsNone(re.search(r"^TRACKER_(?:REPO|DEPLOY)_RE\s*=", verify_src, re.MULTILINE))
        self.assertIsNone(re.search(r"^(?:FENCE_RE|AGENTS_PLUGIN_LINE_RE|TRACKER_DEPLOY_RE)\s*=", audit_src, re.MULTILINE))
        self.assertIsNone(re.search(r"^(?:TRACKER_REPO_RE|TRACKER_DEPLOY_RE|GITHUB_SSH_RE|GITHUB_HTTPS_RE)\s*=", tasks_src, re.MULTILINE))

        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        import _sp_tasks_gh as tasks_gh_mod
        import _sp_update_report as report_mod
        import _sp_wave_prompts as wave_prompts_mod
        harness_mod = _load_script("sp_harness_audit_meta", "_sp_harness_audit.py")
        radar_mod = _load_script("sp_radar_ua_meta", "_sp_radar.py")
        update_mod = _load_script("sp_update_meta", "sp-update.py")
        tasks_mod = _load_script("sp_tasks_meta", "sp-tasks.py")
        for sym in (
            "run_final_prescan",
            "build_stage_prompt",
            "build_continue_prompt",
            "build_retry_prompt",
            "build_final_sync_prompt",
        ):
            self.assertIs(getattr(waves, sym), getattr(wave_prompts_mod, sym), f"_sp_waves.{sym}")
        for sym in (
            "_run_gh",
            "is_graphql_403",
            "is_gh_auth_error",
            "_err_msg",
            "_shell_cmd",
            "plan_init_labels",
            "plan_create_issue",
            "plan_update_issue",
            "init_labels",
            "_parse_created_issue",
            "create_issue",
            "_exec_update_plan",
            "close_issue",
            "edit_issue",
        ):
            self.assertIs(getattr(tasks_mod, sym), getattr(tasks_gh_mod, sym), f"sp-tasks.{sym}")
        audit_res = harness_mod.run_harness_audit(PLUGIN_ROOT, config_dir=PLUGIN_ROOT)
        self.assertEqual(
            [c for c in audit_res["checks"] if c["status"] != "PASS"],
            [],
            f"Expected 0 harnessAudit WARN/FAIL: {audit_res['checks']}",
        )
        for sym in (
            "_is_repo_dir",
            "_read_plan_status",
            "collect_portfolio_report",
            "format_model_check_markdown",
            "format_portfolio_markdown",
        ):
            self.assertIs(getattr(harness_mod, sym), getattr(report_mod, sym), f"_sp_harness_audit.{sym}")
        for sym in ("_print_release_summary", "_fmt_delta", "_print_markdown", "_fmt_k"):
            self.assertIs(getattr(update_mod, sym), getattr(report_mod, sym), f"sp-update.{sym}")
        self.assertIsInstance(harness_mod.KNOWN_TOOLS, frozenset)
        self.assertTrue(harness_mod.WRITE_TOOLS <= harness_mod.KNOWN_TOOLS)
        stale_tools = {"view_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "grep_search", "find_by_name", "list_dir"}
        self.assertEqual(harness_mod.KNOWN_TOOLS & stale_tools, frozenset())
        self.assertIn(f"spec-pipeline-updater/{pj['version']}", radar_mod.USER_AGENT)
        mcp_chk = harness_mod._check_mcp_hygiene(PLUGIN_ROOT, config_dir=PLUGIN_ROOT)
        self.assertEqual(mcp_chk["status"], "PASS", mcp_chk)

        cold_eyes = (PLUGIN_ROOT / "agents" / "sp-cold-eyes.md").read_text(encoding="utf-8")
        fm_match = re.match(r"^---\s*\n(.*?)\n---", cold_eyes, re.DOTALL)
        self.assertIsNotNone(fm_match, "sp-cold-eyes.md missing frontmatter")
        tools_match = re.search(r"^\s*tools\s*:\s*\[([^\]]*)\]", fm_match.group(1), re.MULTILINE)
        self.assertIsNotNone(tools_match, "sp-cold-eyes.md missing tools allowlist")
        declared_tools = [t.strip().strip("\"'") for t in tools_match.group(1).split(",") if t.strip()]
        self.assertEqual(declared_tools, ["read_file", "send_message"])

        for removed in (
            "experience",
            "experience/index.json",
            "CORE.md",
            "templates",
            "agents/sp-architect.md",
            "skills/sp-review",
            "skills/sp-init",
            "skills/sp-refactor",
            "skills/sp-sync/references",
            "scripts/sp-sync.py",
            "scripts/_sp_sync_ledger.py",
            "scripts/sp-workbench.py",
            "scripts/_sp_workbench_export.py",
            "experience/file-workbench.md",
            "references/cheatsheet.md",
            "tests/test_workbench.mjs",
            "scripts/migrate-sheets-to-github.py",
            "scripts/sp-mcp-dashboard.py",
            "assets/dashboard.html",
            "mcp_config.json",
        ):
            self.assertFalse((PLUGIN_ROOT / removed).exists(), f"Removed artifact still exists: {removed}")

        rules_path = PLUGIN_ROOT / "rules" / "AGENTS.md"
        rules_bytes = rules_path.read_bytes()
        self.assertLessEqual(len(rules_bytes), 1800, f"rules/AGENTS.md too big: {len(rules_bytes)} B")
        rules_txt = rules_bytes.decode("utf-8")
        self.assertFalse(rules_txt.lstrip().startswith("---"))
        self.assertIsNone(re.search(r"[\u0400-\u04FF]", rules_txt), "Cyrillic text in rules/AGENTS.md")
        for needle in ("120K-199K", "handoff prompt", "200K+", "sp-handoff.py", "Issues-First"):
            self.assertIn(needle, rules_txt, f"rules/AGENTS.md missing {needle!r}")

        vert_bytes = (PLUGIN_ROOT / "references" / "verticals.md").read_bytes()
        self.assertLessEqual(len(vert_bytes), 2200, f"references/verticals.md too big: {len(vert_bytes)} B")

        handoff_path = PLUGIN_ROOT / "references" / "handoff.md"
        self.assertTrue(handoff_path.is_file(), "references/handoff.md missing")
        handoff_bytes = handoff_path.read_bytes()
        self.assertLessEqual(len(handoff_bytes), 2200, f"references/handoff.md too big: {len(handoff_bytes)} B")
        handoff_txt = handoff_bytes.decode("utf-8")
        self.assertTrue(all(ord(ch) < 128 for ch in handoff_txt), "references/handoff.md must be ASCII-only")
        self.assertIn("execute", handoff_txt)
        self.assertIn("pause", handoff_txt)
        self.assertIn("120K-199K", handoff_txt)
        self.assertIn("200K+", handoff_txt)
        self.assertNotIn("120K-249K", handoff_txt)
        self.assertNotIn("250K+", handoff_txt)
        self.assertIn("scripts/sp-handoff.py", handoff_txt)
        self.assertIn("GitHub Issue", handoff_txt)
        self.assertIn("ready-to-paste", handoff_txt)
        self.assertIn("fenced block", handoff_txt)
        self.assertIn("mandatory automatic", handoff_txt.lower())
        self.assertIn("[Title](conversation://<id>)", handoff_txt)

        gitignore_lines = [
            ln.strip() for ln in (PLUGIN_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn(".vscode/", gitignore_lines, ".gitignore must ignore .vscode/")

        banned = (
            "Neon High",
            "Neon XHigh",
            "enter_plan_mode",
            "exit_plan_mode",
            "CORE.md",
            "sp-workbench",
            "sp-sync.py",
            "sp-architect",
            "/sp-review",
            ".sync/",
            "Google Sheets",
            "migrate-sheets-to-github",
            "tracker.json",
            "docs.google.com/spreadsheets",
            "PMOTK",
            "AGYG",
            "cPanel",
            "EN/RU/PL",
        )
        local_user_re = re.compile(r"/Users/[A-Za-z0-9._-]+/")
        guided_re = re.compile(r"\bguided\b")
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        for path in PLUGIN_ROOT.rglob("*"):
            if not path.is_file() or {"tests", "__pycache__", ".git"} & set(path.parts):
                continue
            if path.suffix in (".md", ".py", ".js", ".css", ".html", ".json", ".yml", ".svg", ".sh"):
                txt = path.read_text(encoding="utf-8", errors="replace")
                for needle in banned:
                    self.assertNotIn(needle, txt, f"Banned token {needle!r} in {path}")
                self.assertIsNone(local_user_re.search(txt), f"Local macOS user path in {path}")
                self.assertIsNone(guided_re.search(txt), f"Stale 'guided' token in {path}")
                self.assertIsNone(emoji_re.search(txt), f"Emoji character found in {path}")

        for path in (PLUGIN_ROOT / "scripts").glob("*.py"):
            loc = len(path.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, 800, f"{path.name} is {loc} LOC (> 800)")

    def test_deploy_local_script_security_and_behavior(self) -> None:
        deploy_sh = PLUGIN_ROOT / "scripts" / "deploy-local.sh"
        self.assertTrue(deploy_sh.is_file(), "scripts/deploy-local.sh missing")
        self.assertTrue(os.access(deploy_sh, os.X_OK), "scripts/deploy-local.sh must be executable")

        syntax = subprocess.run(["bash", "-n", str(deploy_sh)], capture_output=True, text=True, check=False)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        src = deploy_sh.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)
        self.assertIn('python3 -B -m unittest discover -s tests -p "test_*.py" -v', src)
        self.assertIn("python3 -B scripts/sp-verify.py . --strict-budgets --full-scan", src)
        self.assertIn("SP_SKIP_GATE", src)
        self.assertIn("$HOME/.gemini/config/plugins/spec-pipeline", src)
        self.assertIn("$HOME/.gemini/antigravity/sp-data/backups", src)
        self.assertIn("MAX_BACKUPS=5", src)
        self.assertIn("rsync", src)
        self.assertIn("--delete", src)
        for excl in (
            "--exclude=.git",
            "--exclude=.vscode",
            "--exclude=__pycache__",
            "--exclude=.pytest_cache",
            "--exclude=.DS_Store",
            "--exclude=docs/PLAN.md",
            "--exclude=.deploy-meta.json",
        ):
            self.assertIn(excl, src, f"Missing rsync exclude: {excl}")

        # SEC-005: deploy-local.sh never writes to hooks.json or agy-security-guard
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "hooks.json" in stripped or "agy-security-guard" in stripped:
                self.assertNotRegex(
                    stripped,
                    r"\b(cp|mv|rm|rsync|tee|touch|chmod|chown|sed\s+-i)\b|>\s*",
                    f"Potential write to protected security path in deploy-local.sh: {stripped}",
                )

        # SEC-005: no hook, python script, or sidecar invokes deploy-local.sh
        hooks_txt = (PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8")
        self.assertNotIn("deploy-local.sh", hooks_txt)
        for p in (PLUGIN_ROOT / "scripts").glob("*.py"):
            self.assertNotIn("deploy-local.sh", p.read_text(encoding="utf-8"), p.name)
        sidecars_dir = PLUGIN_ROOT / "sidecars"
        if sidecars_dir.is_dir():
            for p in sidecars_dir.rglob("*"):
                if p.is_file():
                    self.assertNotIn("deploy-local.sh", p.read_text(encoding="utf-8"), str(p))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target"
            backups = root / "backups"
            env = {
                **os.environ,
                "SP_SKIP_GATE": "1",
                "SP_TARGET_DIR": str(target),
                "SP_BACKUP_DIR": str(backups),
            }

            # Unknown CLI args exit 1 (exit 2 is strictly reserved for --check drift)
            bad_arg = subprocess.run([str(deploy_sh), "--unknown-flag"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(bad_arg.returncode, 1, bad_arg.stderr + bad_arg.stdout)

            # Mutually exclusive flags exit 1
            conflict = subprocess.run(
                [str(deploy_sh), "--check", "--rollback"], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(conflict.returncode, 1, conflict.stderr + conflict.stdout)

            # --check on missing target exits 2 with DRIFT and makes zero writes
            check_missing = subprocess.run([str(deploy_sh), "--check"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(check_missing.returncode, 2, check_missing.stderr + check_missing.stdout)
            self.assertIn("DRIFT", check_missing.stdout)
            self.assertFalse(target.exists(), "--check must not create target")
            self.assertFalse(backups.exists(), "--check must not create backups")

            # --rollback with no backups exits 1
            rb_empty = subprocess.run([str(deploy_sh), "--rollback"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(rb_empty.returncode, 1, rb_empty.stderr + rb_empty.stdout)

            # --dry-run creates neither target contents, backups, nor .deploy-meta.json
            dry = subprocess.run([str(deploy_sh), "--dry-run"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(dry.returncode, 0, dry.stderr + dry.stdout)
            self.assertFalse(backups.exists(), "--dry-run must not create backups")
            self.assertFalse((target / "plugin.json").exists(), "--dry-run must not copy files")
            self.assertFalse((target / ".deploy-meta.json").exists(), "--dry-run must not write .deploy-meta.json")

            # Seed stale file and run 7 consecutive deploys -> retains newest 5 backups
            target.mkdir(parents=True)
            stale = target / "stale-file.txt"
            stale.write_text("old", encoding="utf-8")
            for i in range(7):
                run = subprocess.run([str(deploy_sh)], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(run.returncode, 0, f"deploy #{i + 1} failed: {run.stderr}\n{run.stdout}")

            self.assertTrue((target / "plugin.json").is_file())
            self.assertTrue((target / "scripts" / "sp-verify.py").is_file())
            self.assertFalse(stale.exists(), "rsync --delete must remove stale target files")
            for excl_rel in (".git", ".vscode", "__pycache__", ".pytest_cache", ".DS_Store", "docs/PLAN.md"):
                self.assertFalse((target / excl_rel).exists(), f"Excluded path synced to target: {excl_rel}")

            kept = sorted(p.name for p in backups.iterdir() if p.is_dir() and p.name.startswith("spec-pipeline-"))
            self.assertEqual(len(kept), 5, f"Expected 5 retained backups, got {kept}")

            # Verify .deploy-meta.json stamp fields and atomicity (no stray tmp files)
            meta_path = target / ".deploy-meta.json"
            self.assertTrue(meta_path.is_file(), ".deploy-meta.json missing after apply")
            self.assertEqual(list(target.glob(".deploy-meta.json.tmp*")), [])
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertEqual(set(meta.keys()), {"version", "gitSha", "dirty", "deployedAt", "fileCount"})
            expected_version = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]
            self.assertEqual(meta["version"], expected_version)
            self.assertIsInstance(meta["gitSha"], str)
            self.assertTrue(meta["gitSha"])
            self.assertIsInstance(meta["dirty"], bool)
            self.assertIsInstance(meta["deployedAt"], str)
            self.assertTrue(meta["deployedAt"].endswith("Z"), f"Unexpected deployedAt: {meta['deployedAt']}")
            actual_file_count = sum(
                1
                for _r, _d, files in os.walk(target)
                for name in files
                if name != ".deploy-meta.json"
            )
            self.assertEqual(meta["fileCount"], actual_file_count)

            # --check when synced exits 0 with SYNCED (ignores .deploy-meta.json) and creates no backups
            check_ok = subprocess.run([str(deploy_sh), "--check"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(check_ok.returncode, 0, check_ok.stderr + check_ok.stdout)
            self.assertIn("SYNCED", check_ok.stdout)
            self.assertEqual(
                sorted(p.name for p in backups.iterdir() if p.is_dir() and p.name.startswith("spec-pipeline-")),
                kept,
            )

            # --check when drifted exits 2 with DRIFT (2 files differ) + file list and makes zero writes
            (target / "README.md").write_text("drifted content\n", encoding="utf-8")
            extra_file = target / "extra-drift.txt"
            extra_file.write_text("unexpected\n", encoding="utf-8")
            check_drift = subprocess.run([str(deploy_sh), "--check"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(check_drift.returncode, 2, check_drift.stderr + check_drift.stdout)
            self.assertIn("DRIFT (2 files differ)", check_drift.stdout)
            self.assertIn("README.md", check_drift.stdout)
            self.assertIn("extra-drift.txt", check_drift.stdout)
            self.assertTrue(extra_file.exists(), "--check must be read-only")
            self.assertEqual((target / "README.md").read_text(encoding="utf-8"), "drifted content\n")

            # --rollback --dry-run does not mutate target
            rb_dry = subprocess.run(
                [str(deploy_sh), "--rollback", "--dry-run"], env=env, capture_output=True, text=True, check=False
            )
            self.assertEqual(rb_dry.returncode, 0, rb_dry.stderr + rb_dry.stdout)
            self.assertIn("[dry-run]", rb_dry.stdout)
            self.assertTrue(extra_file.exists(), "--rollback --dry-run must not mutate target")

            # --rollback restores newest backup cleanly
            newest_backup = backups / kept[-1]
            marker = newest_backup / "rollback-marker.txt"
            marker.write_text("from-backup\n", encoding="utf-8")
            rb_run = subprocess.run([str(deploy_sh), "--rollback"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(rb_run.returncode, 0, rb_run.stderr + rb_run.stdout)
            self.assertTrue((target / "rollback-marker.txt").is_file())
            self.assertEqual((target / "rollback-marker.txt").read_text(encoding="utf-8"), "from-backup\n")
            self.assertFalse(extra_file.exists(), "--rollback must remove extra target files via --delete")

            # Pre-rsync uchg guard on target/mcp_config.json aborts apply and rollback before mutation
            target_mcp = target / "mcp_config.json"
            target_mcp.write_text("{}\n", encoding="utf-8")
            fake_bin = root / "fake-bin"
            fake_bin.mkdir()
            fake_stat = fake_bin / "stat"
            fake_stat.write_text("#!/usr/bin/env bash\necho 'uchg'\n", encoding="utf-8")
            fake_stat.chmod(0o755)
            uchg_env = {**env, "PATH": f"{fake_bin}:{env['PATH']}"}
            real_uchg_used = False
            if sys.platform == "darwin":
                ch_res = subprocess.run(["chflags", "uchg", str(target_mcp)], capture_output=True, text=True, check=False)
                if ch_res.returncode == 0:
                    real_uchg_used = True
                    uchg_env = env
            try:
                backups_before = sorted(p.name for p in backups.iterdir() if p.is_dir())
                for args in ([], ["--rollback"]):
                    blocked = subprocess.run(
                        [str(deploy_sh), *args], env=uchg_env, capture_output=True, text=True, check=False
                    )
                    self.assertEqual(blocked.returncode, 1, f"uchg guard should exit 1 for {args}: {blocked.stderr}")
                    self.assertIn("uchg", blocked.stderr)
                    self.assertIn("chflags nouchg", blocked.stderr)
                self.assertEqual(
                    sorted(p.name for p in backups.iterdir() if p.is_dir()),
                    backups_before,
                    "uchg guard must abort before creating backups",
                )
            finally:
                if real_uchg_used:
                    subprocess.run(["chflags", "nouchg", str(target_mcp)], capture_output=True, text=True, check=False)

            # Safety guard rejects hooks.json and agy-security-guard targets
            for bad_name in ("hooks.json", "agy-security-guard"):
                bad_target = root / bad_name
                bad_env = {**env, "SP_TARGET_DIR": str(bad_target)}
                bad_res = subprocess.run([str(deploy_sh)], env=bad_env, capture_output=True, text=True, check=False)
                self.assertNotEqual(bad_res.returncode, 0, f"Should reject target {bad_name}")
                self.assertFalse(bad_target.exists(), f"Should not write to {bad_name}")

    def test_phase1_skills_docs_and_project_code_cohesion(self) -> None:
        common = _load_script("sp_common_meta", "_sp_common.py")
        agents_path = PLUGIN_ROOT / "AGENTS.md"
        self.assertEqual(common.parse_project_code(agents_path), ("SP", None))
        agents_bytes = agents_path.read_bytes()
        self.assertLessEqual(len(agents_bytes), 8192, f"AGENTS.md too big: {len(agents_bytes)} B")
        agents_txt = agents_bytes.decode("utf-8")
        self.assertFalse(agents_txt.lstrip().startswith("---"))
        self.assertIn("scripts/deploy-local.sh", agents_txt)
        radar = _load_script("sp_radar_meta", "_sp_radar.py")
        self.assertEqual(
            radar.parse_local_deploy(agents_path),
            {
                "cmd": "scripts/deploy-local.sh",
                "target": "~/.gemini/config/plugins/spec-pipeline",
                "mode": "dir",
                "pairs": [],
            },
        )

        discover_txt = (PLUGIN_ROOT / "skills" / "sp-discover" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Project-Code:", discover_txt)
        self.assertIn('Model="flash"', discover_txt)
        self.assertIn("<= 25 read_file", discover_txt)

        update_txt = (PLUGIN_ROOT / "skills" / "sp-update" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("--mode eval", "--check-models", "--portfolio"):
            self.assertIn(needle, update_txt, f"skills/sp-update/SKILL.md missing {needle}")

        ship_txt = (PLUGIN_ROOT / "skills" / "sp-ship" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("Local-Deploy:", "--check", "SYNCED", "DRIFT(N)", "Installed:", "SEC-005"):
            self.assertIn(needle, ship_txt, f"skills/sp-ship/SKILL.md missing {needle}")

        required_doc_terms = (
            "limits.modelRegistry",
            "200K",
            "--fetch",
            "badge",
            "--check-models",
            "--portfolio",
            "guard-state-*.json",
            "scripts/deploy-local.sh",
            "Local-Deploy:",
            "--check",
            "--rollback",
            ".deploy-meta.json",
            "uchg",
            "Installed",
            "NEW CHAT",
            "CONTINUE",
            "<CODE>_<KEY>",
            "<code_lc>-<service>",
            "[<CODE>] <Event>",
            "<code_lc>_<env>_<date>",
        )
        for rel in ("README.md", "docs/GUIDE.md"):
            txt = (PLUGIN_ROOT / rel).read_text(encoding="utf-8")
            for needle in required_doc_terms:
                self.assertIn(needle, txt, f"{rel} missing Phase 1 term: {needle}")
            for needle in ("ready-to-paste", "handoff prompt", "auto-spawn", "sp-handoff.py", "[Title](conversation://<id>)"):
                self.assertIn(needle, txt, f"{rel} missing two-tier handoff term: {needle}")
            self.assertIn("mandatory", txt.lower(), f"{rel} missing mandatory auto-spawn wording")
            self.assertNotIn("120K - 249K", txt, f"{rel} retains stale soft threshold 120K - 249K")
            self.assertNotIn("250K - 399K", txt, f"{rel} retains stale HIGH threshold 250K - 399K")
            self.assertNotIn(
                "user_markdown notice only",
                txt.replace("`", ""),
                f"{rel} retains stale 'user_markdown notice only' claim",
            )

        guide_txt = (PLUGIN_ROOT / "docs" / "GUIDE.md").read_text(encoding="utf-8")
        self.assertIn("<src>:<dest>", guide_txt)
        self.assertIn("### 3.8 Issues-First Change Sync", guide_txt)
        for rel in (
            "skills/sp-tasks/SKILL.md",
            "skills/sp-blueprint/SKILL.md",
            "skills/sp-plan/SKILL.md",
            "skills/sp-build/SKILL.md",
        ):
            self.assertIn("Issues-First", (PLUGIN_ROOT / rel).read_text(encoding="utf-8"), f"{rel} missing Issues-First")
        tasks_skill = (PLUGIN_ROOT / "skills" / "sp-tasks" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("gh issue comment", tasks_skill)
        self.assertIn("Legacy-ID:", tasks_skill)
        spec_bytes = (PLUGIN_ROOT / "docs" / "SPEC.md").read_bytes()
        self.assertLessEqual(len(spec_bytes), 20480, f"docs/SPEC.md exceeds 20 KB: {len(spec_bytes)} B")
        spec_txt = spec_bytes.decode("utf-8")
        for needle in (
            "BR-024",
            "BR-025",
            "BR-026",
            "[#<N>](url)",
            "Local-Deploy:",
            ".deploy-meta.json",
            "uchg",
            "120K-199K",
            "200K+",
            "400K+",
            "ready-to-paste",
            "auto-spawn",
            "scripts/sp-handoff.py",
            "[Title](conversation://<id>)",
        ):
            self.assertIn(needle, spec_txt, f"docs/SPEC.md missing {needle}")
        self.assertIn("mandatory", spec_txt.lower(), "docs/SPEC.md missing mandatory auto-spawn wording")
        self.assertNotIn("emits only the soft", spec_txt, "docs/SPEC.md retains stale soft-window claim")
        dec_bytes = (PLUGIN_ROOT / "docs" / "DECISIONS.md").read_bytes()
        self.assertLessEqual(len(dec_bytes), 8192, f"docs/DECISIONS.md exceeds 8 KB: {len(dec_bytes)} B")
        dec_txt = dec_bytes.decode("utf-8")
        for needle in ("ADR-012", "ADR-013", "BR-024", "BR-025", "BR-026"):
            self.assertIn(needle, dec_txt, f"docs/DECISIONS.md missing {needle}")
        for rel in (
            "README.md",
            "docs/GUIDE.md",
            "skills/sp-tasks/SKILL.md",
            "skills/sp-plan/SKILL.md",
            "skills/sp-build/SKILL.md",
            "skills/sp-ship/SKILL.md",
            "skills/sp-discover/SKILL.md",
            "skills/sp-update/SKILL.md",
        ):
            self.assertIn("[#<N>](url)", (PLUGIN_ROOT / rel).read_text(encoding="utf-8"), f"{rel} missing [#<N>](url)")
        build_skill = (PLUGIN_ROOT / "skills" / "sp-build" / "SKILL.md").read_text(encoding="utf-8")
        sync_skill = (PLUGIN_ROOT / "skills" / "sp-sync" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("limits.models", build_skill)
        self.assertNotIn('worker_model="flash"', build_skill)
        self.assertIn("limits.models.sync", sync_skill)
        self.assertNotIn('Model="flash"', sync_skill)
        self.assertNotIn('Model="pro"', sync_skill)


if __name__ == "__main__":
    unittest.main()
