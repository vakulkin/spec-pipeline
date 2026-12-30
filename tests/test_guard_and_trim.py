#!/usr/bin/env python3
"""Domain regression tests split from tests/test_scripts.py (Stage-5)."""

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


class TestSpGuard(unittest.TestCase):
    def _guard(self, payload: dict | list | None, data_dir: Path) -> tuple[int, dict]:
        proc = run_script(
            "sp-guard.py",
            [],
            stdin_data=json.dumps(payload),
            env={"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(data_dir)},
        )
        return proc.returncode, json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_destructive_git_bypass_matrix(self) -> None:
        bypasses = [
            "git -C . reset --hard HEAD",
            "git --no-pager reset --hard",
            "git reset HEAD --hard",
            "git clean --force -d",
            "git checkout HEAD -- .",
            "git restore .",
            "git push origin +main",
            "git push origin main \\\n --force",
            "GIT reset --hard",
            '"/usr/bin/git" reset --hard',
            'git "reset" --hard',
        ]
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            for cmd in bypasses:
                with self.subTest(cmd=cmd):
                    rc, out = self._guard(
                        {
                            "hookEventName": "PreToolUse",
                            "conversationId": "c1",
                            "lastUserInput": "please check status",
                            "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        },
                        dd,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(out.get("decision"), "deny", f"Command bypassed guard: {cmd}")

    def test_force_in_prompt_and_negation_do_not_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            for prompt in (
                "Run npm test --force",
                "Never run git reset --hard",
                "Do not run git reset --hard",
            ):
                rc, out = self._guard(
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "c2",
                        "lastUserInput": prompt,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "git reset --hard"}},
                    },
                    dd,
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out.get("decision"), "deny", f"Prompt bypassed guard: {prompt}")

    def test_swarm_opt_in_negation_and_bad_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            dd.mkdir(parents=True)
            (dd / "guard-policy.json").write_text(json.dumps({"limits": {"swarmOptInTokens": "/"}}), encoding="utf-8")
            rc, out = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c3",
                    "lastUserInput": "don't use /swarm please",
                    "toolCall": {"name": "swarm", "args": {"action": "add"}},
                },
                dd,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.get("decision"), "deny")

    def test_stop_loss_resets_on_successful_edit_and_omits_plan_or_arch_refs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "ws"
            ws.mkdir()
            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                    "error": "target not found",
                },
                dd,
            )
            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                },
                dd,
            )
            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                    "error": "target not found",
                },
                dd,
            )
            rc, out = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                },
                dd,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out.get("decision"), "allow")

            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                    "error": "target not found again",
                },
                dd,
            )
            _, denied = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c4",
                    "lastUserInput": "fix bug",
                    "toolCall": {"name": "edit_file", "args": {"Path": "a.py"}},
                },
                dd,
            )
            self.assertEqual(denied.get("decision"), "deny")
            self.assertNotIn("enter_plan_mode", denied.get("reason", ""))
            self.assertNotIn("sp-architect", denied.get("reason", ""))

    def test_parallel_batch_distinct_files_not_blocked_after_two_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "ws"
            ws.mkdir()
            for f in ("b.py", "c.py"):
                self._guard(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": "c5p",
                        "lastUserInput": "batch fix",
                        "workspacePaths": [str(ws)],
                        "toolCall": {"name": "edit_file", "args": {"Path": f}},
                        "error": "target not found",
                    },
                    dd,
                )
            _, allow_d = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c5p",
                    "lastUserInput": "batch fix",
                    "toolCall": {"name": "edit_file", "args": {"Path": "d.py"}},
                },
                dd,
            )
            self.assertEqual(allow_d.get("decision"), "allow")

            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c5p",
                    "lastUserInput": "batch fix",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "b.py"}},
                    "error": "target not found again",
                },
                dd,
            )
            _, deny_b = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c5p",
                    "lastUserInput": "batch fix",
                    "toolCall": {"name": "edit_file", "args": {"Path": "b.py"}},
                },
                dd,
            )
            self.assertEqual(deny_b.get("decision"), "deny")

            for idx in range(6):
                self._guard(
                    {
                        "hookEventName": "PostToolUse",
                        "conversationId": "c6g",
                        "lastUserInput": "global storm",
                        "workspacePaths": [str(ws)],
                        "toolCall": {"name": "edit_file", "args": {"Path": f"f{idx}.py"}},
                        "error": "target not found",
                    },
                    dd,
                )
            _, deny_global = self._guard(
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c6g",
                    "lastUserInput": "global storm",
                    "toolCall": {"name": "edit_file", "args": {"Path": "f99.py"}},
                },
                dd,
            )
            self.assertEqual(deny_global.get("decision"), "deny")

    def test_non_dict_stdin_and_stop_preserves_dirty_on_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "ws"
            ws.mkdir()
            (ws / "AGENTS.md").write_text("# Agents\nTBD\n", encoding="utf-8")

            rc_null, _ = self._guard(None, dd)
            self.assertEqual(rc_null, 0)
            rc_list, _ = self._guard([1, 2, 3], dd)
            self.assertEqual(rc_list, 0)

            self._guard(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "c5",
                    "lastUserInput": "edit",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "edit_file", "args": {"Path": "AGENTS.md"}},
                },
                dd,
            )
            _, stop1 = self._guard(
                {
                    "hookEventName": "Stop",
                    "conversationId": "c5",
                    "lastUserInput": "edit",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "workspacePaths": [str(ws)],
                },
                dd,
            )
            self.assertEqual(stop1.get("decision"), "continue")
            _, stop_same = self._guard(
                {
                    "hookEventName": "Stop",
                    "conversationId": "c5",
                    "lastUserInput": "edit",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "workspacePaths": [str(ws)],
                },
                dd,
            )
            self.assertEqual(stop_same.get("decision"), "continue", "same prompt keeps the dirty write")
            _, stop2 = self._guard(
                {
                    "hookEventName": "Stop",
                    "conversationId": "c5",
                    "lastUserInput": "done?",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "workspacePaths": [str(ws)],
                },
                dd,
            )
            self.assertEqual(stop2.get("decision"), "allow", "a new user prompt must not inherit a stale dirtyWrite")

    def test_shell_classifiers_and_common_reexports(self) -> None:
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        import _sp_common as common
        import _sp_shell as shell
        guard = _load_script("sp_guard_reexp", "sp-guard.py")
        for sym in (
            "TARGETED_TEST_ARG_RE",
            "_has_targeted_js_arg",
            "_ran_sp_verify",
            "detect_test_command_kind",
        ):
            self.assertIs(getattr(guard, sym), getattr(shell, sym), f"sp-guard.{sym}")
            self.assertIs(getattr(common, sym), getattr(shell, sym), f"_sp_common.{sym}")
        for sym in (
            "ANSI_RE",
            "COMMAND_WRAPPERS",
            "ENV_ASSIGN_RE",
            "GIT_GLOBAL_FLAGS",
            "GIT_GLOBAL_OPTS_WITH_ARG",
            "MAX_SHELL_DEPTH",
            "NEGATION_PREFIX_RE",
            "SHELL_NAMES",
            "SHELL_SEPARATORS",
            "SP_TRIM_OPTS_WITH_ARG",
            "WORKTREE_WIPE_PATHSPECS",
            "detect_destructive_git",
            "format_error_tail",
            "is_affirmative_opt_in",
            "run_safe_command",
            "run_safe_command_detailed",
            "shell_c_script",
            "split_shell_segments",
            "strip_command_wrappers",
        ):
            self.assertIs(getattr(common, sym), getattr(shell, sym), f"_sp_common.{sym}")


class Stage3GuardVerifyAndRulesTests(unittest.TestCase):
    def _guard(
        self, event: str, data_dir: Path, tool: str, args: dict, error: str = "", workspaces: list[str] | None = None
    ) -> dict:
        payload = {
            "hookEventName": event,
            "conversationId": "s3",
            "lastUserInput": "fix a.py",
            "workspacePaths": workspaces or [],
            "toolCall": {"name": tool, "args": args},
        }
        if error:
            payload["error"] = error
        proc = run_script(
            "sp-guard.py", [], stdin_data=json.dumps(payload),
            env={"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(data_dir)},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout) if proc.stdout.strip() else {}

    def test_edit_failures_block_write_and_successful_read_restores_access(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"

            def pre(tool: str, path: str) -> str:
                return self._guard("PreToolUse", dd, tool, {"Path": path}).get("decision", "")

            for _ in range(2):
                self._guard("PostToolUse", dd, "edit_file", {"Path": "a.py"}, error="target not found")
            self.assertEqual(pre("edit_file", "a.py"), "deny")
            self.assertEqual(pre("write_file", "a.py"), "deny", "write_file must not bypass an edit_file stop-loss")
            self.assertEqual(pre("write_file", "./a.py"), "deny")
            self.assertEqual(pre("edit_file", "b.py"), "allow")

            self._guard("PostToolUse", dd, "read_file", {"Path": "a.py"}, error="cannot read")
            self.assertEqual(pre("edit_file", "a.py"), "deny", "a failed read is not a diagnostic")
            self._guard("PostToolUse", dd, "read_file", {"Path": "b.py"})
            self.assertEqual(pre("edit_file", "a.py"), "deny", "reading another file must not unblock a.py")

            self._guard("PostToolUse", dd, "read_file", {"Path": "a.py"})
            self.assertEqual(pre("edit_file", "a.py"), "allow")
            self.assertEqual(pre("write_file", "a.py"), "allow")

    def test_relative_and_absolute_paths_share_one_stop_loss_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            ws = Path(td) / "repo"
            (ws / "src").mkdir(parents=True)
            wss = [str(ws)]
            rel, abs_p = "src/a.py", str(ws / "src" / "a.py")

            def pre(tool: str, args: dict) -> str:
                return self._guard("PreToolUse", dd, tool, args, workspaces=wss).get("decision", "")

            for _ in range(2):
                self._guard("PostToolUse", dd, "edit_file", {"Path": rel}, error="target not found", workspaces=wss)
            self.assertEqual(pre("edit_file", {"Path": rel}), "deny")
            self.assertEqual(pre("write_file", {"AbsolutePath": abs_p}), "deny", "absolute write must hit relative edit stop-loss")
            self.assertEqual(pre("write_file", {"AbsolutePath": str(ws / "src" / "b.py")}), "allow")

            self._guard("PostToolUse", dd, "read_file", {"AbsolutePath": abs_p}, workspaces=wss)
            self.assertEqual(pre("edit_file", {"Path": rel}), "allow")
            self.assertEqual(pre("write_file", {"AbsolutePath": abs_p}), "allow")

    def test_target_key_normalizes_workspace_paths(self) -> None:
        guard = _load_script("sp_guard_key", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "repo"
            ws.mkdir()
            wss = [str(ws)]
            for tool in ("edit_file", "write_file", "read_file"):
                self.assertEqual(guard._target_key(tool, {"Path": "src/a.py"}, wss), "file:src/a.py")
                self.assertEqual(guard._target_key(tool, {"AbsolutePath": str(ws / "src" / "a.py")}, wss), "file:src/a.py")
            self.assertEqual(guard._target_key("edit_file", {"Path": "./src/a.py"}), "file:src/a.py")
            self.assertEqual(guard._target_key("edit_file", {"Path": "/elsewhere/x.py"}, wss), "file:/elsewhere/x.py")
            self.assertEqual(guard._target_key("edit_file", {}, wss), "file:<empty>")

    def test_blueprint_skill_monotonic_ids_include_sec(self) -> None:
        text = (PLUGIN_ROOT / "skills" / "sp-blueprint" / "SKILL.md").read_text(encoding="utf-8")
        self.assertRegex(text, r"monotonic IDs \(`BR`, `UI`, `DB`, `API`, `INV`, `NG`, `SEC`\)")

    def test_successful_read_resets_global_failure_streak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dd = Path(td) / "data"
            for idx in range(6):
                self._guard("PostToolUse", dd, "edit_file", {"Path": f"f{idx}.py"}, error="target not found")
            self.assertEqual(self._guard("PreToolUse", dd, "edit_file", {"Path": "new.py"}).get("decision"), "deny")
            self._guard("PostToolUse", dd, "read_file", {"Path": "f0.py"})
            self.assertEqual(self._guard("PreToolUse", dd, "edit_file", {"Path": "new.py"}).get("decision"), "allow")

    def test_hooks_json_matchers_cover_only_handled_tools(self) -> None:
        hooks = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))["sp-governor"]
        self.assertEqual(hooks["PreToolUse"][0]["matcher"], "run_command|edit_file|write_file|read_file|swarm")
        self.assertEqual(hooks["PostToolUse"][0]["matcher"], "run_command|edit_file|write_file|read_file")
        for event in ("PreToolUse", "PostToolUse"):
            self.assertNotIn("invoke_subagent", hooks[event][0]["matcher"])
            self.assertNotIn("run_workflow", hooks[event][0]["matcher"])

    def test_verify_accepts_sec_ids_definitions_and_references(self) -> None:
        verify = _load_script("sp_verify_sec", "sp-verify.py")
        for row in ("- **SEC-001** — No innerHTML sinks.", "### SEC-002 Secrets", "| SEC-003 | Rule |"):
            self.assertIsNotNone(verify.SPEC_DEF_RE.match(row), row)
        self.assertEqual(verify.SINGLE_ID_RE.search("see SEC-12").group(1), "SEC")
        self.assertEqual(verify.RANGE_RE.search("SEC-001..003").group(1), "SEC")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "docs" / "SPEC.md").write_text("# Spec\n\n- **SEC-001** — No eval sinks. **Acceptance:** lint rule passes.\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Harden\nCovers SEC-001.\n", encoding="utf-8")
            ok = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("Spec=1", ok.stdout)
            self.assertIn("BrokenRefs=0", ok.stdout)
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Harden\nCovers SEC-001 and SEC-099.\n", encoding="utf-8")
            bad = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("undefined Spec ID reference SEC-099", bad.stdout)
            self.assertNotIn("SEC-001 and", bad.stdout.replace("SEC-099", ""))

    def test_semgrep_rules_structure_and_optional_cli_validation(self) -> None:
        rules_path = PLUGIN_ROOT / "config" / "semgrep-rules.yml"
        rules = _semgrep_rule_structure(self, rules_path.read_text(encoding="utf-8"))
        ids = [r["id"] for r in rules]
        self.assertEqual(
            ids,
            [
                "sp-ts-empty-catch", "sp-ts-unhandled-void-member-call", "sp-ts-dynamic-eval", "sp-ts-dom-xss-sink",
                "sp-ts-react-xss", "sp-py-swallowed-except", "sp-py-unsafe-exec", "sp-php-debug-dump", "sp-php-unsafe-exec",
            ],
        )
        for r in rules:
            keys = r["keys"]
            self.assertTrue(r["id"].startswith("sp-"), r["id"])
            self.assertIn(keys.get("severity"), {"ERROR", "WARNING", "INFO"}, r["id"])
            for req in ("languages", "message"):
                self.assertIn(req, keys, f"{r['id']} missing {req}")
            self.assertTrue({"pattern", "patterns", "pattern-either"} & set(keys), f"{r['id']} has no pattern")
        import shutil

        exe = shutil.which("semgrep")
        if not exe:
            return
        with tempfile.TemporaryDirectory() as home:
            env = {**os.environ, "HOME": home, "XDG_CONFIG_HOME": home, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
            try:
                proc = subprocess.run(
                    [exe, "--validate", "--config", str(rules_path), "--metrics=off"],
                    capture_output=True, text=True, timeout=25, env=env, check=False,
                )
            except subprocess.TimeoutExpired:
                self.skipTest("semgrep --validate timed out (offline/sandboxed host)")
            out = proc.stdout + proc.stderr
            if proc.returncode != 0 and re.search(r"semgrep\.dev|NameResolutionError|ConnectionError", out):
                self.skipTest("semgrep --validate needs network for rule-lint metadata (offline host)")
            self.assertEqual(proc.returncode, 0, out[-1500:])


class Stage3GuardVerifierHardeningTests(unittest.TestCase):
    def test_git_checkout_pathspec_dot_blocked_but_branch_switching_allowed(self) -> None:
        guard = _load_script("sp_guard_s3", "sp-guard.py")
        for cmd in (
            "git checkout .",
            "git checkout HEAD .",
            "git checkout main .",
            "git -C repo checkout origin/main .",
            "git checkout ./",
            "git checkout -- .",
            "git checkout -f feat/x",
            "bash -c 'git checkout HEAD .'",
            "git status && git checkout .",
        ):
            self.assertIsNotNone(guard.detect_destructive_git(cmd), cmd)
        self.assertEqual(guard.detect_destructive_git("git checkout HEAD ."), "git checkout .")
        for cmd in (
            "git checkout feat/x",
            "git checkout -b feat/x",
            "git checkout -B feat/x origin/main",
            "git checkout main",
            "git checkout --track origin/feat",
            "git switch feat/x",
            "git checkout feat/x.y",
            "ls .",
        ):
            self.assertIsNone(guard.detect_destructive_git(cmd), cmd)

    def test_dirty_write_resets_on_new_prompt_but_not_within_turn(self) -> None:
        guard = _load_script("sp_guard_s3_state", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_text(json.dumps({
                "consecutiveFailures": 2, "failedTargets": {"file:a.py": 2}, "dirtyWrite": True, "lastUserInput": "fix a",
            }), encoding="utf-8")
            same = guard.load_state(path, "fix a")
            self.assertTrue(same["dirtyWrite"])
            self.assertEqual(same["consecutiveFailures"], 2)
            fresh = guard.load_state(path, "unrelated read-only question")
            self.assertFalse(fresh["dirtyWrite"])
            self.assertEqual((fresh["consecutiveFailures"], fresh["failedTargets"]), (0, {}))

    def test_guard_fails_open_on_internal_error(self) -> None:
        guard = _load_script("sp_guard_s3_open", "sp-guard.py")
        buf = io.StringIO()
        with mock.patch.object(guard, "_main", side_effect=RuntimeError("boom")), contextlib.redirect_stdout(buf):
            self.assertEqual(guard.main(), 0)
        self.assertEqual(json.loads(buf.getvalue()), {"decision": "allow"})

    def test_hooks_json_resolves_scripts_relative_to_plugin_dir(self) -> None:
        """Antigravity runs hook commands via `sh -c` with cwd = the directory containing hooks.json and exports
        `PLUGIN_ROOT`/`PLUGIN_DATA` as env vars only (not substituted into `command`; docs/hooks.md, Hook Handler Fields).
        So a `./scripts/...` relative path is the portable form: no hardcoded user path, no `$PLUGIN_ROOT` expansion needed."""
        hooks = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))
        commands: list[tuple[str, dict]] = []

        def walk(node: object) -> None:
            if isinstance(node, dict):
                if "command" in node:
                    commands.append((str(node["command"]), node))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(hooks)
        self.assertGreaterEqual(len(commands), 3)
        env = {k: v for k, v in os.environ.items() if k not in ("PLUGIN_ROOT", "PLUGIN_DATA")}
        for cmd, node in commands:
            self.assertRegex(cmd, r"^python3 -B \./scripts/[\w.-]+\.py$")
            self.assertNotIn("/Users/", cmd)
            self.assertTrue((PLUGIN_ROOT / cmd.split()[-1]).is_file(), cmd)
            self.assertLessEqual(int(node.get("timeout", 30)), 20)
            proc = subprocess.run(cmd, shell=True, cwd=str(PLUGIN_ROOT), input="", capture_output=True, text=True, timeout=15, env=env, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), {"decision": "allow"})

    def test_spec_html_ssot_validates_broken_refs_in_plan_and_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "docs").mkdir(parents=True)
            (repo / "spec.html").write_text(
                '<script>window.SPEC = { items: [{ id: "BR-001" }, { id: "UI-002" }, { id: "SEC-003" }] };</script>\n'
                "<p>Range BR-010..BR-012 covered.</p>\n",
                encoding="utf-8",
            )
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Build BR-001, BR-011 and BR-777\n", encoding="utf-8")
            (repo / "docs" / "DECISIONS.md").write_text(
                "| ID | Decision |\n|---|---|\n| ADR-001 | Uses UI-002 and NG-050 |\n", encoding="utf-8"
            )
            (repo / "AGENTS.md").write_text("# Agents\nSee BR-999 later.\n", encoding="utf-8")
            proc = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(proc.returncode, 1, proc.stdout)
            self.assertIn("docs/PLAN.md:1 undefined Spec ID reference BR-777", proc.stdout)
            self.assertIn("docs/DECISIONS.md:3 undefined Spec ID reference NG-050", proc.stdout)
            self.assertIn("BrokenRefs=2", proc.stdout)
            self.assertIn("Spec=spec.html(", proc.stdout)
            self.assertNotIn("reference BR-001", proc.stdout)
            self.assertNotIn("reference BR-011", proc.stdout)

            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Build BR-001 and SEC-003\n", encoding="utf-8")
            (repo / "docs" / "DECISIONS.md").write_text("| ID | Decision |\n|---|---|\n| ADR-001 | Uses UI-002 |\n", encoding="utf-8")
            ok = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("BrokenRefs=0", ok.stdout)

    def test_sec_definitions_require_acceptance_like_br_and_inv(self) -> None:
        verify = _load_script("sp_verify_s3_sec", "sp-verify.py")
        lines = [
            (1, "- **`SEC-001` — No eval on user input.**"),
            (2, "- **`SEC-002` — Escape output.** **Acceptance:** lint rule passes."),
            (3, "- **`UI-001` — Layout.**"),
            (4, "- **`SEC-003` — RETIRED: old rule.**"),
        ]
        _, errors = verify.parse_specs([("docs/SPEC.md", lines)])
        self.assertEqual(errors, ["docs/SPEC.md:1 SEC-001 missing Acceptance check"])

    def test_template_literals_do_not_trigger_comment_todo(self) -> None:
        verify = _load_script("sp_verify_s3_tpl", "sp-verify.py")
        for line in (
            "const s = `// TODO later`;",
            'const s = "// TODO later";',
            "const s = '// FIXME later';",
            "const t = `it's // TODO ${x}`;",
            "const u = `a ${b}` + `// TODO`;",
            "const open = `// TODO inside a multi-line template",
        ):
            self.assertEqual(verify.scan_code_line("src/a.ts", 1, line), [], line)
        for line in ("const t = `it's ok`; // TODO fix", "foo(); // TODO real", "/* FIXME: real */"):
            self.assertEqual(len(verify.scan_code_line("src/a.ts", 1, line)), 1, line)
        self.assertEqual(len(verify.scan_code_line("a.py", 1, "x = 1  # TODO real")), 1)
        self.assertEqual(len(verify.scan_code_line("a.php", 1, "$x = `ls`; // TODO real")), 1)

    def test_git_diff_mode_checks_loc_only_for_changed_and_untracked_files(self) -> None:
        verify = _load_script("sp_verify_s3_loc", "sp-verify.py")
        big = "".join(f"export const v{i} = {i};\n" for i in range(900))
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "src").mkdir(parents=True)
            _git(repo, "init", "-q", "-b", "main")
            (repo / "src" / "big.ts").write_text(big, encoding="utf-8")
            (repo / "src" / "small.ts").write_text("export const s = 1;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.email=t@e.com", "-c", "user.name=T", "commit", "-q", "-m", "init")

            with mock.patch.object(verify, "list_prod_files", side_effect=AssertionError("full-tree walk in git-diff mode")):
                is_git, mode, issues, warns = verify.check_code_hygiene(repo)
            self.assertEqual((is_git, mode, issues, warns), (True, "git-diff", [], []))

            full_git, full_mode, _, full_warns = verify.check_code_hygiene(repo, full_scan=True)
            self.assertTrue(full_mode.startswith("full-scan"))
            self.assertEqual(len(full_warns), 1)
            self.assertIn("src/big.ts is 900 LOC", full_warns[0])

            (repo / "src" / "big.ts").write_text(big + "export const extra = 1;\n", encoding="utf-8")
            (repo / "src" / "new_big.ts").write_text(big, encoding="utf-8")
            with mock.patch.object(verify, "list_prod_files", side_effect=AssertionError("full-tree walk in git-diff mode")):
                _, mode, _, warns = verify.check_code_hygiene(repo)
            self.assertEqual(mode, "git-diff")
            self.assertEqual(sorted(w.split(" is ")[0] for w in warns), ["src/big.ts", "src/new_big.ts"])


class ContextSignalsAndReadWarningTests(unittest.TestCase):
    def test_focus_files_and_confidence_levels(self) -> None:
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "Bar.vue").write_text("<template/>\n" * 5, encoding="utf-8")
            (repo / "src" / "other.ts").write_text("export const zzzUnrelated = 1\n", encoding="utf-8")
            focused = build_context_pack(repo, "it jumps", focus_files=["src/Bar.vue", "/outside/x.ts"], report_confidence=True)
            self.assertIn("Files focused by the user", focused)
            self.assertIn("`src/Bar.vue` (5 L)", focused)
            self.assertNotIn("/outside/x.ts", focused)
            self.assertIn("Confidence: CONFIDENT.", focused)
            none = build_context_pack(repo, "qwertyuiop asdfghjkl", report_confidence=True)
            self.assertIn("Confidence: NONE.", none)
            self.assertIn("Ask the user for one hint", none)
            self.assertEqual(build_context_pack(repo, "", report_confidence=True), "")

    def test_plain_word_commonness_is_relative_to_repo_size(self) -> None:
        from _sp_context import _rank_plain_files

        files = [f"src/f{i}.ts" for i in range(100)]
        common = {"widget": [(f, 1, "widget") for f in files[:40]]}  # 40% of files: ignored
        rare = {"widget": [(f, 1, "widget") for f in files[:5]]}  # 5% of files: ranked
        self.assertEqual(_rank_plain_files(["widget"], common, files), [])
        self.assertEqual(len(_rank_plain_files(["widget"], rare, files)), 5)
        tiny = [f"src/f{i}.ts" for i in range(4)]
        self.assertTrue(_rank_plain_files(["widget"], {"widget": [(f, 1, "widget") for f in tiny[:3]]}, tiny))

    def test_context_cli_no_confidence_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.ts").write_text("export const alphaThing = 1\n", encoding="utf-8")
            with_conf = run_script("sp-context.py", [str(repo), "--no-git", "--text", "`alphaThing`"])
            without = run_script("sp-context.py", [str(repo), "--no-git", "--no-confidence", "--text", "`alphaThing`"])
            self.assertIn("Confidence:", with_conf.stdout)
            self.assertNotIn("Confidence:", without.stdout)
            self.assertIn("alphaThing", without.stdout)

    def test_non_latin_keywords_are_skipped(self) -> None:
        from _sp_context import build_context_pack, extract_keywords, extract_plain_words

        self.assertEqual(extract_keywords("Проверь `таблица`, `кнопка` и `FloatingSelectionBar`."), ["FloatingSelectionBar"])
        self.assertEqual(extract_plain_words("таблица прыгает selection"), ["selection"])
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.ts").write_text("// таблица\nexport const selectionBar = 1\n", encoding="utf-8")
            pack = build_context_pack(repo, "таблица прыгает", extra_keywords=["таблица", "selectionBar"])
            self.assertNotIn("таблица", pack)
            self.assertIn("selectionBar", pack)

    def test_word_boundary_match(self) -> None:
        from _sp_context import _match

        self.assertTrue(_match("useUser", "const a = useUser()"))
        self.assertFalse(_match("useUser", "const a = useUserStore()"))
        self.assertTrue(_match("src/a.ts", "import x from 'src/a.ts'"))

    def test_guard_warns_on_unchanged_reread_without_blocking(self) -> None:
        guard = _load_script("sp_guard_reread", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.txt"
            f.write_text("x\n" * 2000, encoding="utf-8")
            ws = [td]
            state: dict = {"consecutiveFailures": 0, "failedTargets": {}, "dirtyWrite": False, "reads": {}}

            def pre(args: dict) -> dict:
                return guard.handle_pre_tool_use({"toolCall": {"name": "read_file", "args": args}, "workspacePaths": ws}, {}, state)

            def post(name: str, args: dict) -> None:
                guard.handle_post_tool_use({"toolCall": {"name": name, "args": args}, "workspacePaths": ws}, state)

            whole = {"Path": str(f)}
            self.assertEqual(pre(whole), {"decision": "allow"})
            post("read_file", whole)
            warned = pre(whole)
            self.assertEqual(warned["decision"], "allow")
            self.assertIn("Already read", warned["reason"])
            self.assertIn("reason", pre({"Path": str(f), "StartLine": 10, "EndLine": 50}))
            self.assertNotIn("reason", pre({"Path": str(f), "StartLine": 900, "EndLine": 950}))
            self.assertNotIn("reason", pre({"Path": str(f), "ByteOffset": 100}))
            post("edit_file", whole)
            self.assertNotIn("reason", pre(whole))

    def test_guard_read_log_survives_new_prompt(self) -> None:
        guard = _load_script("sp_guard_reread_state", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_text(json.dumps({"lastUserInput": "a", "reads": {"file:x.py": [[1, 800, 5]]}}), encoding="utf-8")
            fresh = guard.load_state(path, "another prompt")
            self.assertEqual(fresh["reads"], {"file:x.py": [[1, 800, 5]]})

    def test_guard_blocks_bulk_test_edits_after_limit(self) -> None:
        guard = _load_script("sp_guard_bulk_tests", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            state: dict = {"consecutiveFailures": 0, "failedTargets": {}, "editedTestFiles": [], "reads": {}}
            policy = {"limits": {"maxEditedTestFilesPerTurn": 6}}

            def pre(path: str) -> dict:
                return guard.handle_pre_tool_use(
                    {"toolCall": {"name": "edit_file", "args": {"Path": path}}, "workspacePaths": ws},
                    policy,
                    state,
                )

            def post(path: str) -> None:
                guard.handle_post_tool_use(
                    {"toolCall": {"name": "edit_file", "args": {"Path": path}}, "workspacePaths": ws},
                    state,
                )

            for i in range(6):
                p = str(Path(td) / "tests" / f"t{i}.test.ts")
                self.assertEqual(pre(p)["decision"], "allow")
                post(p)

            # Re-editing an already-edited test file is allowed
            self.assertEqual(pre(str(Path(td) / "tests" / "t0.test.ts"))["decision"], "allow")
            # Editing a non-test file is allowed
            self.assertEqual(pre(str(Path(td) / "src" / "app.ts"))["decision"], "allow")
            # 7th distinct test file is blocked
            blocked = pre(str(Path(td) / "tests" / "t6.test.ts"))
            self.assertEqual(blocked["decision"], "deny")
            self.assertIn("invoke_subagent", blocked["reason"])

    def test_guard_blocks_repeat_full_test_without_targeted_run(self) -> None:
        guard = _load_script("sp_guard_full_test", "sp-guard.py")
        self.assertEqual(guard.detect_test_command_kind("npm run test"), "full")
        self.assertEqual(guard.detect_test_command_kind("npm run test:unit"), "full")
        self.assertEqual(guard.detect_test_command_kind("npx vitest run"), "full")
        self.assertEqual(guard.detect_test_command_kind("npx vitest run tests/a.test.ts"), "targeted")
        self.assertIsNone(guard.detect_test_command_kind("npm run typecheck"))

        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            state: dict = {
                "consecutiveFailures": 0,
                "failedTargets": {},
                "fullTestRuns": 0,
                "dirtySinceTargetedTest": False,
                "reads": {},
            }
            policy = {"limits": {"maxFullTestRunsWithoutTargeted": 1}}

            def pre_cmd(cmd: str) -> dict:
                return guard.handle_pre_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": ws},
                    policy,
                    state,
                )

            def post_cmd(cmd: str, err: str = "") -> None:
                guard.handle_post_tool_use(
                    {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "workspacePaths": ws, "error": err},
                    state,
                )

            # First full test run is allowed (even if it fails)
            self.assertEqual(pre_cmd("npm run test")["decision"], "allow")
            post_cmd("npm run test", err="Command exited with code 1")
            # Edit a file
            guard.handle_post_tool_use(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws},
                state,
            )
            # Second full test run without targeted test is blocked
            blocked = pre_cmd("npm run test")
            self.assertEqual(blocked["decision"], "deny")
            self.assertIn("targeted", blocked["reason"].lower())
            self.assertIn("Gate-Fast", blocked["reason"])
            self.assertNotIn("vitest", blocked["reason"])
            self.assertNotIn("npm run", blocked["reason"])
            # Targeted test clears dirtySinceTargetedTest
            self.assertEqual(pre_cmd("npx vitest run tests/a.test.ts")["decision"], "allow")
            post_cmd("npx vitest run tests/a.test.ts")
            # Final full test run is now allowed
            self.assertEqual(pre_cmd("npm run test")["decision"], "allow")

    def test_guard_polyglot_targeted_tests_and_sp_verify_reset(self) -> None:
        guard = _load_script("sp_guard_polyglot_tests", "sp-guard.py")
        for cmd in (
            "pnpm vitest run tests/a.test.ts",
            "pnpm exec vitest run tests/a.test.ts",
            "yarn vitest run tests/a.spec.ts",
            "bun test tests/a.test.ts",
            "pytest tests/test_a.py",
            "vendor/bin/phpunit tests/FooTest.php",
            "go test ./pkg/foo",
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), "targeted", cmd)
        for cmd in ("pnpm vitest run", "pytest", "phpunit", "go test ./...", 'python3 -B -m unittest discover -s tests -p "test_*.py"'):
            self.assertEqual(guard.detect_test_command_kind(cmd), "full", cmd)

        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            state: dict = {
                "consecutiveFailures": 0,
                "failedTargets": {},
                "fullTestRuns": 0,
                "dirtySinceTargetedTest": False,
                "dirtyWrite": False,
                "reads": {},
            }
            policy = {"limits": {"maxFullTestRunsWithoutTargeted": 1}}
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws, "error": "exit 1"}, state)
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws}, state)
            self.assertTrue(state["dirtyWrite"])
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "deny")
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm vitest run tests/a.test.ts"}}, "workspacePaths": ws}, state)
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "allow")
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -B scripts/sp-verify.py ."}}, "workspacePaths": ws}, state)
            self.assertFalse(state["dirtyWrite"])

            # Doc-only edits keep dirtyWrite=True for Stop verify, but do NOT trigger dirtySinceTargetedTest
            state["dirtySinceTargetedTest"] = False
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "AGENTS.md")}}, "workspacePaths": ws}, state)
            guard.handle_post_tool_use({"toolCall": {"name": "write_file", "args": {"Path": str(Path(td) / "docs" / "PLAN.md")}}, "workspacePaths": ws}, state)
            self.assertTrue(state["dirtyWrite"])
            self.assertFalse(state["dirtySinceTargetedTest"])
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "allow")
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws}, state)
            self.assertTrue(state["dirtySinceTargetedTest"])
            self.assertEqual(guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"], "deny")

    def test_context_v43_identifiers_focus_spec_ranking_repomap_and_ctags_cache(self) -> None:
        import hashlib
        from _sp_context import _git_changed, build_context_pack, extract_keywords, extract_plain_words
        import _sp_symbols as syms

        kws = extract_keywords("Stage-1 OPFS_LIMITS BACKUP_TOO_LARGE backup-dag-validator projects-catalog SEC-001")
        for tok in ("OPFS_LIMITS", "BACKUP_TOO_LARGE", "backup-dag-validator", "projects-catalog", "SEC-001"):
            self.assertIn(tok, kws)
        self.assertNotIn("Stage-1", kws)

        plain = extract_plain_words("move this with check opfs wasm modal phase")
        self.assertEqual(plain, ["opfs", "wasm", "modal", "phase"])

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "docs" / "specs").mkdir(parents=True)
            (repo / "tests").mkdir()
            (repo / "src" / "a.ts").write_text("export function alphaAlpha() { return 1 }\n", encoding="utf-8")
            (repo / "src" / "b.ts").write_text("import { alphaAlpha } from './a'\nexport const betaBeta = alphaAlpha()\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] DB-001\n", encoding="utf-8")
            (repo / "docs" / "specs" / "06-storage.md").write_text("- **DB-001** — Primary storage contract.\n", encoding="utf-8")
            (repo / "tests" / "db.test.ts").write_text("// DB-001\n", encoding="utf-8")
            (repo / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            (repo / "package-lock.json").write_text("{}\n", encoding="utf-8")

            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            changed = _git_changed(repo)
            self.assertNotIn("pnpm-lock.yaml", changed)
            self.assertNotIn("package-lock.json", changed)
            self.assertNotIn("docs/PLAN.md", changed)
            self.assertIn("src/a.ts", changed)

            spec_pack = build_context_pack(repo, "DB-001", git_signals=False)
            self.assertIn("SPEC-DEF docs/specs/06-storage.md:", spec_pack)

            space_focus = run_script("sp-context.py", [str(repo), "--no-git", "--focus", "src/a.ts src/b.ts", "--text", "alphaAlpha"])
            comma_focus = run_script("sp-context.py", [str(repo), "--no-git", "--focus", "src/a.ts,src/b.ts", "--text", "alphaAlpha"])
            self.assertEqual(space_focus.returncode, 0)
            self.assertIn("`src/a.ts`", space_focus.stdout)
            self.assertIn("`src/b.ts`", space_focus.stdout)
            self.assertEqual(space_focus.stdout, comma_focus.stdout)

            prose_fallback = run_script("sp-context.py", [str(repo), "--no-git", "--no-confidence", "--text", "Phase 2A"])
            self.assertEqual(prose_fallback.returncode, 0)
            self.assertIn("## Repo Map", prose_fallback.stdout)
            self.assertIn("src/a.ts", prose_fallback.stdout)

            if syms.ctags_bin():
                cache_file = Path(tempfile.gettempdir()) / f"sp-ctags-{hashlib.sha1(str(repo.resolve()).encode('utf-8')).hexdigest()[:12]}.json"
                cache_file.unlink(missing_ok=True)
                try:
                    t1 = syms.load_tags(repo, files=["src/a.ts", "src/b.ts"])
                    self.assertTrue(any(t["name"] == "alphaAlpha" for t in t1))
                    with mock.patch.object(syms.subprocess, "run", side_effect=AssertionError("ctags should hit cache")) as _:
                        t2 = syms.load_tags(repo, files=["src/a.ts", "src/b.ts"])
                    self.assertEqual(t1, t2)
                    (repo / "src" / "a.ts").write_text("export function alphaAlpha() { return 1 }\nexport function gammaGamma() { return 2 }\n", encoding="utf-8")
                    t3 = syms.load_tags(repo, files=["src/a.ts", "src/b.ts"])
                    self.assertTrue(any(t["name"] == "gammaGamma" for t in t3))
                finally:
                    cache_file.unlink(missing_ok=True)

    def test_v43_soft_budgets_digest_monoliths_cards_and_chained_phpstan(self) -> None:
        import _sp_common as common
        import _sp_waves as waves

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            (repo / "src").mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: `echo ok`\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Do\n" + ("x" * 17500) + "\n", encoding="utf-8")
            soft = run_script("sp-verify.py", [str(repo)])
            self.assertEqual(soft.returncode, 0, soft.stdout)
            self.assertIn("SOFT-OVER", soft.stdout)
            self.assertIn("WARN:", soft.stdout)
            strict = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("ERR:", strict.stdout)
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Do\n" + ("x" * 21500) + "\n", encoding="utf-8")
            hard = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(hard.returncode, 0)

            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] Do\n", encoding="utf-8")
            inv_lines = [f"- **`BR-{i:03d}`**: Rule {i} must hold. **Acceptance:** `[UNIT]` check {i}." for i in range(1, 61)]
            (repo / "docs" / "SPEC.md").write_text("# Spec\n" + "\n".join(inv_lines) + "\n", encoding="utf-8")
            (repo / "src" / "giantEngine.ts").write_text(
                "export function bigStart() {}\n" + "\n".join(f"const line{i} = {i};" for i in range(600)) + "\n",
                encoding="utf-8",
            )
            dg = run_script("sp-audit-prep.py", ["digest", str(repo), "--lens", "arch"])
            self.assertEqual(dg.returncode, 0, dg.stdout + dg.stderr)
            self.assertIn("Monolith Symbol Index", dg.stdout)
            self.assertIn("src/giantEngine.ts", dg.stdout)

            log = repo / "phpstan.log"
            _logging_exe(
                repo / "vendor" / "bin" / "phpstan",
                log,
                "if '--debug' not in sys.argv:\n"
                "    sys.stderr.write('stream_socket_server(): Operation not permitted\\n')\n"
                "    raise SystemExit(255)\n",
            )
            ok = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["echo ok && vendor/bin/phpstan analyse --no-progress"])
            self.assertTrue(ok["passed"], ok)
            self.assertIn("--debug", log.read_text(encoding="utf-8").splitlines()[-1])

    def test_v44_e2e_deferral_read_discipline_and_compare_sessions(self) -> None:
        import importlib.util

        self.assertTrue(waves.is_e2e_stage({"rawHeading": "## Stage-7 [ ] `@real-opfs` E2E", "body": "- `tests/e2e/app.spec.ts` (`[E2E]`)"}))
        self.assertTrue(waves.is_e2e_stage({"rawHeading": "## Stage-2 [ ] Verify", "body": "Gate-Fast: `npm run test:e2e`"}))
        self.assertFalse(waves.is_e2e_stage({"rawHeading": "## Stage-1 [ ] Core SQL", "body": "- `tests/integration/core.test.ts` (`[INT]`)"}))

        plan_e2e = (
            "# Plan\n\n"
            "## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n\n"
            "## Stage-2 [ ] Browser `[E2E]`\nTarget files:\n- tests/e2e/a.spec.ts\nGate-Fast: `npm run test:e2e`\n"
        )
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan=plan_e2e)
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "package.json").write_text(
                json.dumps({"scripts": {"typecheck": "echo ok", "test": "echo ok", "test:e2e": "playwright test"}}),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "pkg")

            async def fake_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role.startswith("Wave Stage-1"):
                    (repo / "src").mkdir(exist_ok=True)
                    (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                    return {"status": "done", "summary": "core", "blocker": "", "changed_files": ["src/a.ts"]}
                if role.startswith("Wave Stage-2"):
                    (repo / "tests" / "e2e").mkdir(parents=True, exist_ok=True)
                    (repo / "tests" / "e2e" / "a.spec.ts").write_text("export const e2e = 1;\n", encoding="utf-8")
                    return {"status": "done", "summary": "e2e", "blocker": "", "changed_files": ["tests/e2e/a.spec.ts"]}
                return "Checked: 2 files, 0 drifts"

            report, logs = _run_runner({"repo_root": str(repo), "auto_commit": "off"}, fake_agent)
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(report["unverifiedE2eStages"], ["Stage-2"])
            self.assertTrue(any("DEFERRED-E2E Stage-2" in ln for ln in logs))
            self.assertTrue(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-1"))
            self.assertFalse(waves.verify_stage_marked_done(repo / "docs" / "PLAN.md", "Stage-2"))

            sync_prompt = waves.build_final_sync_prompt(repo, PLUGIN_ROOT, "ok", ["src/a.ts"])
            self.assertIn("<=20", sync_prompt)

        build_md = (PLUGIN_ROOT / "skills" / "sp-build" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Post-Runner Handoff", build_md)
        self.assertIn("unverifiedE2eStages", build_md)
        worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("<= 30 read_file calls", worker_md)
        self.assertIn("Never re-read", worker_md)

        cs_path = PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"
        spec = importlib.util.spec_from_file_location("compare_sessions", cs_path)
        cs = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(cs)

        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Execute ONLY `Stage-3` in `/repo`. Do not run /sp-ship or /sp-verify. </USER_REQUEST>"),
            "wave:Stage-3",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Fix deterministic verification failure after `Stage-5` in `/repo`. </USER_REQUEST>"),
            "fix:Stage-5",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Continue `Stage-2` in `/repo`. </USER_REQUEST>"),
            "cont:Stage-2",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> Run a strict read-only scoped `/sp-sync all` audit in `/repo`. Ready for /sp-ship. </USER_REQUEST>"),
            "wave:sync",
        )
        self.assertEqual(
            cs._extract_command("<USER_REQUEST> /sp-build Stage-4 </USER_REQUEST>"),
            "/sp-build Stage-4",
        )

    def test_v45_chained_e2e_filter_halted_tail_and_repo_compare(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_feature_repo(td, plan="# Plan\n\n## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n")
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "Gate-Full: `pnpm run typecheck && pnpm run test && pnpm run test:e2e:opfs && "
                "python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py . --strict-budgets --full-scan`\n",
                encoding="utf-8",
            )
            gate = waves.detect_gate_commands(repo)
            self.assertEqual(gate["full"], ["pnpm run typecheck && pnpm run test"])
            self.assertEqual(gate["skippedE2e"], ["pnpm run test:e2e:opfs"])

            (repo / "fail.py").write_text(
                "import sys\nprint('OK_LINE ' * 450)\nprint('FINAL_ROOT_CAUSE_BOOM')\nsys.exit(1)\n",
                encoding="utf-8",
            )
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: `python3 fail.py`\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "gate")

            async def ok_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                (repo / "src").mkdir(exist_ok=True)
                (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.ts"]}

            report, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "max_retries": 0}, ok_agent)
            self.assertEqual(report["haltedReason"], "Stage-1_gate_failed")
            self.assertIn("FINAL_ROOT_CAUSE_BOOM", report["haltedDetail"])

            brain = Path(td) / "brain"
            for cid, ws_path in (("aaaa1111", "/work/alpha/src/a.ts"), ("bbbb2222", "/work/beta/src/b.ts")):
                log_dir = brain / cid / ".system_generated" / "logs"
                log_dir.mkdir(parents=True)
                events = [
                    {"type": "USER_INPUT", "content": "<USER_REQUEST> /sp-build Stage-1 </USER_REQUEST>"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "input_tokens": 12000,
                        "cache_read_tokens": 0,
                        "output_tokens": 200,
                        "model": "gemini-test",
                        "tool_calls": [{"name": "read_file", "args": {"Path": ws_path}}],
                    },
                ]
                (log_dir / "transcript.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"),
                    "--brain-dir",
                    str(brain),
                    "--latest",
                    "5",
                    "--only-builds",
                    "--repo",
                    "alpha",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("aaaa1111", proc.stdout)
            self.assertNotIn("bbbb2222", proc.stdout)

    def test_v46_worker_bulk_test_exempt_and_cold_metric(self) -> None:
        import importlib.util

        guard = _load_script("sp_guard_worker_exempt", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            policy = {"limits": {"maxEditedTestFilesPerTurn": 6}}
            edited = [f"file:tests/t{i}.test.ts" for i in range(6)]
            target = str(Path(td) / "tests" / "t6.test.ts")

            def check(extra_payload: dict) -> dict:
                state = {"consecutiveFailures": 0, "failedTargets": {}, "editedTestFiles": list(edited), "reads": {}}
                payload = {
                    "toolCall": {"name": "edit_file", "args": {"Path": target}},
                    "workspacePaths": ws,
                    **extra_payload,
                }
                return guard.handle_pre_tool_use(payload, policy, state)

            self.assertEqual(check({"lastUserInput": "/sp-build Stage-7"})["decision"], "deny")
            for prompt in (
                "<USER_REQUEST> Execute ONLY `Stage-7` in `/repo`. </USER_REQUEST>",
                "Continue `Stage-7` in `/repo`.",
                "Fix deterministic verification failure after `Stage-7` in `/repo`.",
            ):
                self.assertEqual(check({"lastUserInput": prompt})["decision"], "allow", prompt)
            self.assertEqual(check({"lastUserInput": "/sp-build Stage-7", "isSubagent": True})["decision"], "allow")
            self.assertEqual(check({"lastUserInput": "/sp-build Stage-7", "agentName": "sp-wave-worker"})["decision"], "allow")

            worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
            self.assertIn("absolute paths", worker_md)
            plan_md = (PLUGIN_ROOT / "skills" / "sp-plan" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("<= 8` affected test files", plan_md)

            cs_path = PLUGIN_ROOT / "benchmarks" / "compare_sessions.py"
            spec = importlib.util.spec_from_file_location("compare_sessions_v46", cs_path)
            cs = importlib.util.module_from_spec(spec)
            assert spec and spec.loader
            spec.loader.exec_module(cs)

            tp = Path(td) / "transcript.jsonl"
            events = [
                {"type": "USER_INPUT", "content": "<USER_REQUEST> Execute ONLY `Stage-1` in `/repo`. </USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 12000, "cache_read_tokens": 0, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 48000, "cache_read_tokens": 12000, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 20000, "cache_read_tokens": 60000, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 90000, "cache_read_tokens": 10000, "output_tokens": 100, "model": "m1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 105000, "cache_read_tokens": 0, "output_tokens": 100, "model": "m2"},
            ]
            tp.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
            parsed = cs.parse_transcript(tp)
            self.assertEqual(parsed["cold_in"], 195000)
            self.assertEqual(parsed["model_switches"], 1)

    def test_v47_batch6_targeted_vitest_progress_retry_and_prompts(self) -> None:
        from _sp_common import run_safe_command_detailed

        guard = _load_script("sp_guard_v47", "sp-guard.py")
        for cmd in (
            "pnpm vitest run schema-triggers backup-security",
            "pnpm exec vitest run i18n-core",
            "pnpm run test -- schema-triggers",
            'npx vitest run -t "handles edge"',
            "npx jest --testNamePattern=foo",
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), "targeted", cmd)
        for cmd in (
            "pnpm vitest run",
            "pnpm vitest run --reporter verbose",
            "pnpm vitest run --config vitest.config.ts",
            "pnpm vitest run -c vitest.config.ts",
            "pnpm vitest run .",
            "pnpm run test",
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), "full", cmd)

        with tempfile.TemporaryDirectory() as td:
            ws = [td]
            policy = {"limits": {"maxFullTestRunsWithoutTargeted": 1}}
            state: dict = {
                "consecutiveFailures": 0,
                "failedTargets": {},
                "fullTestRuns": 0,
                "dirtySinceTargetedTest": False,
                "reads": {},
            }
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws, "error": "exit 1"}, state)
            guard.handle_post_tool_use({"toolCall": {"name": "edit_file", "args": {"Path": str(Path(td) / "src" / "a.ts")}}, "workspacePaths": ws}, state)
            self.assertEqual(
                guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm vitest run schema-triggers"}}, "workspacePaths": ws}, policy, state)["decision"],
                "allow",
            )
            guard.handle_post_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm vitest run schema-triggers"}}, "workspacePaths": ws}, state)
            self.assertFalse(state["dirtySinceTargetedTest"])
            self.assertEqual(
                guard.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": "pnpm run test"}}, "workspacePaths": ws}, policy, state)["decision"],
                "allow",
            )

            repo = _init_feature_repo(td, plan="# Plan\n\n## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n")
            (repo / "step1.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            (repo / "step2.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: `python3 step1.py && python3 step2.py`\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "init-gates")

            rc, _, seg = run_safe_command_detailed("python3 step1.py && python3 step2.py", repo, 30)
            self.assertEqual(rc, 1)
            self.assertEqual(seg, "python3 step1.py")
            g0 = waves.run_deterministic_gate(repo, PLUGIN_ROOT, ["python3 step1.py && python3 step2.py"])
            self.assertFalse(g0["passed"])
            self.assertEqual(g0["failedSegment"], "python3 step1.py")

            fix_prompts: list[str] = []

            async def advancing_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                if role.startswith("Wave "):
                    (repo / "src").mkdir(exist_ok=True)
                    (repo / "src" / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
                elif role.startswith("Fix "):
                    fix_prompts.append(prompt)
                    if len(fix_prompts) == 1:
                        (repo / "step1.py").write_text("print('ok1')\n", encoding="utf-8")
                    else:
                        (repo / "step2.py").write_text("print('ok2')\n", encoding="utf-8")
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.ts"]}

            report, _ = _run_runner({"repo_root": str(repo), "auto_commit": "off", "max_retries": 1, "run_final_sync": False}, advancing_agent)
            self.assertIsNone(report["haltedReason"])
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(report["retries"], 2)
            self.assertIn("python3 step1.py", fix_prompts[0])
            self.assertIn("python3 step2.py", fix_prompts[1])

            # Stalled gate (same failing segment after retry #1) does NOT get a bonus retry
            stall_dir = Path(td) / "stall"
            stall_dir.mkdir()
            repo_stall = _init_feature_repo(str(stall_dir), plan="# Plan\n\n## Stage-1 [ ] Core\nTarget files:\n- src/a.ts\n")
            (repo_stall / "step1.py").write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            (repo_stall / "AGENTS.md").write_text("# Agents\nGate-Full: `python3 step1.py`\n", encoding="utf-8")
            _git(repo_stall, "add", ".")
            _git(repo_stall, "commit", "-q", "-m", "stall-init")

            async def noop_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": []}

            report_stall, _ = _run_runner({"repo_root": str(repo_stall), "auto_commit": "off", "max_retries": 1, "run_final_sync": False}, noop_agent)
            self.assertEqual(report_stall["haltedReason"], "Stage-1_gate_failed")
            self.assertEqual(report_stall["retries"], 1)

        worker_md = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("static/type/lint/dead-code check once before `finish`", worker_md)
        ship_md = (PLUGIN_ROOT / "skills" / "sp-ship" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("never mix implementation fixes into the `/sp-ship` chat", ship_md)
        plan_md = (PLUGIN_ROOT / "skills" / "sp-plan" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Exact target prod + test file paths", plan_md)

    def test_v48_batch7_per_segment_timeout_stoploss_unlock_and_research_caps(self) -> None:
        from _sp_common import run_safe_command_detailed

        guard = _load_script("sp_guard_v48", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # 1) Per-segment timeout: two 0.6s segments succeed with timeout=1
            chain_ok = "python3 -c \"import time; time.sleep(0.6)\" && python3 -c \"import time; time.sleep(0.6)\""
            rc_ok, _, seg_ok = run_safe_command_detailed(chain_ok, repo, 1)
            self.assertEqual(rc_ok, 0)
            self.assertEqual(seg_ok, "")

            # 2) Hanging segment 2 reports rc=-1, exact failedSegment, flushed partial output, and timed out
            seg1 = "python3 -c \"print('seg1-ok')\""
            seg2 = "python3 -c \"import sys, time; print('hung-here'); sys.stdout.flush(); time.sleep(3)\""
            chain_hang = f"{seg1} && {seg2}"
            rc_to, out_to, seg_to = run_safe_command_detailed(chain_hang, repo, 1)
            self.assertEqual(rc_to, -1)
            self.assertEqual(seg_to, seg2)
            self.assertIn("timed out", out_to)
            self.assertIn("hung-here", out_to)

            g_to = waves.run_deterministic_gate(repo, PLUGIN_ROOT, [chain_hang], timeout_sec=1)
            self.assertFalse(g_to["passed"])
            self.assertEqual(g_to["failedSegment"], seg2)
            self.assertEqual(g_to["results"][-1]["exitCode"], -1)

            # 3) Stop-loss unlock: explicit read_file hint + suppressed "Already read" warning + clear on read
            f = repo / "a.py"
            f.write_text("x = 1\n", encoding="utf-8")
            ws = [str(repo)]
            state: dict = {"consecutiveFailures": 0, "failedTargets": {}, "dirtyWrite": False, "reads": {}}
            policy = {"limits": {"maxConsecutiveToolFailures": 2}}

            guard.handle_post_tool_use({"toolCall": {"name": "read_file", "args": {"Path": str(f)}}, "workspacePaths": ws}, state)
            for _ in range(2):
                guard.handle_post_tool_use(
                    {"toolCall": {"name": "edit_file", "args": {"Path": str(f)}}, "workspacePaths": ws, "error": "target not found"},
                    state,
                )

            denied = guard.handle_pre_tool_use(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                policy,
                state,
            )
            self.assertEqual(denied["decision"], "deny")
            self.assertIn("read_file", denied["reason"])
            self.assertIn("a.py", denied["reason"])

            unlock_pre = guard.handle_pre_tool_use(
                {"toolCall": {"name": "read_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                policy,
                state,
            )
            self.assertEqual(unlock_pre, {"decision": "allow"})

            guard.handle_post_tool_use(
                {"toolCall": {"name": "read_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                state,
            )
            unblocked = guard.handle_pre_tool_use(
                {"toolCall": {"name": "edit_file", "args": {"Path": str(f)}}, "workspacePaths": ws},
                policy,
                state,
            )
            self.assertEqual(unblocked["decision"], "allow")

        for rel_skill in ("skills/sp-discover/SKILL.md",):
            content = (PLUGIN_ROOT / rel_skill).read_text(encoding="utf-8")
            self.assertIn('Model="flash"', content, rel_skill)
            self.assertIn("<= 25 read_file", content, rel_skill)

    def test_v49_stop_hook_scoped_files_timeout_fail_open_and_loop_cap(self) -> None:
        from unittest import mock

        guard = _load_script("sp_guard_v49", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "nongit_wp"
            (repo / "scripts").mkdir(parents=True)
            (repo / "legacy").mkdir(parents=True)
            (repo / "src").mkdir(parents=True)
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "scripts" / "pull.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            (repo / "legacy" / "bad.php").write_text("<?php var_dump($x);\n", encoding="utf-8")
            (repo / "src" / "dirty.js").write_text("debugger;\n", encoding="utf-8")

            # 1) sp-verify --files scopes hygiene without full-scan; omitting --files still catches untouched bad.php
            scoped_sh = run_script("sp-verify.py", [str(repo), "--files", "scripts/pull.sh"])
            self.assertEqual(scoped_sh.returncode, 0, scoped_sh.stdout + scoped_sh.stderr)
            self.assertIn("scoped-files (0 prod files)", scoped_sh.stdout)

            for arg in ("src/dirty.js", str(repo / "src" / "dirty.js")):
                scoped_js = run_script("sp-verify.py", [str(repo), "--files", arg])
                self.assertNotEqual(scoped_js.returncode, 0, arg)
                self.assertIn("scoped-files (1 prod files)", scoped_js.stdout)
                self.assertIn("src/dirty.js:1", scoped_js.stdout)

            full_nongit = run_script("sp-verify.py", [str(repo)])
            self.assertNotEqual(full_nongit.returncode, 0)
            self.assertIn("full-scan", full_nongit.stdout)
            self.assertIn("legacy/bad.php:1", full_nongit.stdout)

            # 2) sp-guard PostToolUse + Stop on non-git repo skips untouched legacy/bad.php, catches edited dirty.js
            dd = root / "data"
            env = {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}

            def run_g(payload: dict) -> dict:
                proc = run_script("sp-guard.py", [], stdin_data=json.dumps(payload), env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49a", "lastUserInput": "fix pull.sh",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "scripts/pull.sh"}},
            })
            stop_sh = run_g({
                "hookEventName": "Stop", "conversationId": "v49a", "lastUserInput": "fix pull.sh",
                "terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)],
            })
            self.assertEqual(stop_sh.get("decision"), "allow")

            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49b", "lastUserInput": "fix dirty.js",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "src/dirty.js"}},
            })
            stop_js = run_g({
                "hookEventName": "Stop", "conversationId": "v49b", "lastUserInput": "fix dirty.js",
                "terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)],
            })
            self.assertEqual(stop_js.get("decision"), "continue")
            self.assertIn("src/dirty.js", stop_js.get("reason", ""))

            # 3) TimeoutExpired in handle_stop fails open and clears dirtyWrite
            t_state = {"dirtyWrite": True, "editedFiles": [str(repo / "scripts" / "pull.sh")], "stopContinues": 0}
            with mock.patch.object(guard.subprocess, "run", side_effect=subprocess.TimeoutExpired(["sp-verify"], 6.0)):
                t_out = guard.handle_stop(
                    {"terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)]},
                    {"limits": {"requireStopVerifyOnWrite": True, "maxStopVerifyContinues": 2}},
                    t_state,
                )
            self.assertEqual(t_out.get("decision"), "allow")
            self.assertFalse(t_state["dirtyWrite"])

            # 4) 3 consecutive Stop calls on unfixed AGENTS.md (TBD) -> continue, continue, allow; new edit resets stopContinues
            (repo / "AGENTS.md").write_text("# Agents\nTBD\n", encoding="utf-8")
            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49c", "lastUserInput": "edit doc",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "AGENTS.md"}},
            })
            stop_payload = {
                "hookEventName": "Stop", "conversationId": "v49c", "lastUserInput": "edit doc",
                "terminationReason": "NO_TOOL_CALL", "continuationActive": False, "workspacePaths": [str(repo)],
            }
            self.assertEqual(run_g(stop_payload).get("decision"), "continue")
            self.assertEqual(run_g(stop_payload).get("decision"), "continue")
            self.assertEqual(run_g(stop_payload).get("decision"), "allow")
            run_g({
                "hookEventName": "PostToolUse", "conversationId": "v49c", "lastUserInput": "edit doc",
                "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": "AGENTS.md"}},
            })
            self.assertEqual(run_g(stop_payload).get("decision"), "continue")

    def test_v50_stack_agnostic_cold_eyes_cap_and_runner_noread(self) -> None:
        cold_eyes = (PLUGIN_ROOT / "agents" / "sp-cold-eyes.md").read_text(encoding="utf-8")
        self.assertIn("<= 25 read_file", cold_eyes)

        sync_skill = (PLUGIN_ROOT / "skills" / "sp-sync" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("<= 25 read_file", sync_skill)

        for rel_skill in ("skills/sp-build/SKILL.md", "skills/sp-sync/SKILL.md"):
            content = (PLUGIN_ROOT / rel_skill).read_text(encoding="utf-8")
            self.assertIn("NEVER `read_file` `sp-wave-runner.py`", content, rel_skill)

        rules_bytes = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_bytes()
        self.assertLessEqual(len(rules_bytes), 1800)
        rules_txt = rules_bytes.decode("utf-8")
        self.assertIn("Gate-Fast", rules_txt)
        self.assertNotIn("vitest", rules_txt)

        guard_txt = (PLUGIN_ROOT / "scripts" / "sp-guard.py").read_text(encoding="utf-8")
        self.assertNotIn("npx vitest run", guard_txt)

    def test_optional_ast_grep_stubbed_and_absent(self) -> None:
        from _sp_audit_tools import run_ast_grep, run_external_scanners
        from _sp_context import build_context_pack

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def targetWidget():\n    return eval('1')\n", encoding="utf-8")
            empty_bin = root / "empty_bin"
            empty_bin.mkdir()
            stub_bin = root / "stub_bin"
            stub_bin.mkdir()
            sg_stub = stub_bin / "sg"
            sg_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "if '--version' in sys.argv:\n"
                "    print('ast-grep 0.30.0')\n"
                "else:\n"
                "    print(json.dumps([\n"
                "        {'file': 'b.py', 'range': {'start': {'line': 5}}, 'text': 'b'},\n"
                "        {'file': 'app.py', 'range': {'start': {'line': 1}}, 'text': 'eval(1)'},\n"
                "    ]))\n",
                encoding="utf-8",
            )
            sg_stub.chmod(0o755)
            shadow_bin = root / "shadow_bin"
            shadow_bin.mkdir()
            shadow_sg = shadow_bin / "sg"
            shadow_sg.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "print('Usage: sg group [[-c] command]', file=sys.stderr)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            shadow_sg.chmod(0o755)

            # Absent sg: skipped cleanly across audit tools, sp-audit-prep, and _sp_context
            with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}, clear=False):
                absent_res = run_ast_grep(repo)
                self.assertEqual(absent_res["tool"], "sg")
                self.assertEqual(absent_res["status"], "SKIPPED")
                scanners_absent = run_external_scanners(repo, "sec", "", PLUGIN_ROOT)
                self.assertTrue(any(s["tool"] == "sg" and s["status"] == "SKIPPED" for s in scanners_absent))
                pack_absent = build_context_pack(repo, "`targetWidget`")
                self.assertIn("targetWidget", pack_absent)
                self.assertNotIn("AST hints (sg):", pack_absent)

            proc_out_absent = run_script("sp-audit-prep.py", ["outline", str(repo), "--json"], env={"PATH": str(empty_bin)})
            self.assertEqual(proc_out_absent.returncode, 0, proc_out_absent.stderr)
            self.assertFalse(json.loads(proc_out_absent.stdout)["optionalTools"]["sg"])

            # Stubbed sg on PATH (isolated from host ast-grep): detected, sorted deterministically, scoped findings emitted
            with mock.patch.dict(os.environ, {"PATH": str(stub_bin) + os.pathsep + str(empty_bin)}, clear=False):
                present_res = run_ast_grep(repo, only_files={"app.py"})
                self.assertEqual(present_res["tool"], "sg")
                self.assertEqual(present_res["status"], "VERIFIED")
                self.assertEqual(present_res["count"], 1)
                self.assertEqual(present_res["findings"][0]["file"], "app.py")
                self.assertEqual(present_res["findings"][0]["line"], 2)
                pack_present = build_context_pack(repo, "`targetWidget`")
                self.assertIn("AST hints (sg): app.py:2, b.py:6", pack_present)

            # Shadow-utils /usr/bin/sg (non ast-grep --version) must be skipped cleanly (F-04)
            with mock.patch.dict(os.environ, {"PATH": str(shadow_bin) + os.pathsep + str(empty_bin)}, clear=False):
                self.assertEqual(run_ast_grep(repo)["status"], "SKIPPED")
                self.assertNotIn("AST hints (sg):", build_context_pack(repo, "`targetWidget`"))
            proc_shadow = run_script("sp-audit-prep.py", ["outline", str(repo), "--json"], env={"PATH": str(shadow_bin) + os.pathsep + str(empty_bin)})
            self.assertEqual(proc_shadow.returncode, 0, proc_shadow.stderr)
            self.assertFalse(json.loads(proc_shadow.stdout)["optionalTools"]["sg"])

            proc_out_present = run_script(
                "sp-audit-prep.py",
                ["outline", str(repo), "--json"],
                env={"PATH": str(stub_bin) + os.pathsep + os.environ.get("PATH", "")},
            )
            self.assertEqual(proc_out_present.returncode, 0, proc_out_present.stderr)
            self.assertTrue(json.loads(proc_out_present.stdout)["optionalTools"]["sg"])

            proc_cc = run_script(
                "sp-audit-prep.py",
                ["crosscut", str(repo), "--lens", "sec"],
                env={"PATH": str(stub_bin) + os.pathsep + os.environ.get("PATH", "")},
            )
            self.assertEqual(proc_cc.returncode, 0, proc_cc.stderr)
            self.assertIn("sg: VERIFIED (matches=1)", proc_cc.stdout)


class TestSpTrimAndPreToolOverwrite(unittest.TestCase):
    def test_sp_trim_cli_bounds_exit_code_log_and_traversal_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_dir = root / "scratch" / "cmd-logs"
            noisy = root / "noisy.py"
            noisy.write_text(
                "import sys\n"
                "for i in range(1, 301):\n"
                "    print(f'line-{i:03d} ' + 'x' * 40)\n"
                "print('stderr-marker', file=sys.stderr)\n"
                "sys.exit(7)\n",
                encoding="utf-8",
            )
            proc = run_script(
                "sp-trim.py",
                ["--log-dir", str(log_dir), "--max-lines", "80", "--max-bytes", "6144", "--", sys.executable, "-B", str(noisy)],
            )
            self.assertEqual(proc.returncode, 7)
            out_lines = proc.stdout.splitlines()
            self.assertLessEqual(len(out_lines), 80)
            self.assertLessEqual(len(proc.stdout.encode("utf-8")), 6144)

            logs = list(log_dir.glob("*.log"))
            self.assertEqual(len(logs), 1)
            log_path = logs[0]
            self.assertIn(str(log_path), proc.stdout)
            saved = log_path.read_text(encoding="utf-8")
            self.assertIn("line-001", saved)
            self.assertIn("line-300", saved)
            self.assertIn("stderr-marker", saved)

            # Traversal in --log-dir must be rejected without creating files or running command.
            marker = root / "should_not_exist.txt"
            bad_log_dir = str(log_dir / ".." / "escaped")
            bad = run_script(
                "sp-trim.py",
                ["--log-dir", bad_log_dir, "--", sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"],
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(marker.exists())
            self.assertFalse((root / "scratch" / "escaped").exists())

            # Crafted command token with .. must still resolve strictly inside resolved --log-dir.
            (root / "sub").mkdir()
            crafted_dir = root / "crafted_logs"
            crafted_cmd = str(root / "sub" / ".." / "noisy.py")
            crafted = run_script(
                "sp-trim.py",
                ["--log-dir", str(crafted_dir), "--", sys.executable, "-B", crafted_cmd],
            )
            self.assertEqual(crafted.returncode, 7)
            crafted_logs = list(crafted_dir.glob("*.log"))
            self.assertEqual(len(crafted_logs), 1)
            self.assertEqual(crafted_logs[0].resolve().parent, crafted_dir.resolve())

    def test_pre_tool_overwrite_rtk_trim_off_skips_and_wait_ms(self) -> None:
        guard = _load_script("sp_guard_v52", "sp-guard.py")
        trim_mod = _load_script("sp_trim_v52", "sp-trim.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art_dir = root / "artifacts"
            fake_bin = root / "bin"
            fake_bin.mkdir(parents=True)
            rtk_stub = fake_bin / "rtk"
            rtk_stub.write_text("#!/bin/sh\necho rtk:$*\n", encoding="utf-8")
            rtk_stub.chmod(0o755)

            base_limits = {
                "enableCliCompression": True,
                "cliCompressionMode": "hybrid",
                "autoSyncWaitMs": 10000,
                "heavyPluginSkillThreshold": 8,
            }

            # 1. hybrid + rtk on PATH
            with mock.patch("shutil.which", side_effect=lambda name: str(rtk_stub) if name == "rtk" else None):
                ow_diff = trim_mod.build_pre_tool_overwrite({"CommandLine": "git diff --stat"}, base_limits, PLUGIN_ROOT, str(art_dir))
                self.assertEqual(ow_diff.get("CommandLine"), "rtk git diff --stat")
                self.assertEqual(ow_diff.get("WaitMsBeforeAsync"), 10000)

                ow_unit = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "python3 -B -m unittest"}, base_limits, PLUGIN_ROOT, str(art_dir)
                )
                self.assertIn("sp-trim.py", ow_unit.get("CommandLine", ""))
                self.assertIn(str(art_dir / "scratch" / "cmd-logs"), ow_unit.get("CommandLine", ""))
                self.assertTrue(ow_unit.get("CommandLine", "").endswith("-- python3 -B -m unittest"))

                # 2. trim mode overrides rtk even when rtk is on PATH
                ow_trim_mode = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "git status"}, {**base_limits, "cliCompressionMode": "trim"}, PLUGIN_ROOT, str(art_dir)
                )
                self.assertIn("sp-trim.py", ow_trim_mode.get("CommandLine", ""))
                self.assertNotIn("rtk ", ow_trim_mode.get("CommandLine", ""))

            # 3. hybrid + no rtk on PATH -> falls back to sp-trim.py
            with mock.patch("shutil.which", return_value=None):
                ow_no_rtk = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "git status"}, base_limits, PLUGIN_ROOT, str(art_dir)
                )
                self.assertIn("sp-trim.py", ow_no_rtk.get("CommandLine", ""))
                self.assertTrue(ow_no_rtk.get("CommandLine", "").endswith("-- git status"))

            # 4. off mode and enableCliCompression=false omit CommandLine
            for disabled_lim in (
                {**base_limits, "cliCompressionMode": "off"},
                {**base_limits, "enableCliCompression": False},
            ):
                ow_off = trim_mod.build_pre_tool_overwrite(
                    {"CommandLine": "git status"}, disabled_lim, PLUGIN_ROOT, str(art_dir)
                )
                self.assertNotIn("CommandLine", ow_off)
                self.assertEqual(ow_off.get("WaitMsBeforeAsync"), 10000)

            # 5. INV-003 skips: pipes, redirections, subshells, heredocs, substitutions, chains, mutations
            with mock.patch("shutil.which", return_value=str(rtk_stub)):
                for skip_cmd in (
                    "git status | grep foo",
                    "git diff > diff.patch",
                    "cat < input.txt",
                    "(git status)",
                    "cat <<EOF",
                    "echo $(git status)",
                    "echo `git status`",
                    "git status && ls",
                    "git status || ls",
                    "git status; ls",
                    "git commit -m 'msg'",
                    "rm -rf /tmp/nonexistent",
                ):
                    ow_skip = trim_mod.build_pre_tool_overwrite(
                        {"CommandLine": skip_cmd}, base_limits, PLUGIN_ROOT, str(art_dir)
                    )
                    self.assertNotIn("CommandLine", ow_skip, f"INV-003 violated for: {skip_cmd}")

            # 6. WaitMsBeforeAsync rules (BR-005)
            ow_low = trim_mod.build_pre_tool_overwrite(
                {"CommandLine": "echo hi", "WaitMsBeforeAsync": 5000}, base_limits, PLUGIN_ROOT, str(art_dir)
            )
            self.assertEqual(ow_low.get("WaitMsBeforeAsync"), 10000)

            ow_high = trim_mod.build_pre_tool_overwrite(
                {"CommandLine": "echo hi", "WaitMsBeforeAsync": 12000}, base_limits, PLUGIN_ROOT, str(art_dir)
            )
            self.assertNotIn("WaitMsBeforeAsync", ow_high)

            ow_daemon = trim_mod.build_pre_tool_overwrite(
                {"CommandLine": "echo hi", "IsDaemon": True, "WaitMsBeforeAsync": 5000}, base_limits, PLUGIN_ROOT, str(art_dir)
            )
            self.assertNotIn("WaitMsBeforeAsync", ow_daemon)

            # 7. End-to-end sp-guard.py load_policy + PreToolUse subprocess
            dd = root / "data"
            with mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}):
                pol = guard.load_policy()
                self.assertTrue(pol["limits"]["enableCliCompression"])
                self.assertEqual(pol["limits"]["cliCompressionMode"], "hybrid")
                self.assertEqual(pol["limits"]["autoSyncWaitMs"], 10000)
                self.assertEqual(pol["limits"]["heavyPluginSkillThreshold"], 8)

            proc = run_script(
                "sp-guard.py",
                [],
                stdin_data=json.dumps({
                    "hookEventName": "PreToolUse",
                    "conversationId": "trim1",
                    "lastUserInput": "run tests",
                    "artifactDirectoryPath": str(art_dir),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -B -m unittest", "WaitMsBeforeAsync": 5000}},
                }),
                env={"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)},
            )
            self.assertEqual(proc.returncode, 0)
            res = json.loads(proc.stdout)
            self.assertEqual(res.get("decision"), "allow")
            self.assertIn("sp-trim.py", res.get("overwrite", {}).get("CommandLine", ""))
            self.assertEqual(res.get("overwrite", {}).get("WaitMsBeforeAsync"), 10000)

    def test_sp_trim_max_bytes_strict_cap_and_guard_wrapped_commands(self) -> None:
        guard = _load_script("sp_guard_wrap_reg", "sp-guard.py")
        trim_mod = _load_script("sp_trim_cap_reg", "sp-trim.py")

        # F-01: early return with max_lines=1 and oversized footer must stay <= max_bytes
        long_log = Path("/tmp/very-long-log-filename-for-regression-cap-check.log")
        summary = trim_mod.format_bounded_summary("x\n" * 20, 7, long_log, max_lines=1, max_bytes=64)
        self.assertLessEqual(len(summary.encode("utf-8")), 64)
        self.assertTrue(summary.endswith("\n"))

        # H4: wrapped rtk and sp-trim.py commands must still classify test kind, sp-verify, and destructive git
        for cmd, expected in (
            ("rtk pytest", "full"),
            ("rtk pytest tests/test_a.py", "targeted"),
            ("rtk npm test", "full"),
            ("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- pytest", "full"),
            ("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- npm test -- tests/a.spec.ts", "targeted"),
            ("scripts/sp-trim.py --log-dir /tmp/logs -- python3 -B -m unittest tests/test_scripts.py -k Foo", "targeted"),
        ):
            self.assertEqual(guard.detect_test_command_kind(cmd), expected, cmd)

        self.assertTrue(guard._ran_sp_verify("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- python3 -B scripts/sp-verify.py ."))
        self.assertIsNotNone(guard.detect_destructive_git("rtk git reset --hard"))
        self.assertIsNotNone(guard.detect_destructive_git("python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- git reset --hard"))

        # PostToolUse state updates on wrapped commands
        state_full = {"fullTestRuns": 0, "dirtySinceTargetedTest": True}
        guard.handle_post_tool_use(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "rtk pytest"}}},
            state_full,
        )
        self.assertEqual(state_full["fullTestRuns"], 1)
        self.assertFalse(state_full["dirtySinceTargetedTest"])

        state_targeted = {"fullTestRuns": 1, "dirtySinceTargetedTest": True}
        guard.handle_post_tool_use(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -B scripts/sp-trim.py --log-dir /tmp/logs -- pytest tests/test_a.py"}}},
            state_targeted,
        )
        self.assertFalse(state_targeted["dirtySinceTargetedTest"])

    def test_polyglot_test_classification_and_trim_matching(self) -> None:
        guard = _load_script("sp_guard_poly", "sp-guard.py")
        trim_mod = _load_script("sp_trim_poly", "sp-trim.py")
        cases = (
            ("cargo test", "full"),
            ("cargo test --package core", "full"),
            ("cargo test my_unit_test", "targeted"),
            ("cargo test --test integration", "targeted"),
            ("bundle exec rspec", "full"),
            ("bundle exec rspec spec/auth_spec.rb", "targeted"),
            ("dotnet test", "full"),
            ("dotnet test --filter Category=Unit", "targeted"),
            ("swift test", "full"),
            ("swift test --filter AuthTests", "targeted"),
            ("dart test", "full"),
            ("dart test test/foo_test.dart", "targeted"),
            ("flutter test", "full"),
            ("flutter test -n smoke", "targeted"),
            ("mvn test", "full"),
            ("mvn test -Dtest=OrderTest", "targeted"),
            ("./gradlew test", "full"),
            ("./gradlew test --tests com.acme.OrderTest", "targeted"),
            ("mix test", "full"),
            ("mix test test/auth_test.exs", "targeted"),
        )
        for cmd, expected in cases:
            self.assertEqual(guard.detect_test_command_kind(cmd), expected, cmd)
        for trim_cmd in (
            ["cargo", "clippy"],
            ["dotnet", "test"],
            ["swift", "test"],
            ["dart", "analyze"],
            ["flutter", "test"],
            ["mix", "credo"],
            ["mvn", "test"],
            ["./gradlew", "test"],
            ["bundle", "exec", "rspec"],
            ["bundle", "exec", "rubocop"],
            ["swiftlint"],
            ["ktlint"],
            ["tflint"],
        ):
            self.assertTrue(trim_mod._matches_trim(trim_cmd), trim_cmd)


if __name__ == "__main__":
    unittest.main()
