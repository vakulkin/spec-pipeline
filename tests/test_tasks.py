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


class TestSpTasks(unittest.TestCase):
    def test_sp_tasks_cli_filter_dedup_add_update_ship_and_rest_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mock_path = root / "issues.json"
            mock_path.write_text(json.dumps([
                {
                    "number": 10,
                    "title": "Clean up woodmart-child functions.php",
                    "state": "OPEN",
                    "labels": [{"name": "P1"}, {"name": "status:in-progress"}, {"name": "owner:manual"}],
                    "body": "Ref: Stage-23\nDue: 2026-12-30\nLegacy-ID: PMOTK-02\n\nTrim legacy hooks.",
                    "url": "https://github.com/acme/demo/issues/10",
                    "updatedAt": "2026-12-20T10:00:00Z",
                },
                {
                    "number": 11,
                    "title": "Verify checkout on staging",
                    "state": "OPEN",
                    "labels": [{"name": "P0"}, {"name": "status:staging"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-24\n\nCheck cart totals.",
                    "url": "https://github.com/acme/demo/issues/11",
                    "updatedAt": "2026-12-21T10:00:00Z",
                },
                {
                    "number": 5,
                    "title": "Old closed migration",
                    "state": "CLOSED",
                    "labels": [{"name": "P2"}, {"name": "owner:manual"}],
                    "body": "Ref: Stage-1\n\nCompleted migration.",
                    "url": "https://github.com/acme/demo/issues/5",
                    "updatedAt": "2026-09-01T10:00:00Z",
                },
            ]), encoding="utf-8")

            # Repo with Tracker-Deploy: manual-staging-prod and SSH GitHub origin
            repo_manual = root / "repo_manual"
            repo_manual.mkdir()
            (repo_manual / "AGENTS.md").write_text("# Agents\n- **Tracker-Deploy:** `manual-staging-prod`\n", encoding="utf-8")
            subprocess.run(["git", "init", str(repo_manual)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_manual), "remote", "add", "origin", "git@github.com:acme/manual.git"], check=True)

            # Repo with Tracker-Repo override and standard deploy
            repo_std = root / "repo_std"
            repo_std.mkdir()
            (repo_std / "AGENTS.md").write_text("# Agents\n- **Tracker-Repo:** `acme/standard`\n- **Tracker-Deploy:** `standard`\n", encoding="utf-8")

            # Repo with valid Project-Code: SP
            repo_code = root / "repo_code"
            repo_code.mkdir()
            (repo_code / "AGENTS.md").write_text(
                "# Agents\n- **Tracker-Repo:** `acme/coded`\n- **Project-Code:** `SP`\n", encoding="utf-8"
            )

            # list hides closed by default and filters by priority/owner/status
            p_list = run_script("sp-tasks.py", ["--repo", str(repo_manual), "--mock-data", str(mock_path), "list"])
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            self.assertIn("repo=acme/manual shown=2/2 hiddenDone=1", p_list.stdout)
            self.assertIn("#10 | P1 | In Progress | Manual |", p_list.stdout)
            self.assertIn("| https://github.com/acme/demo/issues/10", p_list.stdout)
            self.assertIn("| https://github.com/acme/demo/issues/11", p_list.stdout)
            self.assertNotIn("#5 |", p_list.stdout)

            p_list_code = run_script("sp-tasks.py", ["--repo", str(repo_code), "--mock-data", str(mock_path), "list"])
            self.assertEqual(p_list_code.returncode, 0, p_list_code.stderr)
            self.assertIn("repo=acme/coded code=SP shown=2/2 hiddenDone=1", p_list_code.stdout)

            p_list_all = run_script("sp-tasks.py", ["--repo", str(repo_std), "--mock-data", str(mock_path), "list", "--all"])
            self.assertEqual(p_list_all.returncode, 0, p_list_all.stderr)
            self.assertIn("repo=acme/standard shown=3/3 hiddenDone=0", p_list_all.stdout)
            self.assertNotIn("code=", p_list_all.stdout)
            self.assertIn("#5 | P2 | Done | Manual |", p_list_all.stdout)
            self.assertIn("| https://github.com/acme/demo/issues/5", p_list_all.stdout)

            p_list_filt = run_script("sp-tasks.py", ["--repo", str(repo_std), "--mock-data", str(mock_path), "list", "--priority", "P0", "--owner", "Agent"])
            self.assertEqual(p_list_filt.returncode, 0, p_list_filt.stderr)
            self.assertIn("shown=1/1", p_list_filt.stdout)
            self.assertIn("#11 |", p_list_filt.stdout)

            # get accepts #10 or 10 and parses body meta
            p_get = run_script("sp-tasks.py", ["--repo", str(repo_std), "--mock-data", str(mock_path), "get", "#10"])
            self.assertEqual(p_get.returncode, 0, p_get.stderr)
            rec10 = json.loads(p_get.stdout)
            self.assertEqual(rec10["taskId"], "#10")
            self.assertEqual(rec10["ref"], "Stage-23")
            self.assertEqual(rec10["due"], "2026-12-30")
            self.assertEqual(rec10["legacyId"], "PMOTK-02")
            self.assertEqual(rec10["notes"], "Trim legacy hooks.")
            self.assertEqual(rec10["url"], "https://github.com/acme/demo/issues/10")
            self.assertEqual(rec10["projectCode"], "")

            p_get_code = run_script("sp-tasks.py", ["--repo", str(repo_code), "--mock-data", str(mock_path), "get", "#10"])
            self.assertEqual(p_get_code.returncode, 0, p_get_code.stderr)
            self.assertEqual(json.loads(p_get_code.stdout)["projectCode"], "SP")

            # check-dup matches across open + closed and emits repoIndex
            p_dup = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--mock-data", str(mock_path),
                "check-dup", "--title", "Cleanup functions.php", "--ref", "Stage-1", "--out-index",
            ])
            self.assertEqual(p_dup.returncode, 0, p_dup.stderr)
            dup_data = json.loads(p_dup.stdout)
            matched_ids = {m["taskId"] for m in dup_data["matches"]}
            self.assertIn("#10", matched_ids)
            self.assertIn("#5", matched_ids)
            self.assertEqual(len(dup_data["repoIndex"]), 3)

            # prepare-add is read-only and returns labels + command
            p_padd = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--mock-data", str(mock_path),
                "prepare-add", "--title", "Add rate limit", "--priority", "P0", "--owner", "Agent", "--out-index",
            ])
            self.assertEqual(p_padd.returncode, 0, p_padd.stderr)
            padd = json.loads(p_padd.stdout)
            self.assertEqual(padd["repo"], "acme/standard")
            self.assertEqual(padd["labels"], ["P0", "owner:agent"])
            self.assertIn("sp-tasks.py --repo-slug acme/standard add", padd["command"])

            # prepare-add shell-quotes untrusted titles/notes safely via shlex.join
            p_padd_sec = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--mock-data", str(mock_path),
                "prepare-add", "--title", "Fix $(touch /tmp/pwn)", "--notes", "body `id`",
            ])
            self.assertEqual(p_padd_sec.returncode, 0, p_padd_sec.stderr)
            sec_cmd = json.loads(p_padd_sec.stdout)["command"]
            self.assertIn("'Fix $(touch /tmp/pwn)'", sec_cmd)
            self.assertIn("'body `id`'", sec_cmd)

            # Fake gh stub recording calls + simulating GraphQL 403 on write when SP_FAIL_GQL=1
            gh_log = root / "gh_calls.jsonl"
            fake_gh = root / "fake_gh.py"
            _write_exe(fake_gh, (
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "stdin_data = sys.stdin.read() if not sys.stdin.isatty() and '--input' in args else ''\n"
                "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({'args': args, 'stdin': stdin_data}) + '\\n')\n"
                "if args[:2] == ['issue', 'list']:\n"
                "    print(open(os.environ['GH_MOCK'], encoding='utf-8').read())\n"
                "elif args[:2] == ['issue', 'view']:\n"
                "    num = int(args[2])\n"
                "    items = json.load(open(os.environ['GH_MOCK'], encoding='utf-8'))\n"
                "    print(json.dumps(next(i for i in items if i['number'] == num)))\n"
                "elif args[:2] == ['issue', 'create']:\n"
                "    if os.environ.get('SP_FAIL_GQL') == '1':\n"
                "        sys.stderr.write('GraphQL: HTTP 403 Forbidden\\n')\n"
                "        sys.exit(1)\n"
                "    print('https://github.com/acme/standard/issues/99')\n"
                "elif args[:3] == ['api', '-X', 'POST'] and args[3].endswith('/issues'):\n"
                "    print(json.dumps({'number': 100, 'html_url': 'https://github.com/acme/standard/issues/100'}))\n"
                "elif args[:2] in (['issue', 'edit'], ['issue', 'close'], ['issue', 'reopen'], ['label', 'create']):\n"
                "    if os.environ.get('SP_FAIL_GQL') == '1' and args[:2] == ['issue', 'close']:\n"
                "        sys.stderr.write('HTTP 403 GraphQL write blocked\\n')\n"
                "        sys.exit(1)\n"
                "    print('ok')\n"
                "elif args[:3] == ['api', '-X', 'PATCH']:\n"
                "    print(json.dumps({'ok': True}))\n"
                "else:\n"
                "    sys.stderr.write('unexpected: ' + repr(args))\n"
                "    sys.exit(2)\n"
            ))

            env_cli = {**os.environ, "GH_LOG": str(gh_log), "GH_MOCK": str(mock_path), "SP_GH_BIN": str(fake_gh)}
            # init-labels
            p_lbl = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "init-labels"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_lbl.returncode, 0, p_lbl.stderr)
            self.assertEqual(len(json.loads(p_lbl.stdout)["labels"]), 9)

            # add (CLI path)
            p_add = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std),
                 "add", "--title", "Add rate limit", "--priority", "P1", "--owner", "Agent"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_add.returncode, 0, p_add.stderr)
            add_res = json.loads(p_add.stdout)
            self.assertEqual(add_res["taskId"], "#99")
            self.assertEqual(add_res["via"], "cli")

            # add (GraphQL 403 -> REST fallback)
            env_rest = {**env_cli, "SP_FAIL_GQL": "1"}
            p_add_rest = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std),
                 "add", "--title", "REST fallback task", "--priority", "P0", "--owner", "Manual", "--notes", "Line 1\nLine 2"],
                capture_output=True, text=True, env=env_rest, check=False,
            )
            self.assertEqual(p_add_rest.returncode, 0, p_add_rest.stderr)
            add_rest = json.loads(p_add_rest.stdout)
            self.assertEqual(add_rest["taskId"], "#100")
            self.assertEqual(add_rest["via"], "rest")

            # update --ship manual-staging-prod keeps In Progress / Staging open
            p_ship_m1 = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_manual), "update", "10", "--ship"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_ship_m1.returncode, 0, p_ship_m1.stderr)
            m1 = json.loads(p_ship_m1.stdout)
            self.assertEqual(m1["state"], "OPEN")
            self.assertEqual(m1["status"], "In Progress")

            p_ship_m2 = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_manual), "update", "#11", "--ship"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_ship_m2.returncode, 0, p_ship_m2.stderr)
            m2 = json.loads(p_ship_m2.stdout)
            self.assertEqual(m2["state"], "OPEN")
            self.assertEqual(m2["status"], "Staging")

            # update --ship standard closes issue and removes status:* (with REST 403 fallback)
            p_ship_s = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "update", "10", "--ship"],
                capture_output=True, text=True, env=env_rest, check=False,
            )
            self.assertEqual(p_ship_s.returncode, 0, p_ship_s.stderr)
            s_res = json.loads(p_ship_s.stdout)
            self.assertEqual(s_res["state"], "CLOSED")
            self.assertEqual(s_res["status"], "Done")
            self.assertIn("status:in-progress", s_res["removeLabels"])
            self.assertEqual(s_res["via"], "rest")

            # close removes status:* labels
            p_cls = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "close", "11"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_cls.returncode, 0, p_cls.stderr)
            cls_res = json.loads(p_cls.stdout)
            self.assertEqual(cls_res["state"], "CLOSED")
            self.assertIn("status:staging", cls_res["removeLabels"])

            # import dry-run vs --apply
            plan_file = root / "PLAN.md"
            plan_file.write_text(
                "# Plan\n\n## Stage-1 [ ] Old closed migration\n\n## Stage-2 [ ] Build billing export\n",
                encoding="utf-8",
            )
            p_imp_dry = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "import", "--plan", str(plan_file)],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_imp_dry.returncode, 0, p_imp_dry.stderr)
            imp_dry = json.loads(p_imp_dry.stdout)
            self.assertEqual(imp_dry["mode"], "dry-run")
            self.assertEqual(len(imp_dry["skippedDuplicates"]), 1)
            self.assertEqual(len(imp_dry["toCreate"]), 1)

            p_imp_app = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "import", "--plan", str(plan_file), "--apply"],
                capture_output=True, text=True, env=env_cli, check=False,
            )
            self.assertEqual(p_imp_app.returncode, 0, p_imp_app.stderr)
            imp_app = json.loads(p_imp_app.stdout)
            self.assertEqual(imp_app["mode"], "apply")
            self.assertEqual(len(imp_app["created"]), 1)

    def test_sp_tasks_update_preserves_legacy_id_and_supports_description_alias(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mock_path = root / "issues.json"
            mock_path.write_text(json.dumps([
                {
                    "number": 7,
                    "title": "Initial task",
                    "state": "OPEN",
                    "labels": [{"name": "P1"}, {"name": "status:in-progress"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-1\nLegacy-ID: PMOTK-01\n\nOld desc",
                    "url": "https://github.com/acme/demo/issues/7",
                    "updatedAt": "2026-12-20T10:00:00Z",
                },
            ]), encoding="utf-8")
            gh_log = root / "gh_calls.jsonl"
            fake_gh = root / "fake_gh.py"
            _write_exe(fake_gh, (
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(args) + '\\n')\n"
                "if args[:2] == ['issue', 'view']:\n"
                "    print(json.dumps(json.load(open(os.environ['GH_MOCK'], encoding='utf-8'))[0]))\n"
                "elif args[:2] == ['issue', 'edit']:\n"
                "    print('ok')\n"
                "else:\n"
                "    sys.exit(2)\n"
            ))
            env = {**os.environ, "GH_LOG": str(gh_log), "GH_MOCK": str(mock_path), "SP_GH_BIN": str(fake_gh)}
            p = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo-slug", "acme/demo",
                 "update", "7", "--description", "Updated text"],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines()]
            edit_call = next(c for c in calls if c[:2] == ["issue", "edit"])
            body_val = edit_call[edit_call.index("--body") + 1]
            self.assertIn("Legacy-ID: PMOTK-01", body_val)
            self.assertIn("Ref: Stage-1", body_val)
            self.assertIn("Updated text", body_val)

    def test_sp_tasks_sandbox_pipe_meta_emit_gh_and_auth_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_std = root / "repo_std"
            repo_std.mkdir()
            (repo_std / "AGENTS.md").write_text(
                "# Agents\n- **Tracker-Repo:** `acme/standard`\n"
                "- **Tracker-Deploy:** `standard`\n- **Project-Code:** `SP`\n",
                encoding="utf-8",
            )
            repo_manual = root / "repo_manual"
            repo_manual.mkdir()
            (repo_manual / "AGENTS.md").write_text(
                "# Agents\n- **Tracker-Repo:** `acme/manual`\n- **Tracker-Deploy:** `manual-staging-prod`\n",
                encoding="utf-8",
            )
            issue10 = {
                "number": 10,
                "title": "Trim hooks",
                "state": "OPEN",
                "labels": [{"name": "P1"}, {"name": "status:in-progress"}, {"name": "owner:manual"}],
                "body": "Ref: Stage-23\nDue: 2026-12-30\nLegacy-ID: PMOTK-02\n\nTrim legacy hooks.",
                "url": "https://github.com/acme/standard/issues/10",
                "updatedAt": "2026-12-20T10:00:00Z",
            }
            issues_list = [
                issue10,
                {
                    "number": 11,
                    "title": "Staging task",
                    "state": "OPEN",
                    "labels": [{"name": "P0"}, {"name": "status:staging"}, {"name": "owner:agent"}],
                    "body": "Ref: Stage-2\n\nReady for prod.",
                    "url": "https://github.com/acme/standard/issues/11",
                    "updatedAt": "2026-12-21T10:00:00Z",
                },
                {
                    "number": 5,
                    "title": "Old closed migration",
                    "state": "CLOSED",
                    "labels": [{"name": "P2"}, {"name": "owner:manual"}],
                    "body": "Ref: Stage-1\n\nDone.",
                    "url": "https://github.com/acme/standard/issues/5",
                    "updatedAt": "2026-09-01T10:00:00Z",
                },
            ]
            list_json = json.dumps(issues_list)
            single_json = json.dumps(issue10)
            missing_gh = str(root / "nonexistent_gh")

            # meta returns repo/deploy/code/commands with zero gh invocation
            p_meta = run_script("sp-tasks.py", ["--repo", str(repo_std), "--gh-bin", missing_gh, "meta"])
            self.assertEqual(p_meta.returncode, 0, p_meta.stderr)
            meta = json.loads(p_meta.stdout)
            self.assertEqual(meta["repo"], "acme/standard")
            self.assertEqual(meta["deployMode"], "standard")
            self.assertEqual(meta["projectCode"], "SP")
            self.assertEqual(meta["ghBin"], missing_gh)
            self.assertIn("issue list", meta["listOpenCmd"])
            self.assertIn("--state all", meta["listAllCmd"])
            self.assertIn("issue view", meta["viewCmdTemplate"])

            # Piped --input - reads for list, get (single dict), and prepare-add
            p_list = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "list"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            self.assertIn("repo=acme/standard code=SP shown=2/2 hiddenDone=1", p_list.stdout)
            self.assertIn("| https://github.com/acme/standard/issues/10", p_list.stdout)

            p_get = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "get", "#10"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_get.returncode, 0, p_get.stderr)
            rec = json.loads(p_get.stdout)
            self.assertEqual(rec["taskId"], "#10")
            self.assertEqual(rec["projectCode"], "SP")
            self.assertEqual(rec["legacyId"], "PMOTK-02")
            self.assertEqual(rec["url"], "https://github.com/acme/standard/issues/10")

            # Deterministic fallback URL when input JSON omits or empties url
            no_url_items = [
                {k: v for k, v in issue10.items() if k != "url"},
                {**issues_list[1], "url": ""},
            ]
            p_list_fb = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "list"],
                input=json.dumps(no_url_items), capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_list_fb.returncode, 0, p_list_fb.stderr)
            self.assertIn("| https://github.com/acme/standard/issues/10", p_list_fb.stdout)
            self.assertIn("| https://github.com/acme/standard/issues/11", p_list_fb.stdout)

            p_get_fb = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "get", "#10"],
                input=json.dumps(no_url_items[0]), capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_get_fb.returncode, 0, p_get_fb.stderr)
            self.assertEqual(json.loads(p_get_fb.stdout)["url"], "https://github.com/acme/standard/issues/10")

            p_padd = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-",
                 "prepare-add", "--title", "Add rate limit", "--priority", "P0", "--owner", "Agent"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_padd.returncode, 0, p_padd.stderr)
            padd = json.loads(p_padd.stdout)
            self.assertIn("sp-tasks.py --repo-slug acme/standard add", padd["command"])
            self.assertIn("issue create", padd["ghCommand"])
            self.assertIn("api -X POST", padd["restFallback"]["command"])

            # --emit-gh write plans with zero gh invocations
            p_lbl = run_script("sp-tasks.py", ["--repo", str(repo_std), "--gh-bin", missing_gh, "--emit-gh", "init-labels"])
            self.assertEqual(p_lbl.returncode, 0, p_lbl.stderr)
            lbl_data = json.loads(p_lbl.stdout)
            self.assertEqual(lbl_data["mode"], "emit-gh")
            self.assertEqual(len(lbl_data["commands"]), 9)
            self.assertIn("label create", lbl_data["commands"][0]["command"])
            self.assertIn("api -X POST", lbl_data["commands"][0]["restFallback"]["command"])

            p_add = run_script("sp-tasks.py", [
                "--repo", str(repo_std), "--gh-bin", missing_gh, "--emit-gh",
                "add", "--title", "New", "--priority", "P0", "--owner", "Agent", "--ref", "Stage-1", "--notes", "Body",
            ])
            self.assertEqual(p_add.returncode, 0, p_add.stderr)
            add_data = json.loads(p_add.stdout)
            self.assertEqual(add_data["mode"], "emit-gh")
            self.assertIn("issue create", add_data["commands"][0]["command"])
            self.assertIn("--label P0", add_data["commands"][0]["command"])
            self.assertIn("api -X POST", add_data["commands"][0]["restFallback"]["command"])

            p_ship_std = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "update", "10", "--ship"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ship_std.returncode, 0, p_ship_std.stderr)
            ship_std = json.loads(p_ship_std.stdout)
            self.assertEqual(ship_std["state"], "CLOSED")
            self.assertEqual(ship_std["status"], "Done")
            self.assertIn("status:in-progress", ship_std["removeLabels"])
            joined_std = "\n".join(c["command"] for c in ship_std["commands"])
            self.assertIn("issue edit", joined_std)
            self.assertIn("issue close", joined_std)
            self.assertIn("api -X PATCH", ship_std["restFallback"]["command"])

            p_ship_man = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_manual), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "update", "10", "--ship"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ship_man.returncode, 0, p_ship_man.stderr)
            ship_man = json.loads(p_ship_man.stdout)
            self.assertEqual(ship_man["state"], "OPEN")
            self.assertEqual(ship_man["status"], "In Progress")
            self.assertTrue(ship_man["noOp"])
            self.assertEqual(ship_man["commands"], [])

            p_upd_desc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "update", "10", "--description", "Updated"],
                input=single_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_upd_desc.returncode, 0, p_upd_desc.stderr)
            upd_desc = json.loads(p_upd_desc.stdout)
            self.assertIn("Legacy-ID: PMOTK-02", "\n".join(c["command"] for c in upd_desc["commands"]))

            p_cls = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "close", "11"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_cls.returncode, 0, p_cls.stderr)
            cls_data = json.loads(p_cls.stdout)
            self.assertEqual(cls_data["state"], "CLOSED")
            self.assertIn("status:staging", cls_data["removeLabels"])
            joined_cls = "\n".join(c["command"] for c in cls_data["commands"])
            self.assertIn("issue edit", joined_cls)
            self.assertIn("issue close", joined_cls)

            plan_file = root / "PLAN.md"
            plan_file.write_text("# Plan\n\n## Stage-1 [ ] Old closed migration\n\n## Stage-9 [ ] Build billing export\n", encoding="utf-8")
            p_imp = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "sp-tasks.py"), "--repo", str(repo_std), "--gh-bin", missing_gh, "--input", "-", "--emit-gh", "import", "--plan", str(plan_file), "--apply"],
                input=list_json, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_imp.returncode, 0, p_imp.stderr)
            imp_data = json.loads(p_imp.stdout)
            self.assertEqual(imp_data["mode"], "emit-gh")
            self.assertEqual(len(imp_data["skippedDuplicates"]), 1)
            self.assertEqual(len(imp_data["commands"]), 1)
            self.assertIn("Build billing export", imp_data["commands"][0]["command"])

            # Auth-error diagnostic mentions GH_TOKEN, --input -, and --emit-gh
            fake_noauth = root / "fake_gh_noauth.py"
            _write_exe(fake_noauth, "import sys\nsys.stderr.write('To get started with GitHub CLI, please run: gh auth login\\n')\nsys.exit(1)\n")
            p_noauth = run_script("sp-tasks.py", ["--repo", str(repo_std), "--gh-bin", str(fake_noauth), "list"])
            self.assertNotEqual(p_noauth.returncode, 0)
            self.assertIn("GH_TOKEN", p_noauth.stderr)
            self.assertIn("--input -", p_noauth.stderr)
            self.assertIn("--emit-gh", p_noauth.stderr)


if __name__ == "__main__":
    unittest.main()
