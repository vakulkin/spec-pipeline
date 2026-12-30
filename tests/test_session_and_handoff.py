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


class TestSpHandoff(unittest.TestCase):
    def test_sp_handoff_create_archive_dry_run_and_security(self) -> None:
        import errno
        import http.client
        import socket
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        calls: list[dict[str, object]] = []
        state = {"archive_status": 200, "create_status": 200, "echo_token": False}
        secret_token = "-".join(("mock", "csrf", "probe"))

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                body = json.loads(raw) if raw else {}
                calls.append({
                    "path": self.path,
                    "content_type": self.headers.get("Content-Type"),
                    "connect": self.headers.get("Connect-Protocol-Version"),
                    "csrf": self.headers.get("x-antigravity-csrf-token"),
                    "body": body,
                })
                if self.path == "/product.v1.ConversationService/CreateConversation":
                    if state["create_status"] != 200:
                        msg = f"forbidden token={secret_token}" if state["echo_token"] else "forbidden"
                        self.send_response(state["create_status"])
                        self.end_headers()
                        self.wfile.write(msg.encode("utf-8"))
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"conversationId": "conv-new-123"}).encode("utf-8"))
                    return
                if self.path == "/product.v1.ConversationService/UpdateConversation":
                    if state["archive_status"] != 200:
                        self.send_response(state["archive_status"])
                        self.end_headers()
                        self.wfile.write(b"archive failed")
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            addr = f"127.0.0.1:{srv.server_address[1]}"
            loopback_blocked = False
            try:
                with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=1):
                    pass
            except OSError as exc:
                if exc.errno in (errno.EPERM, errno.EACCES):
                    loopback_blocked = True

            handoff_mod = _load_script("sp_handoff_int", "sp-handoff.py")

            def _invoke_http(args: list[str], env_map: dict[str, str]) -> subprocess.CompletedProcess[str]:
                if not loopback_blocked:
                    return run_script("sp-handoff.py", args, env=env_map)

                def _socketpair_connect(conn: http.client.HTTPConnection) -> None:
                    client_sock, server_sock = socket.socketpair()
                    conn.sock = client_sock
                    threading.Thread(
                        target=srv.process_request,
                        args=(server_sock, ("127.0.0.1", 0)),
                        daemon=True,
                    ).start()

                out_buf, err_buf = io.StringIO(), io.StringIO()
                with (
                    mock.patch.dict(os.environ, env_map, clear=False),
                    mock.patch.object(http.client.HTTPConnection, "connect", _socketpair_connect),
                    contextlib.redirect_stdout(out_buf),
                    contextlib.redirect_stderr(err_buf),
                ):
                    rc = handoff_mod.main(args)
                return subprocess.CompletedProcess(["sp-handoff.py", *args], rc, out_buf.getvalue(), err_buf.getvalue())

            with tempfile.TemporaryDirectory() as td:
                prompt_file = Path(td) / "prompt.md"
                prompt_file.write_text("Resume Stage-3 from scripts/sp-handoff.py:10", encoding="utf-8")
                base_env = {
                    "ANTIGRAVITY_LS_ADDRESS": addr,
                    "ANTIGRAVITY_CSRF_TOKEN": secret_token,
                    "ANTIGRAVITY_PROJECT_ID": "proj-abc",
                    "ANTIGRAVITY_CONVERSATION_ID": "conv-old-001",
                }

                if loopback_blocked:
                    sb = run_script("sp-handoff.py", ["--title", "SandboxProbe", "--prompt", "hi"], env=base_env)
                    self.assertNotEqual(sb.returncode, 0)
                    self.assertIn("BypassSandbox=true", sb.stderr)
                    self.assertNotIn(secret_token, sb.stdout + sb.stderr)
                    calls.clear()

                # 1. Create + archive success with --prompt-file and --tag dedupe
                p1 = _invoke_http(
                    ["--title", "Next Wave", "--prompt-file", str(prompt_file), "--tag", "build", "--tag", "handoff", "--tag", "build", "--archive-source"],
                    base_env,
                )
                self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
                self.assertEqual(p1.stdout.strip(), "[Next Wave](conversation://conv-new-123)")
                self.assertNotIn(secret_token, p1.stdout + p1.stderr)
                self.assertEqual(len(calls), 2)
                c_create, c_arch = calls[0], calls[1]
                self.assertEqual(c_create["path"], "/product.v1.ConversationService/CreateConversation")
                self.assertEqual(c_create["content_type"], "application/json")
                self.assertEqual(c_create["connect"], "1")
                self.assertEqual(c_create["csrf"], secret_token)
                self.assertEqual(
                    c_create["body"],
                    {
                        "title": "Next Wave",
                        "model": "gemini-4-neon-high",
                        "tags": ["build", "handoff"],
                        "prompt": [{"text": "Resume Stage-3 from scripts/sp-handoff.py:10"}],
                        "projectId": "proj-abc",
                    },
                )
                self.assertEqual(c_arch["path"], "/product.v1.ConversationService/UpdateConversation")
                self.assertEqual(c_arch["body"], {"conversationId": "conv-old-001", "annotations": {"archived": True}})

                # 2. Archive partial failure -> exit 0 with clickable link + warning
                calls.clear()
                state["archive_status"] = 500
                p2 = _invoke_http(
                    ["--title", "Keep Link", "--prompt", "hi", "--archive-source"],
                    base_env,
                )
                self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
                self.assertEqual(p2.stdout.strip(), "[Keep Link](conversation://conv-new-123)")
                self.assertTrue(p2.stderr.strip())
                self.assertNotIn(secret_token, p2.stdout + p2.stderr)

                # 3. Dry-run never hits server and never leaks token
                calls.clear()
                p3 = run_script(
                    "sp-handoff.py",
                    ["--title", "Dry", "--prompt", "check", "--dry-run", "--json"],
                    env=base_env,
                )
                self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
                self.assertEqual(len(calls), 0)
                self.assertNotIn(secret_token, p3.stdout + p3.stderr)
                dry_obj = json.loads(p3.stdout)
                self.assertTrue(dry_obj.get("dryRun"))
                self.assertEqual(dry_obj["body"]["model"], "gemini-4-neon-high")

                # 4. HTTP 403 -> non-zero, scrubbed token, BypassSandbox=true hint
                state["create_status"] = 403
                state["echo_token"] = True
                p4 = _invoke_http(
                    ["--title", "Blocked", "--prompt", "go"],
                    base_env,
                )
                self.assertNotEqual(p4.returncode, 0)
                self.assertIn("BypassSandbox=true", p4.stderr)
                self.assertNotIn(secret_token, p4.stdout + p4.stderr)

                # 5. Non-loopback ls_address rejection
                calls.clear()
                for bad_addr in ("192.168.1.5:8080", "http://127.0.0.1:8080", "localhost:8080/x", "localhost:70000", "localhost:8080 bad"):
                    p5 = run_script(
                        "sp-handoff.py",
                        ["--title", "Bad", "--prompt", "go", "--ls-address", bad_addr],
                        env=base_env,
                    )
                    self.assertNotEqual(p5.returncode, 0, f"Accepted invalid address: {bad_addr}")
                self.assertEqual(len(calls), 0)

                # 6. Missing env error
                clean_env = {k: v for k, v in os.environ.items() if not k.startswith("ANTIGRAVITY_")}
                p6 = subprocess.run(
                    [sys.executable, "-B", str(SCRIPTS_DIR / "sp-handoff.py"), "--title", "NoEnv", "--prompt", "go"],
                    capture_output=True, text=True, timeout=15, env=clean_env, check=False,
                )
                self.assertNotEqual(p6.returncode, 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sp_handoff_strict_model_config_and_narrowed_http_error_catch(self) -> None:
        import urllib.error

        handoff_src = (SCRIPTS_DIR / "sp-handoff.py").read_text(encoding="utf-8")
        self.assertNotIn("except Exception:", handoff_src)
        self.assertIn("except (OSError, ValueError):", handoff_src)

        handoff_mod = _load_script("sp_handoff_strict_t", "sp-handoff.py")
        secret_tok = "tok-super-secret-42"

        class _BrokenReader:
            def read(self) -> bytes:
                raise OSError(f"read failed {secret_tok}")

            def close(self) -> None:
                return

        class _FakeOpener:
            def open(self, *_a, **_kw):
                raise urllib.error.HTTPError("http://127.0.0.1:9/x", 500, "err", None, _BrokenReader())  # type: ignore[arg-type]

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(handoff_mod.HandoffError) as ctx:
                handoff_mod.post_connect_json(f"http://127.0.0.1:9/{secret_tok}", secret_tok, {})
        self.assertIn("HTTP 500", str(ctx.exception))
        self.assertNotIn(secret_tok, str(ctx.exception))

        # 400-char HTTPError body preserves full text without 200-char truncation while scrubbing CSRF token
        long_prefix = "A" * 180
        long_tail = "Z" * 190
        long_body = f"{long_prefix} tok={secret_tok} {long_tail} tail={secret_tok}"
        self.assertGreater(len(long_body), 400)

        class _LongBodyReader:
            def read(self) -> bytes:
                return long_body.encode("utf-8")

            def close(self) -> None:
                return

        class _LongBodyOpener:
            def open(self, *_a, **_kw):
                raise urllib.error.HTTPError("http://127.0.0.1:9/x", 400, "bad", None, _LongBodyReader())  # type: ignore[arg-type]

        with mock.patch("urllib.request.build_opener", return_value=_LongBodyOpener()):
            with self.assertRaises(handoff_mod.HandoffError) as long_ctx:
                handoff_mod.post_connect_json("http://127.0.0.1:9/x", secret_tok, {})
        long_err = str(long_ctx.exception)
        self.assertIn(long_prefix, long_err)
        self.assertIn(long_tail, long_err)
        self.assertIn("tok=[REDACTED]", long_err)
        self.assertIn("tail=[REDACTED]", long_err)
        self.assertNotIn(secret_tok, long_err)

        # Strict limits.models & limits.modelRegistry fail-fast without silent pro/flash fallback
        with tempfile.TemporaryDirectory() as td:
            for label, override in (
                ("empty", {"limits": {"models": {"handoff": "  "}}}),
                ("legacy_pro", {"limits": {"models": {"handoff": "pro"}}}),
                ("unknown", {"limits": {"models": {"handoff": "nope-model"}}}),
                ("non_dict", {"limits": {"models": ["bad"]}}),
                ("empty_names", {"limits": {"modelRegistry": {"validDisplayNames": []}}}),
                ("empty_map", {"limits": {"modelRegistry": {"handoffSlugMap": {}}}}),
                ("unmapped", {"limits": {"models": {"handoff": "Unmapped Display"}, "modelRegistry": {"validDisplayNames": ["Unmapped Display"], "handoffSlugMap": {"Other": "other-slug"}}}}),
            ):
                dd = Path(td) / label
                dd.mkdir()
                (dd / "guard-policy.json").write_text(json.dumps(override), encoding="utf-8")
                err_buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}, clear=False),
                    contextlib.redirect_stderr(err_buf),
                ):
                    rc = handoff_mod.main(["--title", "T", "--prompt", "hi", "--dry-run"])
                self.assertEqual(rc, 1, label)
                self.assertIn("limits.model", err_buf.getvalue(), label)

            # Missing limits.modelRegistry in plugin_root fails fast
            bare_root = Path(td) / "bare_root"
            (bare_root / "config").mkdir(parents=True)
            (bare_root / "config" / "guard-policy.json").write_text(
                json.dumps({"limits": {"models": {"handoff": "Orchestrator (Neon)"}}}),
                encoding="utf-8",
            )
            with self.assertRaises(handoff_mod.HandoffError) as miss_ctx:
                handoff_mod.resolve_handoff_model(bare_root)
            self.assertIn("limits.modelRegistry", str(miss_ctx.exception))

            # Explicit override in $PLUGIN_DATA handoffSlugMap emits mapped custom slug
            custom_dd = Path(td) / "custom_slug"
            custom_dd.mkdir()
            (custom_dd / "guard-policy.json").write_text(
                json.dumps({"limits": {"modelRegistry": {"handoffSlugMap": {"Orchestrator (Neon)": "neon-orch-v2"}}}}),
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(custom_dd)}, clear=False),
                contextlib.redirect_stdout(out_buf),
            ):
                rc_custom = handoff_mod.main(["--title", "T", "--prompt", "hi", "--dry-run", "--json"])
            self.assertEqual(rc_custom, 0)
            self.assertEqual(json.loads(out_buf.getvalue())["body"]["model"], "neon-orch-v2")

            # Explicit invalid --model fails fast
            err_buf2 = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(PLUGIN_ROOT)}, clear=False),
                contextlib.redirect_stderr(err_buf2),
            ):
                rc2 = handoff_mod.main(["--title", "T", "--prompt", "hi", "--model", "pro", "--dry-run"])
            self.assertEqual(rc2, 1)
            self.assertIn("limits.models", err_buf2.getvalue())


class TestSessionAndHandoff(unittest.TestCase):
    def _write_transcript(self, path: Path, events: list[dict]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    def test_pre_invocation_thresholds_debounce_and_subagent_skip(self) -> None:
        hooks = _load_script("sp_session_hooks_t1", "_sp_session_hooks.py")
        policy = {"limits": {
            "contextWindowTokens": 500_000,
            "contextWarnTokens": 120_000,
            "contextHighTokens": 200_000,
            "contextCriticalTokens": 400_000,
            "enableContextNotice": True,
            "enableAutoHandoff": True,
            "models": {"handoff": "Orchestrator (Neon)"},
        }}
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "transcript.jsonl"
            state: dict = {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}

            # Under 120K: silent (first scan caches txSize; repeated call does not mutate state)
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "hi"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 50_000, "cache_read_tokens": 40_000},
            ])
            out, changed_first = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertEqual(out, {})
            self.assertTrue(changed_first)
            out_cached, changed_cached = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertEqual(out_cached, {})
            self.assertFalse(changed_cached)
            self.assertEqual(state["ctxNotifiedBucket"], "")

            # 195K (39%): soft warn requests ready-to-paste handoff prompt (below 200K HIGH threshold)
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 95_000, "cache_read_tokens": 100_000},
            ])
            out_w195, changed_w1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm = out_w195["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed_w1)
            self.assertEqual(state["ctxNotifiedBucket"], "warn")
            self.assertIn("ready-to-paste", sm["systemMessage"])
            self.assertIn("handoff prompt", sm["systemMessage"])
            self.assertIn("fenced block", sm["systemMessage"])
            self.assertIn("references/handoff.md", sm["systemMessage"])
            self.assertIn("scripts/sp-handoff.py", sm["systemMessage"])
            self.assertIn("Orchestrator (Neon)", sm["systemMessage"])
            self.assertNotIn("--model pro", sm["systemMessage"])
            self.assertIn("195K / 500K (39%", sm["metadata"]["user_markdown"])
            self.assertIn("ready-to-paste handoff prompt", sm["metadata"]["user_markdown"])
            self.assertNotIn("HIGH", sm["metadata"]["user_markdown"])
            self.assertNotIn("CRITICAL", sm["metadata"]["user_markdown"])
            self.assertNotIn("Fork", sm["metadata"]["user_markdown"])

            # Repeated call in warn bucket: systemMessage debounces to ""
            out_w2, changed_w2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed_w2)
            self.assertEqual(out_w2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 205K (41%): high escalation from warn at 200K threshold -> 1-time debounced immediate handoff systemMessage
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 105_000, "cache_read_tokens": 100_000},
            ])
            out1, changed1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm1 = out1["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed1)
            self.assertEqual(state["ctxNotifiedBucket"], "high")
            self.assertIn("HIGH: 205K / 500K (41%", sm1["metadata"]["user_markdown"])
            self.assertIn("scripts/sp-handoff.py", sm1["systemMessage"])
            self.assertIn("references/handoff.md", sm1["systemMessage"])
            self.assertIn("MANDATORY", sm1["systemMessage"])
            self.assertIn("automatically spawn", sm1["systemMessage"])
            self.assertIn("[Title](conversation://<id>)", sm1["systemMessage"])

            out2, changed2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed2)
            self.assertEqual(out2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 400K (80%): critical escalation from high
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 100_000, "cache_read_tokens": 300_000},
            ])
            out3, changed3 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm3 = out3["injectSteps"][0]["systemMessage"]
            self.assertTrue(changed3)
            self.assertEqual(state["ctxNotifiedBucket"], "critical")
            self.assertIn("CRITICAL: 400K / 500K (80%", sm3["metadata"]["user_markdown"])
            self.assertIn("scripts/sp-handoff.py", sm3["systemMessage"])
            self.assertIn("references/handoff.md", sm3["systemMessage"])
            self.assertIn("MANDATORY", sm3["systemMessage"])
            self.assertIn("automatically spawn", sm3["systemMessage"])
            self.assertIn("[Title](conversation://<id>)", sm3["systemMessage"])

            out4, changed4 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(changed4)
            self.assertEqual(out4["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # F3: >256KB trailing GENERIC output still resolves latest PLANNER_RESPONSE
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 90_000, "cache_read_tokens": 60_000},
                {"type": "GENERIC", "content": "x" * 300_000},
            ])
            stats_big = hooks.read_transcript_context(tp)
            self.assertEqual(stats_big["ctxTokens"], 150_000)

            # Skipped on invocationNum > 0 and subagents
            self.assertEqual(hooks.handle_pre_invocation({"invocationNum": 1, "transcriptPath": str(tp)}, policy, state, False), ({}, False))
            self.assertEqual(hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, True), ({}, False))

    def test_pre_invocation_auto_handoff_disabled_fallback_and_policy_merge(self) -> None:
        hooks = _load_script("sp_session_hooks_off", "_sp_session_hooks.py")
        guard = _load_script("sp_guard_policy_merge", "sp-guard.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dd = root / "sp-data"
            dd.mkdir(parents=True)

            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                default_pol = guard.load_policy()
                self.assertIs(default_pol["limits"]["enableAutoHandoff"], True)
                self.assertEqual(default_pol["limits"]["contextHighTokens"], 200_000)
                self.assertEqual(hooks.DEFAULT_SESSION_LIMITS["contextHighTokens"], 200_000)
                self.assertEqual(
                    default_pol["limits"]["models"],
                    {
                        "worker": "Gemini Helium (High)",
                        "retry": "Gemini Neon (High)",
                        "sync": "Gemini Helium (Medium)",
                        "handoff": "Orchestrator (Neon)",
                    },
                )

                (dd / "guard-policy.json").write_text(
                    json.dumps({"limits": {"enableAutoHandoff": False, "models": {"handoff": "Gemini Helium (Medium)"}}}),
                    encoding="utf-8",
                )
                merged_pol = guard.load_policy()
                self.assertIs(merged_pol["limits"]["enableAutoHandoff"], False)
                self.assertEqual(merged_pol["limits"]["models"]["handoff"], "Gemini Helium (Medium)")
                self.assertEqual(merged_pol["limits"]["models"]["worker"], "Gemini Helium (High)")
                self.assertEqual(hooks.DEFAULT_SESSION_LIMITS["models"]["handoff"], "Orchestrator (Neon)")

                (dd / "guard-policy.json").write_text(
                    json.dumps({"limits": {"enableAutoHandoff": "bad", "models": {"handoff": "   "}}}),
                    encoding="utf-8",
                )
                invalid_pol = guard.load_policy()
                self.assertIs(invalid_pol["limits"]["enableAutoHandoff"], True)
                self.assertEqual(invalid_pol["limits"]["models"]["handoff"], "Orchestrator (Neon)")

            tp = root / "transcript.jsonl"
            state: dict = {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}
            policy = merged_pol

            # 168K warn with enableAutoHandoff=False -> empty systemMessage, legacy NEW CHAT user_markdown
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 68_000, "cache_read_tokens": 100_000},
            ])
            out_w, _ = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm_w = out_w["injectSteps"][0]["systemMessage"]
            self.assertEqual(sm_w["systemMessage"], "")
            self.assertIn("NEW CHAT (or run /compact)", sm_w["metadata"]["user_markdown"])
            self.assertEqual(state["ctxNotifiedBucket"], "")

            # 284K high -> legacy NEW CHAT systemMessage, debounced
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 84_000, "cache_read_tokens": 200_000},
            ])
            out_h1, ch_h1 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm_h1 = out_h1["injectSteps"][0]["systemMessage"]
            self.assertTrue(ch_h1)
            self.assertIn("NEW CHAT", sm_h1["systemMessage"])
            self.assertNotIn("sp-handoff.py", sm_h1["systemMessage"])
            out_h2, ch_h2 = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            self.assertFalse(ch_h2)
            self.assertEqual(out_h2["injectSteps"][0]["systemMessage"]["systemMessage"], "")

            # 432K critical -> legacy NEW CHAT systemMessage
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "q1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 132_000, "cache_read_tokens": 300_000},
            ])
            out_c, ch_c = hooks.handle_pre_invocation({"invocationNum": 0, "transcriptPath": str(tp)}, policy, state, False)
            sm_c = out_c["injectSteps"][0]["systemMessage"]
            self.assertTrue(ch_c)
            self.assertIn("NEW CHAT", sm_c["systemMessage"])
            self.assertNotIn("sp-handoff.py", sm_c["systemMessage"])

    def test_checkpoint_clears_reads_in_guard_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            target = repo / "app.py"
            target.write_text("print('ok')\n", encoding="utf-8")
            tp = root / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "start"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 30_000, "cache_read_tokens": 20_000},
            ])
            dd = root / "data"
            env = {"PLUGIN_ROOT": str(PLUGIN_ROOT), "PLUGIN_DATA": str(dd)}

            def run_g(payload: dict) -> dict:
                proc = run_script("sp-guard.py", [], stdin_data=json.dumps(payload), env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            # Read target -> second read warns
            run_g({
                "hookEventName": "PostToolUse", "conversationId": "cmp1", "lastUserInput": "read",
                "workspacePaths": [str(repo)], "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
            })
            warn_out = run_g({
                "hookEventName": "PreToolUse", "conversationId": "cmp1", "lastUserInput": "read",
                "workspacePaths": [str(repo)], "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
            })
            self.assertIn("Already read", warn_out.get("reason", ""))

            # Append CHECKPOINT -> PreInvocation clears reads and emits compacted 1x critical notice
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "start"},
                {"type": "CHECKPOINT", "content": "summary"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 30_000, "cache_read_tokens": 20_000},
            ])
            pi_out = run_g({
                "hookEventName": "PreInvocation", "conversationId": "cmp1", "lastUserInput": "after",
                "invocationNum": 0, "transcriptPath": str(tp), "workspacePaths": [str(repo)],
            })
            md = pi_out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
            self.assertIn("compacted 1x", md)

            after_out = run_g({
                "hookEventName": "PreToolUse", "conversationId": "cmp1", "lastUserInput": "after",
                "workspacePaths": [str(repo)], "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
            })
            self.assertEqual(after_out, {"decision": "allow"})

    def test_session_start_mcp_check(self) -> None:
        hooks = _load_script("sp_session_hooks_t2", "_sp_session_hooks.py")
        policy = {"limits": {"enableMcpCheck": True, "globalMcpAllowlist": ["cloudflare", "github"]}}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            sp_dir = plugins_dir / "spec-pipeline"
            sp_dir.mkdir(parents=True)

            def mk_mcp(dirname: str, name: str, disabled: bool) -> None:
                d = plugins_dir / dirname
                d.mkdir(parents=True)
                (d / "mcp_config.json").write_text("{}", encoding="utf-8")
                (d / "plugin.json").write_text(json.dumps({"name": name, "disabled": disabled}), encoding="utf-8")

            mk_mcp("site-db", "site-db", True)
            mk_mcp("bar-api", "bar-api", False)
            mk_mcp("cloudflare", "cloudflare", False)
            mk_mcp("github", "github", False)

            ws_decl = root / "ws_decl"
            ws_decl.mkdir()
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: `site-db`, site-api\n", encoding="utf-8")
            out = hooks.handle_session_start({"workspacePaths": [str(ws_decl)]}, policy, sp_dir, False)
            sm = out["injectSteps"][0]["systemMessage"]
            self.assertIn(f"repo={ws_decl.name}", sm["systemMessage"])
            self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
            md = sm["metadata"]["user_markdown"]
            self.assertIn("[site-db](customization://site-db)", md)
            self.assertIn("site-api (not installed)", md)
            self.assertIn("[bar-api](customization://bar-api)", md)
            self.assertNotIn("cloudflare", md)
            self.assertNotIn("github", md)

            # F2: ignore parenthetical prose and inline comments in MCP declaration
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: `site-db` (for local DB) # project note\n", encoding="utf-8")
            self.assertEqual(hooks.parse_declared_mcp_plugins(ws_decl / "AGENTS.md"), ["site-db"])

            # No MCP notice when no MCP: line declared (skeleton still emitted for main session)
            ws_none = root / "ws_none"
            ws_none.mkdir()
            (ws_none / "AGENTS.md").write_text("# Agents\n```md\nMCP: ignored-in-fence\n```\n", encoding="utf-8")
            out_none = hooks.handle_session_start({"workspacePaths": [str(ws_none)]}, policy, sp_dir, False)
            sm_none = out_none["injectSteps"][0]["systemMessage"]
            self.assertNotIn("metadata", sm_none)
            self.assertIn(f"repo={ws_none.name}", sm_none["systemMessage"])
            self.assertLessEqual(len(sm_none["systemMessage"].encode("utf-8")), 600)

            # No MCP notice when aligned (skeleton still emitted for main session)
            (plugins_dir / "site-db" / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (plugins_dir / "bar-api" / "plugin.json").write_text(json.dumps({"name": "bar-api", "disabled": True}), encoding="utf-8")
            (ws_decl / "AGENTS.md").write_text("# Agents\nMCP: site-db\n", encoding="utf-8")
            out_aligned = hooks.handle_session_start({"workspacePaths": [str(ws_decl)]}, policy, sp_dir, False)
            sm_aligned = out_aligned["injectSteps"][0]["systemMessage"]
            self.assertNotIn("metadata", sm_aligned)
            self.assertIn(f"repo={ws_decl.name}", sm_aligned["systemMessage"])

    def test_wave_runner_reports_tokens_used_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nGate-Full: true\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("## Stage-1 [ ] — T\n- `src/a.py`\n", encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")

            async def fake_agent(*_a, **_kw):
                return {"status": "done", "summary": "ok", "blocker": "", "changed_files": ["src/a.py"]}

            def fake_tokens_used():
                return {"input_tokens": 1000, "cache_read_tokens": 5000, "output_tokens": 200, "total_tokens": 6200}

            ns = {
                "args": {"repo_root": str(repo), "plugin_root": str(PLUGIN_ROOT), "auto_commit": "off", "run_final_sync": False, "gate_full": ["true"]},
                "WORKSPACES": (str(repo),),
                "log": lambda *_a: None,
                "phase": lambda *_a: None,
                "agent": fake_agent,
                "tokens_used": fake_tokens_used,
            }
            src = (PLUGIN_ROOT / "scripts" / "sp-wave-runner.py").read_text(encoding="utf-8")
            body_lines = [ln for ln in src.splitlines() if ln.strip() != "from __future__ import annotations"]
            code = "async def __entry():\n" + "\n".join("    " + ln for ln in body_lines) + "\n"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exec(compile(code, "sp-wave-runner.py", "exec"), ns)
                asyncio.run(ns["__entry"]())
            report = json.loads(buf.getvalue())
            self.assertEqual(report["completed"], ["Stage-1"])
            self.assertEqual(report["tokensUsed"]["total_tokens"], 6200)

    def test_sp_preflight_cli_mcp_stage_override_required_files_and_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            fake_sp = plugins_dir / "spec-pipeline"
            fake_sp.mkdir(parents=True)

            def mk_mcp(dirname: str, name: str, disabled: bool) -> None:
                d = plugins_dir / dirname
                d.mkdir(parents=True)
                (d / "mcp_config.json").write_text("{}", encoding="utf-8")
                (d / "plugin.json").write_text(json.dumps({"name": name, "disabled": disabled}), encoding="utf-8")

            mk_mcp("site-db", "site-db", True)
            mk_mcp("site-hostinger", "site-hostinger", True)
            mk_mcp("other-client", "other-client", False)
            mk_mcp("cloudflare", "cloudflare", False)

            repo = root / "client_app"
            (repo / "src").mkdir(parents=True)
            (repo / "docs").mkdir(parents=True)
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text(
                "# Agents\n**MCP:** `site-db`\nRequired-Files: .env.local, app/(auth)/page.tsx, ../escape, /etc/passwd\n",
                encoding="utf-8",
            )
            (repo / "app" / "(auth)").mkdir(parents=True)
            (repo / "app" / "(auth)" / "page.tsx").write_text("export default 1;\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text(
                "## Stage-1 [ ] - Setup\nMCP: site-hostinger\n- `src/app.py`\n",
                encoding="utf-8",
            )

            # PF-4: symlink escaping repo_root must not count as existing
            outside = root / "outside_secret"
            outside.write_text("HOST_SECRET\n", encoding="utf-8")
            (repo / ".env.local").symlink_to(outside)

            proc = run_script(
                "sp-preflight.py",
                [str(repo), "--stage", "Stage-1", "--plugin-root", str(fake_sp), "--strict"],
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("sp-preflight: WARN", proc.stdout)
            self.assertIn("[site-db](customization://site-db)", proc.stdout)
            self.assertIn("[site-hostinger](customization://site-hostinger)", proc.stdout)
            self.assertIn("[other-client](customization://other-client)", proc.stdout)
            self.assertNotIn("cloudflare", proc.stdout)
            self.assertIn("MISSING: .env.local", proc.stdout)
            self.assertNotIn("app/(auth)/page.tsx", proc.stdout)
            self.assertNotIn("escape", proc.stdout)
            self.assertNotIn("/etc/passwd", proc.stdout)
            self.assertIn("Gate-Full=NONE", proc.stdout)

            # Fix all issues -> READY and --strict exits 0
            (repo / ".env.local").unlink()
            (plugins_dir / "site-db" / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (plugins_dir / "site-hostinger" / "plugin.json").write_text(json.dumps({"name": "site-hostinger", "disabled": False}), encoding="utf-8")
            (plugins_dir / "other-client" / "plugin.json").write_text(json.dumps({"name": "other-client", "disabled": True}), encoding="utf-8")
            (repo / ".env.local").write_text("SECRET=never_read\n", encoding="utf-8")
            (repo / "AGENTS.md").write_text(
                "# Agents\n**MCP:** `site-db`\nRequired-Files: .env.local, app/(auth)/page.tsx\nGate-Fast: `true`\nGate-Full: `true`\n",
                encoding="utf-8",
            )
            proc_ok = run_script(
                "sp-preflight.py",
                [str(repo), "--stage", "Stage-1", "--plugin-root", str(fake_sp), "--strict"],
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            self.assertIn("sp-preflight: READY", proc_ok.stdout)
            self.assertNotIn("never_read", proc_ok.stdout)

    def test_pre_invocation_preflight_on_sp_commands_silent_when_ready(self) -> None:
        hooks = _load_script("sp_session_hooks_pf", "_sp_session_hooks.py")
        policy = {"limits": {
            "contextWindowTokens": 500_000,
            "contextWarnTokens": 120_000,
            "contextHighTokens": 200_000,
            "contextCriticalTokens": 400_000,
            "enableContextNotice": True,
            "enablePreflightCheck": True,
            "globalMcpAllowlist": ["cloudflare", "github"],
        }}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            fake_sp = plugins_dir / "spec-pipeline"
            fake_sp.mkdir(parents=True)
            d = plugins_dir / "site-db"
            d.mkdir(parents=True)
            (d / "mcp_config.json").write_text("{}", encoding="utf-8")
            (d / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": True}), encoding="utf-8")

            repo = root / "repo"
            repo.mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nMCP: site-db\nRequired-Files: .env.local\n", encoding="utf-8")
            tp = root / "transcript.jsonl"
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "/sp-build Stage-1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 20_000, "cache_read_tokens": 10_000},
            ])
            state: dict = {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}

            # Regular non-/sp-* message and negated mention: no Pre-Flight trigger
            out_reg, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "don't run /sp-build yet", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            self.assertEqual(out_reg, {})

            # /sp-build Stage-1 with disabled MCP & missing .env.local -> emits Pre-Flight notice
            out_pf, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            sm = out_pf["injectSteps"][0]["systemMessage"]
            self.assertIn("**Pre-Flight check (/sp-build Stage-1):**", sm["metadata"]["user_markdown"])
            self.assertIn("[site-db](customization://site-db)", sm["metadata"]["user_markdown"])
            self.assertIn("Missing files: .env.local", sm["metadata"]["user_markdown"])
            self.assertIn("Pre-Flight check found readiness issues", sm["systemMessage"])

            # Combined with Context >= 120K -> merges into 1 injectSteps entry
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "/sp-build Stage-1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 60_000, "cache_read_tokens": 90_000},
            ])
            out_both, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            self.assertEqual(len(out_both["injectSteps"]), 1)
            both_md = out_both["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
            self.assertIn("Context: 150K / 500K (30%", both_md)
            self.assertIn("**Pre-Flight check (/sp-build Stage-1):**", both_md)

            # Ready state (<120K, MCP enabled, file exists) -> silent
            (d / "plugin.json").write_text(json.dumps({"name": "site-db", "disabled": False}), encoding="utf-8")
            (repo / ".env.local").write_text("OK=1\n", encoding="utf-8")
            self._write_transcript(tp, [
                {"type": "USER_INPUT", "content": "/sp-build Stage-1"},
                {"type": "PLANNER_RESPONSE", "input_tokens": 20_000, "cache_read_tokens": 10_000},
            ])
            out_ready, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "transcriptPath": str(tp), "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, state, False, fake_sp,
            )
            self.assertEqual(out_ready, {})

    def test_global_mcp_guard_status_check(self) -> None:
        hooks = _load_script("sp_session_hooks_gg", "_sp_session_hooks.py")
        policy = {"limits": {"enableMcpCheck": True, "enablePreflightCheck": True, "globalMcpAllowlist": ["cloudflare"]}}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_sp = root / "plugins" / "spec-pipeline"
            fake_sp.mkdir(parents=True)
            repo = root / "repo"
            repo.mkdir()
            (repo / "AGENTS.md").write_text("# Agents\nGate-Fast: `true`\nGate-Full: `true`\n", encoding="utf-8")
            hooks_file = root / "hooks.json"

            # Missing hooks.json -> not_configured, no user_markdown alert
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "not_configured")
            ss_missing = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            self.assertNotIn("metadata", ss_missing["injectSteps"][0]["systemMessage"])
            self.assertIn(f"repo={repo.name}", ss_missing["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Enabled -> no user_markdown alert on SessionStart, READY + ENABLED in sp-preflight
            hooks_file.write_text(json.dumps({"mcp-readonly-guard": {"enabled": True}}), encoding="utf-8")
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "enabled")
            ss_enabled = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            self.assertNotIn("metadata", ss_enabled["injectSteps"][0]["systemMessage"])
            ok_proc = run_script("sp-preflight.py", [str(repo), "--plugin-root", str(fake_sp), "--strict"])
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertIn("Global Guard: ENABLED (mcp-readonly-guard)", ok_proc.stdout)

            # Disabled -> SessionStart user_markdown warning + skeleton, PreInvocation warning, sp-preflight WARN exit 1
            hooks_file.write_text(json.dumps({"mcp-readonly-guard": {"enabled": False}}), encoding="utf-8")
            self.assertEqual(hooks.check_global_mcp_guard(fake_sp), "disabled")
            ss_out = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            sm = ss_out["injectSteps"][0]["systemMessage"]
            self.assertIn(f"repo={repo.name}", sm["systemMessage"])
            self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
            self.assertIn("DISABLED", sm["metadata"]["user_markdown"])
            pi_out, _ = hooks.handle_pre_invocation(
                {"invocationNum": 0, "lastUserInput": "/sp-build Stage-1", "workspacePaths": [str(repo)]},
                policy, {"reads": {}, "seenCompacts": 0, "ctxNotifiedBucket": ""}, False, fake_sp,
            )
            self.assertIn("DISABLED", pi_out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"])
            warn_proc = run_script("sp-preflight.py", [str(repo), "--plugin-root", str(fake_sp), "--strict"])
            self.assertEqual(warn_proc.returncode, 1, warn_proc.stdout + warn_proc.stderr)
            self.assertIn("Global Guard: DISABLED (mcp-readonly-guard)", warn_proc.stdout)

    def test_session_start_skeleton_includes_valid_project_code(self) -> None:
        hooks = _load_script("sp_session_hooks_code", "_sp_session_hooks.py")
        policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0, "heavyPluginSkillThreshold": 99}}
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo"
            repo.mkdir()
            fake_sp = Path(td) / "sp"
            fake_sp.mkdir()

            (repo / "AGENTS.md").write_text("# Agents\n- **Project-Code:** `SP`\n", encoding="utf-8")
            ss_ok = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            msg_ok = ss_ok["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("code=SP", msg_ok)
            self.assertLessEqual(len(msg_ok.encode("utf-8")), 600)

            (repo / "AGENTS.md").write_text("# Agents\nProject-Code: bad-code\n", encoding="utf-8")
            ss_bad = hooks.handle_session_start({"workspacePaths": [str(repo)]}, policy, fake_sp, False)
            msg_bad = ss_bad["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertNotIn("code=", msg_bad)

    def test_tracker_plan_header_warning_in_sp_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "docs").mkdir()
            # No tracker markers and no git remote -> no warning
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Work\n", encoding="utf-8")
            plain = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
            self.assertNotIn("Task: #<N>", plain.stdout)

            # Tracker-Deploy triggers warning when Task: #<N> missing
            (repo / "AGENTS.md").write_text("# Agents\n- **Tracker-Deploy:** `standard`\n", encoding="utf-8")
            missing = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(missing.returncode, 0, missing.stdout + missing.stderr)
            self.assertIn("sp-verify: PASS", missing.stdout)
            self.assertIn("Tracker-Deploy (standard)", missing.stdout)

            # Tracker-Repo triggers warning when Task: #<N> missing
            (repo / "AGENTS.md").write_text("# Agents\n- **Tracker-Repo:** `acme/demo`\n", encoding="utf-8")
            missing_repo = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(missing_repo.returncode, 0, missing_repo.stdout + missing_repo.stderr)
            self.assertIn("Tracker-Repo (acme/demo)", missing_repo.stdout)

            # Task: #42 clears warning
            (repo / "docs" / "PLAN.md").write_text("# Task Plan: #42\nTask: #42\n\n## Stage-1 [ ] Work\n", encoding="utf-8")
            present = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(present.returncode, 0, present.stdout + present.stderr)
            self.assertIn("sp-verify: PASS", present.stdout)
            self.assertNotIn("Task: #<N>", present.stdout)

            # GitHub origin remote triggers warning when AGENTS.md omits tracker keys
            (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (repo / "docs" / "PLAN.md").write_text("# Plan\n\n## Stage-1 [ ] Work\n", encoding="utf-8")
            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/acme/demo.git"], check=True)
            origin_warn = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(origin_warn.returncode, 0, origin_warn.stdout + origin_warn.stderr)
            self.assertIn("GitHub origin remote", origin_warn.stdout)

    def test_autopilot_commit_off_in_agents_skips_wip_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "staging", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "- **Autopilot-Commit:** `off`\n"
                "- **Gate-Fast:** `true`\n"
                "- **Gate-Full:** `true`\n",
                encoding="utf-8",
            )
            (repo / "app.php").write_text("<?php\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
            before_count = subprocess.run(
                ["git", "-C", str(repo), "rev-list", "--count", "HEAD"],
                check=True, capture_output=True, text=True,
            ).stdout.strip()

            (repo / "app.php").write_text("<?php echo 1;\n", encoding="utf-8")
            res = waves.maybe_wip_commit(repo, "Stage-1", "test commit off", "auto")
            self.assertEqual(res["status"], "skipped")
            self.assertIn("Autopilot-Commit", res["reason"])
            after_count = subprocess.run(
                ["git", "-C", str(repo), "rev-list", "--count", "HEAD"],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            self.assertEqual(before_count, after_count)

            pf = run_script("sp-preflight.py", [str(repo)])
            self.assertEqual(pf.returncode, 0, pf.stdout + pf.stderr)
            self.assertIn("auto-commit=off (AGENTS.md)", pf.stdout)

    def test_sp_verify_warns_on_multiline_gate_without_inline_command(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "- **Gate-Full:**\n"
                "  - `bash scripts/lint-local.sh`\n",
                encoding="utf-8",
            )
            bad = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(bad.returncode, 0, bad.stdout + bad.stderr)
            self.assertIn("Gate-Full has no inline backticked command", bad.stdout)

            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "- **Gate-Full:** `bash scripts/lint-local.sh`\n",
                encoding="utf-8",
            )
            good = run_script("sp-verify.py", [str(repo), "--strict-budgets"])
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertNotIn("has no inline backticked command", good.stdout)

    def test_human_briefing_reference_rules_and_skills(self) -> None:
        briefing_path = PLUGIN_ROOT / "references" / "briefing.md"
        self.assertTrue(briefing_path.is_file(), "references/briefing.md missing")
        raw = briefing_path.read_bytes()
        self.assertLessEqual(len(raw), 1800, f"references/briefing.md too big: {len(raw)} B")
        txt = raw.decode("utf-8")
        self.assertTrue(all(ord(ch) < 128 for ch in txt), "references/briefing.md must be ASCII-only")
        for token in ("Explain-Mode", "full", "brief", "off", "What", "Why", "Approach", "Nuances"):
            self.assertIn(token, txt, f"Missing {token!r} in references/briefing.md")

        rules_txt = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(rules_txt.encode("utf-8")), 1800)
        self.assertIn("references/briefing.md", rules_txt)
        self.assertIn("Explain-Mode", rules_txt)

        for skill in ("sp-plan", "sp-blueprint", "sp-build", "sp-debug", "sp-sync", "sp-ship"):
            stxt = (PLUGIN_ROOT / "skills" / skill / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("references/briefing.md", stxt, f"{skill} missing references/briefing.md")

        worker_txt = (PLUGIN_ROOT / "agents" / "sp-wave-worker.md").read_text(encoding="utf-8")
        self.assertIn("briefing", worker_txt)

    def test_runner_stage_briefings_retry_merge_and_summary_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plan = (
                "# Plan\n\n"
                "## Stage-1 [ ] First\nTarget files:\n- src/a.ts\n\n"
                "## Stage-2 [ ] Second\nTarget files:\n- src/b.ts\n"
            )
            repo = _init_feature_repo(td, plan=plan)
            calls: list[str] = []
            gate_calls = {"n": 0}

            def fake_gate(_repo, _plugin, _cmds, timeout_sec=120):
                gate_calls["n"] += 1
                if gate_calls["n"] == 1:
                    return {
                        "passed": False,
                        "failedCmd": "npm test",
                        "failedSegment": "npm test",
                        "results": [{"cmd": "npm test", "exitCode": 1, "passed": False, "elapsedSec": 0.1}],
                        "errorTail": "assertion failed",
                    }
                return {
                    "passed": True,
                    "failedCmd": None,
                    "failedSegment": "",
                    "results": [{"cmd": "npm test", "exitCode": 0, "passed": True, "elapsedSec": 0.1}],
                    "errorTail": "",
                }

            async def fake_agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
                calls.append(role)
                if role == "Wave Stage-1":
                    self.assertIn("briefing", prompt)
                    return {
                        "status": "done",
                        "summary": "added guard",
                        "blocker": "",
                        "changed_files": ["src/a.ts"],
                        "briefing": {
                            "what": "Added input guard before saving.",
                            "why": "Empty values caused silent corruption.",
                            "approach": "Validated at boundary instead of callers.",
                            "nuances": "Legacy rows remain untouched.",
                        },
                    }
                if role == "Fix Stage-1":
                    return {
                        "status": "done",
                        "summary": "handled null input",
                        "blocker": "",
                        "changed_files": ["src/a_fix.ts"],
                    }
                if role == "Wave Stage-2":
                    return {
                        "status": "done",
                        "summary": "wired helper into caller",
                        "blocker": "",
                        "changed_files": ["src/b.ts"],
                    }
                return "audit ok"

            with unittest.mock.patch.object(waves, "run_deterministic_gate", side_effect=fake_gate):
                report, logs = _run_runner(
                    {"repo_root": str(repo), "auto_commit": "off", "run_final_sync": False, "allow_no_gate": True},
                    fake_agent,
                )

            self.assertEqual(report["completed"], ["Stage-1", "Stage-2"])
            briefings = report.get("stageBriefings")
            self.assertIsInstance(briefings, list)
            self.assertEqual(len(briefings), 2)

            b1 = briefings[0]
            self.assertEqual(b1["stage"], "Stage-1")
            self.assertEqual(b1["what"], "Added input guard before saving.")
            self.assertEqual(b1["why"], "Empty values caused silent corruption.")
            self.assertEqual(b1["approach"], "Validated at boundary instead of callers.")
            self.assertIn("Legacy rows remain untouched.", b1["nuances"])
            self.assertIn("Retry fix: handled null input", b1["nuances"])
            self.assertIn("src/a_fix.ts", b1["changedFiles"])

            b2 = briefings[1]
            self.assertEqual(b2["stage"], "Stage-2")
            self.assertEqual(b2["what"], "wired helper into caller")
            self.assertEqual(b2["why"], "")
            self.assertEqual(b2["approach"], "")

            self.assertTrue(any(ln.startswith("BRIEFING Stage-1: Added input guard before saving.") for ln in logs))
            self.assertTrue(any(ln.startswith("BRIEFING Stage-2: wired helper into caller") for ln in logs))

    def test_smart_next_footer_in_briefing_rules_and_all_skills(self) -> None:
        briefing_raw = (PLUGIN_ROOT / "references" / "briefing.md").read_bytes()
        self.assertLessEqual(len(briefing_raw), 1800)
        briefing_txt = briefing_raw.decode("utf-8")
        self.assertIn("Also useful now:", briefing_txt)
        for token in ("NEW CHAT", "CONTINUE", "persisted", "GitHub Issue", "handed off", "anchor", "chat-only"):
            self.assertIn(token, briefing_txt, f"Missing {token!r} in references/briefing.md")

        rules_raw = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_bytes()
        self.assertLessEqual(len(rules_raw), 1800)
        rules_txt = rules_raw.decode("utf-8")
        self.assertIn("Also useful now:", rules_txt)
        for token in ("NEW CHAT", "CONTINUE", "persisted", "handed off", "anchor", "[#<N>](url)", "never bare"):
            self.assertIn(token, rules_txt, f"Missing {token!r} in rules/AGENTS.md")
        for token in ("[#<N>](url)", "never bare"):
            self.assertIn(token, briefing_txt, f"Missing {token!r} in references/briefing.md")

        # [UNIT] Stage-2/3 budget ceilings and Next: persistence contract checks across all 9 skills
        skills = ("sp-discover", "sp-blueprint", "sp-plan", "sp-build", "sp-debug", "sp-sync", "sp-ship", "sp-tasks", "sp-update")
        skill_texts: dict[str, str] = {}
        for skill in skills:
            raw = (PLUGIN_ROOT / "skills" / skill / "SKILL.md").read_bytes()
            self.assertLessEqual(len(raw), 24000, f"{skill} exceeds 24000 B ceiling")
            txt = raw.decode("utf-8")
            self.assertLessEqual(len(txt.splitlines()), 500, f"{skill} exceeds 500 L ceiling")
            self.assertIn("Also useful now:", txt, f"{skill} missing 'Also useful now:'")
            skill_texts[skill] = txt
        for skill in ("sp-tasks", "sp-plan", "sp-build"):
            for token in ("[#<N>](url)", "never bare"):
                self.assertIn(token, skill_texts[skill], f"{skill} missing readable issue link token {token!r}")

        disc_tail = skill_texts["sp-discover"].splitlines()[-1]
        self.assertIn("STATUS: ZERO AMBIGUITY LOCKED", disc_tail)
        self.assertIn("Next: Chat: CONTINUE", disc_tail)
        self.assertNotIn("End with `Next: Chat: NEW CHAT`", disc_tail)
        for token in (">= 120K", "scripts/sp-handoff.py", "GitHub Issue `#<N>`", "Chat: NEW CHAT", "anchor", "/sp-blueprint", "/sp-plan", "/sp-tasks add"):
            self.assertIn(token, disc_tail, f"sp-discover locked footer missing {token!r}")

        bp_tail = skill_texts["sp-blueprint"].splitlines()[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/SPEC.md", "docs/DECISIONS.md", "anchor", "/sp-plan [scope]"):
            self.assertIn(token, bp_tail, f"sp-blueprint footer missing {token!r}")

        plan_tail = skill_texts["sp-plan"].splitlines()[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/PLAN.md", "anchor", "/sp-build all", "/sp-build Stage-1"):
            self.assertIn(token, plan_tail, f"sp-plan footer missing {token!r}")

        build_lines = skill_texts["sp-build"].splitlines()
        post_runner_line = next(ln for ln in build_lines if "Post-Runner Handoff" in ln)
        wave_end_line = next(ln for ln in build_lines if "End-of-Wave Verify" in ln)
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/PLAN.md", "runner report", "anchor", "/sp-debug", "/sp-build <halted-stage>", "/sp-ship"):
            self.assertIn(token, post_runner_line, f"sp-build post-runner footer missing {token!r}")
        for token in ("Next: Chat: NEW CHAT", "persisted", "docs/PLAN.md", "GitHub Issue `#<N>`", "anchor", "/sp-build Stage-(N+1)", "/sp-ship", "/sp-plan #<N>"):
            self.assertIn(token, wave_end_line, f"sp-build wave-end footer missing {token!r}")

        tasks_tail = skill_texts["sp-tasks"].splitlines()[-1]
        for token in ("Chat: CONTINUE", "unpersisted", "prepare-add", "apply", "Chat: NEW CHAT", "persisted", "/sp-plan #<N>"):
            self.assertIn(token, tasks_tail, f"sp-tasks footer missing {token!r}")

        # [UNIT] Stage-3 Next: persistence contract checks for debug, sync, ship, and update skills
        debug_lines = skill_texts["sp-debug"].splitlines()
        debug_retry_line = next(ln for ln in debug_lines if "Retry Stop-Loss" in ln)
        for token in (">= 120K", "scripts/sp-handoff.py", "Chat: NEW CHAT", "Chat: CONTINUE", "anchor"):
            self.assertIn(token, debug_retry_line, f"sp-debug retry stop-loss missing {token!r}")
        debug_pre_apply_line = next(ln for ln in debug_lines if "Resolve contract forks" in ln)
        for token in ("Next: Chat: CONTINUE", "Run: apply", "unpersisted"):
            self.assertIn(token, debug_pre_apply_line, f"sp-debug Phase 1 pre-apply missing {token!r}")
        debug_tail = debug_lines[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "Run: /sp-ship", "anchor"):
            self.assertIn(token, debug_tail, f"sp-debug Phase 2 footer missing {token!r}")

        sync_lines = skill_texts["sp-sync"].splitlines()
        sync_findings_line = next(ln for ln in sync_lines if "Re-verify `P0/P1`" in ln)
        for token in ("<= 5", "Next: Chat: CONTINUE", "Run: apply", "unpersisted", "docs/PLAN.md", "Next: Chat: NEW CHAT", "Run: /sp-build all", "anchor"):
            self.assertIn(token, sync_findings_line, f"sp-sync findings line missing {token!r}")
        sync_tail = sync_lines[-1]
        for token in ("Next: Chat: NEW CHAT", "persisted", "Run: /sp-ship", "anchor"):
            self.assertIn(token, sync_tail, f"sp-sync post-apply footer missing {token!r}")

        ship_tail = skill_texts["sp-ship"].splitlines()[-1]
        for token in (
            "Next: Chat: CONTINUE",
            "Run: apply",
            "Next: Chat: NEW CHAT",
            "/sp-plan #<N>",
            "When `BLOCKED`",
            "/sp-tasks add",
            "scripts/sp-handoff.py",
            "anchor",
            "never mix implementation fixes into the `/sp-ship` chat",
        ):
            self.assertIn(token, ship_tail, f"sp-ship footer missing {token!r}")

        update_tail = skill_texts["sp-update"].splitlines()[-1]
        for token in (
            "Next: Chat: CONTINUE",
            "Run: apply",
            "/sp-tasks add",
            "unpersisted",
            ">= 120K",
            "scripts/sp-handoff.py",
            "Next: Chat: NEW CHAT",
            "persisted",
            "no edits are proposed",
            "anchor",
        ):
            self.assertIn(token, update_tail, f"sp-update footer missing {token!r}")

    def test_session_start_update_reminder(self) -> None:
        from datetime import date, timedelta

        hooks = _load_script("sp_session_hooks_upd", "_sp_session_hooks.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp_dir = root / "plugins" / "spec-pipeline"
            (sp_dir / "config").mkdir(parents=True)
            ws = root / "ws"
            ws.mkdir()

            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 14}}
            # Missing last-update.json -> no user_markdown reminder
            out_miss = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            self.assertNotIn("metadata", out_miss["injectSteps"][0]["systemMessage"])
            self.assertIn(f"repo={ws.name}", out_miss["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Fresh check (5 days ago) -> no user_markdown reminder
            fresh = (date.today() - timedelta(days=5)).isoformat()
            (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": fresh}), encoding="utf-8")
            out_fresh = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            self.assertNotIn("metadata", out_fresh["injectSteps"][0]["systemMessage"])

            # Stale check (20 days ago) -> user_markdown reminder + skeleton
            stale = (date.today() - timedelta(days=20)).isoformat()
            (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale}), encoding="utf-8")
            out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            sm = out["injectSteps"][0]["systemMessage"]
            self.assertIn(f"repo={ws.name}", sm["systemMessage"])
            self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
            self.assertIn("/sp-update", sm["metadata"]["user_markdown"])
            self.assertIn("20d ago", sm["metadata"]["user_markdown"])

            # Disabled via updateReminderDays: 0 -> no user_markdown reminder
            disabled_policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0}}
            out_dis = hooks.handle_session_start({"workspacePaths": [str(ws)]}, disabled_policy, sp_dir, False)
            self.assertNotIn("metadata", out_dis["injectSteps"][0]["systemMessage"])

    def test_session_start_update_reminder_prefers_plugin_data(self) -> None:
        from datetime import date, timedelta

        hooks = _load_script("sp_session_hooks_upd_pd", "_sp_session_hooks.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp_dir = root / "plugins" / "spec-pipeline"
            (sp_dir / "config").mkdir(parents=True)
            dd = root / "sp-data"
            dd.mkdir(parents=True)
            ws = root / "ws"
            ws.mkdir()

            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 14}}
            fresh = (date.today() - timedelta(days=3)).isoformat()
            stale_18 = (date.today() - timedelta(days=18)).isoformat()
            stale_25 = (date.today() - timedelta(days=25)).isoformat()

            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                # Newer sp-data fresh date beats older bundled stale date -> no reminder
                (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_25}), encoding="utf-8")
                (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": fresh}), encoding="utf-8")
                out1 = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
                self.assertNotIn("metadata", out1["injectSteps"][0]["systemMessage"])

                # Newer bundled fresh date beats older sp-data stale date -> no reminder
                (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": fresh}), encoding="utf-8")
                (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_25}), encoding="utf-8")
                out2 = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
                self.assertNotIn("metadata", out2["injectSteps"][0]["systemMessage"])

                # Both stale: newer sp-data date (18d ago) wins over older bundled date (25d ago)
                (sp_dir / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_25}), encoding="utf-8")
                (dd / "last-update.json").write_text(json.dumps({"lastCheckedDate": stale_18}), encoding="utf-8")
                out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
                md = out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
                self.assertIn("18d ago", md)

    def _make_skill_plugin(self, plugins_dir: Path, name: str, skill_count: int, disabled: bool = False) -> Path:
        pdir = plugins_dir / name
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "plugin.json").write_text(json.dumps({"name": name, "disabled": disabled}), encoding="utf-8")
        for i in range(skill_count):
            sd = pdir / "skills" / f"skill-{i:02d}"
            sd.mkdir(parents=True, exist_ok=True)
            (sd / "SKILL.md").write_text(f"---\nname: skill-{i:02d}\ndescription: Demo\n---\n", encoding="utf-8")
        return pdir

    def test_session_start_skeleton_budget_fields_and_subagent_skip(self) -> None:
        hooks = _load_script("sp_session_hooks_skel", "_sp_session_hooks.py")
        self.assertEqual(hooks.DEFAULT_SESSION_LIMITS["heavyPluginSkillThreshold"], 8)
        limits = dict(hooks.DEFAULT_SESSION_LIMITS)
        hooks.merge_session_policy_limits({"heavyPluginSkillThreshold": 12}, limits)
        self.assertEqual(limits["heavyPluginSkillThreshold"], 12)
        for bad_val in (0, -3, False, True, "10"):
            hooks.merge_session_policy_limits({"heavyPluginSkillThreshold": bad_val}, limits)
            self.assertEqual(limits["heavyPluginSkillThreshold"], 12)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            sp_dir = self._make_skill_plugin(plugins_dir, "spec-pipeline", 9)
            self._make_skill_plugin(plugins_dir, "mega-kit", 10)
            self._make_skill_plugin(plugins_dir, "small-kit", 7)
            self._make_skill_plugin(plugins_dir, "off-kit", 12, disabled=True)

            ws = root / "demo-app"
            ws.mkdir()
            subprocess.run(["git", "init", "-b", "feature-x", str(ws)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ws), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(ws), "config", "user.name", "Test"], check=True)
            (ws / "docs").mkdir()
            (ws / "docs" / "PLAN.md").write_text(
                "## Stage-1 [x] Done\n- `a.py`\n## Stage-2 [ ] Next\n- `b.py`\n## Stage-3 [ ] Last\n- `c.py`\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(ws), "commit", "-m", "init"], check=True, capture_output=True)
            (ws / "dirty.txt").write_text("changed\n", encoding="utf-8")

            policy = {"limits": {**hooks.DEFAULT_SESSION_LIMITS, "enableMcpCheck": False, "updateReminderDays": 0}}
            out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            self.assertEqual(len(out["injectSteps"]), 1)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg.encode("utf-8")), 600)
            self.assertIn("repo=demo-app", msg)
            self.assertIn("branch=feature-x", msg)
            self.assertIn("dirty=1", msg)
            self.assertIn("pending=2", msg)
            self.assertIn("mega-kit", msg)
            self.assertIn(".agents/plugins.json", msg)
            self.assertNotIn("spec-pipeline", msg)
            self.assertNotIn("small-kit", msg)
            self.assertNotIn("off-kit", msg)

            # Subagent/worker emits {}
            self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, True), {})

            # F-10: root PLAN.md fallback when docs/PLAN.md is absent
            root_plan_ws = root / "root-plan-app"
            root_plan_ws.mkdir()
            (root_plan_ws / "PLAN.md").write_text("## Stage-1 [ ] Solo\n- `x.py`\n", encoding="utf-8")
            rp_out = hooks.handle_session_start({"workspacePaths": [str(root_plan_ws)]}, policy, sp_dir, False)
            self.assertIn("pending=1", rp_out["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Truncation guard keeps skeleton strictly <= 600 B even with dozens of heavy plugins
            for idx in range(30):
                self._make_skill_plugin(plugins_dir, f"very-long-global-plugin-name-{idx:02d}", 10)
            big_out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, sp_dir, False)
            big_msg = big_out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(big_msg.encode("utf-8")), 600)
            self.assertIn(".agents/plugins.json", big_msg)

        loc = len((PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(loc, 785)

    def test_heavy_unused_plugins_audit_and_preflight(self) -> None:
        audit = _load_script("sp_harness_audit_hp", "_sp_harness_audit.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plugins_dir = root / "plugins"
            sp_dir = self._make_skill_plugin(plugins_dir, "spec-pipeline", 9)
            (sp_dir / "rules").mkdir()
            (sp_dir / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            self._make_skill_plugin(plugins_dir, "cloudflare", 10)
            self._make_skill_plugin(plugins_dir, "small-kit", 7)
            self._make_skill_plugin(plugins_dir, "disabled-heavy", 12, disabled=True)

            ws = root / "repo"
            ws.mkdir()
            (ws / "AGENTS.md").write_text("# Agents\nGate-Fast: `true`\nGate-Full: `true`\n", encoding="utf-8")

            # Unused 10-skill cloudflare triggers WARN in audit and preflight
            found = audit.detect_unused_heavy_plugins(ws, sp_dir, threshold=8)
            self.assertEqual([h["plugin"] for h in found], ["cloudflare"])
            res_warn = audit.run_harness_audit(sp_dir, config_dir=root / "no-cfg", workspace_root=ws)
            by_id = {c["id"]: c for c in res_warn["checks"]}
            self.assertEqual(by_id["heavy-unused-plugins"]["status"], "WARN")
            self.assertIn("cloudflare", by_id["heavy-unused-plugins"]["detail"])
            self.assertIn(".agents/plugins.json", by_id["heavy-unused-plugins"]["detail"])

            pf_warn = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--strict"])
            self.assertEqual(pf_warn.returncode, 1, pf_warn.stdout + pf_warn.stderr)
            self.assertIn("sp-preflight: WARN", pf_warn.stdout)
            self.assertIn("cloudflare", pf_warn.stdout)
            self.assertIn(".agents/plugins.json", pf_warn.stdout)

            pf_json = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--json"])
            report = json.loads(pf_json.stdout)
            self.assertEqual([h["plugin"] for h in report["heavyPlugins"]], ["cloudflare"])

            # Marker file wrangler.toml clears the warning
            (ws / "wrangler.toml").write_text("name = 'demo'\n", encoding="utf-8")
            self.assertEqual(audit.detect_unused_heavy_plugins(ws, sp_dir, threshold=8), [])
            res_marker = audit.run_harness_audit(sp_dir, config_dir=root / "no-cfg", workspace_root=ws)
            self.assertEqual({c["id"]: c for c in res_marker["checks"]}["heavy-unused-plugins"]["status"], "PASS")
            pf_ok = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--strict"])
            self.assertEqual(pf_ok.returncode, 0, pf_ok.stdout + pf_ok.stderr)
            self.assertIn("sp-preflight: READY", pf_ok.stdout)

            # Removing marker and excluding via .agents/plugins.json also clears the warning
            (ws / "wrangler.toml").unlink()
            (ws / ".agents").mkdir()
            (ws / ".agents" / "plugins.json").write_text(json.dumps({"exclude": ["cloudflare"]}), encoding="utf-8")
            self.assertEqual(audit.detect_unused_heavy_plugins(ws, sp_dir, threshold=8), [])
            pf_exc = run_script("sp-preflight.py", [str(ws), "--plugin-root", str(sp_dir), "--strict"])
            self.assertEqual(pf_exc.returncode, 0, pf_exc.stdout + pf_exc.stderr)

    def test_session_start_unseen_radar_badge_and_helper_extraction(self) -> None:
        radar = _load_script("sp_radar_badge", "_sp_radar.py")
        hooks = _load_script("sp_session_hooks_badge", "_sp_session_hooks.py")
        self.assertTrue(callable(getattr(radar, "build_update_reminder", None)))
        self.assertTrue(callable(getattr(radar, "build_unseen_radar_badge", None)))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pr = root / "plugins" / "spec-pipeline"
            (pr / "config").mkdir(parents=True)
            bundled_path = pr / "config" / "last-update.json"
            bundled_raw = json.dumps({"lastCheckedDate": "2026-12-20", "seenUrls": []})
            bundled_path.write_text(bundled_raw, encoding="utf-8")
            dd = root / "sp-data"
            dd.mkdir()
            ws = root / "ws"
            ws.mkdir()

            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0}}
            before_files = sorted(str(p.relative_to(pr)) for p in pr.rglob("*"))

            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                # Missing radar-latest.md -> silent
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")
                out_none = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_none["injectSteps"][0]["systemMessage"])

                radar_md = "\n".join([
                    "## Antigravity & AI-Dev Radar",
                    "- Last checked: `2026-12-20`",
                    "- Releases JSON: https://example.test/releases.json",
                    "",
                    "#### Feed A (2 new)",
                    "- [2026-12-26] [Release One](https://example.test/r1) - first item",
                    "- [2026-12-27] [Release Two](https://example.test/r2) - second item",
                    "- [2026-12-26] [Release One Dup](https://example.test/r1) - duplicate url",
                    "",
                    "#### Broken Feed [ERROR]",
                    "- URLError: failed fetching https://example.test/err - [Err Link](https://example.test/err-link)",
                    "",
                    "### Search-Only Sources",
                    "- `s1` (Src): https://example.test/search | query: `test`",
                    "- [Search Item](https://example.test/search-item)",
                    "",
                ])
                (dd / "radar-latest.md").write_text(radar_md, encoding="utf-8")

                # Unseen items -> main SessionStart emits zero-token user_markdown badge
                out = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                sm = out["injectSteps"][0]["systemMessage"]
                self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
                self.assertNotIn("radar-latest.md", sm["systemMessage"])
                md = sm["metadata"]["user_markdown"]
                self.assertIn("2 unseen items", md)
                self.assertIn("radar-latest.md", md)
                self.assertIn("/sp-update", md)

                # Subagent/worker emits {}
                self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, True), {})

                # Partially seen via seenUrls -> singular noun
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-20", "seenUrls": ["https://example.test/r1"]}),
                    encoding="utf-8",
                )
                badge_one = radar.build_unseen_radar_badge(pr)
                self.assertIn("1 unseen item", badge_one)
                self.assertNotIn("items", badge_one)

                # All seen via seenUrls -> silent
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-20", "seenUrls": ["https://example.test/r1", "https://example.test/r2"]}),
                    encoding="utf-8",
                )
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")
                out_seen = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_seen["injectSteps"][0]["systemMessage"])

                # All seen via newer lastCheckedDate -> silent
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-28", "seenUrls": []}),
                    encoding="utf-8",
                )
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")
                out_newer = hooks.handle_session_start({"workspacePaths": [str(ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_newer["injectSteps"][0]["systemMessage"])

                # Undated item shows until added to seenUrls
                (dd / "radar-latest.md").write_text(
                    "#### Feed U (1 new)\n- [Undated Note](https://example.test/u1) - info\n",
                    encoding="utf-8",
                )
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-28", "seenUrls": []}),
                    encoding="utf-8",
                )
                self.assertIn("1 unseen item", radar.build_unseen_radar_badge(pr))
                (dd / "last-update.json").write_text(
                    json.dumps({"lastCheckedDate": "2026-12-28", "seenUrls": ["https://example.test/u1"]}),
                    encoding="utf-8",
                )
                self.assertEqual(radar.build_unseen_radar_badge(pr), "")

            # SEC-001: plugin root never mutated
            after_files = sorted(str(p.relative_to(pr)) for p in pr.rglob("*"))
            self.assertEqual(before_files, after_files)
            self.assertEqual(bundled_path.read_text(encoding="utf-8"), bundled_raw)

        hooks_loc = len((PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(hooks_loc, 770)

    def test_local_deploy_drift_detector_session_start_and_portfolio(self) -> None:
        import ast

        radar = _load_script("sp_radar_drift", "_sp_radar.py")
        hooks = _load_script("sp_session_hooks_drift", "_sp_session_hooks.py")
        audit = _load_script("sp_harness_audit_drift", "_sp_harness_audit.py")

        for fn_name in ("parse_local_deploy", "detect_local_deploy_drift", "build_local_drift_badge", "format_local_drift_cell"):
            self.assertTrue(callable(getattr(radar, fn_name, None)), f"Missing helper: {fn_name}")

        def _snapshot(base: Path) -> dict[str, bytes]:
            return {
                fp.relative_to(base).as_posix(): fp.read_bytes()
                for fp in sorted(base.rglob("*"))
                if fp.is_file()
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # Missing / unconfigured / fenced / malformed AGENTS.md
            empty_repo = root / "empty"
            empty_repo.mkdir()
            self.assertIsNone(radar.parse_local_deploy(empty_repo / "AGENTS.md"))
            self.assertEqual(radar.detect_local_deploy_drift(empty_repo)["status"], "UNCONFIGURED")
            self.assertEqual(radar.build_local_drift_badge(empty_repo), "")

            fenced_repo = root / "fenced"
            fenced_repo.mkdir()
            (fenced_repo / "AGENTS.md").write_text(
                "# Fenced\n```md\n- **Local-Deploy:** `scripts/sync.sh` -> `/tmp/nope`\n```\n"
                "~~~\nLocal-Deploy: make install -> /tmp/nope2\n~~~\n"
                "- **Local-Deploy:** missing-arrow-here\n"
                "- **Local-Deploy:** scripts/sync.sh ->   \n",
                encoding="utf-8",
            )
            self.assertIsNone(radar.parse_local_deploy(fenced_repo / "AGENTS.md"))

            # Directory mode: parse, MISSING, SYNCED (with ignored entries), DRIFT (mod/add/extra)
            dir_repo = root / "dir-repo"
            dir_target = root / "dir-target"
            (dir_repo / "scripts").mkdir(parents=True)
            (dir_repo / "docs").mkdir(parents=True)
            (dir_repo / ".git").mkdir()
            (dir_repo / ".vscode").mkdir()
            (dir_repo / "__pycache__").mkdir()
            (dir_repo / ".pytest_cache").mkdir()
            (dir_repo / "AGENTS.md").write_text(
                f"# DirRepo\n- **Project-Code:** `DIR`\n- **Local-Deploy:** `scripts/sync.sh` -> `{dir_target}`\n",
                encoding="utf-8",
            )
            (dir_repo / "scripts" / "app.py").write_text("print('v1')\n", encoding="utf-8")
            (dir_repo / "docs" / "PLAN.md").write_text("# Plan src\n", encoding="utf-8")
            (dir_repo / ".DS_Store").write_bytes(b"src-ds")
            (dir_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (dir_repo / ".vscode" / "settings.json").write_text("{}\n", encoding="utf-8")
            (dir_repo / "__pycache__" / "app.pyc").write_bytes(b"\x00\x01")
            (dir_repo / ".pytest_cache" / "README.md").write_text("cache\n", encoding="utf-8")

            parsed_dir = radar.parse_local_deploy(dir_repo / "AGENTS.md")
            self.assertEqual(parsed_dir["mode"], "dir")
            self.assertEqual(parsed_dir["cmd"], "scripts/sync.sh")
            self.assertEqual(parsed_dir["target"], str(dir_target))

            # Whole RHS in backticks also parses cleanly
            inline_agents = root / "inline_agents.md"
            inline_agents.write_text(f"- Local-Deploy: `scripts/sync.sh -> {dir_target}`\n", encoding="utf-8")
            self.assertEqual(radar.parse_local_deploy(inline_agents)["target"], str(dir_target))

            with mock.patch("subprocess.run", side_effect=AssertionError("no subprocess")), mock.patch(
                "subprocess.Popen", side_effect=AssertionError("no subprocess")
            ):
                # Missing target directory
                miss = radar.detect_local_deploy_drift(dir_repo)
                self.assertEqual(miss["status"], "MISSING")
                self.assertEqual(miss["driftCount"], 0)
                self.assertEqual(radar.format_local_drift_cell(miss), "MISSING")

                # Synced target with differing ignored metadata/caches
                (dir_target / "scripts").mkdir(parents=True)
                (dir_target / "docs").mkdir(parents=True)
                (dir_target / "AGENTS.md").write_bytes((dir_repo / "AGENTS.md").read_bytes())
                (dir_target / "scripts" / "app.py").write_bytes((dir_repo / "scripts" / "app.py").read_bytes())
                (dir_target / ".deploy-meta.json").write_text('{"version":"1.0"}\n', encoding="utf-8")
                (dir_target / "docs" / "PLAN.md").write_text("# Plan dst\n", encoding="utf-8")
                (dir_target / ".DS_Store").write_bytes(b"dst-ds")

                synced = radar.detect_local_deploy_drift(dir_repo)
                self.assertEqual(synced["status"], "SYNCED")
                self.assertEqual(synced["driftCount"], 0)
                self.assertEqual(synced["driftedFiles"], [])
                self.assertEqual(radar.format_local_drift_cell(synced), "SYNCED")
                self.assertEqual(radar.build_local_drift_badge(dir_repo), "")

                # Modified + source-only + target-only -> DRIFT(3)
                (dir_repo / "scripts" / "app.py").write_text("print('v2')\n", encoding="utf-8")
                (dir_repo / "scripts" / "new.py").write_text("x = 1\n", encoding="utf-8")
                (dir_target / "stale.txt").write_text("old\n", encoding="utf-8")
                before_dir = _snapshot(root)
                drifted = radar.detect_local_deploy_drift(dir_repo)
                self.assertEqual(drifted["status"], "DRIFT")
                self.assertEqual(drifted["driftCount"], 3)
                self.assertEqual(drifted["driftedFiles"], ["scripts/app.py", "scripts/new.py", "stale.txt"])
                self.assertEqual(radar.format_local_drift_cell(drifted), "DRIFT(3)")
                self.assertEqual(_snapshot(root), before_dir)

            # File-pair mode: single and comma-separated pairs + traversal guard
            pair_repo = root / "pair-repo"
            pair_dst = root / "pair-dst"
            pair_repo.mkdir()
            (pair_repo / "a.py").write_text("A = 1\n", encoding="utf-8")
            (pair_repo / "b.py").write_text("B = 1\n", encoding="utf-8")
            outside_secret = root / "outside.py"
            outside_secret.write_text("SECRET = 1\n", encoding="utf-8")
            (pair_repo / "AGENTS.md").write_text(
                f"# PairRepo\n- **Project-Code:** `PAIR`\n"
                f"- **Local-Deploy:** `./install.sh` -> `a.py:{pair_dst / 'a.py'}`, `b.py:{pair_dst / 'b.py'}`\n",
                encoding="utf-8",
            )
            parsed_pairs = radar.parse_local_deploy(pair_repo / "AGENTS.md")
            self.assertEqual(parsed_pairs["mode"], "pairs")
            self.assertEqual(len(parsed_pairs["pairs"]), 2)

            # All destinations missing -> MISSING
            self.assertEqual(radar.detect_local_deploy_drift(pair_repo)["status"], "MISSING")

            # One synced, one missing -> DRIFT(1)
            pair_dst.mkdir()
            (pair_dst / "a.py").write_text("A = 1\n", encoding="utf-8")
            p_one_miss = radar.detect_local_deploy_drift(pair_repo)
            self.assertEqual(p_one_miss["status"], "DRIFT")
            self.assertEqual(p_one_miss["driftCount"], 1)
            self.assertEqual(p_one_miss["driftedFiles"], ["b.py"])

            # Both synced -> SYNCED
            (pair_dst / "b.py").write_text("B = 1\n", encoding="utf-8")
            self.assertEqual(radar.detect_local_deploy_drift(pair_repo)["status"], "SYNCED")

            # One modified -> DRIFT(1)
            (pair_dst / "b.py").write_text("B = 2\n", encoding="utf-8")
            p_mod = radar.detect_local_deploy_drift(pair_repo)
            self.assertEqual(p_mod["status"], "DRIFT")
            self.assertEqual(p_mod["driftCount"], 1)
            self.assertEqual(p_mod["driftedFiles"], ["b.py"])

            # Single file pair (no comma) + relative src traversal rejected safely
            trav_repo = root / "trav-repo"
            trav_repo.mkdir()
            (trav_repo / "AGENTS.md").write_text(
                f"- Local-Deploy: `./sync.sh` -> `../outside.py:{pair_dst / 'outside.py'}`\n",
                encoding="utf-8",
            )
            (pair_dst / "outside.py").write_text("SECRET = 1\n", encoding="utf-8")
            self.assertEqual(radar.parse_local_deploy(trav_repo / "AGENTS.md")["mode"], "pairs")
            trav_res = radar.detect_local_deploy_drift(trav_repo)
            self.assertEqual(trav_res["status"], "DRIFT")
            self.assertEqual(trav_res["driftCount"], 1)

            # SessionStart badge integration (zero-token user_markdown ONLY on drift/missing)
            pr = root / "plugins" / "spec-pipeline"
            (pr / "config").mkdir(parents=True)
            (pr / "config" / "last-update.json").write_text(json.dumps({"lastCheckedDate": "2026-12-28"}), encoding="utf-8")
            dd = root / "sp-data"
            dd.mkdir()
            policy = {"limits": {"enableMcpCheck": False, "updateReminderDays": 0}}
            with mock.patch.dict(os.environ, {"PLUGIN_DATA": str(dd)}, clear=False):
                # Synced -> no metadata badge
                ok_ws = root / "ok-ws"
                ok_dst = root / "ok-dst"
                ok_ws.mkdir()
                ok_dst.mkdir()
                (ok_ws / "AGENTS.md").write_text(
                    f"- **Local-Deploy:** `./sync.sh` -> `{ok_dst}`\n", encoding="utf-8"
                )
                (ok_dst / "AGENTS.md").write_bytes((ok_ws / "AGENTS.md").read_bytes())
                out_ok = hooks.handle_session_start({"workspacePaths": [str(ok_ws)]}, policy, pr, False)
                self.assertNotIn("metadata", out_ok["injectSteps"][0]["systemMessage"])

                # Drifted -> user_markdown badge, skeleton <= 600 B and clean
                out_drift = hooks.handle_session_start({"workspacePaths": [str(dir_repo)]}, policy, pr, False)
                sm = out_drift["injectSteps"][0]["systemMessage"]
                self.assertLessEqual(len(sm["systemMessage"].encode("utf-8")), 600)
                self.assertNotIn("Local deploy", sm["systemMessage"])
                md = sm["metadata"]["user_markdown"]
                self.assertIn("3 files", md)
                self.assertIn("scripts/sync.sh", md)

                # Singular noun for 1 drifted file
                self.assertIn("1 file", radar.build_local_drift_badge(pair_repo))
                self.assertNotIn("1 files", radar.build_local_drift_badge(pair_repo))

                # Missing target -> badge emitted
                miss_ws = root / "miss-ws"
                miss_ws.mkdir()
                (miss_ws / "AGENTS.md").write_text(
                    f"- **Local-Deploy:** `./setup.sh` -> `{root / 'absent'}`\n", encoding="utf-8"
                )
                out_miss = hooks.handle_session_start({"workspacePaths": [str(miss_ws)]}, policy, pr, False)
                miss_md = out_miss["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
                self.assertIn("missing", miss_md.lower())
                self.assertIn("./setup.sh", miss_md)

                # Subagent skipped
                self.assertEqual(hooks.handle_session_start({"workspacePaths": [str(dir_repo)]}, policy, pr, True), {})

            # Portfolio integration: Installed column & localDeploy JSON field (zero subprocess, read-only)
            p_roots = root / "portfolio"
            p_roots.mkdir()
            r_unconf = p_roots / "r-unconf"
            (r_unconf / "tests").mkdir(parents=True)
            (r_unconf / "AGENTS.md").write_text("- **Project-Code:** `UNC`\n", encoding="utf-8")
            (r_unconf / "app.py").write_text("X = 1\n", encoding="utf-8")
            (r_unconf / "tests" / "test_ok.py").write_text("import unittest\n", encoding="utf-8")

            r_sync = p_roots / "r-sync"
            t_sync = root / "t-sync"
            r_sync.mkdir()
            t_sync.mkdir()
            (r_sync / "AGENTS.md").write_text(f"- **Project-Code:** `SYN`\n- **Local-Deploy:** `./s.sh` -> `{t_sync}`\n", encoding="utf-8")
            (t_sync / "AGENTS.md").write_bytes((r_sync / "AGENTS.md").read_bytes())

            r_drift = p_roots / "r-drift"
            t_drift = root / "t-drift"
            r_drift.mkdir()
            t_drift.mkdir()
            (r_drift / "AGENTS.md").write_text(f"- **Project-Code:** `DRF`\n- **Local-Deploy:** `./d.sh` -> `{t_drift}`\n", encoding="utf-8")
            (r_drift / "one.py").write_text("1\n", encoding="utf-8")
            (r_drift / "two.py").write_text("2\n", encoding="utf-8")
            (t_drift / "AGENTS.md").write_bytes((r_drift / "AGENTS.md").read_bytes())

            r_miss = p_roots / "r-miss"
            r_miss.mkdir()
            (r_miss / "AGENTS.md").write_text(f"- **Project-Code:** `MIS`\n- **Local-Deploy:** `./m.sh` -> `{root / 'no-such-target'}`\n", encoding="utf-8")

            before_port = _snapshot(p_roots)
            with mock.patch("subprocess.run", side_effect=AssertionError("no subprocess")), mock.patch(
                "subprocess.Popen", side_effect=AssertionError("no subprocess")
            ):
                rep = audit.collect_portfolio_report([p_roots])
                md_port = audit.format_portfolio_markdown(rep)
            self.assertEqual(_snapshot(p_roots), before_port)
            by_name = {r["name"]: r for r in rep["repos"]}
            self.assertEqual(by_name["r-unconf"]["localDeploy"]["status"], "UNCONFIGURED")
            self.assertTrue(by_name["r-unconf"]["gates"]["full"])
            self.assertEqual(by_name["r-sync"]["localDeploy"]["status"], "SYNCED")
            self.assertEqual(by_name["r-drift"]["localDeploy"]["status"], "DRIFT")
            self.assertEqual(by_name["r-drift"]["localDeploy"]["driftCount"], 2)
            self.assertEqual(by_name["r-miss"]["localDeploy"]["status"], "MISSING")
            self.assertIn("| Installed |", md_port)
            self.assertIn("| `r-unconf` | `UNC` | `-` | - |", md_port)
            self.assertIn("| `r-sync` | `SYN` | `-` | SYNCED |", md_port)
            self.assertIn("| `r-drift` | `DRF` | `-` | DRIFT(2) |", md_port)
            self.assertIn("| `r-miss` | `MIS` | `-` | MISSING |", md_port)
            self.assertEqual(radar.format_local_drift_cell(None), "-")
            self.assertEqual(radar.format_local_drift_cell({"status": "UNKNOWN"}), "-")

        # SEC-005: no hardcoded deploy/hook names, no subprocess, no writes in drift helpers, script count = 23
        radar_src = (PLUGIN_ROOT / "scripts" / "_sp_radar.py").read_text(encoding="utf-8")
        for forbidden in ("deploy-local.sh", "hooks.json", "agy-security-guard"):
            self.assertNotIn(forbidden, radar_src)
        radar_tree = ast.parse(radar_src)
        for node in radar_tree.body:
            if isinstance(node, ast.Import):
                self.assertNotIn("subprocess", [a.name for a in node.names])
            if isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "subprocess")
            if isinstance(node, ast.FunctionDef) and node.name in {
                "parse_local_deploy",
                "detect_local_deploy_drift",
                "build_local_drift_badge",
                "format_local_drift_cell",
            }:
                seg = ast.get_source_segment(radar_src, node) or ""
                for write_tok in ("atomic_write_text", "write_text", "write_bytes", ".unlink(", "os.remove"):
                    self.assertNotIn(write_tok, seg)

        # Script count & LOC caps
        py_scripts = sorted((PLUGIN_ROOT / "scripts").glob("*.py"))
        self.assertEqual(len(py_scripts), 23)
        for sp in py_scripts:
            self.assertLessEqual(len(sp.read_text(encoding="utf-8").splitlines()), 800, f"{sp.name} > 800 LOC")
        self.assertLessEqual(len(radar_src.splitlines()), 680)
        self.assertLessEqual(len((PLUGIN_ROOT / "scripts" / "_sp_session_hooks.py").read_text(encoding="utf-8").splitlines()), 750)
        self.assertLessEqual(len((PLUGIN_ROOT / "scripts" / "_sp_harness_audit.py").read_text(encoding="utf-8").splitlines()), 650)
        self.assertLessEqual(len((PLUGIN_ROOT / "scripts" / "sp-update.py").read_text(encoding="utf-8").splitlines()), 580)

    def test_mcp_parser_ssot_and_session_hooks_reexports(self) -> None:
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        import _sp_common as common
        hooks = _load_script("sp_hooks_mcp_ssot", "_sp_session_hooks.py")
        for sym in (
            "FENCE_RE",
            "MCP_LINE_RE",
            "parse_declared_mcp_plugins_from_lines",
            "parse_declared_mcp_plugins",
        ):
            self.assertIs(getattr(hooks, sym), getattr(common, sym), f"_sp_session_hooks.{sym}")
        self.assertEqual(
            common.parse_declared_mcp_plugins_from_lines([
                "# Agents",
                "```md",
                "MCP: ignored-in-fence",
                "```",
                "- **MCP:** `site-db`, github (readonly) # note",
                "Required-MCP: none, site-db, cloudflare",
            ]),
            ["site-db", "github", "cloudflare"],
        )
        with tempfile.TemporaryDirectory() as td:
            agents = Path(td) / "AGENTS.md"
            self.assertEqual(common.parse_declared_mcp_plugins(agents), [])
            agents.write_text("# Agents\nMCP: `alpha-mcp`, beta-mcp\n", encoding="utf-8")
            self.assertEqual(common.parse_declared_mcp_plugins(agents), ["alpha-mcp", "beta-mcp"])
            self.assertEqual(hooks.parse_declared_mcp_plugins(agents), ["alpha-mcp", "beta-mcp"])


if __name__ == "__main__":
    unittest.main()
