#!/usr/bin/env python3
"""Create a handoff Antigravity conversation via Connect JSON and optionally archive the source."""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_session_hooks import load_model_registry, load_raw_model_limits  # noqa: E402

LOOPBACK_RE = re.compile(r"^(\[::1\]|localhost|127\.0\.0\.1):([0-9]{1,5})$", re.IGNORECASE)
SANDBOX_ERRNOS = {errno.EPERM, errno.EACCES, errno.ECONNREFUSED}


class HandoffError(Exception):
    """Structured handoff failure carrying optional sandbox retry guidance."""

    def __init__(self, message: str, *, sandbox_hint: bool = False) -> None:
        super().__init__(message)
        self.sandbox_hint = sandbox_hint


def scrub_secret(text: str, secret: str) -> str:
    """Remove any occurrence of the CSRF token from output or error strings."""
    return text.replace(secret, "[REDACTED]") if secret else text


def validate_ls_address(raw: str) -> str:
    """Validate strict loopback host:port without scheme, path, or whitespace."""
    if not raw or raw != raw.strip() or any(ch.isspace() for ch in raw):
        raise HandoffError("Invalid ls_address: whitespace or empty value is not allowed.")
    if "://" in raw or any(ch in raw for ch in ("/", "?", "#", "@")):
        raise HandoffError("Invalid ls_address: scheme, path, userinfo, or query is not allowed.")
    m = LOOPBACK_RE.match(raw)
    if not m:
        raise HandoffError("Invalid ls_address: host must be localhost, 127.0.0.1, or [::1].")
    host_raw, port_raw = m.group(1), m.group(2)
    port = int(port_raw)
    if str(port) != port_raw or not (1 <= port <= 65535):
        raise HandoffError("Invalid ls_address: port must be in 1..65535.")
    host = "localhost" if host_raw.lower() == "localhost" else host_raw
    return f"{host}:{port}"


def dedupe_tags(raw_tags: list[str] | None) -> list[str]:
    """Deduplicate --tag values while preserving order and always including 'handoff'."""
    seen: set[str] = set()
    tags: list[str] = []
    for item in [*(raw_tags or []), "handoff"]:
        tag = item.strip()
        if tag and tag not in seen:
            seen.add(tag)
            tags.append(tag)
    return tags


def _is_sandbox_os_error(exc: BaseException | None) -> bool:
    """Detect connection-refused or permission errors that warrant a BypassSandbox=true hint."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, (ConnectionRefusedError, PermissionError)) or (isinstance(cur, OSError) and cur.errno in SANDBOX_ERRNOS):
            return True
        cur = getattr(cur, "reason", None) if isinstance(cur, urllib.error.URLError) else cur.__cause__
    return False


def resolve_handoff_model(plugin_root: Path, explicit_model: str | None = None, data_dir: Path | None = None) -> str:
    """Resolve handoff model strictly from --model or limits.models.handoff and map via handoffSlugMap."""
    raw: Any = None
    if explicit_model is None:
        try:
            models = load_raw_model_limits(plugin_root, data_dir=data_dir)
        except ValueError as exc:
            raise HandoffError(str(exc)) from exc
        raw = models.get("handoff")
    try:
        registry = load_model_registry(plugin_root, data_dir=data_dir)
    except ValueError as exc:
        raise HandoffError(str(exc)) from exc
    valid_names: frozenset[str] = registry["validDisplayNames"]
    slug_map: dict[str, str] = registry["handoffSlugMap"]
    if explicit_model is not None:
        val = explicit_model.strip()
        if not val or val not in valid_names:
            raise HandoffError(
                f"Invalid --model {explicit_model!r}; set a valid model from limits.models / limits.modelRegistry."
            )
    else:
        val = raw.strip() if isinstance(raw, str) else ""
        if not val or val not in valid_names:
            raise HandoffError(
                f"Missing or invalid limits.models.handoff ({raw!r}); configure a valid model in config/guard-policy.json under limits.models / limits.modelRegistry."
            )
    slug = slug_map.get(val)
    if not isinstance(slug, str) or not slug.strip():
        raise HandoffError(
            f"Unmapped model {val!r} in limits.modelRegistry.handoffSlugMap; configure its CreateConversation slug in config/guard-policy.json under limits.models / limits.modelRegistry."
        )
    return slug.strip()


def post_connect_json(url: str, token: str, payload: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    """POST a Connect-JSON payload to the local Antigravity Language Server."""
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": token,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
        except (OSError, ValueError):
            err_body = ""
        detail = f": {err_body}" if err_body else ""
        raise HandoffError(scrub_secret(f"HTTP {exc.code} calling {url}{detail}", token), sandbox_hint=(exc.code == 403)) from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise HandoffError(scrub_secret(f"Request failed for {url}: {exc}", token), sandbox_hint=_is_sandbox_os_error(exc)) from exc

    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise HandoffError(scrub_secret(f"Invalid JSON response from {url}: {exc}", token)) from exc
    if not isinstance(parsed, dict):
        raise HandoffError("Unexpected non-object JSON response from server.")
    return parsed


def extract_conversation_id(resp: dict[str, Any]) -> str:
    """Extract created conversation ID across Connect JSON response shapes."""
    candidates = [resp]
    if isinstance(resp.get("conversation"), dict):
        candidates.append(resp["conversation"])
    for obj in candidates:
        for key in ("conversationId", "id", "conversation_id"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _read_prompt(ns: argparse.Namespace) -> str:
    """Load prompt text from --prompt or --prompt-file and require non-empty content."""
    if ns.prompt_file:
        try:
            text = Path(ns.prompt_file).read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise HandoffError(f"Failed to read --prompt-file: {exc}") from exc
    else:
        text = ns.prompt or ""
    if not text.strip():
        raise HandoffError("Prompt text must not be empty.")
    return text


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Create an Antigravity handoff conversation.")
    ap.add_argument("--title", required=True, help="Title for the new conversation.")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--prompt-file", help="Path to UTF-8 handoff prompt file.")
    grp.add_argument("--prompt", help="Inline handoff prompt text.")
    ap.add_argument("--model", default=None, help="Target model name (default: limits.models.handoff).")
    ap.add_argument("--tag", action="append", help="Repeatable conversation tag ('handoff' always included).")
    ap.add_argument("--archive-source", action="store_true", help="Archive source conversation after creation.")
    ap.add_argument("--project-id", default="", help="Override ANTIGRAVITY_PROJECT_ID.")
    ap.add_argument("--source-id", default="", help="Override ANTIGRAVITY_CONVERSATION_ID.")
    ap.add_argument("--ls-address", default="", help="Override ANTIGRAVITY_LS_ADDRESS (loopback host:port).")
    ap.add_argument("--dry-run", action="store_true", help="Print Connect request preview without HTTP calls.")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    return ap


def _emit_error(message: str, token: str, *, sandbox_hint: bool = False) -> int:
    clean = scrub_secret(message, token)
    if sandbox_hint:
        clean = f"{clean} Retry with BypassSandbox=true if blocked by sandbox."
    print(clean, file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    ns = _build_parser().parse_args(argv)
    token = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    raw_addr = (ns.ls_address or os.environ.get("ANTIGRAVITY_LS_ADDRESS", "")).strip()
    project_id = (ns.project_id or os.environ.get("ANTIGRAVITY_PROJECT_ID", "")).strip()
    source_id = (ns.source_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "")).strip()

    title = ns.title.strip()
    if not title:
        return _emit_error("--title must not be empty.", token)

    try:
        plugin_root = Path(os.environ.get("PLUGIN_ROOT") or SCRIPT_DIR.parent).resolve()
        raw_data_dir = os.environ.get("PLUGIN_DATA", "").strip()
        data_dir = Path(raw_data_dir) if raw_data_dir else None
        model = resolve_handoff_model(plugin_root, ns.model, data_dir=data_dir)
        prompt_text = _read_prompt(ns)
        addr = validate_ls_address(raw_addr) if (raw_addr or not ns.dry_run) else "<ANTIGRAVITY_LS_ADDRESS>"
    except HandoffError as exc:
        return _emit_error(str(exc), token, sandbox_hint=exc.sandbox_hint)

    create_url = f"http://{addr}/product.v1.ConversationService/CreateConversation"
    update_url = f"http://{addr}/product.v1.ConversationService/UpdateConversation"
    create_body: dict[str, Any] = {
        "title": title,
        "model": model,
        "tags": dedupe_tags(ns.tag),
        "prompt": [{"text": prompt_text}],
    }
    if project_id:
        create_body["projectId"] = project_id

    if ns.dry_run:
        preview: dict[str, Any] = {
            "dryRun": True,
            "url": create_url,
            "headers": {"Content-Type": "application/json", "Connect-Protocol-Version": "1", "x-antigravity-csrf-token": "[REDACTED]"},
            "body": create_body,
        }
        if ns.archive_source:
            preview["archiveUrl"] = update_url
            preview["archiveBody"] = {"conversationId": source_id or "<missing>", "annotations": {"archived": True}}
        print(scrub_secret(json.dumps(preview, indent=None if ns.json else 2), token))
        return 0

    if not token:
        return _emit_error("Missing required ANTIGRAVITY_CSRF_TOKEN environment variable.", token)

    try:
        created = post_connect_json(create_url, token, create_body)
    except HandoffError as exc:
        return _emit_error(str(exc), token, sandbox_hint=exc.sandbox_hint)

    conv_id = extract_conversation_id(created)
    if not conv_id:
        return _emit_error("CreateConversation response missing conversation ID.", token)

    archived, warning = False, ""
    if ns.archive_source:
        if not source_id:
            warning = "Warning: source conversation ID missing; skipped archiving."
        else:
            try:
                post_connect_json(update_url, token, {"conversationId": source_id, "annotations": {"archived": True}})
                archived = True
            except HandoffError as exc:
                warning = f"Warning: failed to archive source conversation: {exc}"

    link = f"[{title}](conversation://{conv_id})"
    if warning:
        print(scrub_secret(warning, token), file=sys.stderr)
    if ns.json:
        out: dict[str, Any] = {"ok": True, "dryRun": False, "conversationId": conv_id, "title": title, "link": link, "archived": archived}
        if warning:
            out["warning"] = scrub_secret(warning, token)
        print(scrub_secret(json.dumps(out), token))
    else:
        print(scrub_secret(link, token))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
