#!/usr/bin/env python3
"""AI-dev radar feed fetcher, delta filter, and mutable update-state helpers (stdlib only)."""

from __future__ import annotations

import email.utils
import html
import json
import os
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime
from pathlib import Path
from typing import Any

from _sp_common import atomic_write_text, safe_read_text, strip_fenced_blocks

MAX_FEED_BYTES = 5_242_880
MAX_RADAR_BADGE_BYTES = 262_144
MAX_SEEN_URLS = 200
MAX_SUMMARY_CHARS = 220
HTML_TAG_RE = re.compile(r"<[^>]+>")
ISO_DATE_RE = re.compile(r"(?<!\d)(20\d\d-\d\d-\d\d)(?!\d)")
MD_HEADING_RE = re.compile(r"^##\s+(.+)$")
RADAR_ITEM_RE = re.compile(r"^\s*-\s+(?:\[(\d{4}-\d{2}-\d{2})\]\s+)?\[(.+?)\]\((https?://[^)\s]+)\)")
SEARCH_SECTION_RE = re.compile(r"^###\s+Search-Only Sources\b", re.IGNORECASE)
REAL_PLUGIN_ROOT = Path.home() / ".gemini" / "config" / "plugins" / "spec-pipeline"


def resolve_data_dir(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit
    raw = os.environ.get("PLUGIN_DATA", "").strip()
    return Path(raw) if raw else (Path.home() / ".gemini" / "antigravity" / "sp-data")


def _should_use_mutable_state(plugin_root: Path, data_dir: Path | None) -> bool:
    if data_dir is not None:
        return True
    if os.environ.get("PLUGIN_DATA", "").strip():
        return True
    try:
        return plugin_root.resolve() == REAL_PLUGIN_ROOT.resolve()
    except OSError:
        return False


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return loaded if isinstance(loaded, dict) else None
    except (OSError, ValueError):
        return None


def _normalize_date(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    m = ISO_DATE_RE.search(text)
    if m:
        candidate = m.group(1)
        try:
            date.fromisoformat(candidate)
            return candidate
        except ValueError:
            pass
    try:
        dt = email.utils.parsedate_to_datetime(text)
        if isinstance(dt, datetime):
            return dt.date().isoformat()
    except (TypeError, ValueError, IndexError):
        pass
    return ""


def resolve_plugin_version(plugin_root: Path) -> str:
    """Read current plugin version from <plugin_root>/plugin.json without mutating files."""
    manifest = _read_json_dict(plugin_root / "plugin.json")
    if manifest:
        ver = str(manifest.get("version") or "").strip()
        if ver:
            return ver
    return ""


USER_AGENT = f"Mozilla/5.0 (compatible; spec-pipeline-updater/{resolve_plugin_version(Path(__file__).resolve().parent.parent) or '0.0.0'})"


def _with_current_version(state: dict[str, Any], plugin_root: Path) -> dict[str, Any]:
    out = dict(state)
    current_ver = resolve_plugin_version(plugin_root)
    if current_ver:
        out["pluginVersion"] = current_ver
    return out


def load_update_state(plugin_root: Path, data_dir: Path | None = None) -> tuple[dict[str, Any], str]:
    """Load newer state between mutable sp-data/last-update.json and bundled config/last-update.json."""
    bundled_path = plugin_root / "config" / "last-update.json"
    bundled = _read_json_dict(bundled_path)
    mutable_path: Path | None = None
    mutable: dict[str, Any] | None = None
    if _should_use_mutable_state(plugin_root, data_dir):
        mutable_path = resolve_data_dir(data_dir) / "last-update.json"
        mutable = _read_json_dict(mutable_path)

    if mutable is None and bundled is None:
        return {}, ""
    if mutable is not None and bundled is None:
        return _with_current_version(mutable, plugin_root), str(mutable_path)
    if mutable is None and bundled is not None:
        return _with_current_version(bundled, plugin_root), str(bundled_path)

    assert mutable is not None and bundled is not None and mutable_path is not None
    m_date = _normalize_date(str(mutable.get("lastCheckedDate") or ""))
    b_date = _normalize_date(str(bundled.get("lastCheckedDate") or ""))
    if m_date >= b_date:
        return _with_current_version(mutable, plugin_root), str(mutable_path)
    return _with_current_version(bundled, plugin_root), str(bundled_path)


def save_update_state(state: dict[str, Any], data_dir: Path | None = None, plugin_root: Path | None = None) -> Path:
    """Persist mutable update state atomically to <data_dir>/last-update.json."""
    target = resolve_data_dir(data_dir) / "last-update.json"
    deduped: list[str] = []
    seen_set: set[str] = set()
    for raw_u in state.get("seenUrls") or []:
        u = str(raw_u).strip()
        if u and u not in seen_set:
            seen_set.add(u)
            deduped.append(u)
    resolved_ver = resolve_plugin_version(plugin_root) if plugin_root is not None else ""
    payload = {
        "schema": "spec-pipeline-update-state",
        "pluginVersion": resolved_ver or str(state.get("pluginVersion") or "5.0.0"),
        "lastCheckedDate": str(state.get("lastCheckedDate") or date.today().isoformat()),
        "lastAntigravityAppVersion": str(state.get("lastAntigravityAppVersion") or ""),
        "seenUrls": deduped[-MAX_SEEN_URLS:],
        "notes": str(state.get("notes") or ""),
    }
    atomic_write_text(target, json.dumps(payload, indent=2, ensure_ascii=True) + "\n")
    return target


def load_sources(plugin_root: Path) -> list[dict[str, Any]]:
    src_path = plugin_root / "config" / "update-sources.json"
    data = _read_json_dict(src_path)
    if not data:
        return []
    raw_list = data.get("sources")
    if not isinstance(raw_list, list):
        return []
    return [item for item in raw_list if isinstance(item, dict) and item.get("id")]


def _clean_text(raw: str, limit: int = MAX_SUMMARY_CHARS) -> str:
    if not raw:
        return ""
    unescaped = html.unescape(raw)
    stripped = HTML_TAG_RE.sub(" ", unescaped)
    compact = " ".join(stripped.split())
    if len(compact) <= limit:
        return compact
    return compact[: max(0, limit - 3)].rstrip() + "..."


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()


def _matches_keywords(text: str, keywords: list[str]) -> bool:
    if not keywords:
        return True
    low = text.lower()
    for kw in keywords:
        k = str(kw).strip().lower()
        if not k:
            continue
        if len(k) <= 3:
            if re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", low):
                return True
        elif k in low:
            return True
    return False


def _parse_xml_root(raw_text: str, close_tag: str, suffix: str) -> ET.Element:
    try:
        return ET.fromstring(raw_text)
    except ET.ParseError:
        cut = raw_text.rfind(close_tag)
        if cut == -1:
            raise
        return ET.fromstring(raw_text[: cut + len(close_tag)] + suffix)


def _parse_feed_entries(
    raw_text: str, entry_tag: str, close_tag: str, suffix: str, pub_tags: tuple[str, ...], desc_tags: tuple[str, ...], atom: bool = False
) -> list[dict[str, Any]]:
    root = _parse_xml_root(raw_text, close_tag, suffix)
    items: list[dict[str, Any]] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != entry_tag:
            continue
        title = link = pub = desc = ""
        cats: list[str] = []
        for child in elem:
            ct, txt = _local_tag(child.tag), (child.text or "").strip()
            if ct == "title" and not title:
                title = _clean_text(txt, 160)
            elif ct == "link" and (atom or not link):
                if not atom:
                    link = txt
                elif (href := str(child.attrib.get("href") or "").strip()):
                    rel = str(child.attrib.get("rel") or "alternate").strip().lower()
                    if rel in ("alternate", "") or not link:
                        link = href
            elif ct in pub_tags and not pub:
                pub = txt
            elif ct in desc_tags and not desc:
                desc = txt
            elif ct == "category":
                term = (str(child.attrib.get("term") or txt).strip() if atom else txt)
                if term:
                    cats.append(term)
        items.append({
            "title": title,
            "url": link,
            "date": _normalize_date(pub),
            "summary": _clean_text(desc),
            "_matchText": f"{title} {desc} {' '.join(cats)}",
        })
    return items


def _parse_rss(raw_text: str) -> list[dict[str, Any]]:
    return _parse_feed_entries(raw_text, "item", "</item>", "</channel></rss>", ("pubdate", "date"), ("description", "encoded"))


def _parse_atom(raw_text: str) -> list[dict[str, Any]]:
    return _parse_feed_entries(raw_text, "entry", "</entry>", "</feed>", ("updated", "published"), ("summary", "content"), atom=True)


def _parse_releases_json(raw_text: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    loaded = json.loads(raw_text)
    meta: dict[str, Any] = {"latestAppVersion": "", "latestByProduct": {}}
    if not isinstance(loaded, dict):
        return [], meta
    latest = loaded.get("latest")
    if isinstance(latest, dict):
        by_prod: dict[str, str] = {}
        for prod, info in latest.items():
            if isinstance(info, dict) and info.get("version"):
                by_prod[str(prod)] = f"{info['version']} ({info.get('date', '')})"
        meta["latestByProduct"] = by_prod
        hub = latest.get("hub")
        if isinstance(hub, dict) and hub.get("version"):
            meta["latestAppVersion"] = str(hub["version"])
    items: list[dict[str, Any]] = []
    for rel in loaded.get("releases") or []:
        if not isinstance(rel, dict):
            continue
        prod = str(rel.get("product") or "").strip()
        ver = str(rel.get("version") or "").strip()
        desc = str(rel.get("description") or rel.get("summary") or "").strip()
        rel_url = str(rel.get("url") or "").strip()
        if rel_url.startswith("/"):
            rel_url = "https://antigravity.google" + rel_url
        title = f"{prod} {ver}: {desc}".strip(": ")
        items.append({
            "title": _clean_text(title, 160),
            "url": rel_url,
            "date": _normalize_date(str(rel.get("date") or "")),
            "summary": _clean_text(str(rel.get("summary") or desc)),
            "_matchText": f"{prod} {ver} {desc}",
        })
    return items, meta


def _parse_markdown_changelog(raw_text: str, source_url: str) -> list[dict[str, Any]]:
    lines = raw_text.splitlines()
    sections: list[tuple[str, list[str]]] = []
    cur_head = ""
    cur_body: list[str] = []
    for ln in lines:
        m = MD_HEADING_RE.match(ln)
        if m:
            if cur_head:
                sections.append((cur_head, cur_body))
            cur_head = m.group(1).strip()
            cur_body = []
        elif cur_head:
            cur_body.append(ln)
    if cur_head:
        sections.append((cur_head, cur_body))

    items: list[dict[str, Any]] = []
    for head, body in sections:
        dt = _normalize_date(head) or _normalize_date(" ".join(body[:3]))
        summary = ""
        for bl in body:
            s = bl.strip()
            if s.startswith(("- ", "* ")):
                summary = s[2:].strip()
                break
        anchor = re.sub(r"[^a-z0-9]+", "-", head.lower()).strip("-")[:48]
        url = f"{source_url}#{anchor}" if anchor and "#" not in source_url else source_url
        items.append({
            "title": _clean_text(head, 160),
            "url": url,
            "date": dt,
            "summary": _clean_text(summary),
            "_matchText": f"{head} {summary}",
        })
    return items


def parse_feed_items(raw_text: str, fetch_method: str, source: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    method = fetch_method.lower()
    if method == "rss":
        return _parse_rss(raw_text), {}
    if method == "atom":
        return _parse_atom(raw_text), {}
    if method == "json":
        return _parse_releases_json(raw_text)
    if method == "markdown":
        return _parse_markdown_changelog(raw_text, str(source.get("url") or "")), {}
    return [], {}


def filter_delta_items(
    items: list[dict[str, Any]],
    since_date: str,
    seen_urls: set[str],
    keywords: list[str],
    max_items: int = 5,
    fetch_method: str = "",
) -> list[dict[str, Any]]:
    """Keep unseen, keyword-matching items with date >= since_date (cap dateless markdown entries)."""
    out: list[dict[str, Any]] = []
    norm_since = _normalize_date(since_date)
    cap = max_items
    for item in items:
        url = str(item.get("url") or "").strip()
        if url and url in seen_urls:
            continue
        item_date = str(item.get("date") or "")
        if norm_since and item_date and item_date < norm_since:
            continue
        match_text = str(item.get("_matchText") or f"{item.get('title', '')} {item.get('summary', '')}")
        if not _matches_keywords(match_text, keywords):
            continue
        if not item_date and fetch_method.lower() == "markdown":
            cap = min(cap, 2)
        out.append({
            "title": str(item.get("title") or ""),
            "url": url,
            "date": item_date,
            "summary": str(item.get("summary") or ""),
        })
        if len(out) >= cap:
            break
    return out


def fetch_radar(
    plugin_root: Path,
    since_date: str,
    seen_urls: set[str],
    do_fetch: bool,
    max_per_source: int = 5,
    timeout: int = 8,
) -> dict[str, Any]:
    sources = load_sources(plugin_root)
    feed_sources = [s for s in sources if str(s.get("fetchMethod") or "").lower() != "search" and s.get("feedUrl")]
    search_sources = [
        {
            "id": str(s.get("id")),
            "name": str(s.get("name") or s.get("id")),
            "tier": int(s.get("tier") or 2),
            "url": str(s.get("url") or ""),
            "searchQuery": str(s.get("searchQuery") or s.get("name") or ""),
        }
        for s in sources
        if str(s.get("fetchMethod") or "").lower() == "search"
    ]

    if not do_fetch:
        return {
            "fetchStatus": "skipped (pass --fetch to fetch feeds)",
            "sourcesCount": len(sources),
            "feedSourcesCount": len(feed_sources),
            "okCount": 0,
            "errorCount": 0,
            "totalNewItems": 0,
            "latestAppVersion": "",
            "latestByProduct": {},
            "feedResults": [],
            "searchSources": search_sources,
        }

    feed_results: list[dict[str, Any]] = []
    ok_count = 0
    err_count = 0
    total_new = 0
    latest_app_version = ""
    latest_by_product: dict[str, str] = {}

    for src in feed_sources:
        sid = str(src.get("id"))
        method = str(src.get("fetchMethod") or "").lower()
        feed_url = str(src.get("feedUrl") or "")
        keywords = list(src.get("keywords") or []) if isinstance(src.get("keywords"), list) else []
        try:
            req = urllib.request.Request(feed_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_bytes = resp.read(MAX_FEED_BYTES + 1)
            raw_text = raw_bytes[:MAX_FEED_BYTES].decode("utf-8", errors="replace")
            parsed, meta = parse_feed_items(raw_text, method, src)
            if meta.get("latestAppVersion"):
                latest_app_version = str(meta["latestAppVersion"])
            if isinstance(meta.get("latestByProduct"), dict) and meta["latestByProduct"]:
                latest_by_product = dict(meta["latestByProduct"])
            delta = filter_delta_items(
                parsed,
                since_date=since_date,
                seen_urls=seen_urls,
                keywords=keywords,
                max_items=max_per_source,
                fetch_method=method,
            )
            ok_count += 1
            total_new += len(delta)
            feed_results.append({
                "id": sid,
                "name": str(src.get("name") or sid),
                "tier": int(src.get("tier") or 2),
                "url": str(src.get("url") or ""),
                "status": "ok",
                "totalParsed": len(parsed),
                "items": delta,
                "error": "",
            })
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, ET.ParseError) as exc:
            err_count += 1
            err_msg = f"{type(exc).__name__}: {str(exc)[:120]}"
            feed_results.append({
                "id": sid,
                "name": str(src.get("name") or sid),
                "tier": int(src.get("tier") or 2),
                "url": str(src.get("url") or ""),
                "status": "error",
                "totalParsed": 0,
                "items": [],
                "error": err_msg,
            })
            if src.get("fallbackSearch"):
                search_sources.append({
                    "id": sid,
                    "name": str(src.get("name") or sid) + " (fallback)",
                    "tier": int(src.get("tier") or 1),
                    "url": str(src.get("url") or ""),
                    "searchQuery": str(src.get("searchQuery") or src.get("name") or ""),
                })

    status = "ok" if err_count == 0 else ("partial" if ok_count > 0 else "offline/blocked - use search_web or BypassSandbox")
    return {
        "fetchStatus": status,
        "sourcesCount": len(sources),
        "feedSourcesCount": len(feed_sources),
        "okCount": ok_count,
        "errorCount": err_count,
        "totalNewItems": total_new,
        "latestAppVersion": latest_app_version,
        "latestByProduct": latest_by_product,
        "feedResults": feed_results,
        "searchSources": search_sources,
    }


def build_update_reminder(plugin_root: Path, limits: dict[str, Any], data_dir: Path | None = None) -> str:
    """Return a zero-token user_markdown reminder when last /sp-update check is stale."""
    rem_days = limits.get("updateReminderDays", 14)
    if not isinstance(rem_days, int) or isinstance(rem_days, bool) or rem_days <= 0:
        return ""
    state, _ = load_update_state(plugin_root, data_dir=data_dir)
    norm_date = _normalize_date(str(state.get("lastCheckedDate") or ""))
    if not norm_date:
        return ""
    try:
        age_days = (date.today() - date.fromisoformat(norm_date)).days
    except ValueError:
        return ""
    if age_days >= rem_days:
        return (
            f"**Spec Pipeline reminder:** Last `/sp-update` check was {age_days}d ago - "
            "run `/sp-update` when convenient to review token efficiency and Antigravity updates."
        )
    return ""


def build_unseen_radar_badge(plugin_root: Path, data_dir: Path | None = None) -> str:
    """Return a zero-token user_markdown badge when radar-latest.md holds unseen items."""
    if not _should_use_mutable_state(plugin_root, data_dir):
        return ""
    radar_path = resolve_data_dir(data_dir) / "radar-latest.md"
    if not radar_path.is_file():
        return ""
    try:
        with radar_path.open("rb") as fh:
            raw = fh.read(MAX_RADAR_BADGE_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return ""

    state, _ = load_update_state(plugin_root, data_dir=data_dir)
    seen_urls = {str(u).strip() for u in (state.get("seenUrls") or []) if str(u).strip()}
    last_checked = _normalize_date(str(state.get("lastCheckedDate") or ""))

    unseen_urls: set[str] = set()
    in_search = False
    in_error = False
    for line in raw.splitlines():
        if SEARCH_SECTION_RE.match(line):
            in_search = True
            in_error = False
            continue
        if line.startswith(("## ", "### ")):
            in_search = False
            in_error = False
            continue
        if line.startswith("#### "):
            in_error = "[ERROR]" in line
            continue
        if in_search or in_error:
            continue
        m = RADAR_ITEM_RE.match(line)
        if not m:
            continue
        raw_dt, _title, url = m.groups()
        if url in seen_urls or url in unseen_urls:
            continue
        item_date = _normalize_date(raw_dt) if raw_dt else ""
        if last_checked and item_date and item_date < last_checked:
            continue
        unseen_urls.add(url)

    if not unseen_urls:
        return ""
    noun = "item" if len(unseen_urls) == 1 else "items"
    return (
        f"**AI-Dev Radar:** {len(unseen_urls)} unseen {noun} in `radar-latest.md` - "
        "run `/sp-update` to review and mark checked."
    )


LOCAL_DEPLOY_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*Local-Deploy(?::\*\*|\*\*:)|`Local-Deploy(?::`|`:)|Local-Deploy:)\s*(.+)$", re.IGNORECASE
)
LOCAL_DEPLOY_SKIP_DIRS = frozenset({".git", ".vscode", "__pycache__", ".pytest_cache"})
LOCAL_DEPLOY_SKIP_FILES = frozenset({".DS_Store", ".deploy-meta.json"})
LOCAL_DEPLOY_SKIP_RELS = frozenset({"docs/PLAN.md"})


def _unwrap_span(raw: str) -> str:
    v = raw.strip()
    return v[1:-1].strip() if len(v) >= 2 and v[0] == v[-1] == "`" and v.count("`") == 2 else v


def parse_local_deploy(agents_path: Path) -> dict[str, Any] | None:
    """Parse Local-Deploy: <cmd> -> <target> from AGENTS.md outside fenced blocks (read-only)."""
    if not agents_path.is_file() or (text := safe_read_text(agents_path)[0]) is None:
        return None
    for _lineno, raw in strip_fenced_blocks(text.lstrip("\ufeff").splitlines()):
        if not (m := LOCAL_DEPLOY_LINE_RE.match(raw)) or "->" not in (rhs := m.group(1).strip()):
            continue
        cmd_raw, target_raw = _unwrap_span(rhs).split("->", 1)
        cmd, target = _unwrap_span(cmd_raw), _unwrap_span(target_raw)
        if not cmd or not target:
            continue
        segs = [s for p in target.split(",") if (s := _unwrap_span(p))]
        pairs = []
        for s in segs:
            if ":" not in s:
                pairs = []
                break
            src, dst = (x.strip() for x in s.split(":", 1))
            if not src or not dst or (len(src) == 1 and src.isalpha() and dst.startswith(("\\", "/"))):
                pairs = []
                break
            pairs.append({"src": src, "dest": dst})
        if segs and len(pairs) == len(segs):
            return {"cmd": cmd, "target": target, "mode": "pairs", "pairs": pairs}
        if len(segs) == 1:
            return {"cmd": cmd, "target": segs[0], "mode": "dir", "pairs": []}
    return None


def _files_equal(src: Path, dst: Path) -> bool:
    try:
        if src.stat().st_size != dst.stat().st_size:
            return False
        with src.open("rb") as fa, dst.open("rb") as fb:
            while (a := fa.read(65_536)) == (b := fb.read(65_536)):
                if not a:
                    return True
        return False
    except OSError:
        return False


def _collect_deploy_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for cur, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in LOCAL_DEPLOY_SKIP_DIRS)
        for fname in sorted(filenames):
            if fname in LOCAL_DEPLOY_SKIP_FILES:
                continue
            full = Path(cur) / fname
            rel = full.relative_to(root).as_posix()
            if rel not in LOCAL_DEPLOY_SKIP_RELS and not full.is_symlink() and full.is_file():
                files[rel] = full
    return files


def detect_local_deploy_drift(repo_dir: Path) -> dict[str, Any]:
    """Read-only drift comparison for a repo's Local-Deploy target (zero writes, zero subprocesses)."""
    if (cfg := parse_local_deploy(repo_dir / "AGENTS.md")) is None:
        return {"configured": False, "status": "UNCONFIGURED", "cmd": "", "target": "", "mode": "", "driftCount": 0, "driftedFiles": []}
    base = {"configured": True, "cmd": cfg["cmd"], "target": cfg["target"], "mode": cfg["mode"]}
    drifted, repo_res = [], repo_dir.resolve()
    if cfg["mode"] == "pairs":
        any_dst = False
        for pair in cfg["pairs"]:
            src_raw, src_p, dst_p = pair["src"], Path(pair["src"]).expanduser(), Path(pair["dest"]).expanduser()
            src_rp = None if src_p.is_absolute() else repo_dir / src_p
            dst_rp = None if dst_p.is_absolute() else repo_dir / dst_p
            src_p, dst_p = (src_p if src_rp is None else src_rp.resolve()), (dst_p if dst_rp is None else dst_rp.resolve())
            src_ok, dst_ok = (src_rp is None or src_p.is_relative_to(repo_res)), (dst_rp is None or dst_p.is_relative_to(repo_res))
            src_lnk, dst_lnk = (src_p if src_rp is None else src_rp).is_symlink(), (dst_p if dst_rp is None else dst_rp).is_symlink()
            any_dst = any_dst or (dst_ok and dst_p.is_file())
            if not src_ok or not dst_ok or src_lnk or dst_lnk or not src_p.is_file() or not dst_p.is_file() or not _files_equal(src_p, dst_p):
                drifted.append(src_raw)
        if not any_dst:
            return {**base, "status": "MISSING", "driftCount": 0, "driftedFiles": []}
    else:
        tdir = Path(cfg["target"]).expanduser()
        if not tdir.is_absolute() and not (tdir := (repo_dir / tdir).resolve()).is_relative_to(repo_res):
            return {**base, "status": "DRIFT", "driftCount": 1, "driftedFiles": [cfg["target"]]}
        if not tdir.is_dir():
            return {**base, "status": "MISSING", "driftCount": 0, "driftedFiles": []}
        smap, dmap = _collect_deploy_files(repo_dir), _collect_deploy_files(tdir)
        drifted = [r for r in sorted(set(smap) | set(dmap)) if r not in smap or r not in dmap or not _files_equal(smap[r], dmap[r])]
    return {**base, "status": "DRIFT", "driftCount": len(drifted), "driftedFiles": drifted[:50]} if drifted else {**base, "status": "SYNCED", "driftCount": 0, "driftedFiles": []}


def build_local_drift_badge(workspace: Path) -> str:
    """Return a zero-token user_markdown badge only when Local-Deploy target is drifted or missing."""
    drift = detect_local_deploy_drift(workspace)
    if drift["status"] == "DRIFT":
        n = drift["driftCount"]
        return f"**Local deploy drift:** {n} {'file' if n == 1 else 'files'} out of sync with `{drift['target']}` - run `{drift['cmd']}` to update."
    if drift["status"] == "MISSING":
        return f"**Local deploy missing:** target `{drift['target']}` not found - run `{drift['cmd']}` to install."
    return ""


def format_local_drift_cell(drift: dict[str, Any] | None) -> str:
    """Format a Local-Deploy drift result as a compact portfolio table cell."""
    status = str(drift.get("status") or "UNCONFIGURED") if isinstance(drift, dict) else "UNCONFIGURED"
    if status == "DRIFT":
        return f"DRIFT({int(drift.get('driftCount') or 0)})" if isinstance(drift, dict) else "-"
    return status if status in ("SYNCED", "MISSING") else "-"
