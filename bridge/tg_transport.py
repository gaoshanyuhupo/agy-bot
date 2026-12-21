"""Telegram HTTP transport, 429 FloodWait cooldown tracking, sending/chunking, and command registration.

Standalone-capable flat module (no top-level `import bridge`). When wired into
`bridge/bridge.py`, call `bind_host(_BRIDGE_HOST)` so all mutable state
(`http_session`, `_http_session_lock`, `_TG_FLOOD_LOCK`, `_TG_FLOOD_UNTIL`,
`_TG_FLOOD_LOGGED_UNTIL`, `_cmd_reg_lock`, `_LAST_REGISTERED_CMD_*`,
`_cmd_reg_fail_streak`, `_cmd_reg_next_retry_ts`) remains a single source of
truth on `bridge.py` and all internal cross-calls resolve dynamically for
100% `mock.patch.object(bridge, ...)` compatibility.
"""

from __future__ import annotations

import datetime
import hashlib
import html as html_mod
import io
import json
import math
import os
import re
import threading
import time

import requests

_host = None

_DEFAULT_TG_FLOOD_GLOBAL_KEY = "__global__"
_DEFAULT_TG_SECRET_REDACT_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]{8,}")
_DEFAULT_POLL_BACKOFF_BASE = 2.0
_DEFAULT_POLL_BACKOFF_MAX = 30.0
_DEFAULT_UNJOINED_GROUP_ERR_MARKERS = (
    "chat not found",
    "bot was kicked",
    "bot is not a member",
    "chat was deactivated",
    "group chat was upgraded",
    "forbidden",
)


def bind_host(host):
    """Bind the runtime bridge host (`_BridgeGlobalsHost`) for lazy attribute resolution."""
    global _host
    _host = host
    return host


def _h(host=None):
    target = host if host is not None else _host
    if target is None:
        raise RuntimeError("tg_transport host is not bound; call bind_host(bridge_host) first")
    return target


def _host_attr(name, default=None, *, host=None):
    target = host if host is not None else _host
    if target is None:
        return default
    return getattr(target, name, default)


# ---------------------------------------------------------------- HTTP session pool
def _build_http_session():
    """Create a fresh requests.Session with bounded connection pooling."""
    req_mod = _host_attr("requests", requests)
    sess = req_mod.Session()
    adapter = req_mod.adapters.HTTPAdapter(pool_connections=8, pool_maxsize=16)
    sess.mount("https://", adapter)
    sess.mount("http://", adapter)
    return sess


def _reset_http_session(reason=None):
    """Atomically swap `http_session` without closing in-flight worker connections."""
    h = _h()
    new_sess = h._build_http_session()
    with h._http_session_lock:
        h.http_session = new_sess
    if reason:
        h.log("Rebuilt http_session connection pool (%s)" % reason)
    return new_sess


# ---------------------------------------------------------------- Telegram response & 429 helpers
def _sanitize_tg_log_text(raw, max_len=300):
    text = str(raw or "").replace("\r", " ").replace("\n", " ").strip()
    bot_token = _host_attr("BOT_TOKEN", "")
    if bot_token:
        text = text.replace(bot_token, "[REDACTED]")
    redact_re = _host_attr("_TG_SECRET_REDACT_RE", _DEFAULT_TG_SECRET_REDACT_RE)
    text = redact_re.sub("bot[REDACTED]", text)
    return text[:max_len]


def _is_tg_control_read_method(method):
    """Control-plane / read-only Bot API methods (getUpdates, getMe, getFile, ...) are never blocked."""
    m = str(method or "").strip()
    if not m:
        return True
    return m.startswith("get")


def _tg_json(resp):
    """Safely parse a Telegram HTTP response as a dict without raising on HTML/5xx bodies."""
    if resp is None:
        return {}
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _tg_ok(resp):
    tg_json_fn = _host_attr("_tg_json", _tg_json)
    return bool(tg_json_fn(resp).get("ok"))


def _tg_is_429(resp):
    if resp is None:
        return False
    if getattr(resp, "status_code", None) == 429:
        return True
    tg_json_fn = _host_attr("_tg_json", _tg_json)
    return tg_json_fn(resp).get("error_code") == 429


def _parse_positive_retry_after_int(raw):
    """Parse a positive finite retry_after value as int (>=1), rejecting bool/NaN/inf/<=0."""
    if raw is None or isinstance(raw, bool):
        return None
    val = None
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            val = float(s)
        except ValueError:
            try:
                from email.utils import parsedate_to_datetime

                dt = parsedate_to_datetime(s)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                val = (dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            except Exception:
                return None
    else:
        return None
    if not math.isfinite(val) or val <= 0:
        return None
    return max(1, int(math.ceil(val)))


def _tg_retry_after(resp):
    tg_is_429_fn = _host_attr("_tg_is_429", _tg_is_429)
    if not tg_is_429_fn(resp):
        return None
    tg_json_fn = _host_attr("_tg_json", _tg_json)
    parse_ra_fn = _host_attr("_parse_positive_retry_after_int", _parse_positive_retry_after_int)
    data = tg_json_fn(resp)
    params = data.get("parameters")
    has_raw_param = isinstance(params, dict) and ("retry_after" in params)
    raw_param = params.get("retry_after") if has_raw_param else None
    parsed = parse_ra_fn(raw_param)
    if parsed is not None:
        return parsed
    headers = getattr(resp, "headers", None)
    if headers is not None:
        hdr_val = None
        if hasattr(headers, "get"):
            hdr_val = headers.get("Retry-After")
            if hdr_val is None:
                hdr_val = headers.get("retry-after")
        if hdr_val is None and hasattr(headers, "items"):
            for k, v in headers.items():
                if str(k).lower() == "retry-after":
                    hdr_val = v
                    break
        parsed_hdr = parse_ra_fn(hdr_val)
        if parsed_hdr is not None:
            return parsed_hdr
    if has_raw_param and not isinstance(raw_param, bool) and isinstance(raw_param, (int, float)) and raw_param == 0:
        return 1
    return 2


def _tg_flood_key(chat_id=None):
    global_key = _host_attr("_TG_FLOOD_GLOBAL_KEY", _DEFAULT_TG_FLOOD_GLOBAL_KEY)
    if chat_id is None or isinstance(chat_id, bool):
        return global_key
    s = str(chat_id).strip()
    if not s:
        return global_key
    return f"chat:{s}"


def _tg_is_global_rate_limit(resp):
    tg_json_fn = _host_attr("_tg_json", _tg_json)
    desc = str(tg_json_fn(resp).get("description", "")).lower()
    return "global" in desc and ("limit" in desc or "too many" in desc)


def _tg_flood_remaining(chat_id=None, *, now=None):
    """Return remaining outbound FloodWait cooldown seconds for `chat_id` (or global)."""
    h = _h()
    time_mod = getattr(h, "time", time)
    cur = time_mod.monotonic() if now is None else float(now)
    global_key = h._TG_FLOOD_GLOBAL_KEY
    key = h._tg_flood_key(chat_id)
    check_keys = (key, global_key) if key != global_key else (global_key,)
    with h._TG_FLOOD_LOCK:
        rem = 0.0
        for ck in check_keys:
            until = h._TG_FLOOD_UNTIL.get(ck, 0.0)
            if until <= cur:
                if ck in h._TG_FLOOD_UNTIL:
                    h._TG_FLOOD_UNTIL.pop(ck, None)
                    h._TG_FLOOD_LOGGED_UNTIL.pop(ck, None)
            else:
                rem = max(rem, until - cur)
        return rem


def _tg_record_flood_wait(retry_after, *, chat_id=None, method="", resp=None, is_global=False):
    """Record full untruncated outbound FloodWait cooldown window in monotonic time and log warning."""
    h = _h()
    time_mod = getattr(h, "time", time)
    wait_s = h._parse_positive_retry_after_int(retry_after)
    if wait_s is None:
        wait_s = 2
    use_global = bool(is_global or (resp is not None and h._tg_is_global_rate_limit(resp)))
    global_key = h._TG_FLOOD_GLOBAL_KEY
    key = global_key if (use_global or chat_id is None) else h._tg_flood_key(chat_id)
    now = time_mod.monotonic()
    deadline = now + float(wait_s)
    should_log = False
    with h._TG_FLOOD_LOCK:
        prev = h._TG_FLOOD_UNTIL.get(key, 0.0)
        if deadline > prev:
            h._TG_FLOOD_UNTIL[key] = deadline
            last_logged = h._TG_FLOOD_LOGGED_UNTIL.get(key, 0.0)
            if deadline > last_logged + 0.5:
                h._TG_FLOOD_LOGGED_UNTIL[key] = deadline
                should_log = True
    if should_log:
        target = "global" if key == global_key else key
        err_snip = h._sanitize_tg_log_text(h._tg_json(resp).get("description", "")) if resp is not None else ""
        suffix = f" ({err_snip})" if err_snip else ""
        h.log(
            "WARNING: Telegram HTTP 429 FloodWait on %s [%s]: retry_after=%ss; pausing outbound calls%s"
            % (method or "outbound", target, wait_s, suffix)
        )
    return wait_s


def _tg_clear_flood_wait(chat_id=None):
    h = _h()
    with h._TG_FLOOD_LOCK:
        if chat_id is None:
            h._TG_FLOOD_UNTIL.clear()
            h._TG_FLOOD_LOGGED_UNTIL.clear()
        else:
            key = h._tg_flood_key(chat_id)
            h._TG_FLOOD_UNTIL.pop(key, None)
            h._TG_FLOOD_LOGGED_UNTIL.pop(key, None)


def _sleep_wait_429(seconds):
    return _h()._sleep_interruptible(seconds)


def _poll_backoff_seconds(streak):
    """Compute capped exponential backoff (2s -> 4s -> 8s -> 16s -> max 30s)."""
    if streak <= 0:
        return 0.0
    base = _host_attr("POLL_BACKOFF_BASE", _DEFAULT_POLL_BACKOFF_BASE)
    cap = _host_attr("POLL_BACKOFF_MAX", _DEFAULT_POLL_BACKOFF_MAX)
    return min(cap, base * (2 ** min(int(streak) - 1, 10)))


# ---------------------------------------------------------------- Telegram API transport
def tg(method, _timeout=None, _retry_429=True, _max_429_wait=12, **params):
    """Call Telegram Bot API with configurable timeout, interruptible 429 retry, and shared cooldown."""
    h = _h()
    if _team_runtime.current() and isinstance(params.get("reply_markup"), dict):
        params["reply_markup"] = _team_runtime.bind_callback_markup(h, params["reply_markup"])
    to = _timeout or h.DEFAULT_TIMEOUT
    is_read_ctrl = h._is_tg_control_read_method(method)
    chat_id = params.get("chat_id")
    expected_tid = params.get("message_thread_id")
    if _team_runtime.current() and method.startswith(("editMessage", "deleteMessage")):
        expected_tid = _team_runtime.current()["thread_id"]
    if not is_read_ctrl and h._tg_flood_remaining(chat_id) > 0:
        return None
    try:
        with _team_runtime.effect(h, chat_id=chat_id, thread_id=expected_tid):
            r = h.http_session.post(h.API + "/" + method, json=params, timeout=to)
        slept = 0.0
        for _ in range(2):
            if not h._tg_is_429(r) or not _retry_429:
                break
            wait_s = h._tg_retry_after(r) or 2
            if slept + wait_s > _max_429_wait:
                break
            h.log("tg %s hit 429 (retry_after=%ss); waiting to retry..." % (method, wait_s))
            if not h._sleep_wait_429(wait_s + 0.25):
                break
            slept += wait_s + 0.25
            with _team_runtime.effect(h, chat_id=chat_id, thread_id=expected_tid):
                r = h.http_session.post(h.API + "/" + method, json=params, timeout=to)
        if not is_read_ctrl and h._tg_is_429(r):
            wait_s = h._tg_retry_after(r) or 2
            h._tg_record_flood_wait(wait_s, chat_id=chat_id, method=method, resp=r)
        return r
    except (_team_runtime.TeamAccessRevoked, _team_runtime.SendOutcomeUnknown):
        raise
    except Exception as e:
        if _team_runtime.current():
            raise _team_runtime.SendOutcomeUnknown("Telegram outcome unknown") from None
        h.log("tg %s failed: %s" % (method, h._sanitize_tg_log_text(e)))
        return None


def tg_send_in_route(method, chat_id, thread_id=None, _timeout=None, _retry_429=True, _max_429_wait=12, **params):
    """Call Telegram Bot API targeting `chat_id` (and optional topic `thread_id`),
    retrying once without `message_thread_id` if the topic no longer exists and
    retrying without `reply_to_message_id` if Telegram returns 400 message not found.
    """
    h = _h()
    norm_tid = h._normalize_thread_id(thread_id)
    kw = dict(params)
    kw["chat_id"] = chat_id
    if norm_tid is not None:
        kw["message_thread_id"] = norm_tid
    if not kw.get("reply_to_message_id"):
        kw.pop("reply_to_message_id", None)
    else:
        kw["reply_to_message_id"] = int(kw["reply_to_message_id"])

    r = h.tg(method, _timeout=_timeout, _retry_429=_retry_429, _max_429_wait=_max_429_wait, **kw)
    if h._tg_is_429(r) or h._tg_flood_remaining(chat_id) > 0:
        return r
    if norm_tid is not None and r is not None:
        j = h._tg_json(r)
        if not _team_runtime.current() and not j.get("ok") and "thread not found" in str(j.get("description", "")).lower():
            h.log(
                "tg_send_in_route %s thread_id=%s failed (%s); retrying without thread_id"
                % (method, norm_tid, h._format_tg_err(r))
            )
            kw.pop("message_thread_id", None)
            r = h.tg(method, _timeout=_timeout, _retry_429=_retry_429, _max_429_wait=_max_429_wait, **kw)
            if h._tg_is_429(r) or h._tg_flood_remaining(chat_id) > 0:
                return r

    if kw.get("reply_to_message_id") and not h._tg_ok(r):
        j = h._tg_json(r)
        desc = str(j.get("description", "")).lower()
        status_code = getattr(r, "status_code", None)
        h.log(
            "tg_send_in_route %s reply_to_message_id=%s failed (%s)"
            % (method, kw.get("reply_to_message_id"), h._format_tg_err(r))
        )
        if status_code == 400 and (
            "message not found" in desc
            or "reply message not found" in desc
            or "message to be replied not found" in desc
            or "replied" in desc
        ):
            kw.pop("reply_to_message_id", None)
            r = h.tg(method, _timeout=_timeout, _retry_429=_retry_429, _max_429_wait=_max_429_wait, **kw)
            if not h._tg_ok(r):
                h.log("tg_send_in_route %s fallback without reply failed (%s)" % (method, h._format_tg_err(r)))
    elif not h._tg_ok(r):
        h.log("tg_send_in_route %s failed (%s)" % (method, h._format_tg_err(r)))
    return r


def send_file(chat_id, filepath, caption=None, thread_id=None, file_bytes: bytes | None = None):
    """Send document or photo (if image) via multipart/form-data.

    When `file_bytes` is provided, uploads directly from an in-memory `io.BytesIO`
    snapshot without opening `filepath` from disk (eliminates TOCTOU).
    """
    h = _h()
    if h._tg_flood_remaining(chat_id) > 0:
        return None
    filename = os.path.basename(filepath)
    ext = os.path.splitext(filename)[1].lower()
    is_image = ext in h.IMAGE_EXTS
    method = "sendPhoto" if is_image else "sendDocument"
    field = "photo" if is_image else "document"
    norm_tid = h._normalize_thread_id(thread_id)
    try:
        if file_bytes is not None:
            payload_bytes = bytes(file_bytes)
            if is_image and len(payload_bytes) > 9.5 * 1024 * 1024:
                method, field = "sendDocument", "document"
        else:
            payload_bytes = None
            if is_image and os.path.getsize(filepath) > 9.5 * 1024 * 1024:
                method, field = "sendDocument", "document"
        for attempt_tid in ((norm_tid,) if _team_runtime.current() else ((norm_tid, None) if norm_tid is not None else (None,))):
            data = {"chat_id": chat_id}
            if attempt_tid is not None:
                data["message_thread_id"] = attempt_tid
            if caption:
                data["caption"] = caption[:1024]
            if payload_bytes is not None:
                with io.BytesIO(payload_bytes) as bio:
                    files = {field: (filename, bio)}
                    r = h.http_session.post(h.API + "/" + method, data=data, files=files, timeout=(10, 120))
            else:
                with open(filepath, "rb") as f:
                    files = {field: (filename, f)}
                    r = h.http_session.post(h.API + "/" + method, data=data, files=files, timeout=(10, 120))
            if h._tg_is_429(r):
                wait_s = h._tg_retry_after(r) or 2
                h._tg_record_flood_wait(wait_s, chat_id=chat_id, method=method, resp=r)
                return r
            if attempt_tid is not None and r is not None:
                j = h._tg_json(r)
                if not _team_runtime.current() and not j.get("ok") and "thread not found" in str(j.get("description", "")).lower():
                    continue
            return r
    except (_team_runtime.TeamAccessRevoked, _team_runtime.SendOutcomeUnknown):
        raise
    except Exception as e:
        if _team_runtime.current():
            raise _team_runtime.SendOutcomeUnknown("Telegram outcome unknown") from None
        h.log("send_file %s failed: %s" % (filepath, h._sanitize_tg_log_text(e)))
        return None


def send_media_group(chat_id, filepaths, caption=None, thread_id=None):
    """Send 2..10 static images in a single Telegram album (`sendMediaGroup`).
    Returns True if accepted by Telegram, else False so caller can fall back per-file.
    """
    h = _h()
    if h._tg_flood_remaining(chat_id) > 0:
        return False
    paths = list(filepaths or [])[:10]
    if len(paths) < 2:
        return False
    norm_tid = h._normalize_thread_id(thread_id)
    media_items = []
    files = {}
    opened = []
    try:
        for idx, fp in enumerate(paths):
            key = f"file_{idx}"
            fobj = open(fp, "rb")
            opened.append(fobj)
            files[key] = (os.path.basename(fp), fobj)
            item = {"type": "photo", "media": f"attach://{key}"}
            if idx == 0 and caption:
                item["caption"] = caption[:1024]
            media_items.append(item)

        data = {
            "chat_id": chat_id,
            "media": json.dumps(media_items, ensure_ascii=False),
        }
        if norm_tid is not None:
            data["message_thread_id"] = norm_tid
        r = h.http_session.post(h.API + "/sendMediaGroup", data=data, files=files, timeout=(10, 120))
        if r is not None:
            if h._tg_is_429(r):
                wait_s = h._tg_retry_after(r) or 2
                h._tg_record_flood_wait(wait_s, chat_id=chat_id, method="sendMediaGroup", resp=r)
                return False
            j = h._tg_json(r)
            if j.get("ok"):
                return True
            if not _team_runtime.current() and norm_tid is not None and "thread not found" in str(j.get("description", "")).lower():
                data.pop("message_thread_id", None)
                for fobj in opened:
                    fobj.seek(0)
                r2 = h.http_session.post(h.API + "/sendMediaGroup", data=data, files=files, timeout=(10, 120))
                if h._tg_is_429(r2):
                    wait_s = h._tg_retry_after(r2) or 2
                    h._tg_record_flood_wait(wait_s, chat_id=chat_id, method="sendMediaGroup", resp=r2)
                    return False
                if h._tg_ok(r2):
                    return True
            h.log(
                "sendMediaGroup rejected (%s); will fallback per-file"
                % h._sanitize_tg_log_text(j.get("description", r.status_code))
            )
    except (_team_runtime.TeamAccessRevoked, _team_runtime.SendOutcomeUnknown):
        raise
    except Exception as e:
        if _team_runtime.current():
            raise _team_runtime.SendOutcomeUnknown("Telegram outcome unknown") from None
        h.log("sendMediaGroup error: %s" % h._sanitize_tg_log_text(e))
    finally:
        for fobj in opened:
            try:
                fobj.close()
            except Exception:
                pass
    return False


# ---------------------------------------------------------------- Scoped bot command registration
def _is_unjoined_group_cleanup_error(resp):
    """Return True only when Telegram explicitly reports the bot is not in / cannot access a group chat."""
    if resp is None:
        return False
    status_code = getattr(resp, "status_code", None)
    tg_json_fn = _host_attr("_tg_json", _tg_json)
    markers = _host_attr("_UNJOINED_GROUP_ERR_MARKERS", _DEFAULT_UNJOINED_GROUP_ERR_MARKERS)
    data = tg_json_fn(resp)
    desc = str(data.get("description") or "").strip().lower()
    if status_code == 403:
        return True
    if status_code == 400 and desc and any(marker in desc for marker in markers):
        return True
    return False


def commands_signature(private_commands, group_commands) -> str:
    """Deterministic SHA-256 signature of command menu definitions for cache invalidation."""
    payload = {
        "private": list(private_commands or ()),
        "group": list(group_commands or ()),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


def register_bot_commands(force=False):
    """Register scoped Telegram command menus: full menu in DMs, clean team-only menu in groups."""
    h = _h()
    time_mod = getattr(h, "time", time)
    role = h._current_bot_role()
    groups_enabled = h._is_groups_enabled()
    cmd_sig = commands_signature(h._PRIVATE_COMMANDS, h._GROUP_TEAM_COMMANDS)
    with h._cmd_reg_lock:
        if (
            not force
            and h._LAST_REGISTERED_CMD_ROLE == role
            and h._LAST_REGISTERED_CMD_GROUPS == groups_enabled
            and getattr(h, "_LAST_REGISTERED_CMD_SIG", None) == cmd_sig
        ):
            return True
        # Invalidate any prior cached state before calling Telegram APIs so a failed/aborted
        # forced refresh always triggers a real retry on the next non-forced call.
        h._LAST_REGISTERED_CMD_ROLE = None
        h._LAST_REGISTERED_CMD_GROUPS = None
        h._LAST_REGISTERED_CMD_SIG = None
        max_retry_after = 0

        def _track_429(resp):
            nonlocal max_retry_after
            ra = h._tg_retry_after(resp)
            if ra:
                max_retry_after = max(max_retry_after, int(ra))
            return resp

        try:
            # Clear broad/legacy fallback scopes & per-chat overrides (both group & private)
            # so stale per-chat menus never shadow `all_private_chats` or `all_group_chats`.
            res_def = _track_429(h.tg("deleteMyCommands", _timeout=15, scope={"type": "default"}))
            ok_def = h._tg_ok(res_def)
            _track_429(h.tg("deleteMyCommands", _timeout=15, scope={"type": "all_chat_administrators"}))
            ok_cleanup = True
            for cid in sorted(h.ALLOWED):
                try:
                    cid_int = int(cid)
                except Exception:
                    continue
                if cid_int != 0:
                    res_chat = _track_429(
                        h.tg("deleteMyCommands", _timeout=15, scope={"type": "chat", "chat_id": cid_int})
                    )
                    if not h._tg_ok(res_chat):
                        if cid_int < 0 and h._is_unjoined_group_cleanup_error(res_chat):
                            h.log(
                                "register_bot_commands skipping cleanup for unjoined group %s (%s)"
                                % (cid_int, h._format_tg_err(res_chat))
                            )
                            continue
                        ok_cleanup = False
                    res_admin = _track_429(
                        h.tg("deleteMyCommands", _timeout=15, scope={"type": "chat_administrators", "chat_id": cid_int})
                    )
                    if cid_int < 0 and not h._tg_ok(res_admin):
                        if h._is_unjoined_group_cleanup_error(res_admin):
                            h.log(
                                "register_bot_commands skipping admin cleanup for unjoined group %s (%s)"
                                % (cid_int, h._format_tg_err(res_admin))
                            )
                        else:
                            ok_cleanup = False

            res_priv = _track_429(
                h.tg(
                    "setMyCommands",
                    _timeout=15,
                    commands=h._PRIVATE_COMMANDS,
                    scope={"type": "all_private_chats"},
                )
            )
            ok_priv = h._tg_ok(res_priv)
            if groups_enabled and role in ("coordinator", "peer"):
                res_grp = _track_429(
                    h.tg(
                        "setMyCommands",
                        _timeout=15,
                        commands=h._GROUP_TEAM_COMMANDS,
                        scope={"type": "all_group_chats"},
                    )
                )
                ok_grp = h._tg_ok(res_grp)
                grp_cnt = len(h._GROUP_TEAM_COMMANDS)
            else:
                res_grp = _track_429(
                    h.tg(
                        "deleteMyCommands",
                        _timeout=15,
                        scope={"type": "all_group_chats"},
                    )
                )
                ok_grp = h._tg_ok(res_grp)
                grp_cnt = 0

            if ok_def and ok_cleanup and ok_priv and ok_grp:
                h._LAST_REGISTERED_CMD_ROLE = role
                h._LAST_REGISTERED_CMD_GROUPS = groups_enabled
                h._LAST_REGISTERED_CMD_SIG = cmd_sig
                h._cmd_reg_fail_streak = 0
                h._cmd_reg_next_retry_ts = 0.0
                h.log(
                    "Bot commands registered (role=%s, groups=%s, dm=%d, group=%d)"
                    % (role, "on" if groups_enabled else "off", len(h._PRIVATE_COMMANDS), grp_cnt)
                )
                return True
            h._cmd_reg_fail_streak += 1
            backoff_s = min(300.0, 30.0 * (2 ** min(h._cmd_reg_fail_streak - 1, 4)))
            wait_s = max(backoff_s, float(max_retry_after + 2) if max_retry_after else 0.0)
            h._cmd_reg_next_retry_ts = time_mod.time() + wait_s
            h.log(
                "register_bot_commands incomplete (role=%s, groups=%s, def=%s, cleanup=%s, priv=%s, grp=%s, retry_in=%ds)"
                % (role, "on" if groups_enabled else "off", ok_def, ok_cleanup, ok_priv, ok_grp, int(wait_s))
            )
            return False
        except Exception as e:
            h._cmd_reg_fail_streak += 1
            backoff_s = min(300.0, 30.0 * (2 ** min(h._cmd_reg_fail_streak - 1, 4)))
            h._cmd_reg_next_retry_ts = time_mod.time() + backoff_s
            h.log("register_bot_commands failed: %s (retry_in=%ds)" % (e, int(backoff_s)))
            return False


def register_bot_commands_async(force=True):
    h = _h()
    threading.Thread(target=h.register_bot_commands, kwargs={"force": force}, daemon=True).start()


# ---------------------------------------------------------------- Message sending & rich chunking
def _extract_msg_id(resp):
    if isinstance(resp, int) and not isinstance(resp, bool):
        return resp
    if isinstance(resp, dict):
        if resp.get("ok"):
            return (resp.get("result") or {}).get("message_id")
        return resp.get("message_id")
    tg_json_fn = _host_attr("_tg_json", _tg_json)
    j = tg_json_fn(resp)
    if j.get("ok"):
        return (j.get("result") or {}).get("message_id")
    return None


def _format_tg_err(resp):
    """Format Telegram API failure without falling into `bool(requests.Response)` 4xx falsiness."""
    if resp is None:
        return "network"
    sanitize_fn = _host_attr("_sanitize_tg_log_text", _sanitize_tg_log_text)
    return f"HTTP {resp.status_code}: {sanitize_fn(getattr(resp, 'text', '') or '', max_len=300)}"


def send(
    chat_id,
    text,
    parse_mode=None,
    reply_markup=None,
    thread_id=None,
    _max_429_wait=45,
    reply_to_message_id=None,
    disable_web_page_preview=False,
):
    """Send text with chunking and HTML parse fallback if needed. Returns last message_id."""
    h = _h()
    text = (text or "(empty response)").strip() or "(empty response)"
    last_mid = None
    for i in range(0, len(text), 4000):
        if h._tg_flood_remaining(chat_id) > 0:
            break
        chunk = text[i : i + 4000]
        is_first = i == 0
        is_last = i + 4000 >= len(text)
        kw = {"text": chunk}
        if parse_mode:
            kw["parse_mode"] = parse_mode
        if reply_markup and is_last:
            kw["reply_markup"] = reply_markup
        if reply_to_message_id and is_first:
            kw["reply_to_message_id"] = reply_to_message_id
        if disable_web_page_preview:
            kw["disable_web_page_preview"] = True
            kw["link_preview_options"] = {"is_disabled": True}
        r = h.tg_send_in_route("sendMessage", chat_id, thread_id=thread_id, _max_429_wait=_max_429_wait, **kw)
        mid = h._extract_msg_id(r)
        if not mid and (h._tg_is_429(r) or h._tg_flood_remaining(chat_id) > 0):
            h.log("send aborted due to 429 FloodWait cooldown: %s" % h._format_tg_err(r))
            break
        if not mid and parse_mode == "HTML":
            desc = str(h._tg_json(r).get("description", "")).lower()
            if "parse entities" in desc or "can't find end" in desc or "byte offset" in desc:
                h.log("send HTML failed (%s), retrying plain text" % h._format_tg_err(r))
                plain_kw = {"text": re.sub(r"<[^>]+>", "", html_mod.unescape(chunk))[:4090] or chunk[:4090]}
                if reply_markup and is_last:
                    plain_kw["reply_markup"] = reply_markup
                if reply_to_message_id and is_first:
                    plain_kw["reply_to_message_id"] = reply_to_message_id
                if disable_web_page_preview:
                    plain_kw["disable_web_page_preview"] = True
                    plain_kw["link_preview_options"] = {"is_disabled": True}
                r = h.tg_send_in_route(
                    "sendMessage", chat_id, thread_id=thread_id, _max_429_wait=_max_429_wait, **plain_kw
                )
                mid = h._extract_msg_id(r)
                if not mid and (h._tg_is_429(r) or h._tg_flood_remaining(chat_id) > 0):
                    h.log("send plain fallback aborted due to 429 FloodWait cooldown: %s" % h._format_tg_err(r))
                    break
        if mid:
            last_mid = mid
        else:
            h.log("send failed: %s" % h._format_tg_err(r))
    return last_mid


def send_rich_chunk(
    chat_id,
    chunk,
    prefix_html="",
    footer_html="",
    reply_markup=None,
    thread_id=None,
    _max_429_wait=65,
    reply_to_message_id=None,
):
    """Send a single markdown chunk as HTML, returning (msg_id, sent_html_or_none)."""
    h = _h()
    if h._tg_flood_remaining(chat_id) > 0:
        return None, None
    rendered = h.md_to_html(chunk)
    full_html = prefix_html + rendered + footer_html
    if full_html and len(full_html) <= 4090:
        params = {
            "text": full_html,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        if reply_markup:
            params["reply_markup"] = reply_markup
        if reply_to_message_id:
            params["reply_to_message_id"] = reply_to_message_id
        r = h.tg_send_in_route("sendMessage", chat_id, thread_id=thread_id, _max_429_wait=_max_429_wait, **params)
        mid = h._extract_msg_id(r)
        if mid:
            return mid, full_html
        if h._tg_is_429(r) or h._tg_flood_remaining(chat_id) > 0:
            h.log("send_rich_chunk aborted due to 429 FloodWait cooldown: %s" % h._format_tg_err(r))
            return None, None
        h.log("send_rich_chunk HTML failed: %s, falling back to plain text" % h._format_tg_err(r))

    if h._tg_flood_remaining(chat_id) > 0:
        return None, None
    plain = chunk
    if footer_html:
        plain += "\n\n" + re.sub(r"<[^>]+>", "", html_mod.unescape(footer_html)).strip()
    kw = {"text": plain[:4090] or "(empty)"}
    if reply_markup:
        kw["reply_markup"] = reply_markup
    if reply_to_message_id:
        kw["reply_to_message_id"] = reply_to_message_id
    r = h.tg_send_in_route("sendMessage", chat_id, thread_id=thread_id, _max_429_wait=_max_429_wait, **kw)
    mid = h._extract_msg_id(r)
    if not mid:
        h.log("send_rich_chunk plain fallback failed: %s" % h._format_tg_err(r))
    return mid, None


def _rescue_deliver_text(chat_id, text, thread_id=None):
    """Save unsent reply text to BOT_OUTBOX_DIR and send as a document if sendMessage keeps failing."""
    h = _h()
    time_mod = getattr(h, "time", time)
    os.makedirs(h.BOT_OUTBOX_DIR, exist_ok=True)
    rescue_path = os.path.join(h.BOT_OUTBOX_DIR, f"reply_{int(time_mod.time())}.md")
    try:
        with open(rescue_path, "w", encoding="utf-8") as rf:
            rf.write(text)
    except Exception as e:
        h.log("_rescue_deliver_text write error: %s" % e)
        return None
    if h._tg_flood_remaining(chat_id) > 0:
        h.log(
            "_rescue_deliver_text saved locally to %s; skipping sendDocument upload during 429 cooldown" % rescue_path
        )
        return rescue_path
    sent = h.send_file(chat_id, rescue_path, caption="📄 回复受群频控或长度限制，已转为完整文件发送", thread_id=thread_id)
    if h._tg_ok(sent):
        return rescue_path
    return rescue_path


def send_rich(
    chat_id,
    text,
    header_html=None,
    footer_str=None,
    reply_markup=None,
    thread_id=None,
    reply_to_message_id=None,
):
    """HTML-rendered send with paragraph/code chunking, collapsible thinking header, and optional footer."""
    h = _h()
    time_mod = getattr(h, "time", time)
    if not text or not text.strip():
        text = "(empty response)"
    chunks = h.split_markdown(text, max_len=3000)
    footer_html = ("\n\n" + html_mod.escape(footer_str)) if footer_str else ""
    is_group = bool(chat_id and int(chat_id) < 0)

    last_info = (None, None)
    delivered_chunks = 0
    total_chunks = len(chunks)
    start_idx = 0
    pending_reply_mid = reply_to_message_id
    flood_aborted = h._tg_flood_remaining(chat_id) > 0
    if header_html and not flood_aborted:
        first_rendered = h.md_to_html(chunks[0])
        tail = footer_html if len(chunks) == 1 else ""
        if len(header_html) + len(first_rendered) + len(tail) <= 4050:
            last_info = h.send_rich_chunk(
                chat_id,
                chunks[0],
                prefix_html=header_html,
                footer_html=tail,
                reply_markup=reply_markup if len(chunks) == 1 else None,
                thread_id=thread_id,
                reply_to_message_id=pending_reply_mid,
            )
            pending_reply_mid = None
            if last_info[0]:
                delivered_chunks += 1
            elif h._tg_flood_remaining(chat_id) > 0:
                flood_aborted = True
            start_idx = 1
        else:
            if len(header_html) <= 4090:
                hr = h.tg_send_in_route(
                    "sendMessage",
                    chat_id,
                    thread_id=thread_id,
                    _max_429_wait=65,
                    text=header_html,
                    parse_mode="HTML",
                    link_preview_options={"is_disabled": True},
                    reply_to_message_id=pending_reply_mid,
                )
                pending_reply_mid = None
                if not h._extract_msg_id(hr):
                    h.log("send_rich header HTML failed: %s" % h._format_tg_err(hr))
                    if h._tg_is_429(hr) or h._tg_flood_remaining(chat_id) > 0:
                        flood_aborted = True
            else:
                plain_hdr = re.sub(r"<[^>]+>", "", html_mod.unescape(header_html))[:4090]
                if plain_hdr:
                    hr = h.tg_send_in_route(
                        "sendMessage",
                        chat_id,
                        thread_id=thread_id,
                        _max_429_wait=65,
                        text=plain_hdr,
                        reply_to_message_id=pending_reply_mid,
                    )
                    pending_reply_mid = None
                    if h._tg_is_429(hr) or h._tg_flood_remaining(chat_id) > 0:
                        flood_aborted = True
            start_idx = 0

    if not flood_aborted:
        for idx in range(start_idx, len(chunks)):
            if h._tg_flood_remaining(chat_id) > 0:
                flood_aborted = True
                break
            if idx > start_idx and is_group:
                time_mod.sleep(0.35)
            is_last = idx == len(chunks) - 1
            info = h.send_rich_chunk(
                chat_id,
                chunks[idx],
                footer_html=footer_html if is_last else "",
                reply_markup=reply_markup if is_last else None,
                thread_id=thread_id,
                reply_to_message_id=pending_reply_mid if idx == start_idx else None,
            )
            pending_reply_mid = None
            if info[0]:
                last_info = info
                delivered_chunks += 1
            elif h._tg_flood_remaining(chat_id) > 0:
                flood_aborted = True
                break

    if delivered_chunks < total_chunks and text.strip():
        if flood_aborted or h._tg_flood_remaining(chat_id) > 0:
            h.log(
                "send_rich aborted (%d/%d chunks) in chat %s due to active 429 cooldown; saving locally without network upload"
                % (delivered_chunks, total_chunks, chat_id)
            )
            h._rescue_deliver_text(chat_id, text, thread_id=thread_id)
        else:
            h.log(
                "send_rich partial/failed delivery (%d/%d chunks) in chat %s; triggering document rescue"
                % (delivered_chunks, total_chunks, chat_id)
            )
            h._rescue_deliver_text(chat_id, text, thread_id=thread_id)

    return last_info


def tg_download(file_id, dest):
    h = _h()
    r = h.tg("getFile", file_id=file_id)
    path = r.json()["result"]["file_path"]
    url = "https://api.telegram.org/file/bot%s/%s" % (h.BOT_TOKEN, path)
    data = h.http_session.get(url, timeout=180).content
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    return dest


try:
    import team_mirror_runtime as _team_runtime
except ImportError:
    from bridge import team_mirror_runtime as _team_runtime

send_file = _team_runtime.wrap_transport(send_file)
send_media_group = _team_runtime.wrap_transport(send_media_group)
