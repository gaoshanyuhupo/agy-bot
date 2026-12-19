"""Fail-closed selection and bounded callback context for the Telegram team panel.

This module intentionally has no import-time hooks and depends only on the
stdlib.  Callers supply the bridge host, then remain responsible for their
ordinary Telegram RBAC checks via the callback validator.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import inspect
import json
import os
import re
import secrets
import stat
import threading
import time
from collections import OrderedDict
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

MAX_FED_BOTS_CONFIG_BYTES = 2 * 1024 * 1024
_FED_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_FED_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_FED_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_FED_ALLOWED_SECRET_REF_KEYS = frozenset({"token_secret_ref", "secret_ref"})
_FED_FORBIDDEN_SECRET_KEYS = frozenset({
    "api_key",
    "apikey",
    "api_token",
    "token",
    "access_token",
    "auth_token",
    "bearer_token",
    "refresh_token",
    "password",
    "passwd",
    "pwd",
    "secret",
    "secret_key",
    "client_secret",
    "private_key",
    "authorization",
    "raw_token",
    "plaintext_token",
    "credential",
    "credentials",
    "bot_token",
    "x-api-key",
    "x_api_key",
    "hatch_sess",
    "hatch_token",
    "cookie",
    "cookies",
    "cookies_txt",
    "otp",
})
_FED_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


class PanelDenied(PermissionError):
    """Metadata-free failure for unavailable or unauthorized panel context."""


class InvalidPanelToken(PanelDenied):
    """A callback token is stale, malformed, or bound to another Telegram scope."""


@dataclasses.dataclass(frozen=True)
class PanelSelection:
    """Immutable authorization result for one panel view."""

    team_id: str | None
    chat_id: int
    thread_id: int | None
    user_id: int
    view: str
    local_handle: str
    members: tuple[str, ...]
    roster: tuple[Mapping[str, Any], ...]
    jobs: tuple[Mapping[str, Any], ...]
    policy_fingerprint: str
    label: str
    global_view: bool = False


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, set):
        return frozenset(_freeze(v) for v in value)
    return value


def _strict_id(value: Any, *, optional: bool = False) -> int | None:
    if optional and value is None:
        return None
    if type(value) is not int:
        raise PanelDenied("Panel context unavailable")
    if optional and value <= 0:
        raise PanelDenied("Panel context unavailable")
    return value


def _normal_thread(value: Any) -> int | None:
    if value is None:
        return None
    return _strict_id(value, optional=True)


def _host_handle(host: Any, bot_bus: Any) -> str:
    get_handle = getattr(host, "_current_bot_handle", None)
    raw = get_handle() if callable(get_handle) else ""
    norm = getattr(bot_bus, "normalize_handle", None)
    handle = norm(raw) if callable(norm) else str(raw or "").strip().lstrip("@").lower()
    if not isinstance(handle, str) or not handle:
        raise PanelDenied("Panel context unavailable")
    return handle


def _bus_dir(bot_bus: Any) -> str:
    getter = getattr(bot_bus, "_effective_bus_dir", None)
    root = getter() if callable(getter) else getattr(bot_bus, "BUS_DIR", None)
    if not isinstance(root, str) or not root:
        raise PanelDenied("Panel policy unavailable")
    return root


def _chat_allowed(host: Any, chat_id: int) -> bool:
    # `ALLOWED` is the bridge's effective, exact-chat allowlist. Do not use
    # actor-ID fallbacks or truthiness-based chat matching for panel selection.
    allowed = getattr(host, "ALLOWED", None)
    if not isinstance(allowed, (set, frozenset, tuple, list)):
        return False
    return any(type(item) is int and item == chat_id for item in allowed)


def _freeze_rows(rows: Any) -> tuple[Mapping[str, Any], ...]:
    if not isinstance(rows, (list, tuple)):
        return ()
    return tuple(_freeze(dict(row)) for row in rows if isinstance(row, Mapping))


def _load_roster(bot_bus: Any, *, chat_id: int | None = None) -> list[Any] | tuple[Any, ...]:
    try:
        fn = bot_bus.list_roster
        if chat_id is not None and type(chat_id) is int and chat_id < 0:
            try:
                params = inspect.signature(fn).parameters
                accepts_chat = "chat_id" in params or any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
                )
            except (TypeError, ValueError):
                accepts_chat = False
            rows = fn(include_offline=True, chat_id=chat_id) if accepts_chat else fn(include_offline=True)
        else:
            rows = fn(include_offline=True)
    except Exception as exc:
        raise PanelDenied("Panel roster unavailable") from exc
    if not isinstance(rows, (list, tuple)):
        raise PanelDenied("Panel roster unavailable")
    return rows


def _fed_config_path(env: Mapping[str, str] | None = None) -> str:
    src = os.environ if env is None else env
    raw = str(src.get("AGY_FED_TG_BOTS_CONFIG") or "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    return os.path.abspath(str(Path(__file__).resolve().parent / "fed_bots.json"))


def _fed_reject_forbidden_secret_keys(obj: Any) -> bool:
    """Return False if any JSON key is a forbidden plaintext secret field (never inspects values)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_low = str(k).strip().lower()
            key_norm = key_low.replace("-", "_")
            if key_norm not in _FED_ALLOWED_SECRET_REF_KEYS:
                if (
                    key_norm in _FED_FORBIDDEN_SECRET_KEYS
                    or key_low in _FED_FORBIDDEN_SECRET_KEYS
                    or key_norm.endswith(("_token", "_secret", "_password", "_api_key", "_apikey"))
                ):
                    return False
            if not _fed_reject_forbidden_secret_keys(v):
                return False
    elif isinstance(obj, list):
        for item in obj:
            if not _fed_reject_forbidden_secret_keys(item):
                return False
    return True


def _fed_parse_strict_int_set(raw: Any) -> frozenset[int] | None:
    if not isinstance(raw, list):
        return None
    out: set[int] = set()
    for item in raw:
        if type(item) is not int:
            return None
        out.add(item)
    return frozenset(out)


def _fed_parse_env_denied_chats(env: Mapping[str, str]) -> frozenset[int] | None:
    raw = str(env.get("AGY_FED_TG_DENIED_CHATS") or "").strip()
    if not raw:
        return frozenset()
    out: set[int] = set()
    for part in raw.split(","):
        tok = part.strip()
        if not tok:
            continue
        if not re.fullmatch(r"-?\d+", tok):
            return None
        out.add(int(tok))
    return frozenset(out)


def _fed_json_loads_no_duplicates(raw_text: str) -> Any:
    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj

    return json.loads(raw_text, object_pairs_hook=_pairs_hook)


def _fed_sanitize_display_name(raw: Any, fallback: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    if not cleaned:
        return fallback
    return cleaned[:64]


def load_fed_tg_bots_for_chat(
    chat_id: Any,
    *,
    exclude_handles: frozenset[str] | set[str] | tuple[str, ...] = (),
    config_path: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], ...]:
    """Read-only, fail-closed loader for enabled federation TG bridge bots allowed in `chat_id`.

    Strictly mirrors `federation_tg_bridge._read_secure_config_text` security checks:
    `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_ISREG`, mode `0600` or stricter,
    bounded size, no duplicate JSON keys, no forbidden plaintext secret keys, and
    never reads/resolves/emits `token_secret_ref` or any secret value.
    Any error, symlink, loose permission, or malformed JSON returns `()` silently.
    """
    if type(chat_id) is not int or chat_id >= 0:
        return ()
    src = os.environ if env is None else env
    abs_path = (
        os.path.abspath(os.path.expanduser(str(config_path).strip()))
        if config_path is not None and str(config_path).strip()
        else _fed_config_path(src)
    )
    if not abs_path:
        return ()
    try:
        if os.path.islink(abs_path):
            return ()
        fd = os.open(abs_path, os.O_RDONLY | _FED_O_NOFOLLOW | _FED_O_CLOEXEC | _FED_O_NONBLOCK)
    except OSError:
        return ()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ()
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return ()
        if st.st_size > MAX_FED_BOTS_CONFIG_BYTES:
            return ()
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(MAX_FED_BOTS_CONFIG_BYTES + 1)
        if len(raw_bytes) > MAX_FED_BOTS_CONFIG_BYTES:
            return ()
        raw_text = raw_bytes.decode("utf-8")
    except OSError:
        return ()
    except UnicodeDecodeError:
        return ()
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    try:
        data = _fed_json_loads_no_duplicates(raw_text)
    except (ValueError, TypeError):
        return ()
    if not isinstance(data, dict):
        return ()
    if not _fed_reject_forbidden_secret_keys(data):
        return ()

    env_denied = _fed_parse_env_denied_chats(src)
    if env_denied is None:
        return ()

    raw_defaults = data.get("defaults", {})
    if raw_defaults is None:
        raw_defaults = {}
    if not isinstance(raw_defaults, dict):
        return ()
    defaults_allowed = (
        _fed_parse_strict_int_set(raw_defaults["allowed_chats"])
        if "allowed_chats" in raw_defaults
        else frozenset()
    )
    defaults_denied = (
        _fed_parse_strict_int_set(raw_defaults["denied_chats"])
        if "denied_chats" in raw_defaults
        else frozenset()
    )
    if defaults_allowed is None or defaults_denied is None:
        return ()

    raw_bots = data.get("bots")
    if not isinstance(raw_bots, list):
        return ()

    excluded = {str(h).strip().lstrip("@").lower() for h in exclude_handles if h}
    seen: set[str] = set()
    rows: list[dict[str, Any]] = []
    for entry in raw_bots:
        if not isinstance(entry, dict):
            return ()
        enabled = entry.get("enabled", True)
        if type(enabled) is not bool:
            return ()
        if not enabled:
            continue
        bot_allowed = (
            _fed_parse_strict_int_set(entry["allowed_chats"])
            if "allowed_chats" in entry
            else frozenset()
        )
        bot_denied = (
            _fed_parse_strict_int_set(entry["denied_chats"])
            if "denied_chats" in entry
            else frozenset()
        )
        if bot_allowed is None or bot_denied is None:
            return ()
        eff_allowed = defaults_allowed | bot_allowed
        eff_denied = defaults_denied | bot_denied | env_denied
        if chat_id not in eff_allowed or chat_id in eff_denied:
            continue
        raw_handle = (
            entry.get("handle")
            or entry.get("username")
            or entry.get("name")
            or entry.get("agent_id")
            or ""
        )
        if not isinstance(raw_handle, str):
            continue
        handle = raw_handle.strip().lstrip("@").lower()
        if not handle or not _FED_HANDLE_RE.fullmatch(handle):
            continue
        if handle in excluded or handle in seen:
            continue
        seen.add(handle)
        display_name = _fed_sanitize_display_name(
            entry.get("display_name") or entry.get("name") or handle,
            handle,
        )
        rows.append({
            "handle": handle,
            "display_name": display_name,
            "role": "worker",
            "online": False,
            "busy": False,
            "queue_depth": 0,
            "default_workdir": "",
            "model_mode": "default",
            "federated": True,
            "federated_tg": True,
            "read_only": True,
            "allowed_chats": (chat_id,),
        })
    rows.sort(key=lambda r: r["handle"])
    return tuple(rows)


def _job_matches(job: Mapping[str, Any], *, team_id: str | None,
                 chat_id: int, thread_id: int | None,
                 members: frozenset[str], global_scopes: Mapping[str, tuple[int, int | None, frozenset[str]]] | None = None) -> bool:
    from_bot = str(job.get("from_bot") or "").strip().lstrip("@").lower()
    target_bot = str(job.get("target_bot") or "").strip().lstrip("@").lower()
    raw_team = job.get("team_id")
    job_team = str(raw_team).strip() if isinstance(raw_team, str) else ""
    raw_thread = job.get("origin_thread_id")
    if raw_thread is not None and (type(raw_thread) is not int or raw_thread <= 0):
        return False
    if raw_team is not None and (not isinstance(raw_team, str) or not raw_team.strip()):
        return False
    if global_scopes is not None:
        scope = global_scopes.get(job_team)
        if not job_team or scope is None:
            return False
        scope_chat, scope_thread, scope_members = scope
        if type(job.get("origin_chat_id")) is not int or job.get("origin_chat_id") != scope_chat:
            return False
        raw_thread = job.get("origin_thread_id")
        normalized_thread = raw_thread if type(raw_thread) is int and raw_thread > 0 else None
        return normalized_thread == scope_thread and (from_bot in scope_members or target_bot in scope_members)
    if not (from_bot in members or target_bot in members):
        return False
    if (team_id is None and job_team) or (team_id is not None and job_team != team_id):
        return False
    if type(job.get("origin_chat_id")) is not int or job.get("origin_chat_id") != chat_id:
        return False
    raw_thread = job.get("origin_thread_id")
    normalized_thread = raw_thread if type(raw_thread) is int and raw_thread > 0 else None
    return normalized_thread == thread_id


def resolve(host: Any, chat_id: Any, thread_id: Any, user_id: Any,
            view: str = "default") -> PanelSelection:
    """Resolve one panel view against the current mirror snapshot and Bot Bus.

    Mirror-backed group/topic views use exact pair matching and the mirror's
    authoritative team members. Ordinary groups require an exact match in both
    the effective bridge allowlist and the local bot's published allowed_chats.
    DM/all views are available only when the mirror policy can be read.
    """
    cid = _strict_id(chat_id)
    tid = _normal_thread(thread_id)
    uid = _strict_id(user_id)
    if cid is None or cid == 0 or uid is None or uid <= 0 or (cid > 0 and tid is not None):
        raise PanelDenied("Panel context unavailable")
    if type(view) is not str or not view or len(view) > 32:
        raise PanelDenied("Panel context unavailable")

    bot_bus = getattr(host, "bot_bus", None)
    runtime = getattr(host, "team_mirror_runtime", None)
    if bot_bus is None:
        try:
            from . import bot_bus as bot_bus  # type: ignore[no-redef]
        except ImportError:
            import bot_bus as bot_bus  # type: ignore[no-redef]
    if runtime is None:
        try:
            from . import team_mirror_runtime as runtime  # type: ignore[no-redef]
        except ImportError:
            import team_mirror_runtime as runtime  # type: ignore[no-redef]

    try:
        snapshot = runtime.snapshot(host)
    except Exception as exc:
        raise PanelDenied("Panel policy unavailable") from exc
    if not getattr(snapshot, "readable", False) or getattr(snapshot, "errors", ()):
        raise PanelDenied("Panel policy unavailable")
    try:
        policy_current = snapshot.revalidate()
    except Exception as exc:
        raise PanelDenied("Panel policy unavailable") from exc
    if not policy_current:
        raise PanelDenied("Panel policy unavailable")

    try:
        local_handle = _host_handle(host, bot_bus)
        local_bots = bot_bus.list_local_bot_handles()
    except Exception as exc:
        raise PanelDenied("Panel roster unavailable") from exc
    if local_handle not in local_bots:
        raise PanelDenied("Local bot unavailable")

    context_failed = False
    try:
        context = runtime.for_pair(host, cid, tid, uid)
    except Exception:
        # Runtime ingress context is write-ACL oriented. The panel is read-only;
        # validate the current binding/snapshot below and leave caller RBAC to
        # the existing command path instead of denying read-only mirror users.
        context = None
        context_failed = True

    requested_global = cid > 0 or view == "all"
    mirror_mode = snapshot.namespace_present or snapshot.activation_known
    if requested_global:
        if mirror_mode:
            permitted = snapshot.global_admin(local_handle, uid)
        else:
            role_getter = getattr(host, "_get_user_role", None)
            role = role_getter(cid, from_user={"id": uid}, allow_uid_fallback=False) if callable(role_getter) else "denied"
            permitted = role == "admin" or (view != "all" and role == "readonly")
        if not permitted:
            raise PanelDenied("Panel access denied")
    binding = None if requested_global else snapshot.for_pair(cid, tid)
    if not requested_global and binding is None and context_failed:
        raise PanelDenied("Panel policy changed")
    if binding is not None:
        try:
            still_current = snapshot.revalidate(binding)
        except Exception as exc:
            raise PanelDenied("Panel policy unavailable") from exc
        if not still_current:
            raise PanelDenied("Panel policy changed")
    team_id: str | None = None
    global_view = False
    if binding is not None:
        if isinstance(context, Mapping) and (context.get("team_id") != binding.team_id or context.get("binding_generation") != binding.generation):
            raise PanelDenied("Panel policy changed")
        if local_handle not in binding.members or not snapshot.allows(binding.team_id, local_handle, uid, "read"):
            raise PanelDenied("Panel access denied")
        team_id = binding.team_id
        members = frozenset(str(item).lower() for item in binding.members)
        label = f"Team {team_id}"
        raw_roster = _load_roster(bot_bus, chat_id=cid)
        roster = [row for row in raw_roster if isinstance(row, Mapping)
                  and str(row.get("handle") or "").strip().lstrip("@").lower() in members]
    else:
        if cid < 0 and not requested_global:
            # A retired or disabled mirror pair must not fall through into the
            # ordinary-group view after its mirror context has been revoked.
            if (cid, tid) in getattr(snapshot, "configured_pairs", frozenset()):
                raise PanelDenied("Panel policy changed")
            # Ordinary group panels are strictly local: exact chat authorization
            # plus a current/retained local heartbeat that explicitly names it.
            if not _chat_allowed(host, cid):
                raise PanelDenied("Panel access denied")
            raw_roster = _load_roster(bot_bus, chat_id=cid)
            current_row = next((row for row in raw_roster if isinstance(row, Mapping)
                                and str(row.get("handle") or "").strip().lstrip("@").lower() == local_handle), None)
            allowed = current_row.get("allowed_chats") if isinstance(current_row, Mapping) else None
            if not isinstance(allowed, (list, tuple, set, frozenset)) or not any(type(x) is int and x == cid for x in allowed):
                raise PanelDenied("Panel access denied")
            roster = []
            for row in raw_roster:
                if not isinstance(row, Mapping):
                    continue
                handle = str(row.get("handle") or "").strip().lstrip("@").lower()
                row_chats = row.get("allowed_chats")
                if handle in local_bots and isinstance(row_chats, (list, tuple, set, frozenset)) \
                        and any(type(x) is int and x == cid for x in row_chats):
                    roster.append(row)
            members = frozenset(str(row.get("handle") or "").strip().lstrip("@").lower() for row in roster)
            team_id = None
            label = "Group"
        else:
            # Private/all views have no group pair to anchor them; unreadable or
            # revoked policy was rejected above before any global data is read.
            global_view = True
            global_scopes: dict[str, tuple[int, int | None, frozenset[str]]] = {}
            for current_binding in getattr(snapshot, "bindings", {}).values():
                if not getattr(current_binding, "enabled", False):
                    continue
                current_members = frozenset(str(item).lower() for item in current_binding.members)
                global_scopes[current_binding.team_id] = (
                    current_binding.chat_id, current_binding.thread_id, current_members
                )
            raw_roster = _load_roster(bot_bus)
            # Only a current global admin reaches this complete published
            # roster. Jobs remain independently scoped to exact mirror pairs.
            roster = [row for row in raw_roster if isinstance(row, Mapping)
                      and isinstance(row.get("handle"), str)
                      and str(row["handle"]).strip().lstrip("@").lower()]
            members = frozenset(
                {str(handle).strip().lstrip("@").lower() for handle in local_bots
                 if isinstance(handle, str) and handle.strip().lstrip("@")} |
                {str(row["handle"]).strip().lstrip("@").lower() for row in roster}
            )
            label = "全局团队 (All)" if view == "all" else "全局团队 (DM)"

    # Do not trust the broad merged roster to add members outside a mirror's
    # authoritative membership set. The current local identity is validated
    # independently above and remains visible when its heartbeat is absent.
    if binding is not None:
        roster_handles = {str(row.get("handle") or "").strip().lstrip("@").lower() for row in roster}
        if local_handle in members and local_handle not in roster_handles:
            roster = list(roster) + [{"handle": local_handle, "display_name": local_handle,
                                     "online": False, "role": "worker", "federated": False}]
    else:
        if local_handle not in {str(row.get("handle") or "").strip().lstrip("@").lower() for row in roster}:
            roster = list(roster) + [{"handle": local_handle, "display_name": local_handle,
                                     "online": False, "role": "worker", "federated": False}]
        if not global_view:
            members = frozenset(set(members) | {local_handle})

    # Append read-only federation TG bridge bots explicitly enabled for this exact group chat.
    # They are NEVER added to `members` or `local_bots`, so all mutating paths fail closed.
    fed_tg_handles: list[str] = []
    if cid < 0 and not global_view:
        existing_handles = {
            str(row.get("handle") or "").strip().lstrip("@").lower()
            for row in roster
            if isinstance(row, Mapping)
        } | {
            str(h).strip().lstrip("@").lower()
            for h in local_bots
            if isinstance(h, str) and h.strip()
        }
        fed_rows = load_fed_tg_bots_for_chat(cid, exclude_handles=existing_handles)
        if fed_rows:
            roster = list(roster) + list(fed_rows)
            fed_tg_handles = [r["handle"] for r in fed_rows]

    try:
        raw_jobs = bot_bus.list_jobs(limit=1000)
    except Exception as exc:
        raise PanelDenied("Panel jobs unavailable") from exc
    if not isinstance(raw_jobs, (list, tuple)):
        raise PanelDenied("Panel jobs unavailable")
    if global_view and mirror_mode:
        global_scopes = {
            current_binding.team_id: (
                current_binding.chat_id, current_binding.thread_id,
                frozenset(str(item).lower() for item in current_binding.members),
            )
            for current_binding in getattr(snapshot, "bindings", {}).values()
            if getattr(current_binding, "enabled", False)
        }
    else:
        global_scopes = None
    if global_view and not mirror_mode:
        # Exact Bridge RBAC authorizes the legacy global bus view. No empty
        # mirror scope map may erase legitimate non-Mirror jobs.
        jobs = [job for job in raw_jobs if isinstance(job, Mapping)
                and not job.get("team_id")
                and (str(job.get("from_bot") or "").strip().lstrip("@").lower() in local_bots
                     or str(job.get("target_bot") or "").strip().lstrip("@").lower() in local_bots)]
    else:
        jobs = [job for job in raw_jobs if isinstance(job, Mapping)
                and _job_matches(job, team_id=team_id, chat_id=cid, thread_id=tid,
                                 members=members, global_scopes=global_scopes)]

    try:
        still_current = snapshot.revalidate()
    except Exception as exc:
        raise PanelDenied("Panel policy unavailable") from exc
    if not still_current:
        raise PanelDenied("Panel policy changed")

    fingerprint_parts = {
        "snapshot": str(getattr(snapshot, "generation", "")),
        "team": team_id,
        "binding_generation": getattr(binding, "binding_generation", None),
        "chat_id": cid,
        "thread_id": tid,
        "members": sorted(members),
        "fed_tg": sorted(fed_tg_handles),
        "view": view,
        "global": global_view,
    }
    fingerprint = hashlib.sha256(json.dumps(fingerprint_parts, sort_keys=True,
                                           separators=(",", ":")).encode()).hexdigest()
    return PanelSelection(
        team_id=team_id,
        chat_id=cid,
        thread_id=tid,
        user_id=uid,
        view=view,
        local_handle=local_handle,
        members=tuple(sorted(members)),
        roster=_freeze_rows(roster),
        jobs=_freeze_rows(jobs),
        policy_fingerprint=fingerprint,
        label=label,
        global_view=global_view,
    )


@dataclasses.dataclass
class _Action:
    original_data: str
    target: Any


@dataclasses.dataclass
class _Scope:
    token: str
    selection: PanelSelection
    chat_id: int
    thread_id: int | None
    view: str
    page: int
    expires_at: float
    message_id: int | None = None
    actions: dict[str, _Action] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class PanelCallbackContext:
    """Untrusted lookup hints; callers must re-resolve and unwrap with RBAC."""

    view: str
    page: int
    policy_fingerprint: str


@dataclasses.dataclass(frozen=True)
class PanelAction:
    original_data: str
    target: Any
    selection: PanelSelection
    view: str
    page: int


class PanelRegistry:
    """Small process-local TTL registry for message-bound panel callbacks."""

    MAX_SCOPES = 256
    MAX_ACTIONS_PER_SCOPE = 128
    MAX_TTL_SECONDS = 3600
    DEFAULT_TTL_SECONDS = 900
    CALLBACK_PREFIX = "~tp"

    def __init__(self, *, max_scopes: int = MAX_SCOPES,
                 ttl_seconds: int = DEFAULT_TTL_SECONDS,
                 clock: Callable[[], float] = time.monotonic):
        if type(max_scopes) is not int or max_scopes < 1:
            raise ValueError("max_scopes must be a positive integer")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= self.MAX_TTL_SECONDS:
            raise ValueError("ttl_seconds is out of range")
        self._max_scopes = min(max_scopes, self.MAX_SCOPES)
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._scopes: OrderedDict[str, _Scope] = OrderedDict()

    def _prune_locked(self) -> None:
        now = self._clock()
        for token in [key for key, scope in self._scopes.items() if scope.expires_at <= now]:
            self._scopes.pop(token, None)
        while len(self._scopes) > self._max_scopes:
            self._scopes.popitem(last=False)

    def create_scope(self, selection: PanelSelection, *, view: str | None = None,
                     page: int = 0, ttl_seconds: int | None = None) -> str:
        if not isinstance(selection, PanelSelection):
            raise TypeError("selection must be PanelSelection")
        if type(page) is not int or page < 0 or page > 100000:
            raise ValueError("page is out of range")
        actual_ttl = self._ttl_seconds if ttl_seconds is None else ttl_seconds
        if type(actual_ttl) is not int or not 1 <= actual_ttl <= self.MAX_TTL_SECONDS:
            raise ValueError("ttl_seconds is out of range")
        actual_view = selection.view if view is None else view
        if type(actual_view) is not str or not actual_view or len(actual_view) > 32:
            raise ValueError("view is invalid")
        with self._lock:
            self._prune_locked()
            while True:
                token = secrets.token_urlsafe(8)
                if token not in self._scopes:
                    break
            self._scopes[token] = _Scope(token, selection, selection.chat_id,
                                         selection.thread_id, actual_view, page,
                                         self._clock() + actual_ttl)
            self._prune_locked()
            return token

    def bind_message(self, token: str, message_id: int) -> None:
        if type(message_id) is not int or message_id <= 0:
            raise ValueError("message_id must be a positive integer")
        with self._lock:
            self._prune_locked()
            scope = self._scopes.get(token)
            if scope is None:
                raise InvalidPanelToken("Panel expired")
            if scope.message_id is not None and scope.message_id != message_id:
                raise InvalidPanelToken("Panel already bound")
            # Telegram message IDs are scoped by chat/topic. Replacing a panel
            # on the same message must revoke every older token for that exact
            # message, while preserving unrelated chats/topics and this token.
            for old_token, old_scope in list(self._scopes.items()):
                if old_token != token and old_scope.message_id == message_id \
                        and old_scope.chat_id == scope.chat_id \
                        and old_scope.thread_id == scope.thread_id:
                    self._scopes.pop(old_token, None)
            scope.message_id = message_id
            self._scopes.move_to_end(token)

    def wrap_keyboard(self, token: str, keyboard: Any, *, default_target: Any = None) -> Any:
        """Copy Telegram inline keyboard and replace callback_data with opaque IDs.

        A button may carry a private `_panel_target` value; it is removed from
        the returned Telegram markup and stored only in the process-local map.
        """
        with self._lock:
            self._prune_locked()
            scope = self._scopes.get(token)
            if scope is None:
                raise InvalidPanelToken("Panel expired")
            if scope.message_id is not None:
                raise InvalidPanelToken("Bind the message after sending the keyboard")
            copied = copy.deepcopy(keyboard)
            if not isinstance(copied, Mapping):
                raise ValueError("keyboard must be a mapping")
            inline = copied.get("inline_keyboard")
            if not isinstance(inline, list):
                raise ValueError("inline_keyboard must be a list")
            count = sum(len(row) for row in inline if isinstance(row, list))
            if count > self.MAX_ACTIONS_PER_SCOPE:
                raise ValueError("too many panel buttons")
            for row in inline:
                if not isinstance(row, list):
                    raise ValueError("invalid inline keyboard row")
                for button in row:
                    if not isinstance(button, dict):
                        raise ValueError("invalid inline keyboard button")
                    original = button.get("callback_data")
                    if original is None:
                        button.pop("_panel_target", None)
                        continue
                    if type(original) is not str or not original or len(original.encode("utf-8")) > 64:
                        raise ValueError("callback_data must be a non-empty string of at most 64 bytes")
                    if len(scope.actions) >= self.MAX_ACTIONS_PER_SCOPE:
                        raise ValueError("too many panel actions")
                    action_id = secrets.token_urlsafe(6)
                    while action_id in scope.actions:
                        action_id = secrets.token_urlsafe(6)
                    wrapped = f"{self.CALLBACK_PREFIX}{token}.{action_id}"
                    if len(wrapped.encode("utf-8")) > 64:
                        raise ValueError("opaque callback token too long")
                    target = button.pop("_panel_target", default_target)
                    scope.actions[action_id] = _Action(original, _freeze(target))
                    button["callback_data"] = wrapped
            self._scopes.move_to_end(token)
            return copied

    def callback_context(self, callback_data: Any) -> PanelCallbackContext:
        """Look up view hints without granting callback or message authorization."""
        if type(callback_data) is not str or len(callback_data.encode("utf-8")) > 64 or not callback_data.startswith(self.CALLBACK_PREFIX):
            raise InvalidPanelToken("Invalid panel action")
        try:
            token, action_id = callback_data[len(self.CALLBACK_PREFIX):].split(".", 1)
        except ValueError as exc:
            raise InvalidPanelToken("Invalid panel action") from exc
        with self._lock:
            self._prune_locked()
            scope = self._scopes.get(token)
            if scope is None or action_id not in scope.actions:
                raise InvalidPanelToken("Panel expired")
            return PanelCallbackContext(scope.view, scope.page, scope.selection.policy_fingerprint)

    def unwrap_callback(self, callback_data: Any, *, chat_id: int,
                        thread_id: int | None, message_id: int,
                        user_id: int, view: str, page: int,
                        current_fingerprint: str,
                        authorize: Callable[[PanelSelection, int, Any, str], bool]) -> PanelAction:
        """Validate callback scope, policy freshness, and caller-provided RBAC.

        `authorize(selection, user_id, target, original_data)` must perform the
        current parent RBAC check; false or exceptions deny the action.
        """
        if type(callback_data) is not str or len(callback_data.encode("utf-8")) > 64 or not callback_data.startswith(self.CALLBACK_PREFIX):
            raise InvalidPanelToken("Invalid panel action")
        try:
            scope_token, action_id = callback_data[len(self.CALLBACK_PREFIX):].split(".", 1)
        except ValueError as exc:
            raise InvalidPanelToken("Invalid panel action") from exc
        if type(user_id) is not int or user_id <= 0:
            raise InvalidPanelToken("Panel access denied")
        normalized_thread = _normal_thread(thread_id)
        if type(view) is not str or type(page) is not int or page < 0:
            raise InvalidPanelToken("Panel scope mismatch")
        with self._lock:
            self._prune_locked()
            scope = self._scopes.get(scope_token)
            action = scope.actions.get(action_id) if scope is not None else None
            if scope is None or action is None:
                raise InvalidPanelToken("Panel expired")
            if (scope.message_id is None or type(chat_id) is not int or chat_id != scope.chat_id
                    or normalized_thread != scope.thread_id or type(message_id) is not int
                    or message_id != scope.message_id or view != scope.view or page != scope.page):
                raise InvalidPanelToken("Panel scope mismatch")
            if current_fingerprint != scope.selection.policy_fingerprint:
                raise InvalidPanelToken("Panel policy changed")
            self._scopes.move_to_end(scope_token)
            selection = scope.selection
            original_data = action.original_data
            target = action.target
        try:
            allowed = bool(authorize(selection, user_id, target, original_data))
        except Exception as exc:
            raise InvalidPanelToken("Panel access denied") from exc
        if not allowed:
            raise InvalidPanelToken("Panel access denied")
        with self._lock:
            self._prune_locked()
            if self._scopes.get(scope_token) is not scope or scope.actions.get(action_id) is not action:
                raise InvalidPanelToken("Panel expired")
            return PanelAction(original_data, target, selection, scope.view, scope.page)

    def clear(self) -> None:
        with self._lock:
            self._scopes.clear()


__all__ = [
    "InvalidPanelToken", "PanelAction", "PanelCallbackContext", "PanelDenied", "PanelRegistry",
    "PanelSelection", "load_fed_tg_bots_for_chat", "resolve",
]
