"""Studio federation presence projection; no web or browser dependencies."""

from __future__ import annotations

from typing import Any

try:
    import federation_registry
except ModuleNotFoundError as exc:
    if exc.name != "federation_registry":
        raise
    # Direct import from the repository, without Studio's bridge path setup.
    from bridge import federation_registry

WORKBENCH_ONLINE_WINDOW_SEC = federation_registry.PRESENCE_TTL_SEC
WORKBENCH_STALE_WINDOW_SEC = 3600.0
PRESENCE_VALID_ACTIONS = federation_registry.VALID_PRESENCE_ACTIONS
_read_presence_map_no_symlink = federation_registry.read_presence_map_no_symlink


def compute_runtime_status(
    agent: dict[str, Any],
    *,
    last_live_ts: float,
    has_active_execution: bool,
    now_ts: float,
) -> str:
    if bool(agent.get("revoked", False)):
        return "revoked"
    if not bool(agent.get("enabled", True)):
        return "disabled"
    if has_active_execution:
        return "online"
    if last_live_ts > 0:
        age = max(0.0, now_ts - last_live_ts)
        if age <= WORKBENCH_ONLINE_WINDOW_SEC:
            return "online"
        if age <= WORKBENCH_STALE_WINDOW_SEC:
            return "stale"
    return "offline"


def project_workbench_presence(
    agent: dict[str, Any],
    presence: dict[str, Any] | None,
    *,
    now_ts: float,
    last_live_ts: float = 0.0,
    last_activity_at: float | None = None,
    has_active_execution: bool = False,
) -> dict[str, Any]:
    """Merge a sanitized registry entry with Studio's other activity signals."""
    last_heartbeat_at = None
    last_heartbeat_action = ""
    if presence is not None:
        for key in ("last_seen_at", "last_peek_at"):
            stamp = presence.get(key)
            if isinstance(stamp, float) and stamp > 0:
                last_live_ts = max(stamp, last_live_ts)
                last_activity_at = stamp if last_activity_at is None else max(stamp, last_activity_at)
        heartbeat = presence.get("last_heartbeat_at")
        if isinstance(heartbeat, float) and heartbeat > 0:
            last_heartbeat_at = heartbeat
            action = presence.get("last_action")
            if isinstance(action, str) and action in PRESENCE_VALID_ACTIONS:
                last_heartbeat_action = action

    return {
        "runtime_status": compute_runtime_status(
            agent,
            last_live_ts=last_live_ts,
            has_active_execution=has_active_execution,
            now_ts=now_ts,
        ),
        "last_activity_at": last_activity_at,
        "last_heartbeat_at": last_heartbeat_at,
        "last_heartbeat_action": last_heartbeat_action,
    }
