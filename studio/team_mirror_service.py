"""Server-only per-Team mirror policy adapter. No client context or cached grants."""
from __future__ import annotations
from typing import Any
import functools
try:
    import team_mirrors
except ImportError:
    from bridge import team_mirrors
from .data_sources import map_group_history_entry_to_room_message


def load_policy(data_sources: Any) -> Any:
    return team_mirrors.load_team_mirrors(data_sources.bus_dir, projects=lambda: safe_projects(data_sources))


def room_team_id(room_id: str, data_sources: Any) -> str:
    if room_id.startswith("team_"):
        return room_id[5:]
    if room_id == "lobby":
        policy = load_policy(data_sources)
        default_id = getattr(policy, "default_team_id", "default")
        if policy.namespace_present or not policy.readable:
            return default_id
    return ""


def team_allowed(data_sources: Any, team_id: str, sess: dict[str, Any], action: str,
                 *, policy: Any = None) -> bool:
    policy = policy if policy is not None else load_policy(data_sources)
    if not policy.readable:
        return False
    if not policy.namespace_present:
        return True
    return policy.allows(team_id, str(sess.get("bot") or ""), sess.get("user_id"), action=action)


def read_team_history(data_sources: Any, binding: Any, room_id: str) -> tuple[list[dict[str, Any]], int]:
    """Partition ledger by immutable binding and Telegram identity, never message text."""
    current = load_policy(data_sources).for_team(binding.team_id)
    if current is None or current.generation != binding.generation:
        return [], 0
    rows, max_seq = data_sources.read_tg_mirror_history(binding.chat_id, binding.thread_id)
    messages = []
    seen = set()
    for row in rows:
        if row.get("team_id") != binding.team_id:
            continue
        if row.get("binding_generation") != binding.generation:
            continue
        identity = (row.get("message_id") or row.get("msg_id") or row.get("seq"),
                    bool(row.get("is_bot")))
        if identity in seen:
            continue
        seen.add(identity)
        msg = map_group_history_entry_to_room_message(row, room_id=room_id,
            redact_chat_id=binding.chat_id)
        msg["msg_id"] = "team-msg-" + str(identity[0])
        messages.append(msg)
    fresh = load_policy(data_sources).for_team(binding.team_id)
    if fresh is None or fresh.generation != binding.generation:
        return [], 0
    return messages, max_seq


def locked_team_dispatch(fn: Any) -> Any:
    @functools.wraps(fn)
    def wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
        if not load_policy(self.data_sources).namespace_present:
            return fn(self, *args, **kwargs)
        # Queue creation is synchronous and bounded; governance writers use this same lock.
        with team_mirrors.policy_lock(self.data_sources.bus_dir):
            return fn(self, *args, **kwargs)
    return wrapped


def safe_projects(data_sources: Any) -> dict[str, str]:
    """Use the same descriptor-safe project authority as bridge runtime."""
    return team_mirrors.load_project_whitelist(data_sources.projects_dir)
