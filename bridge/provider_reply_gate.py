"""Default-off Bridge task gate policy and transcript-derived reply accounting.

This is NOT a native request/wire-message counter. No I/O, credentials, routing
side effects, or transcript mutation belongs in this module.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Optional


MAX_HISTORY_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 4 * 1024 * 1024


class GateError(ValueError):
    """An unverifiable policy/history; messages must not include source content."""


def _object_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GateError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise GateError("non-finite JSON value")


def _json(raw):
    return json.loads(raw, object_pairs_hook=_object_no_duplicates, parse_constant=_reject_constant)


def _mapping(raw):
    try:
        obj = _json(raw or "{}")
    except (ValueError, TypeError, RecursionError):
        raise GateError("invalid reply gate configuration") from None
    if not isinstance(obj, dict):
        raise GateError("reply gate configuration must be an object")
    return obj


def _valid_key(value):
    return (
        isinstance(value, str) and bool(value.strip()) and value == value.strip()
        and len(value) <= 256 and not any(ord(ch) < 32 for ch in value)
    )


@dataclass(frozen=True)
class Policy:
    limits: dict
    native_providers: dict
    error: str = ""

    @property
    def enabled(self):
        return bool(self.limits or self.error)

    def limit_for(self, route_kind, gateway_id, upstream_model):
        if self.error:
            raise GateError(self.error)
        if not self.limits:
            return None
        if route_kind == "gateway":
            if not _valid_key(gateway_id):
                raise GateError("gateway identity unavailable")
            provider = gateway_id
        elif route_kind in ("native", "pi"):
            provider = self.native_providers.get(upstream_model or "default")
        else:
            raise GateError("execution route identity unavailable")
        return self.limits.get(provider)


def parse_policy(limits_raw="", native_providers_raw=""):
    """Fail closed for invalid nonempty config, without echoing any raw values."""
    try:
        limits = _mapping(limits_raw)
        providers = _mapping(native_providers_raw)
        for provider, limit in limits.items():
            if not _valid_key(provider) or type(limit) is not int or limit <= 0:
                raise GateError("provider limits require positive JSON integers")
        for model, provider in providers.items():
            if not _valid_key(model) or not _valid_key(provider) or provider not in limits:
                raise GateError("native model mapping must reference a configured provider")
        return Policy(limits, providers)
    except GateError as exc:
        return Policy({}, {}, str(exc))


def _text(entry):
    for key in ("content", "summary", "response", "text"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, list):
            for block in value:
                if isinstance(block, str) and block.strip():
                    return block.strip()
                if isinstance(block, dict):
                    text = block.get("text") or block.get("content")
                    if isinstance(text, str) and text.strip():
                        return text.strip()
    return ""


@dataclass(frozen=True)
class History:
    replies: int
    lines: int
    checkpoint_line: int
    last_error_line: int
    size: int
    sha256: str
    prefix_sha256: str
    device: int = 0
    inode: int = 0

    def evidence(self, cid):
        return {"cid": cid, "size": self.size, "sha256": self.sha256,
                "device": self.device, "inode": self.inode}


def inspect_history(data: bytes, *, cid: str, prefix_size: Optional[int] = None,
                    device=0, inode=0):
    """Count planner responses (+ summary reserve1); malformed history is not zero.

    One PLANNER_RESPONSE counts once even with many tool calls. Explicit
    synthetic role=assistant entries count as well. USER_INPUT/tool results do
    not. Only error-free DONE nonempty same-CID checkpoints reset the proxy baseline.
    """
    if not data or len(data) > MAX_HISTORY_BYTES or not data.endswith(b"\n"):
        raise GateError("missing, oversized or incomplete history")
    if prefix_size is not None and (type(prefix_size) is not int or prefix_size > len(data) or prefix_size < 0):
        raise GateError("history was truncated")
    replies = checkpoint_line = last_error_line = 0
    lines = data.splitlines(keepends=True)
    for line_no, raw in enumerate(lines, 1):
        if len(raw) > MAX_LINE_BYTES:
            raise GateError("oversized history entry")
        try:
            entry = _json(raw)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise GateError("malformed history entry") from None
        if not isinstance(entry, dict) or not isinstance(entry.get("type"), str) or not entry["type"]:
            raise GateError("invalid history entry schema")
        kind = entry["type"]
        if kind == "CHECKPOINT":
            entry_cid = entry.get("conversation_id") or entry.get("cid")
            if entry_cid is not None and entry_cid != cid:
                raise GateError("checkpoint conversation mismatch")
            if entry.get("status") == "DONE" and not entry.get("error"):
                if not _text(entry):
                    raise GateError("empty checkpoint summary")
                checkpoint_line = line_no
                replies = 1  # summary reserve, never call this zero assistant messages
        elif kind == "PLANNER_RESPONSE" or entry.get("role") == "assistant":
            replies += 1
        if kind == "ERROR_MESSAGE" or entry.get("status") == "ERROR" or entry.get("error"):
            last_error_line = line_no
    return History(replies, len(lines), checkpoint_line, last_error_line, len(data),
                   hashlib.sha256(data).hexdigest(),
                   hashlib.sha256(data[:prefix_size]).hexdigest() if prefix_size is not None else "",
                   device, inode)


def preserves_prefix(after: History, evidence: dict):
    return (
        after.size >= evidence["size"]
        and after.prefix_sha256 == evidence["sha256"]
        and after.device == evidence["device"] and after.inode == evidence["inode"]
    )


def verify_compaction(before: History, after: History, *, limit=None):
    if not preserves_prefix(after, before.evidence("")):
        raise GateError("history prefix changed during compaction")
    if after.checkpoint_line <= before.lines:
        raise GateError("no fresh completed nonempty checkpoint")
    if after.last_error_line >= after.checkpoint_line:
        raise GateError("compaction ended with a history error")
    if limit is not None and (after.replies >= before.replies or after.replies >= limit):
        raise GateError("compaction did not reduce reply units below the limit")
