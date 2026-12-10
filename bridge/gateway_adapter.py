#!/usr/bin/env python3
"""Multi-gateway OpenAI-compatible adapter & per-route loopback proxy for `agy`.

Zero-side-effect module on import: does not create runtime files, open listening
sockets, or import `bridge.py`.

Supports:
1. Embedded in-process loopback HTTP server (`GatewayAdapterServer`) bound to
   `127.0.0.1:0` for `bridge/bridge.py`, issuing isolated per-route tokens:
   `http://127.0.0.1:<port>/g/<route_token>/v1`
2. Standalone CLI server (`python3 bridge/gateway_adapter.py serve ...`)
3. Multi-dialect request normalization (`cpa`, `openai_strict`, `zhipu`, `ark`,
   `deepseek`, `litellm`, `new_api`, `openrouter`, `openai_2api`)
4. Adaptive HTTP 400 fallback (pre-first-byte quirk detection & transparent retry)
5. HTTP JSON -> SSE conversion and SSE `tool_calls` / `finish_reason` repair
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
import copy
import dataclasses
import fnmatch
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import math
import os
from pathlib import Path
import queue
import re
import secrets
import shlex
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlparse

import requests

logger = logging.getLogger("agy.gateway_adapter")

VALID_EFFORT_MODES = ("body", "model_paren", "none")
VALID_MAX_TOKENS_FIELDS = ("max_completion_tokens", "max_tokens", "omit")
VALID_EFFORTS = ("low", "medium", "high", "xhigh", "max")
LOCAL_PROXY_API_KEY = "agy-local-proxy-token"

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_RESPONSE_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_ERROR_BODY_BYTES = 256 * 1024  # 256 KiB
ANTHROPIC_DEFAULT_VERSION = "2023-06-01"
ANTHROPIC_DEFAULT_MAX_TOKENS = 8192
_ANTHROPIC_EFFORT_BUDGETS: Dict[str, int] = {
    "low": 2048,
    "medium": 4096,
    "high": 8192,
    "xhigh": 16384,
    "max": 16384,
}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

# Known Google Antigravity native model prefixes (used when live `agy models` list is unavailable)
NATIVE_GOOGLE_PREFIXES: Tuple[str, ...] = (
    "gemini-",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "gpt-oss-120b",
)

DIALECT_PRESETS: Dict[str, Dict[str, Any]] = {
    "cpa": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": False,
        "strip_stream_options": False,
        "max_tokens_field": "max_completion_tokens",
        "max_tokens_cap": None,
        "adaptive_400_fallback": True,
    },
    "openai_strict": {
        "supports_reasoning_effort": False,
        "effort_mode": "none",
        "flatten_system_content": True,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": 16384,
        "adaptive_400_fallback": True,
    },
    "zhipu": {
        "supports_reasoning_effort": False,
        "effort_mode": "none",
        "flatten_system_content": True,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": 16384,
        "adaptive_400_fallback": True,
    },
    "ark": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": True,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": 16384,
        "adaptive_400_fallback": True,
    },
    "deepseek": {
        "supports_reasoning_effort": False,
        "effort_mode": "none",
        "flatten_system_content": True,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": 8192,
        "adaptive_400_fallback": True,
    },
    "litellm": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": False,
        "strip_stream_options": False,
        "max_tokens_field": "max_completion_tokens",
        "max_tokens_cap": None,
        "adaptive_400_fallback": True,
    },
    "new_api": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": True,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": 16384,
        "adaptive_400_fallback": True,
    },
    "openrouter": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": False,
        "strip_stream_options": False,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": None,
        "adaptive_400_fallback": True,
    },
    "openai_2api": {
        "supports_reasoning_effort": True,
        "effort_mode": "model_paren",
        "flatten_system_content": True,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": 16384,
        "adaptive_400_fallback": True,
    },
    "openai_responses": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": False,
        "strip_stream_options": True,
        "max_tokens_field": "max_completion_tokens",
        "max_tokens_cap": None,
        "adaptive_400_fallback": True,
    },
    "anthropic_messages": {
        "supports_reasoning_effort": True,
        "effort_mode": "body",
        "flatten_system_content": False,
        "strip_stream_options": True,
        "max_tokens_field": "max_tokens",
        "max_tokens_cap": None,
        "adaptive_400_fallback": True,
    },
}

_GW_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


@dataclasses.dataclass
class GatewayConfig:
    """Normalized configuration for a single OpenAI-compatible upstream gateway."""

    id: str
    name: str
    base_url: str
    dialect: str = "openai_strict"
    api_key: str = ""
    api_key_env: str = ""
    api_key_cmd: Any = None
    secret_ref: Optional[Dict[str, Any]] = None
    enabled: bool = True
    include_models: Tuple[str, ...] = ()
    exclude_models: Tuple[str, ...] = ()
    max_tokens_cap: Optional[int] = 16384
    supports_reasoning_effort: bool = False
    effort_mode: str = "none"
    flatten_system_content: bool = True
    strip_stream_options: bool = True
    max_tokens_field: str = "max_tokens"
    adaptive_400_fallback: bool = True
    models: Tuple[str, ...] = ()
    extra_headers: Dict[str, str] = dataclasses.field(default_factory=dict)
    timeout_s: float = 300.0
    static_models_only: bool = False
    model_dialects: Dict[str, str] = dataclasses.field(default_factory=dict)
    force_adaptive_thinking: bool = False
    thinking_level_map: Dict[str, Dict[str, Optional[str]]] = dataclasses.field(default_factory=dict)

    def effective_dialect(self, upstream_model: Optional[str] = None) -> str:
        """Return effective wire dialect for `upstream_model` (per-model override or gateway default)."""
        if upstream_model:
            um = str(upstream_model).strip()
            override = self.model_dialects.get(um)
            if override and override in DIALECT_PRESETS:
                return override
        return self.dialect

    def fingerprint(self) -> str:
        """Return a stable non-secret fingerprint for session invalidation checks."""
        payload = {
            "id": self.id,
            "base_url": self.base_url,
            "dialect": self.dialect,
            "enabled": self.enabled,
            "secret_ref": self.secret_ref,
            "max_tokens_cap": self.max_tokens_cap,
            "supports_reasoning_effort": self.supports_reasoning_effort,
            "effort_mode": self.effort_mode,
            "flatten_system_content": self.flatten_system_content,
            "strip_stream_options": self.strip_stream_options,
            "max_tokens_field": self.max_tokens_field,
            "static_models_only": self.static_models_only,
            "model_dialects": self.model_dialects,
            "force_adaptive_thinking": self.force_adaptive_thinking,
            "thinking_level_map": self.thinking_level_map,
        }
        return hashlib.sha1(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:12]

    def __repr__(self) -> str:
        return (
            f"GatewayConfig(id={self.id!r}, name={self.name!r}, "
            f"base_url={self.base_url!r}, dialect={self.dialect!r}, enabled={self.enabled!r})"
        )


@dataclasses.dataclass(frozen=True)
class ModelResolution:
    """Resolved execution target for a user/scope model selection."""

    kind: str  # "native" | "gateway"
    raw_model: Optional[str]
    gateway_id: Optional[str] = None
    upstream_model: Optional[str] = None
    gateway: Optional[GatewayConfig] = None

    @property
    def is_gateway(self) -> bool:
        return self.kind == "gateway" and self.gateway is not None and bool(self.upstream_model)


@dataclasses.dataclass(frozen=True)
class RouteInfo:
    """Registered per-route loopback endpoint bound to `(gateway_id, upstream_model, effort)`."""

    token: str
    url: str
    local_api_key: str
    gateway_id: str
    upstream_model: str
    effort: Optional[str] = None


def _as_str_tuple(raw: Any) -> Tuple[str, ...]:
    if not raw:
        return ()
    if isinstance(raw, str):
        items = [x.strip() for x in raw.split(",") if x.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(x).strip() for x in raw if str(x).strip()]
    else:
        return ()
    return tuple(items)


def _as_bool(val: Any, default: bool) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def default_gateways_file_path() -> Path:
    return Path.home() / ".config" / "agy-tg-bridge" / "gateways.json"


def _has_control_chars(val: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in val)


def _validate_base_url(raw_base: Any, gw_id: str) -> str:
    if raw_base is None:
        raise ValueError(f"Gateway {gw_id!r} missing required 'base_url'")
    s_raw = str(raw_base)
    if "\\" in s_raw or _has_control_chars(s_raw):
        raise ValueError(f"Gateway {gw_id!r} has unsafe characters in base_url")
    base_url = s_raw.strip().rstrip("/")
    if not base_url:
        raise ValueError(f"Gateway {gw_id!r} missing required 'base_url'")
    if any(ch.isspace() for ch in base_url):
        raise ValueError(f"Gateway {gw_id!r} has whitespace in base_url")
    parsed_url = urlparse(base_url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise ValueError(f"Gateway {gw_id!r} has invalid base_url (expected http/https URL)")
    return base_url


def _validate_extra_headers(extra_headers_raw: Any, gw_id: str) -> Dict[str, str]:
    extra_headers: Dict[str, str] = {}
    if not extra_headers_raw:
        return extra_headers
    if not isinstance(extra_headers_raw, dict):
        raise ValueError(f"Gateway {gw_id!r} extra_headers must be a JSON object")
    for hk, hv in extra_headers_raw.items():
        if hk is None or hv is None:
            continue
        k_str = str(hk)
        v_str = str(hv)
        if _has_control_chars(k_str) or _has_control_chars(v_str):
            raise ValueError(f"Gateway {gw_id!r} extra_headers contains forbidden control/CRLF characters")
        k_clean = k_str.strip()
        if not k_clean or not _HEADER_NAME_RE.fullmatch(k_clean):
            raise ValueError(f"Gateway {gw_id!r} extra_headers has invalid header name")
        extra_headers[k_clean] = v_str
    return extra_headers


def _normalize_gateway_entry(raw: Dict[str, Any], fallback_id: str = "") -> GatewayConfig:
    if not isinstance(raw, dict):
        raise ValueError("Gateway entry must be a JSON object")
    gw_id = str(raw.get("id") or fallback_id or "").strip().lower()
    if not gw_id:
        raise ValueError("Gateway entry missing required 'id'")
    if ":" in gw_id or "/" in gw_id or not _GW_ID_RE.match(gw_id):
        raise ValueError(f"Invalid gateway id {gw_id!r}; expected [a-z0-9][a-z0-9_-]{{0,31}}")

    base_url = _validate_base_url(raw.get("base_url"), gw_id)

    dialect = str(raw.get("dialect") or "openai_strict").strip().lower()
    if dialect not in DIALECT_PRESETS:
        raise ValueError(f"Gateway {gw_id!r} uses unknown dialect {dialect!r}")
    preset = DIALECT_PRESETS[dialect]

    supports_effort = _as_bool(raw.get("supports_reasoning_effort"), preset["supports_reasoning_effort"])
    effort_mode = str(raw.get("effort_mode") or preset["effort_mode"]).strip().lower()
    if effort_mode not in VALID_EFFORT_MODES:
        raise ValueError(f"Gateway {gw_id!r} has invalid effort_mode {effort_mode!r}")

    max_tokens_field = str(raw.get("max_tokens_field") or preset["max_tokens_field"]).strip()
    if max_tokens_field not in VALID_MAX_TOKENS_FIELDS:
        raise ValueError(f"Gateway {gw_id!r} has invalid max_tokens_field {max_tokens_field!r}")

    raw_cap = raw.get("max_tokens_cap", preset["max_tokens_cap"])
    max_tokens_cap: Optional[int]
    if raw_cap in (None, "", 0, "0"):
        max_tokens_cap = None
    else:
        max_tokens_cap = int(raw_cap)
        if max_tokens_cap <= 0:
            max_tokens_cap = None

    extra_headers = _validate_extra_headers(raw.get("extra_headers"), gw_id)

    timeout_raw = raw.get("timeout_s", 300.0)
    timeout_s = max(5.0, float(timeout_raw if timeout_raw is not None else 300.0))

    raw_sref = raw.get("secret_ref")
    secret_ref: Optional[Dict[str, Any]] = None
    if isinstance(raw_sref, dict) and str(raw_sref.get("backend") or "").strip():
        secret_ref = {
            str(k): v
            for k, v in raw_sref.items()
            if isinstance(k, str) and k in ("backend", "kv_mount", "path", "slot", "field", "version", "updated_at")
        }

    model_dialects_raw = raw.get("model_dialects")
    model_dialects: Dict[str, str] = {}
    if model_dialects_raw:
        if not isinstance(model_dialects_raw, dict):
            raise ValueError(f"Gateway {gw_id!r} model_dialects must be a JSON object")
        for mk, mv in model_dialects_raw.items():
            m_clean = str(mk or "").strip()
            d_clean = str(mv or "").strip().lower()
            if not m_clean:
                continue
            if d_clean not in DIALECT_PRESETS:
                raise ValueError(f"Gateway {gw_id!r} model_dialects[{m_clean!r}] uses unknown dialect {d_clean!r}")
            model_dialects[m_clean] = d_clean

    tlm_raw = raw.get("thinking_level_map")
    thinking_level_map: Dict[str, Dict[str, Optional[str]]] = {}
    if isinstance(tlm_raw, dict):
        for mk, mv in tlm_raw.items():
            m_clean = str(mk or "").strip()
            if not m_clean or not isinstance(mv, dict):
                continue
            sub_map: Dict[str, Optional[str]] = {}
            for ek, ev in mv.items():
                ek_clean = str(ek or "").strip().lower()
                if not ek_clean:
                    continue
                if ev is None:
                    sub_map[ek_clean] = None
                else:
                    ev_clean = str(ev).strip().lower()
                    sub_map[ek_clean] = ev_clean if ev_clean else None
            if sub_map:
                thinking_level_map[m_clean] = sub_map

    return GatewayConfig(
        id=gw_id,
        name=str(raw.get("name") or gw_id).strip() or gw_id,
        base_url=base_url,
        dialect=dialect,
        api_key=str(raw.get("api_key") or "").strip(),
        api_key_env=str(raw.get("api_key_env") or "").strip(),
        api_key_cmd=raw.get("api_key_cmd"),
        secret_ref=secret_ref,
        enabled=_as_bool(raw.get("enabled"), True),
        include_models=_as_str_tuple(raw.get("include_models")),
        exclude_models=_as_str_tuple(raw.get("exclude_models")),
        max_tokens_cap=max_tokens_cap,
        supports_reasoning_effort=supports_effort,
        effort_mode=effort_mode,
        flatten_system_content=_as_bool(raw.get("flatten_system_content"), preset["flatten_system_content"]),
        strip_stream_options=_as_bool(raw.get("strip_stream_options"), preset["strip_stream_options"]),
        max_tokens_field=max_tokens_field,
        adaptive_400_fallback=_as_bool(raw.get("adaptive_400_fallback"), preset["adaptive_400_fallback"]),
        models=_as_str_tuple(raw.get("models")),
        extra_headers=extra_headers,
        timeout_s=timeout_s,
        static_models_only=_as_bool(raw.get("static_models_only"), False),
        model_dialects=model_dialects,
        force_adaptive_thinking=_as_bool(raw.get("force_adaptive_thinking"), False),
        thinking_level_map=thinking_level_map,
    )


def parse_gateways_payload(data: Any) -> Dict[str, GatewayConfig]:
    """Parse parsed JSON (`list` or `{"gateways": ...}` or `{"id": {...}}`) into ordered `{id: GatewayConfig}`."""
    out: Dict[str, GatewayConfig] = {}
    if data is None:
        return out
    if isinstance(data, dict) and isinstance(data.get("gateways"), list):
        items: Sequence[Any] = data["gateways"]
        for item in items:
            cfg = _normalize_gateway_entry(item)
            out[cfg.id] = cfg
        return out
    if isinstance(data, dict) and isinstance(data.get("gateways"), dict):
        for gid, item in data["gateways"].items():
            cfg = _normalize_gateway_entry(item, fallback_id=str(gid))
            out[cfg.id] = cfg
        return out
    if isinstance(data, list):
        for item in data:
            cfg = _normalize_gateway_entry(item)
            out[cfg.id] = cfg
        return out
    if isinstance(data, dict):
        if "base_url" in data or "id" in data:
            cfg = _normalize_gateway_entry(data)
            out[cfg.id] = cfg
            return out
        for gid, item in data.items():
            cfg = _normalize_gateway_entry(item, fallback_id=str(gid))
            out[cfg.id] = cfg
        return out
    raise ValueError("Gateways configuration must be a JSON object or array")


def validate_gateways_config(
    *,
    gateways_file: Optional[str] = None,
    gateways_json: Optional[str] = None,
) -> Tuple[bool, Dict[str, GatewayConfig], List[str], Optional[str]]:
    """Validate gateway config without raising or leaking secret values.

    Returns `(ok, gateways_map, errors, source_desc)`.
    """
    env_json = (gateways_json if gateways_json is not None else os.environ.get("AGY_TG_GATEWAYS_JSON", "")).strip()
    explicit_file = (
        gateways_file if gateways_file is not None else os.environ.get("AGY_TG_GATEWAYS_FILE", "")
    ).strip()

    errors: List[str] = []
    parsed_map: Dict[str, GatewayConfig] = {}
    source_desc: Optional[str] = None

    if explicit_file:
        p = Path(os.path.expandvars(os.path.expanduser(explicit_file)))
        source_desc = str(p)
        if not p.is_file():
            errors.append(f"gateways file not found: {p}")
        else:
            try:
                raw_obj = json.loads(p.read_text(encoding="utf-8"))
                parsed_map.update(parse_gateways_payload(raw_obj))
            except Exception as exc:
                errors.append(f"invalid gateways file ({p}): {type(exc).__name__}: {exc}")

    if env_json:
        source_desc = "AGY_TG_GATEWAYS_JSON" if not source_desc else f"{source_desc} + AGY_TG_GATEWAYS_JSON"
        try:
            raw_obj = json.loads(env_json)
            parsed_map.update(parse_gateways_payload(raw_obj))
        except Exception as exc:
            errors.append(f"invalid AGY_TG_GATEWAYS_JSON: {type(exc).__name__}: {exc}")

    if not explicit_file and not env_json:
        default_p = default_gateways_file_path()
        if default_p.is_file():
            source_desc = str(default_p)
            try:
                raw_obj = json.loads(default_p.read_text(encoding="utf-8"))
                parsed_map.update(parse_gateways_payload(raw_obj))
            except Exception as exc:
                errors.append(f"invalid gateways file ({default_p}): {type(exc).__name__}: {exc}")

    return (len(errors) == 0), parsed_map, errors, source_desc


def load_gateways_config(
    *,
    gateways_file: Optional[str] = None,
    gateways_json: Optional[str] = None,
) -> Dict[str, GatewayConfig]:
    """Load configured gateways safely; returns `{}` on missing/invalid config."""
    ok, parsed, errors, _src = validate_gateways_config(
        gateways_file=gateways_file,
        gateways_json=gateways_json,
    )
    if not ok and errors:
        logger.warning("Gateway configuration validation errors: %s", "; ".join(errors))
    return parsed


def build_upstream_url(base_url: str, subpath: str) -> str:
    """Join `base_url` with endpoint `subpath` without duplicating or dropping `/v1`."""
    clean_base = (base_url or "").strip().rstrip("/")
    sub = "/" + (subpath or "").lstrip("/")
    parsed = urlparse(clean_base)
    base_path = (parsed.path or "").rstrip("/")
    if sub == "/v1" or sub.startswith("/v1/"):
        if base_path == "/v1" or base_path.endswith("/v1"):
            suffix = sub[3:]
            return clean_base + suffix
        return clean_base + sub
    if base_path.strip("/"):
        return clean_base + sub
    return clean_base + "/v1" + sub


def model_matches_filters(
    model_id: str,
    include_patterns: Sequence[str] = (),
    exclude_patterns: Sequence[str] = (),
) -> bool:
    """Return True if `model_id` satisfies optional include/exclude glob patterns."""
    mid = (model_id or "").strip()
    if not mid:
        return False
    if include_patterns:
        if not any(fnmatch.fnmatchcase(mid, pat) for pat in include_patterns):
            return False
    if exclude_patterns:
        if any(fnmatch.fnmatchcase(mid, pat) for pat in exclude_patterns):
            return False
    return True


def is_native_google_slug(model_id: Optional[str], native_models: Sequence[Tuple[str, str]] = ()) -> bool:
    """Return True if `model_id` is `None` or identifies a native Google Antigravity model."""
    if not model_id:
        return True
    mid = str(model_id).strip()
    if not mid or mid.lower() in ("default", "none", "reset", "clear"):
        return True
    if mid.startswith("gw:"):
        return False
    if native_models:
        native_slugs = {slug for slug, _ in native_models}
        if mid in native_slugs:
            return True
    if "/" in mid:
        return False
    low = mid.lower()
    return any(low.startswith(pref) for pref in NATIVE_GOOGLE_PREFIXES)


def parse_gateway_model_ref(raw_model: Optional[str]) -> Optional[Tuple[str, str]]:
    """Parse explicit `gw:<gateway_id>:<upstream_model>` ref into `(gateway_id, upstream_model)`."""
    if not raw_model:
        return None
    s = str(raw_model).strip()
    if not s.startswith("gw:"):
        return None
    rest = s[3:]
    if ":" not in rest:
        return None
    gw_id, upstream = rest.split(":", 1)
    gw_id = gw_id.strip().lower()
    upstream = upstream.strip()
    if not gw_id or not upstream:
        return None
    return gw_id, upstream


def format_gateway_model_ref(gateway_id: str, upstream_model: str) -> str:
    """Format an explicit unambiguous gateway model reference `gw:<gateway_id>:<upstream_model>`."""
    return f"gw:{gateway_id.strip().lower()}:{upstream_model.strip()}"


def resolve_model_target(
    model_id: Optional[str],
    *,
    gateways: Dict[str, GatewayConfig],
    native_models: Sequence[Tuple[str, str]] = (),
    gateway_catalogs: Optional[Dict[str, Sequence[str]]] = None,
) -> ModelResolution:
    """Resolve `model_id` into either Google native execution or a specific gateway + upstream model.

    Priority order (collision-safe for slashed model IDs):
    1. Explicit `gw:<gid>:<mid>` -> route directly to `<gid>` (`upstream_model=<mid>`).
    2. Explicit `native/<slug>` or exact native Google slug -> `kind="native"` (strips `native/`).
    3. Pi-style `<gid>/<mid>` when `<gid>` is enabled AND (`<mid>` is in `<gid>`'s catalog OR
       full `raw` is not an exact model in any other enabled gateway's catalog).
    4. Exact full-name match in enabled gateway catalogs (e.g. `gw_a` containing `gw_b/foo`).
    5. Specific `include_models` glob match -> single non-excluded gateway fallback -> native.
    """
    raw = (model_id or "").strip() or None
    if not raw or raw.lower() in ("default", "none", "reset", "clear"):
        return ModelResolution(kind="native", raw_model=None, upstream_model=None)

    enabled_gws = {gid: gw for gid, gw in (gateways or {}).items() if gw.enabled}

    # 1. Explicit `gw:<gid>:<mid>`
    explicit = parse_gateway_model_ref(raw)
    if explicit is not None:
        gid, upstream = explicit
        gw = enabled_gws.get(gid) or gateways.get(gid)
        if gw is not None and gw.enabled:
            return ModelResolution(
                kind="gateway",
                raw_model=raw,
                gateway_id=gw.id,
                upstream_model=upstream,
                gateway=gw,
            )
        return ModelResolution(kind="native", raw_model=raw, upstream_model=upstream)

    # 2. Explicit `native/<slug>` (strip prefix so `agy` CLI never receives `native/`)
    if raw.lower().startswith("native/") and "native" not in enabled_gws:
        slug = raw.split("/", 1)[1].strip() or None
        return ModelResolution(kind="native", raw_model=slug, upstream_model=slug)

    if is_native_google_slug(raw, native_models=native_models):
        return ModelResolution(kind="native", raw_model=raw, upstream_model=raw)

    if not enabled_gws:
        return ModelResolution(kind="native", raw_model=raw, upstream_model=raw)

    catalogs = gateway_catalogs or {}
    filtered_catalogs: Dict[str, List[str]] = {}
    for gid, gw in enabled_gws.items():
        known = list(catalogs.get(gid) or ()) + [m for m in gw.models if m not in (catalogs.get(gid) or ())]
        filtered_catalogs[gid] = [
            m for m in known if model_matches_filters(m, gw.include_models, gw.exclude_models)
        ]

    # 3. Pi-style `<gid>/<mid>` (guarded against cross-gateway bare-name prefix collision)
    if "/" in raw:
        cand_gid_raw, cand_mid_raw = raw.split("/", 1)
        cand_gid = cand_gid_raw.strip().lower()
        cand_mid = cand_mid_raw.strip()
        if cand_gid in enabled_gws and cand_mid:
            in_target = cand_mid in filtered_catalogs.get(cand_gid, ())
            in_other = any(
                raw in mids for other_gid, mids in filtered_catalogs.items() if other_gid != cand_gid
            )
            if in_target or not in_other:
                gw = enabled_gws[cand_gid]
                return ModelResolution(
                    kind="gateway",
                    raw_model=raw,
                    gateway_id=gw.id,
                    upstream_model=cand_mid,
                    gateway=gw,
                )

    # 4. Exact match in probed or static gateway model catalogs (respecting filters)
    catalog_matches: List[GatewayConfig] = []
    for gid, gw in enabled_gws.items():
        if raw in filtered_catalogs.get(gid, ()):
            catalog_matches.append(gw)
    if catalog_matches:
        gw = catalog_matches[0]
        return ModelResolution(
            kind="gateway",
            raw_model=raw,
            gateway_id=gw.id,
            upstream_model=raw,
            gateway=gw,
        )

    # 5a. Specific include_models glob match (excluding broad `*`)
    include_matches: List[GatewayConfig] = []
    for gw in enabled_gws.values():
        specific_inc = [p for p in gw.include_models if p not in ("*", "*/*")]
        if specific_inc and model_matches_filters(raw, specific_inc, gw.exclude_models):
            include_matches.append(gw)
    if len(include_matches) == 1:
        gw = include_matches[0]
        return ModelResolution(
            kind="gateway",
            raw_model=raw,
            gateway_id=gw.id,
            upstream_model=raw,
            gateway=gw,
        )

    # 5b. Fallback when catalog is empty/offline and non-Google slug satisfies gateway filters
    non_excluded = [
        gw for gw in enabled_gws.values()
        if model_matches_filters(raw, gw.include_models, gw.exclude_models)
    ]
    if len(non_excluded) == 1:
        gw = non_excluded[0]
        return ModelResolution(
            kind="gateway",
            raw_model=raw,
            gateway_id=gw.id,
            upstream_model=raw,
            gateway=gw,
        )

    return ModelResolution(kind="native", raw_model=raw, upstream_model=raw)


def _flatten_content_parts(content: Any) -> Any:
    if not isinstance(content, list):
        return content
    text_parts: List[str] = []
    for part in content:
        if isinstance(part, str):
            text_parts.append(part)
        elif isinstance(part, dict):
            ptype = part.get("type")
            if ptype == "text" or ("text" in part and ptype is None):
                text_parts.append(str(part.get("text") or ""))
            else:
                # Non-text part (e.g. image_url): preserve original list untouched
                return content
        else:
            return content
    return "\n".join(text_parts)


def transform_chat_request(
    payload: Dict[str, Any],
    gateway: GatewayConfig,
    *,
    upstream_model: Optional[str] = None,
    effort: Optional[str] = None,
    quirks: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Normalize an OpenAI `/chat/completions` JSON request body according to dialect & quirks."""
    out = copy.deepcopy(payload) if isinstance(payload, dict) else {}
    q = quirks or {}

    flatten_sys = bool(q.get("flatten_system_content", gateway.flatten_system_content))
    strip_stream_opts = bool(q.get("strip_stream_options", gateway.strip_stream_options))
    max_tokens_field = str(q.get("max_tokens_field", gateway.max_tokens_field))
    max_tokens_cap = q.get("max_tokens_cap", gateway.max_tokens_cap)
    supports_effort = bool(q.get("supports_reasoning_effort", gateway.supports_reasoning_effort))
    effort_mode = str(q.get("effort_mode", gateway.effort_mode))

    target_model = (upstream_model or str(out.get("model") or "")).strip()
    eff = (effort or "").strip().lower() or None

    if eff and supports_effort and effort_mode != "none":
        if effort_mode == "body":
            if "reasoning_effort" not in out:
                out["reasoning_effort"] = eff
        elif effort_mode == "model_paren":
            out.pop("reasoning_effort", None)
            if target_model and not target_model.endswith(f"({eff})"):
                target_model = f"{target_model}({eff})"
    else:
        if not supports_effort or effort_mode == "none":
            out.pop("reasoning_effort", None)

    if target_model:
        out["model"] = target_model

    if flatten_sys and isinstance(out.get("messages"), list):
        for msg in out["messages"]:
            if not isinstance(msg, dict):
                continue
            if msg.get("role") in ("system", "developer") and isinstance(msg.get("content"), list):
                msg["content"] = _flatten_content_parts(msg["content"])

    if strip_stream_opts:
        out.pop("stream_options", None)

    raw_max = out.get("max_completion_tokens")
    if raw_max is None:
        raw_max = out.get("max_tokens")
    out.pop("max_completion_tokens", None)
    out.pop("max_tokens", None)

    if raw_max is not None and max_tokens_field != "omit":
        if not isinstance(raw_max, bool) and (not isinstance(raw_max, float) or math.isfinite(raw_max)):
            try:
                tok_val: Optional[int] = int(raw_max)
            except (TypeError, ValueError, OverflowError):
                tok_val = None
            if tok_val is not None:
                if (
                    max_tokens_cap is not None
                    and not isinstance(max_tokens_cap, bool)
                    and (not isinstance(max_tokens_cap, float) or math.isfinite(max_tokens_cap))
                ):
                    try:
                        cap_val = int(max_tokens_cap)
                        if cap_val > 0:
                            tok_val = min(tok_val, cap_val)
                    except (TypeError, ValueError, OverflowError):
                        pass
                if max_tokens_field == "max_completion_tokens":
                    out["max_completion_tokens"] = tok_val
                elif max_tokens_field == "max_tokens":
                    out["max_tokens"] = tok_val

    return out


def infer_quirk_from_400(
    error_text: str,
    current_payload: Dict[str, Any],
    current_quirks: Dict[str, Any],
    gateway: GatewayConfig,
) -> Optional[Dict[str, Any]]:
    """Inspect an upstream HTTP 400 body and return updated quirk overrides if recoverable."""
    low = (error_text or "").lower()
    if not low:
        return None

    updated = dict(current_quirks)
    changed = False

    # 1. System / message content must be a string
    if (
        "must be a string" in low
        or "expected a string" in low
        or ("messages[" in low and "content" in low and "string" in low)
    ) and not updated.get("flatten_system_content", gateway.flatten_system_content):
        updated["flatten_system_content"] = True
        changed = True

    # 2. stream_options rejected
    if "stream_options" in low and (
        "unknown" in low
        or "extra inputs" in low
        or "not permitted" in low
        or "unrecognized" in low
        or "unsupported" in low
        or "invalid" in low
    ):
        if not updated.get("strip_stream_options", gateway.strip_stream_options):
            updated["strip_stream_options"] = True
            changed = True

    # 3. max_completion_tokens unknown / unsupported -> rewrite to max_tokens (or omit)
    if "max_completion_tokens" in low and (
        "unknown" in low
        or "extra inputs" in low
        or "not permitted" in low
        or "unrecognized" in low
        or "unsupported" in low
    ):
        cur_field = updated.get("max_tokens_field", gateway.max_tokens_field)
        if cur_field == "max_completion_tokens":
            updated["max_tokens_field"] = "max_tokens"
            changed = True
        elif cur_field != "omit":
            updated["max_tokens_field"] = "omit"
            changed = True

    # 4. max_tokens / max_completion_tokens out of range / too large
    if ("max_tokens" in low or "max_completion_tokens" in low) and (
        "too large" in low
        or "exceed" in low
        or "less than or equal" in low
        or "must be <=" in low
        or "must be at most" in low
        or "maximum" in low
        or "range" in low
        or "<=" in low
        or "invalid max_tokens" in low
    ):
        cur_val = current_payload.get("max_completion_tokens") or current_payload.get("max_tokens")
        parsed_limit: Optional[int] = None
        for pat in (
            r"<=\s*(\d+)",
            r"\[\s*1\s*,\s*(\d+)\s*\]",
            r"at most\s*(\d+)",
            r"maximum(?:\s+(?:is|of|:))?\s*(\d+)",
            r"max(?:imum)?\s*[:=]\s*(\d+)",
        ):
            m = re.search(pat, low)
            if m:
                try:
                    cand = int(m.group(1))
                    if 64 <= cand <= 1_000_000:
                        parsed_limit = cand
                        break
                except ValueError:
                    pass
        if parsed_limit is None:
            if isinstance(cur_val, int) and cur_val > 8192:
                parsed_limit = 8192
            elif isinstance(cur_val, int) and cur_val > 4096:
                parsed_limit = 4096
            else:
                parsed_limit = 4096
        prev_cap = updated.get("max_tokens_cap", gateway.max_tokens_cap)
        prev_int = int(prev_cap) if prev_cap is not None else None
        if prev_int is None or parsed_limit < prev_int:
            next_cap = parsed_limit
        elif parsed_limit > 1024:
            next_cap = max(1024, parsed_limit // 2)
        else:
            next_cap = prev_int
        if prev_int is None or next_cap < prev_int:
            updated["max_tokens_cap"] = next_cap
            changed = True

    # 5. reasoning_effort rejected
    if "reasoning_effort" in low and (
        "unknown" in low
        or "extra inputs" in low
        or "not permitted" in low
        or "unrecognized" in low
        or "unsupported" in low
    ):
        if updated.get("supports_reasoning_effort", gateway.supports_reasoning_effort):
            updated["supports_reasoning_effort"] = False
            updated["effort_mode"] = "none"
            changed = True

    return updated if changed else None


def _normalize_tool_calls_list(
    tool_calls: List[Any],
    *,
    seen_ids: Optional[Dict[str, int]] = None,
    next_idx_box: Optional[List[int]] = None,
    last_idx_box: Optional[List[int]] = None,
) -> List[Any]:
    out: List[Any] = []
    for pos, tc in enumerate(tool_calls):
        if not isinstance(tc, dict):
            out.append(tc)
            continue
        item = dict(tc)
        if "index" not in item or item["index"] is None:
            if seen_ids is not None and next_idx_box is not None and last_idx_box is not None:
                tc_id = item.get("id")
                if isinstance(tc_id, str) and tc_id:
                    if tc_id in seen_ids:
                        assigned = seen_ids[tc_id]
                    else:
                        assigned = next_idx_box[0]
                        seen_ids[tc_id] = assigned
                        next_idx_box[0] += 1
                    last_idx_box[0] = assigned
                    item["index"] = assigned
                else:
                    if last_idx_box[0] >= 0 and pos == 0:
                        item["index"] = last_idx_box[0]
                    else:
                        assigned = max(pos, next_idx_box[0])
                        last_idx_box[0] = assigned
                        item["index"] = assigned
            else:
                item["index"] = pos
        else:
            try:
                idx_int = int(item["index"])
                if seen_ids is not None and next_idx_box is not None and last_idx_box is not None:
                    tc_id = item.get("id")
                    if isinstance(tc_id, str) and tc_id:
                        seen_ids[tc_id] = idx_int
                    last_idx_box[0] = idx_int
                    if idx_int >= next_idx_box[0]:
                        next_idx_box[0] = idx_int + 1
            except (TypeError, ValueError, OverflowError):
                pass
        out.append(item)
    return out


def normalize_completion_json(data: Dict[str, Any]) -> Dict[str, Any]:
    """Fix non-streaming OpenAI chat completion JSON (`tool_calls` + `finish_reason == 'stop'`)."""
    if not isinstance(data, dict):
        return data
    out = copy.deepcopy(data)
    choices = out.get("choices")
    if not isinstance(choices, list):
        return out
    for ch in choices:
        if not isinstance(ch, dict):
            continue
        msg = ch.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list) and msg["tool_calls"]:
            msg["tool_calls"] = _normalize_tool_calls_list(msg["tool_calls"])
            if ch.get("finish_reason") == "stop":
                ch["finish_reason"] = "tool_calls"
    return out


def json_completion_to_sse_chunks(data: Dict[str, Any]) -> List[bytes]:
    """Convert a non-streaming OpenAI JSON chat completion into compliant SSE `data:` frames."""
    norm = normalize_completion_json(data)
    cid = norm.get("id") or f"chatcmpl-{secrets.token_hex(8)}"
    created = norm.get("created") or int(time.time())
    model = norm.get("model") or "unknown"
    choices = norm.get("choices") or []
    usage = norm.get("usage")

    frames: List[bytes] = []

    def _emit(obj: Dict[str, Any]) -> None:
        frames.append(f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8"))

    for pos, ch in enumerate(choices):
        if not isinstance(ch, dict):
            continue
        c_idx = ch.get("index", pos)
        msg = ch.get("message") or {}
        role = msg.get("role") or "assistant"
        _emit(
            {
                "id": cid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": c_idx, "delta": {"role": role}, "finish_reason": None}],
            }
        )
        reasoning = msg.get("reasoning_content")
        if reasoning is None:
            reasoning = msg.get("reasoning")
        if isinstance(reasoning, str) and reasoning:
            _emit(
                {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": c_idx, "delta": {"reasoning_content": reasoning}, "finish_reason": None}],
                }
            )
        content = msg.get("content")
        if isinstance(content, str) and content:
            _emit(
                {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": c_idx, "delta": {"content": content}, "finish_reason": None}],
                }
            )
        tcalls = msg.get("tool_calls")
        if isinstance(tcalls, list) and tcalls:
            norm_tcs = _normalize_tool_calls_list(tcalls)
            _emit(
                {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": c_idx, "delta": {"tool_calls": norm_tcs}, "finish_reason": None}],
                }
            )
        finish_reason = ch.get("finish_reason") or ("tool_calls" if tcalls else "stop")
        _emit(
            {
                "id": cid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": c_idx, "delta": {}, "finish_reason": finish_reason}],
            }
        )

    if usage is not None:
        _emit(
            {
                "id": cid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [],
                "usage": usage,
            }
        )

    frames.append(b"data: [DONE]\n\n")
    return frames


class SSEStreamNormalizer:
    """Stateful line-by-line OpenAI SSE chunk normalizer."""

    def __init__(self) -> None:
        self._saw_tool_calls: Dict[int, bool] = {}
        self._seen_tc_ids: Dict[int, Dict[str, int]] = {}
        self._next_tc_idx: Dict[int, List[int]] = {}
        self._last_tc_idx: Dict[int, List[int]] = {}
        self.saw_done: bool = False
        self.saw_error: bool = False

    def process_line(self, raw_line: str) -> Optional[bytes]:
        line = raw_line.rstrip("\r\n")
        if not line:
            return None
        if line.startswith(":"):
            return (line + "\n\n").encode("utf-8")
        if not line.startswith("data:"):
            return None

        payload_str = line[5:].strip()
        if not payload_str:
            return None
        if payload_str == "[DONE]":
            self.saw_done = True
            return b"data: [DONE]\n\n"

        try:
            chunk = json.loads(payload_str)
        except Exception:
            return (line + "\n\n").encode("utf-8")

        if not isinstance(chunk, dict):
            return (line + "\n\n").encode("utf-8")

        if chunk.get("error") and not chunk.get("choices"):
            self.saw_error = True
            return f"data: UPSTREAM_ERROR {json.dumps(chunk, ensure_ascii=False)}\n\n".encode("utf-8")

        choices = chunk.get("choices")
        if isinstance(choices, list):
            for pos, ch in enumerate(choices):
                if not isinstance(ch, dict):
                    continue
                raw_c_idx = ch.get("index")
                if (
                    raw_c_idx is not None
                    and not isinstance(raw_c_idx, bool)
                    and (not isinstance(raw_c_idx, float) or math.isfinite(raw_c_idx))
                ):
                    try:
                        c_idx = int(raw_c_idx)
                    except (TypeError, ValueError, OverflowError):
                        c_idx = pos
                else:
                    c_idx = pos
                delta = ch.get("delta")
                if isinstance(delta, dict) and isinstance(delta.get("tool_calls"), list) and delta["tool_calls"]:
                    self._saw_tool_calls[c_idx] = True
                    seen_ids = self._seen_tc_ids.setdefault(c_idx, {})
                    next_box = self._next_tc_idx.setdefault(c_idx, [0])
                    last_box = self._last_tc_idx.setdefault(c_idx, [-1])
                    delta["tool_calls"] = _normalize_tool_calls_list(
                        delta["tool_calls"],
                        seen_ids=seen_ids,
                        next_idx_box=next_box,
                        last_idx_box=last_box,
                    )
                if ch.get("finish_reason") == "stop" and self._saw_tool_calls.get(c_idx):
                    ch["finish_reason"] = "tool_calls"

        return f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode("utf-8")

    def finalize(self) -> Optional[bytes]:
        if not self.saw_done and not self.saw_error:
            self.saw_done = True
            return b"data: [DONE]\n\n"
        return None


def redact_secret_text(text: str, secret: str) -> str:
    """Redact any occurrence of `secret` from error messages or log strings."""
    if not text or not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def _extract_text_from_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text")
                if isinstance(txt, str):
                    parts.append(txt)
                elif isinstance(item.get("content"), str):
                    parts.append(item["content"])
        return "\n".join(parts)
    if isinstance(content, dict):
        if isinstance(content.get("text"), str):
            return content["text"]
        return json.dumps(content, ensure_ascii=False)
    return str(content)


def _stringify_tool_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        txt = _extract_text_from_content(content)
        if txt:
            return txt
    try:
        return json.dumps(content, ensure_ascii=False)
    except Exception:
        return str(content)


def _parse_json_obj_safe(raw_args: Any) -> Dict[str, Any]:
    if isinstance(raw_args, dict):
        return copy.deepcopy(raw_args)
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            return {}
        try:
            parsed = json.loads(s)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except Exception:
            return {"raw": s}
    return {}


def _resolve_bounded_max_tokens(
    payload: Dict[str, Any],
    gateway: GatewayConfig,
    quirks: Optional[Dict[str, Any]] = None,
    *,
    default_val: Optional[int] = None,
) -> Optional[int]:
    q = quirks or {}
    raw_max = payload.get("max_completion_tokens")
    if raw_max is None:
        raw_max = payload.get("max_tokens")
    if raw_max is None:
        raw_max = payload.get("max_output_tokens")
    tok_val: Optional[int] = None
    if raw_max is not None and not isinstance(raw_max, bool):
        if not isinstance(raw_max, float) or math.isfinite(raw_max):
            try:
                tok_val = int(raw_max)
            except (TypeError, ValueError, OverflowError):
                tok_val = None
    if tok_val is None:
        tok_val = default_val
    if tok_val is None:
        return None
    max_tokens_cap = q.get("max_tokens_cap", gateway.max_tokens_cap)
    if (
        max_tokens_cap is not None
        and not isinstance(max_tokens_cap, bool)
        and (not isinstance(max_tokens_cap, float) or math.isfinite(max_tokens_cap))
    ):
        try:
            cap_val = int(max_tokens_cap)
            if cap_val > 0:
                tok_val = min(tok_val, cap_val)
        except (TypeError, ValueError, OverflowError):
            pass
    return max(1, tok_val)


def openai_chat_to_responses_request(
    payload: Dict[str, Any],
    gateway: GatewayConfig,
    *,
    upstream_model: Optional[str] = None,
    effort: Optional[str] = None,
    quirks: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Translate an OpenAI `/chat/completions` request payload to OpenAI `/responses` format."""
    src = payload if isinstance(payload, dict) else {}
    q = quirks or {}
    target_model = (upstream_model or str(src.get("model") or "")).strip()
    out: Dict[str, Any] = {
        "model": target_model,
        "stream": bool(src.get("stream", False)),
    }

    sys_parts: List[str] = []
    input_items: List[Dict[str, Any]] = []
    messages = src.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "").strip().lower()
            content = msg.get("content")
            if role in ("system", "developer"):
                txt = _extract_text_from_content(content).strip()
                if txt:
                    sys_parts.append(txt)
                continue
            if role == "user":
                if isinstance(content, list):
                    converted_parts: List[Dict[str, Any]] = []
                    for part in content:
                        if isinstance(part, str):
                            converted_parts.append({"type": "input_text", "text": part})
                        elif isinstance(part, dict):
                            ptype = part.get("type")
                            if ptype in ("text", "input_text"):
                                converted_parts.append({"type": "input_text", "text": str(part.get("text") or "")})
                            elif ptype == "image_url":
                                img = part.get("image_url")
                                url_val = img.get("url") if isinstance(img, dict) else str(img or "")
                                if url_val:
                                    converted_parts.append({"type": "input_image", "image_url": url_val})
                            else:
                                converted_parts.append(copy.deepcopy(part))
                    input_items.append({"role": "user", "content": converted_parts or ""})
                else:
                    input_items.append({"role": "user", "content": "" if content is None else str(content)})
                continue
            if role == "assistant":
                txt = _extract_text_from_content(content)
                if txt:
                    input_items.append(
                        {
                            "type": "message",
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": txt}],
                        }
                    )
                tcalls = msg.get("tool_calls")
                if isinstance(tcalls, list):
                    for tc in tcalls:
                        if not isinstance(tc, dict):
                            continue
                        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                        raw_args = fn.get("arguments")
                        if isinstance(raw_args, str):
                            arg_str = raw_args
                        elif raw_args is None:
                            arg_str = "{}"
                        else:
                            arg_str = json.dumps(raw_args, ensure_ascii=False)
                        input_items.append(
                            {
                                "type": "function_call",
                                "call_id": str(tc.get("id") or f"call_{secrets.token_hex(6)}"),
                                "name": str(fn.get("name") or ""),
                                "arguments": arg_str,
                            }
                        )
                continue
            if role == "tool":
                input_items.append(
                    {
                        "type": "function_call_output",
                        "call_id": str(msg.get("tool_call_id") or ""),
                        "output": _stringify_tool_content(content),
                    }
                )
                continue

    if sys_parts:
        out["instructions"] = "\n\n".join(sys_parts)
    out["input"] = input_items

    raw_tools = src.get("tools")
    if isinstance(raw_tools, list) and raw_tools:
        resp_tools: List[Dict[str, Any]] = []
        for tool in raw_tools:
            if not isinstance(tool, dict):
                continue
            if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                fn = tool["function"]
                t_item: Dict[str, Any] = {
                    "type": "function",
                    "name": str(fn.get("name") or ""),
                }
                if fn.get("description") is not None:
                    t_item["description"] = str(fn["description"])
                if fn.get("parameters") is not None:
                    t_item["parameters"] = copy.deepcopy(fn["parameters"])
                if "strict" in fn:
                    t_item["strict"] = fn["strict"]
                resp_tools.append(t_item)
            else:
                resp_tools.append(copy.deepcopy(tool))
        if resp_tools:
            out["tools"] = resp_tools

    if "tool_choice" in src and src["tool_choice"] is not None:
        tc_val = src["tool_choice"]
        if isinstance(tc_val, dict) and tc_val.get("type") == "function" and isinstance(tc_val.get("function"), dict):
            out["tool_choice"] = {"type": "function", "name": str(tc_val["function"].get("name") or "")}
        else:
            out["tool_choice"] = copy.deepcopy(tc_val)

    supports_effort = bool(q.get("supports_reasoning_effort", gateway.supports_reasoning_effort))
    effort_mode = str(q.get("effort_mode", gateway.effort_mode))
    eff = (effort or str(src.get("reasoning_effort") or "")).strip().lower() or None
    if eff and supports_effort and effort_mode != "none":
        mapped_eff = "xhigh" if eff == "max" else eff
        out["reasoning"] = {"effort": mapped_eff}
    elif isinstance(src.get("reasoning"), dict):
        out["reasoning"] = copy.deepcopy(src["reasoning"])

    max_out = _resolve_bounded_max_tokens(src, gateway, q)
    if max_out is not None:
        out["max_output_tokens"] = max_out

    for passthrough_k in ("temperature", "top_p", "metadata", "parallel_tool_calls"):
        if passthrough_k in src and src[passthrough_k] is not None:
            out[passthrough_k] = copy.deepcopy(src[passthrough_k])

    # Only these client-supplied, non-empty string cache hints are supported.
    # Do not forward response state (store/previous_response_id), headers, or defaults.
    for cache_hint in ("prompt_cache_key", "prompt_cache_retention"):
        value = src.get(cache_hint)
        if isinstance(value, str) and value.strip():
            out[cache_hint] = copy.deepcopy(value)

    return out


def _safe_nonneg_int(value: Any, *, default: int = 0) -> int:
    """Accept only non-negative JSON integers, never bools or lossy coercions."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else default


def _token_usage_details(value: Any) -> Dict[str, int]:
    """Copy valid scalar token counters; omit malformed or nested detail values."""
    if not isinstance(value, dict):
        return {}
    return {key: count for key, count in value.items()
            if isinstance(key, str) and isinstance(count, int)
            and not isinstance(count, bool) and count >= 0}


def _translate_responses_usage(raw_usage: Dict[str, Any]) -> Dict[str, Any]:
    # Responses input_tokens already INCLUDES cached tokens; never add them again.
    raw_input = raw_usage.get("input_tokens")
    raw_output = raw_usage.get("output_tokens")
    prompt = _safe_nonneg_int(raw_input if raw_input is not None else raw_usage.get("prompt_tokens"))
    completion = _safe_nonneg_int(raw_output if raw_output is not None else raw_usage.get("completion_tokens"))
    usage: Dict[str, Any] = {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": _safe_nonneg_int(raw_usage.get("total_tokens"), default=prompt + completion),
    }
    for source, target in (("input_tokens_details", "prompt_tokens_details"),
                           ("output_tokens_details", "completion_tokens_details")):
        raw_details = raw_usage.get(source)
        if raw_details is None:
            raw_details = raw_usage.get(target)
        details = _token_usage_details(raw_details)
        if target == "prompt_tokens_details" and "cached_tokens" in details:
            details["cached_tokens"] = min(details["cached_tokens"], prompt)
        if details:
            usage[target] = details
    return usage


def _translate_anthropic_usage(raw_usage: Dict[str, Any]) -> Dict[str, Any]:
    # Anthropic input_tokens EXCLUDES cache reads and writes. The creation TTL
    # breakdown is already included in cache_creation_input_tokens, not additive.
    cache_read = _safe_nonneg_int(raw_usage.get("cache_read_input_tokens"))
    prompt = (_safe_nonneg_int(raw_usage.get("input_tokens")) + cache_read
              + _safe_nonneg_int(raw_usage.get("cache_creation_input_tokens")))
    completion = _safe_nonneg_int(raw_usage.get("output_tokens"))
    return {
        "prompt_tokens": prompt,
        "prompt_tokens_details": {"cached_tokens": cache_read},
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }


def responses_json_to_openai_chat(
    resp_data: Dict[str, Any],
    *,
    model_fallback: str = "",
) -> Dict[str, Any]:
    """Translate a non-streaming OpenAI `/responses` JSON payload to OpenAI `chat.completion` JSON."""
    obj = resp_data.get("response") if isinstance(resp_data.get("response"), dict) else resp_data
    if not isinstance(obj, dict):
        obj = {}
    rid = str(obj.get("id") or f"chatcmpl-{secrets.token_hex(8)}")
    if not rid.startswith("chatcmpl-"):
        rid = f"chatcmpl-{rid}"
    created = int(obj.get("created_at") or obj.get("created") or time.time())
    model = str(obj.get("model") or model_fallback or "unknown")

    content_parts: List[str] = []
    reasoning_parts: List[str] = []
    tool_calls: List[Dict[str, Any]] = []

    output = obj.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict):
                continue
            itype = item.get("type")
            if itype == "message":
                for part in item.get("content") or ():
                    if isinstance(part, dict) and part.get("type") in ("output_text", "text"):
                        txt = part.get("text")
                        if isinstance(txt, str) and txt:
                            content_parts.append(txt)
                    elif isinstance(part, str) and part:
                        content_parts.append(part)
            elif itype == "reasoning":
                for part in item.get("summary") or ():
                    if isinstance(part, dict):
                        txt = part.get("text")
                        if isinstance(txt, str) and txt:
                            reasoning_parts.append(txt)
                    elif isinstance(part, str) and part:
                        reasoning_parts.append(part)
                for part in item.get("content") or ():
                    if isinstance(part, dict):
                        txt = part.get("text")
                        if isinstance(txt, str) and txt:
                            reasoning_parts.append(txt)
            elif itype == "function_call":
                raw_args = item.get("arguments")
                arg_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args or {}, ensure_ascii=False)
                tool_calls.append(
                    {
                        "index": len(tool_calls),
                        "id": str(item.get("call_id") or item.get("id") or f"call_{len(tool_calls)}"),
                        "type": "function",
                        "function": {
                            "name": str(item.get("name") or ""),
                            "arguments": arg_str,
                        },
                    }
                )

    if not content_parts and isinstance(obj.get("output_text"), str) and obj["output_text"]:
        content_parts.append(obj["output_text"])

    msg: Dict[str, Any] = {
        "role": "assistant",
        "content": "".join(content_parts) if content_parts else (None if tool_calls else ""),
    }
    if reasoning_parts:
        msg["reasoning_content"] = "\n".join(reasoning_parts)
    if tool_calls:
        msg["tool_calls"] = tool_calls

    inc = obj.get("incomplete_details") if isinstance(obj.get("incomplete_details"), dict) else {}
    if tool_calls:
        finish_reason = "tool_calls"
    elif inc.get("reason") == "max_output_tokens":
        finish_reason = "length"
    else:
        finish_reason = "stop"

    out: Dict[str, Any] = {
        "id": rid,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": finish_reason}],
    }
    raw_usage = obj.get("usage")
    if isinstance(raw_usage, dict):
        out["usage"] = _translate_responses_usage(raw_usage)
    return out


class ResponsesSSETranslator:
    """Stateful line-by-line OpenAI `/responses` SSE -> OpenAI `chat.completion.chunk` translator."""

    def __init__(self, *, model_fallback: str = "unknown") -> None:
        self._id = f"chatcmpl-{secrets.token_hex(8)}"
        self._created = int(time.time())
        self._model = model_fallback or "unknown"
        self._event_name = ""
        self._sent_role = False
        self._sent_finish = False
        self._saw_tool_calls = False
        self._tc_idx_by_item_id: Dict[str, int] = {}
        self._next_tc_idx = 0
        self.saw_done = False
        self.saw_error = False

    def _chunk(
        self,
        delta: Optional[Dict[str, Any]] = None,
        finish_reason: Optional[str] = None,
        usage: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        obj: Dict[str, Any] = {
            "id": self._id,
            "object": "chat.completion.chunk",
            "created": self._created,
            "model": self._model,
        }
        if usage is not None:
            obj["choices"] = []
            obj["usage"] = usage
        else:
            obj["choices"] = [{"index": 0, "delta": delta if delta is not None else {}, "finish_reason": finish_reason}]
        return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8")

    def _ensure_role(self, frames: List[bytes]) -> None:
        if not self._sent_role:
            self._sent_role = True
            frames.append(self._chunk({"role": "assistant"}))

    def process_line(self, raw_line: str) -> Optional[bytes]:
        if self.saw_done or self.saw_error:
            return None
        line = raw_line.rstrip("\r\n")
        if not line:
            self._event_name = ""
            return None
        if line.startswith(":"):
            return (line + "\n\n").encode("utf-8")
        if line.startswith("event:"):
            self._event_name = line[6:].strip()
            return None
        if not line.startswith("data:"):
            return None

        payload_str = line[5:].strip()
        if not payload_str:
            return None
        if payload_str == "[DONE]":
            return self.finalize()

        try:
            evt = json.loads(payload_str)
        except Exception:
            return None
        if not isinstance(evt, dict):
            return None

        etype = str(evt.get("type") or self._event_name or "").strip()
        frames: List[bytes] = []

        if etype in ("response.created", "response.in_progress"):
            resp_obj = evt.get("response") if isinstance(evt.get("response"), dict) else {}
            if resp_obj.get("id"):
                rid = str(resp_obj["id"])
                self._id = rid if rid.startswith("chatcmpl-") else f"chatcmpl-{rid}"
            if resp_obj.get("model"):
                self._model = str(resp_obj["model"])
            if resp_obj.get("created_at"):
                try:
                    self._created = int(resp_obj["created_at"])
                except Exception:
                    pass
            self._ensure_role(frames)
        elif etype == "response.output_text.delta":
            delta_txt = evt.get("delta")
            if isinstance(delta_txt, str) and delta_txt:
                self._ensure_role(frames)
                frames.append(self._chunk({"content": delta_txt}))
        elif etype in ("response.reasoning_summary_text.delta", "response.reasoning_text.delta"):
            delta_txt = evt.get("delta")
            if isinstance(delta_txt, str) and delta_txt:
                self._ensure_role(frames)
                frames.append(self._chunk({"reasoning_content": delta_txt}))
        elif etype == "response.output_item.added":
            item = evt.get("item") if isinstance(evt.get("item"), dict) else {}
            if item.get("type") == "function_call":
                self._ensure_role(frames)
                self._saw_tool_calls = True
                item_key = str(item.get("id") or item.get("call_id") or f"fc_{self._next_tc_idx}")
                tc_idx = self._tc_idx_by_item_id.get(item_key)
                if tc_idx is None:
                    tc_idx = self._next_tc_idx
                    self._tc_idx_by_item_id[item_key] = tc_idx
                    self._next_tc_idx += 1
                call_id = str(item.get("call_id") or item.get("id") or f"call_{tc_idx}")
                init_args = item.get("arguments")
                arg_str = init_args if isinstance(init_args, str) else ""
                frames.append(
                    self._chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "id": call_id,
                                    "type": "function",
                                    "function": {
                                        "name": str(item.get("name") or ""),
                                        "arguments": arg_str,
                                    },
                                }
                            ]
                        }
                    )
                )
        elif etype == "response.function_call_arguments.delta":
            delta_args = evt.get("delta")
            if isinstance(delta_args, str) and delta_args:
                self._ensure_role(frames)
                self._saw_tool_calls = True
                item_key = str(evt.get("item_id") or "")
                tc_idx = self._tc_idx_by_item_id.get(item_key)
                if tc_idx is None:
                    tc_idx = max(0, self._next_tc_idx - 1) if self._next_tc_idx > 0 else 0
                    if item_key:
                        self._tc_idx_by_item_id[item_key] = tc_idx
                    if self._next_tc_idx == 0:
                        self._next_tc_idx = 1
                frames.append(
                    self._chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "function": {"arguments": delta_args},
                                }
                            ]
                        }
                    )
                )
        elif etype == "response.output_item.done":
            item = evt.get("item") if isinstance(evt.get("item"), dict) else {}
            if item.get("type") == "function_call":
                item_key = str(item.get("id") or item.get("call_id") or "")
                if item_key not in self._tc_idx_by_item_id:
                    self._ensure_role(frames)
                    self._saw_tool_calls = True
                    tc_idx = self._next_tc_idx
                    self._tc_idx_by_item_id[item_key or f"fc_{tc_idx}"] = tc_idx
                    self._next_tc_idx += 1
                    raw_args = item.get("arguments")
                    arg_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args or {}, ensure_ascii=False)
                    frames.append(
                        self._chunk(
                            {
                                "tool_calls": [
                                    {
                                        "index": tc_idx,
                                        "id": str(item.get("call_id") or item.get("id") or f"call_{tc_idx}"),
                                        "type": "function",
                                        "function": {
                                            "name": str(item.get("name") or ""),
                                            "arguments": arg_str,
                                        },
                                    }
                                ]
                            }
                        )
                    )
        elif etype in ("response.completed", "response.incomplete"):
            resp_obj = evt.get("response") if isinstance(evt.get("response"), dict) else {}
            if resp_obj.get("model"):
                self._model = str(resp_obj["model"])
            self._ensure_role(frames)
            inc = resp_obj.get("incomplete_details") if isinstance(resp_obj.get("incomplete_details"), dict) else {}
            if self._saw_tool_calls:
                fr = "tool_calls"
            elif etype == "response.incomplete" and inc.get("reason") == "max_output_tokens":
                fr = "length"
            else:
                fr = "stop"
            if not self._sent_finish:
                self._sent_finish = True
                frames.append(self._chunk({}, finish_reason=fr))
            raw_usage = resp_obj.get("usage")
            if isinstance(raw_usage, dict):
                frames.append(self._chunk(usage=_translate_responses_usage(raw_usage)))
            self.saw_done = True
            frames.append(b"data: [DONE]\n\n")
        elif etype in ("error", "response.failed"):
            self.saw_error = True
            err_payload = evt.get("error")
            if err_payload is None and isinstance(evt.get("response"), dict):
                err_payload = evt["response"].get("error")
            if not isinstance(err_payload, dict):
                err_payload = {"message": str(evt.get("message") or err_payload or "upstream responses error")}
            err_wrap = {"error": err_payload}
            frames.append(f"data: UPSTREAM_ERROR {json.dumps(err_wrap, ensure_ascii=False)}\n\n".encode("utf-8"))
            frames.append(b"data: [DONE]\n\n")

        return b"".join(frames) if frames else None

    def finalize(self) -> Optional[bytes]:
        if self.saw_done or self.saw_error:
            return None
        frames: List[bytes] = []
        if not self._sent_finish:
            self._ensure_role(frames)
            self._sent_finish = True
            frames.append(self._chunk({}, finish_reason="tool_calls" if self._saw_tool_calls else "stop"))
        self.saw_done = True
        frames.append(b"data: [DONE]\n\n")
        return b"".join(frames)


def _convert_openai_content_to_anthropic_blocks(content: Any) -> List[Dict[str, Any]]:
    if content is None:
        return []
    if isinstance(content, str):
        return [{"type": "text", "text": content}] if content else []
    if not isinstance(content, list):
        return [{"type": "text", "text": str(content)}]
    blocks: List[Dict[str, Any]] = []
    for part in content:
        if isinstance(part, str):
            if part:
                blocks.append({"type": "text", "text": part})
        elif isinstance(part, dict):
            ptype = part.get("type")
            if ptype == "text":
                txt = str(part.get("text") or "")
                if txt:
                    blocks.append({"type": "text", "text": txt})
            elif ptype == "image_url":
                img = part.get("image_url")
                url_val = img.get("url") if isinstance(img, dict) else str(img or "")
                if url_val.startswith("data:") and ";base64," in url_val:
                    meta, b64 = url_val.split(";base64,", 1)
                    media_type = meta[5:] or "image/png"
                    blocks.append(
                        {
                            "type": "image",
                            "source": {"type": "base64", "media_type": media_type, "data": b64},
                        }
                    )
                elif url_val:
                    blocks.append({"type": "image", "source": {"type": "url", "url": url_val}})
    return blocks


def openai_chat_to_anthropic_request(
    payload: Dict[str, Any],
    gateway: GatewayConfig,
    *,
    upstream_model: Optional[str] = None,
    effort: Optional[str] = None,
    quirks: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Translate an OpenAI `/chat/completions` request payload to Anthropic `/v1/messages` format."""
    src = payload if isinstance(payload, dict) else {}
    q = quirks or {}
    target_model = (upstream_model or str(src.get("model") or "")).strip()

    sys_parts: List[str] = []
    anth_messages: List[Dict[str, Any]] = []

    def _append_msg(role: str, blocks: List[Dict[str, Any]]) -> None:
        if not blocks:
            return
        if anth_messages and anth_messages[-1]["role"] == role:
            prev_c = anth_messages[-1]["content"]
            if isinstance(prev_c, str):
                anth_messages[-1]["content"] = [{"type": "text", "text": prev_c}] + blocks
            elif isinstance(prev_c, list):
                prev_c.extend(blocks)
            return
        if len(blocks) == 1 and blocks[0].get("type") == "text":
            anth_messages.append({"role": role, "content": blocks[0]["text"]})
        else:
            anth_messages.append({"role": role, "content": blocks})

    messages = src.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "").strip().lower()
            content = msg.get("content")
            if role in ("system", "developer"):
                txt = _extract_text_from_content(content).strip()
                if txt:
                    sys_parts.append(txt)
                continue
            if role == "user":
                blocks = _convert_openai_content_to_anthropic_blocks(content)
                _append_msg("user", blocks or [{"type": "text", "text": ""}])
                continue
            if role == "assistant":
                blocks = _convert_openai_content_to_anthropic_blocks(content)
                tcalls = msg.get("tool_calls")
                if isinstance(tcalls, list):
                    for tc in tcalls:
                        if not isinstance(tc, dict):
                            continue
                        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                        blocks.append(
                            {
                                "type": "tool_use",
                                "id": str(tc.get("id") or f"toolu_{secrets.token_hex(6)}"),
                                "name": str(fn.get("name") or ""),
                                "input": _parse_json_obj_safe(fn.get("arguments")),
                            }
                        )
                _append_msg("assistant", blocks)
                continue
            if role == "tool":
                _append_msg(
                    "user",
                    [
                        {
                            "type": "tool_result",
                            "tool_use_id": str(msg.get("tool_call_id") or ""),
                            "content": _stringify_tool_content(content),
                        }
                    ],
                )
                continue

    max_tokens = _resolve_bounded_max_tokens(
        src,
        gateway,
        q,
        default_val=ANTHROPIC_DEFAULT_MAX_TOKENS,
    ) or ANTHROPIC_DEFAULT_MAX_TOKENS

    out: Dict[str, Any] = {
        "model": target_model,
        "max_tokens": max_tokens,
        "messages": anth_messages,
        "stream": bool(src.get("stream", False)),
    }
    if sys_parts:
        out["system"] = "\n\n".join(sys_parts)

    raw_tools = src.get("tools")
    if isinstance(raw_tools, list) and raw_tools:
        anth_tools: List[Dict[str, Any]] = []
        for tool in raw_tools:
            if not isinstance(tool, dict):
                continue
            if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                fn = tool["function"]
                anth_tools.append(
                    {
                        "name": str(fn.get("name") or ""),
                        "description": str(fn.get("description") or ""),
                        "input_schema": copy.deepcopy(fn.get("parameters") or {"type": "object", "properties": {}}),
                    }
                )
            elif "name" in tool and "input_schema" in tool:
                anth_tools.append(copy.deepcopy(tool))
        if anth_tools:
            out["tools"] = anth_tools

    if "tool_choice" in src and src["tool_choice"] is not None:
        tc_val = src["tool_choice"]
        if tc_val == "auto":
            out["tool_choice"] = {"type": "auto"}
        elif tc_val == "required":
            out["tool_choice"] = {"type": "any"}
        elif isinstance(tc_val, dict) and tc_val.get("type") == "function" and isinstance(tc_val.get("function"), dict):
            out["tool_choice"] = {"type": "tool", "name": str(tc_val["function"].get("name") or "")}

    if "temperature" in src and src["temperature"] is not None:
        out["temperature"] = src["temperature"]
    if "top_p" in src and src["top_p"] is not None:
        out["top_p"] = src["top_p"]
    if "stop" in src and src["stop"] is not None:
        stop_v = src["stop"]
        out["stop_sequences"] = [stop_v] if isinstance(stop_v, str) else list(stop_v)

    # Thinking / adaptive thinking configuration
    supports_effort = bool(q.get("supports_reasoning_effort", gateway.supports_reasoning_effort))
    effort_mode = str(q.get("effort_mode", gateway.effort_mode))
    eff = (effort or str(src.get("reasoning_effort") or "")).strip().lower() or None

    model_tlm = gateway.thinking_level_map.get(target_model) or gateway.thinking_level_map.get("*") or {}
    mapped_present = bool(eff and eff in model_tlm)
    mapped_level = model_tlm.get(eff) if mapped_present else None

    if gateway.force_adaptive_thinking:
        if mapped_present and (mapped_level is None or mapped_level in ("off", "none")):
            pass
        else:
            out["thinking"] = {"type": "adaptive"}
            eff_out = mapped_level if mapped_level else eff
            if eff_out and eff_out not in ("off", "none", "adaptive"):
                out["output_config"] = {"effort": eff_out}
    elif eff and supports_effort and effort_mode != "none":
        if mapped_present:
            if mapped_level is None or mapped_level in ("off", "none"):
                pass
            elif mapped_level == "adaptive":
                out["thinking"] = {"type": "adaptive"}
            else:
                budget = _ANTHROPIC_EFFORT_BUDGETS.get(mapped_level, 4096)
                if out["max_tokens"] <= budget:
                    out["max_tokens"] = budget + 2048
                out["thinking"] = {"type": "enabled", "budget_tokens": budget}
        else:
            budget = _ANTHROPIC_EFFORT_BUDGETS.get(eff, 4096)
            if out["max_tokens"] <= budget:
                out["max_tokens"] = budget + 2048
            out["thinking"] = {"type": "enabled", "budget_tokens": budget}

    # Anthropic forbids conflicting temperature when thinking is enabled
    if out.get("thinking"):
        out.pop("temperature", None)
        out.pop("top_k", None)

    return out


def anthropic_json_to_openai_chat(
    resp_data: Dict[str, Any],
    *,
    model_fallback: str = "",
) -> Dict[str, Any]:
    """Translate a non-streaming Anthropic `/v1/messages` JSON payload to OpenAI `chat.completion`."""
    obj = resp_data if isinstance(resp_data, dict) else {}
    mid = str(obj.get("id") or f"chatcmpl-{secrets.token_hex(8)}")
    if not mid.startswith("chatcmpl-"):
        mid = f"chatcmpl-{mid}"
    model = str(obj.get("model") or model_fallback or "unknown")
    created = int(time.time())

    text_parts: List[str] = []
    thinking_parts: List[str] = []
    tool_calls: List[Dict[str, Any]] = []

    for blk in obj.get("content") or ():
        if not isinstance(blk, dict):
            continue
        btype = blk.get("type")
        if btype == "text":
            txt = blk.get("text")
            if isinstance(txt, str) and txt:
                text_parts.append(txt)
        elif btype == "thinking":
            th = blk.get("thinking")
            if isinstance(th, str) and th:
                thinking_parts.append(th)
        elif btype == "tool_use":
            inp = blk.get("input")
            arg_str = inp if isinstance(inp, str) else json.dumps(inp if inp is not None else {}, ensure_ascii=False)
            tool_calls.append(
                {
                    "index": len(tool_calls),
                    "id": str(blk.get("id") or f"toolu_{len(tool_calls)}"),
                    "type": "function",
                    "function": {
                        "name": str(blk.get("name") or ""),
                        "arguments": arg_str,
                    },
                }
            )

    msg: Dict[str, Any] = {
        "role": "assistant",
        "content": "".join(text_parts) if text_parts else (None if tool_calls else ""),
    }
    if thinking_parts:
        msg["reasoning_content"] = "\n".join(thinking_parts)
    if tool_calls:
        msg["tool_calls"] = tool_calls

    stop_reason = str(obj.get("stop_reason") or "").strip().lower()
    if tool_calls or stop_reason == "tool_use":
        finish_reason = "tool_calls"
    elif stop_reason == "max_tokens":
        finish_reason = "length"
    else:
        finish_reason = "stop"

    out: Dict[str, Any] = {
        "id": mid,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": finish_reason}],
    }
    raw_usage = obj.get("usage")
    if isinstance(raw_usage, dict):
        out["usage"] = _translate_anthropic_usage(raw_usage)
    return out


class AnthropicSSETranslator:
    """Stateful line-by-line Anthropic `/v1/messages` SSE -> OpenAI `chat.completion.chunk` translator."""

    def __init__(self, *, model_fallback: str = "unknown") -> None:
        self._id = f"chatcmpl-{secrets.token_hex(8)}"
        self._created = int(time.time())
        self._model = model_fallback or "unknown"
        self._event_name = ""
        self._sent_role = False
        self._sent_finish = False
        self._saw_tool_calls = False
        self._block_to_tc_idx: Dict[int, int] = {}
        self._next_tc_idx = 0
        self._usage: Dict[str, int] = {}
        self._saw_usage = False
        self._sent_usage = False
        self.saw_done = False
        self.saw_error = False

    def _update_usage(self, raw_usage: Dict[str, Any]) -> None:
        # Each event reports cumulative counts. Only present fields overwrite the
        # previous snapshot (including explicit zero), never sum delta values.
        for key in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"):
            if key in raw_usage:
                self._usage[key] = _safe_nonneg_int(raw_usage[key])
        self._saw_usage = True

    def _chunk(
        self,
        delta: Optional[Dict[str, Any]] = None,
        finish_reason: Optional[str] = None,
        usage: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        obj: Dict[str, Any] = {
            "id": self._id,
            "object": "chat.completion.chunk",
            "created": self._created,
            "model": self._model,
        }
        if usage is not None:
            obj["choices"] = []
            obj["usage"] = usage
        else:
            obj["choices"] = [{"index": 0, "delta": delta if delta is not None else {}, "finish_reason": finish_reason}]
        return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8")

    def _ensure_role(self, frames: List[bytes]) -> None:
        if not self._sent_role:
            self._sent_role = True
            frames.append(self._chunk({"role": "assistant"}))

    def process_line(self, raw_line: str) -> Optional[bytes]:
        if self.saw_done or self.saw_error:
            return None
        line = raw_line.rstrip("\r\n")
        if not line:
            self._event_name = ""
            return None
        if line.startswith(":"):
            return (line + "\n\n").encode("utf-8")
        if line.startswith("event:"):
            self._event_name = line[6:].strip()
            return None
        if not line.startswith("data:"):
            return None

        payload_str = line[5:].strip()
        if not payload_str:
            return None
        if payload_str == "[DONE]":
            return self.finalize()

        try:
            evt = json.loads(payload_str)
        except Exception:
            return None
        if not isinstance(evt, dict):
            return None

        etype = str(evt.get("type") or self._event_name or "").strip()
        frames: List[bytes] = []

        if etype == "message_start":
            msg = evt.get("message") if isinstance(evt.get("message"), dict) else {}
            if msg.get("id"):
                mid = str(msg["id"])
                self._id = mid if mid.startswith("chatcmpl-") else f"chatcmpl-{mid}"
            if msg.get("model"):
                self._model = str(msg["model"])
            raw_u = msg.get("usage")
            if isinstance(raw_u, dict):
                self._update_usage(raw_u)
            self._ensure_role(frames)
        elif etype == "content_block_start":
            idx = int(evt.get("index") or 0)
            cb = evt.get("content_block") if isinstance(evt.get("content_block"), dict) else {}
            btype = cb.get("type")
            if btype == "tool_use":
                self._ensure_role(frames)
                self._saw_tool_calls = True
                tc_idx = self._next_tc_idx
                self._block_to_tc_idx[idx] = tc_idx
                self._next_tc_idx += 1
                init_input = cb.get("input")
                init_args = json.dumps(init_input, ensure_ascii=False) if isinstance(init_input, dict) and init_input else ""
                frames.append(
                    self._chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "id": str(cb.get("id") or f"toolu_{tc_idx}"),
                                    "type": "function",
                                    "function": {
                                        "name": str(cb.get("name") or ""),
                                        "arguments": init_args,
                                    },
                                }
                            ]
                        }
                    )
                )
            elif btype == "text" and isinstance(cb.get("text"), str) and cb["text"]:
                self._ensure_role(frames)
                frames.append(self._chunk({"content": cb["text"]}))
            elif btype == "thinking" and isinstance(cb.get("thinking"), str) and cb["thinking"]:
                self._ensure_role(frames)
                frames.append(self._chunk({"reasoning_content": cb["thinking"]}))
        elif etype == "content_block_delta":
            idx = int(evt.get("index") or 0)
            delta = evt.get("delta") if isinstance(evt.get("delta"), dict) else {}
            dtype = delta.get("type")
            if dtype == "text_delta" and isinstance(delta.get("text"), str) and delta["text"]:
                self._ensure_role(frames)
                frames.append(self._chunk({"content": delta["text"]}))
            elif dtype == "thinking_delta" and isinstance(delta.get("thinking"), str) and delta["thinking"]:
                self._ensure_role(frames)
                frames.append(self._chunk({"reasoning_content": delta["thinking"]}))
            elif dtype == "input_json_delta" and isinstance(delta.get("partial_json"), str) and delta["partial_json"]:
                self._ensure_role(frames)
                self._saw_tool_calls = True
                tc_idx = self._block_to_tc_idx.get(idx, max(0, self._next_tc_idx - 1))
                frames.append(
                    self._chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "function": {"arguments": delta["partial_json"]},
                                }
                            ]
                        }
                    )
                )
        elif etype == "message_delta":
            delta = evt.get("delta") if isinstance(evt.get("delta"), dict) else {}
            raw_u = evt.get("usage")
            if isinstance(raw_u, dict):
                self._update_usage(raw_u)
            stop_reason = str(delta.get("stop_reason") or "").strip().lower()
            if stop_reason:
                self._ensure_role(frames)
                if self._saw_tool_calls or stop_reason == "tool_use":
                    fr = "tool_calls"
                elif stop_reason == "max_tokens":
                    fr = "length"
                else:
                    fr = "stop"
                if not self._sent_finish:
                    self._sent_finish = True
                    frames.append(self._chunk({}, finish_reason=fr))
        elif etype == "message_stop":
            return self.finalize()
        elif etype == "error":
            self.saw_error = True
            err_payload = evt.get("error") if isinstance(evt.get("error"), dict) else {
                "message": str(evt.get("message") or "upstream anthropic stream error")
            }
            frames.append(f"data: UPSTREAM_ERROR {json.dumps({'error': err_payload}, ensure_ascii=False)}\n\n".encode("utf-8"))
            frames.append(b"data: [DONE]\n\n")

        return b"".join(frames) if frames else None

    def finalize(self) -> Optional[bytes]:
        if self.saw_done or self.saw_error:
            return None
        frames: List[bytes] = []
        if not self._sent_finish:
            self._ensure_role(frames)
            self._sent_finish = True
            frames.append(self._chunk({}, finish_reason="tool_calls" if self._saw_tool_calls else "stop"))
        # message_stop, upstream [DONE], and HTTP EOF share this one-shot tail.
        if self._saw_usage and not self._sent_usage and not self.saw_error:
            frames.append(self._chunk(usage=_translate_anthropic_usage(self._usage)))
            self._sent_usage = True
        self.saw_done = True
        frames.append(b"data: [DONE]\n\n")
        return b"".join(frames)


def _build_api_key_cmd_env() -> Dict[str, str]:
    """Build subprocess environment with user-local bin directories prepended to PATH."""
    env = dict(os.environ)
    raw_path = env.get("PATH", "")
    parts = [p for p in raw_path.split(os.pathsep) if p] if raw_path else []
    extra_dirs = [str(Path.home() / ".local" / "bin"), str(Path.home() / "bin")]
    prepended = [d for d in extra_dirs if d not in parts]
    if prepended:
        env["PATH"] = os.pathsep.join(prepended + parts)
    return env


_KV_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_KV_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_OPENBAO_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _read_regular_json_nofollow(path: Path, max_bytes: int = 512 * 1024) -> Optional[Dict[str, Any]]:
    """Read a regular JSON object file refusing symlinks (`O_NOFOLLOW`)."""
    try:
        if path.parent.is_symlink() or path.is_symlink():
            logger.warning("Refusing symlink secret/config file: %s", path.name)
            return None
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(path), flags)
        try:
            st = os.fstat(fd)
            if not path.is_file() or st.st_size > max_bytes:
                return None
            chunks: List[bytes] = []
            remaining = max_bytes + 1
            while remaining > 0:
                buf = os.read(fd, min(8192, remaining))
                if not buf:
                    break
                chunks.append(buf)
                remaining -= len(buf)
            raw = b"".join(chunks)
            if len(raw) > max_bytes:
                return None
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        finally:
            os.close(fd)
    except OSError:
        return None
    except Exception:
        return None


def _read_regular_text_nofollow(path: Path, max_bytes: int = 8192) -> str:
    try:
        if path.parent.is_symlink() or path.is_symlink():
            return ""
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(path), flags)
        try:
            return os.read(fd, max_bytes).decode("utf-8", errors="ignore").strip()
        finally:
            os.close(fd)
    except OSError:
        return ""


def _normalize_openbao_addr_safe(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s or any(ch.isspace() for ch in s):
        return ""
    parsed = urlparse(s)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("https", "http") or not host:
        return ""
    if scheme == "http" and host not in _OPENBAO_LOOPBACK_HOSTS:
        return ""
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return ""
    clean_path = (parsed.path or "").rstrip("/")
    if ".." in clean_path.split("/"):
        return ""
    return f"{scheme}://{parsed.netloc}{clean_path}"


def _resolve_local_0600_secret_ref(secret_ref: Dict[str, Any]) -> str:
    slot = str(secret_ref.get("slot") or "").strip().lower()
    field = str(secret_ref.get("field") or "api_key").strip()
    if not slot or not _GW_ID_RE.fullmatch(slot) or not _KV_FIELD_RE.fullmatch(field):
        return ""
    env_p = os.environ.get("AGY_STUDIO_GATEWAY_SECRETS_FILE", "").strip()
    secrets_path = (
        Path(os.path.expandvars(os.path.expanduser(env_p)))
        if env_p
        else (Path.home() / ".config" / "agy-tg-bridge" / "gateway_secrets.json")
    )
    doc = _read_regular_json_nofollow(secrets_path, max_bytes=512 * 1024)
    if not doc:
        return ""
    slots = doc.get("slots")
    if not isinstance(slots, dict):
        return ""
    entry = slots.get(slot)
    if not isinstance(entry, dict):
        return ""
    val = entry.get(field)
    return str(val).strip() if isinstance(val, str) and val.strip() else ""


def _resolve_openbao_secret_ref(secret_ref: Dict[str, Any]) -> str:
    kv_mount = str(secret_ref.get("kv_mount") or "secret").strip().strip("/")
    raw_path = str(secret_ref.get("path") or "").strip().strip("/")
    field = str(secret_ref.get("field") or "api_key").strip()
    if not kv_mount or ".." in kv_mount or not _KV_SEG_RE.fullmatch(kv_mount):
        return ""
    if not raw_path or not _KV_FIELD_RE.fullmatch(field):
        return ""
    parts = raw_path.split("/")
    if len(parts) > 8 or any(seg in ("", ".", "..") or not _KV_SEG_RE.fullmatch(seg) for seg in parts):
        return ""
    norm_path = "/".join(parts)

    # Load Studio OpenBao config + host OpenBao runtime (symlink-safe)
    cfg_env = os.environ.get("AGY_STUDIO_SECRETS_CONFIG", "").strip()
    cfg_path = (
        Path(os.path.expandvars(os.path.expanduser(cfg_env)))
        if cfg_env
        else (Path.home() / ".config" / "agy-tg-bridge" / "studio_secrets.json")
    )
    saved_doc = _read_regular_json_nofollow(cfg_path, max_bytes=128 * 1024) or {}
    saved_ob = saved_doc.get("openbao") if isinstance(saved_doc.get("openbao"), dict) else {}

    host_dir = Path.home() / ".config" / "openbao"
    env_card = os.environ.get("OPENBAO_CONFIG_PATH", "").strip()
    card_path = Path(os.path.expandvars(os.path.expanduser(env_card))) if env_card else (host_dir / "card.json")
    card_data = _read_regular_json_nofollow(card_path, max_bytes=64 * 1024) or {}
    tok_cache = _read_regular_json_nofollow(host_dir / "token.json", max_bytes=64 * 1024) or {}

    host_addr = _normalize_openbao_addr_safe(
        card_data.get("base_url")
        or card_data.get("bao_addr")
        or card_data.get("addr")
        or os.environ.get("BAO_ADDR")
        or os.environ.get("VAULT_ADDR")
        or ""
    )

    saved_mode = str(saved_ob.get("mode") or "").strip().lower()
    if saved_mode == "custom":
        if not bool(saved_ob.get("enabled", True)):
            return ""
        addr = _normalize_openbao_addr_safe(saved_ob.get("addr"))
        auth_mode = str(saved_ob.get("auth_mode") or "host_card").strip().lower()
    else:
        addr = host_addr
        auth_mode = "host_card" if (card_data.get("role_id") and card_data.get("secret_id")) else "token"

    if not addr:
        return ""

    client_token = ""
    role_id = ""
    secret_id = ""
    is_host_match = bool(host_addr and addr == host_addr)

    if saved_mode == "custom" and auth_mode == "token":
        client_token = str(saved_ob.get("token") or "").strip()
    elif saved_mode == "custom" and auth_mode == "approle":
        role_id = str(saved_ob.get("role_id") or "").strip()
        secret_id = str(saved_ob.get("secret_id") or "").strip()
    else:
        if is_host_match:
            cached = str(tok_cache.get("client_token") or "").strip()
            exp = tok_cache.get("expires_at_approx")
            if cached and (exp is None or (isinstance(exp, (int, float)) and exp > (time.time() * 1000 + 30_000))):
                client_token = cached
            role_id = str(card_data.get("role_id") or "").strip()
            secret_id = str(card_data.get("secret_id") or "").strip()
        if not client_token and auth_mode == "token":
            client_token = (os.environ.get("BAO_TOKEN") or os.environ.get("VAULT_TOKEN") or "").strip()
            if not client_token:
                for tf in (Path.home() / ".bao-token", Path.home() / ".vault-token"):
                    val = _read_regular_text_nofollow(tf)
                    if val:
                        client_token = val
                        break

    try:
        if not client_token and role_id and secret_id:
            login_resp = requests.post(
                f"{addr}/v1/auth/approle/login",
                json={"role_id": role_id, "secret_id": secret_id},
                headers={"Accept": "application/json"},
                allow_redirects=False,
                timeout=5.0,
            )
            if login_resp.status_code == 200:
                ldata = login_resp.json()
                client_token = str(((ldata.get("auth") or {}) if isinstance(ldata, dict) else {}).get("client_token") or "").strip()
        if not client_token:
            return ""
        resp = requests.get(
            f"{addr}/v1/{kv_mount}/data/{norm_path}",
            headers={"X-Vault-Token": client_token, "Accept": "application/json"},
            allow_redirects=False,
            timeout=5.0,
        )
        if resp.status_code != 200:
            return ""
        payload = resp.json()
        inner = ((payload.get("data") or {}).get("data")) if isinstance(payload, dict) else None
        if isinstance(inner, dict):
            val = inner.get(field)
            return str(val).strip() if isinstance(val, str) and val.strip() else ""
    except Exception as exc:
        logger.warning("OpenBao secret_ref resolution failed: %s", type(exc).__name__)
        return ""
    return ""


def _gateway_runtime_fingerprint(gateway: GatewayConfig) -> str:
    """Hash gateway endpoint, dialect, filters, and auth source metadata (never plaintext secrets)."""
    extra_hdr_sha = (
        hashlib.sha256(json.dumps(gateway.extra_headers, sort_keys=True).encode("utf-8")).hexdigest()
        if gateway.extra_headers
        else ""
    )
    payload = {
        "id": gateway.id,
        "name": gateway.name,
        "base_url": gateway.base_url,
        "dialect": gateway.dialect,
        "enabled": gateway.enabled,
        "api_key_env": gateway.api_key_env,
        "api_key_cmd": gateway.api_key_cmd,
        "secret_ref": gateway.secret_ref,
        "api_key_sha": hashlib.sha256(gateway.api_key.encode("utf-8")).hexdigest() if gateway.api_key else "",
        "extra_headers_sha": extra_hdr_sha,
        "include_models": list(gateway.include_models),
        "exclude_models": list(gateway.exclude_models),
        "models": list(gateway.models),
        "effort_mode": gateway.effort_mode,
        "flatten_system_content": gateway.flatten_system_content,
        "strip_stream_options": gateway.strip_stream_options,
        "max_tokens_field": gateway.max_tokens_field,
        "max_tokens_cap": gateway.max_tokens_cap,
        "supports_reasoning_effort": gateway.supports_reasoning_effort,
        "static_models_only": gateway.static_models_only,
        "model_dialects": gateway.model_dialects,
        "force_adaptive_thinking": gateway.force_adaptive_thinking,
        "thinking_level_map": gateway.thinking_level_map,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


DEFAULT_CATALOG_MAX_WORKERS = 4
DEFAULT_CATALOG_MAX_QUEUE_SIZE = 32
DEFAULT_CATALOG_BATCH_DEADLINE_S = 15.0
DEFAULT_CATALOG_COOLDOWN_S = 10.0


@dataclasses.dataclass
class _CatalogRefreshBatch:
    """Single-flight batch state for bounded parallel gateway catalog discovery."""

    generation: int
    force: bool
    started_mono: float
    deadline_mono: float
    target_gids: Set[str] = dataclasses.field(default_factory=set)
    done_event: threading.Event = dataclasses.field(default_factory=threading.Event)
    probed_gids: Set[str] = dataclasses.field(default_factory=set)
    failed_gids: Set[str] = dataclasses.field(default_factory=set)
    remaining_tasks: int = 0
    timed_out: bool = False


@dataclasses.dataclass
class _CatalogProbeTask:
    """Bounded-queue probe task executed by the runtime-global worker pool."""

    batch: _CatalogRefreshBatch
    gid: str
    gateway: GatewayConfig
    cfg_hash: str
    timeout_s: float
    http_get: Optional[Callable[..., Any]]
    use_list_override: bool


class GatewayRuntimeState:
    """Thread-safe secret cache, learned quirk table, and model catalog cache."""

    def __init__(
        self,
        *,
        catalog_ttl_s: float = 90.0,
        key_ttl_s: float = 300.0,
        max_catalog_workers: int = DEFAULT_CATALOG_MAX_WORKERS,
        max_catalog_queue_size: int = DEFAULT_CATALOG_MAX_QUEUE_SIZE,
        catalog_batch_deadline_s: float = DEFAULT_CATALOG_BATCH_DEADLINE_S,
        catalog_refresh_cooldown_s: float = DEFAULT_CATALOG_COOLDOWN_S,
    ) -> None:
        self._lock = threading.Lock()
        self._worker_cv = threading.Condition(self._lock)
        self._key_cache: Dict[str, Tuple[float, str]] = {}
        self._quirks: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self._catalog_cache: Dict[str, Tuple[float, List[str]]] = {}
        self._catalog_hashes: Dict[str, str] = {}
        self._config_hashes: Dict[str, str] = {}
        self._gateway_enabled: Dict[str, bool] = {}
        self._config_generation: int = 0
        self._inflight_batches: Dict[int, _CatalogRefreshBatch] = {}
        self._last_batch_attempt_mono: Dict[int, float] = {}
        self._last_batch_had_error: Dict[int, bool] = {}
        self._last_gid_attempt_mono: Dict[str, Tuple[int, float]] = {}
        self._pending_tasks: deque[_CatalogProbeTask] = deque()
        self._worker_threads: Set[threading.Thread] = set()
        self._active_workers: int = 0
        self._idle_workers: int = 0
        self._worker_seq: int = 0
        self.catalog_ttl_s = catalog_ttl_s
        self.key_ttl_s = key_ttl_s
        self.max_catalog_workers = max(1, int(max_catalog_workers))
        self.max_catalog_queue_size = max(self.max_catalog_workers, int(max_catalog_queue_size))
        self.catalog_batch_deadline_s = max(0.1, float(catalog_batch_deadline_s))
        self.catalog_refresh_cooldown_s = max(0.0, float(catalog_refresh_cooldown_s))

    def _evict_quirks_for_gid_locked(self, gid: str) -> None:
        for k in [key for key in self._quirks.keys() if key[0] == gid]:
            self._quirks.pop(k, None)

    @staticmethod
    def _quirk_key(
        gid: str,
        *,
        dialect: Optional[str] = None,
        upstream_model: Optional[str] = None,
    ) -> Tuple[str, str, str]:
        return (
            str(gid or "").strip().lower(),
            str(dialect or "").strip().lower(),
            str(upstream_model or "").strip(),
        )

    def _ensure_gateway_fresh_locked(self, gateway: GatewayConfig) -> str:
        cfg_hash = _gateway_runtime_fingerprint(gateway)
        prev_hash = self._config_hashes.get(gateway.id)
        prev_enabled = self._gateway_enabled.get(gateway.id)
        cur_enabled = bool(gateway.enabled)
        if prev_hash is None:
            self._config_generation += 1
        elif prev_hash != cfg_hash or prev_enabled != cur_enabled:
            self._evict_quirks_for_gid_locked(gateway.id)
            self._key_cache.pop(gateway.id, None)
            self._catalog_cache.pop(gateway.id, None)
            self._catalog_hashes.pop(gateway.id, None)
            self._config_generation += 1
        self._config_hashes[gateway.id] = cfg_hash
        self._gateway_enabled[gateway.id] = cur_enabled
        return cfg_hash

    def sync_gateways(
        self,
        gateways: Dict[str, GatewayConfig],
        *,
        authoritative: bool = True,
    ) -> None:
        """Sync gateway configs.

        When ``authoritative=True`` (full config reload), missing gateway IDs are treated as
        deleted and their cached catalogs, keys, and quirks are evicted. When
        ``authoritative=False`` (subset read/probe), only the supplied gateways are registered
        or refreshed; omitted gateways and ongoing global refresh generations remain untouched.
        """
        gws = gateways or {}
        with self._lock:
            if authoritative:
                for gid in list(self._config_hashes.keys()):
                    if gid not in gws:
                        self._config_hashes.pop(gid, None)
                        self._gateway_enabled.pop(gid, None)
                        self._evict_quirks_for_gid_locked(gid)
                        self._key_cache.pop(gid, None)
                        self._catalog_cache.pop(gid, None)
                        self._catalog_hashes.pop(gid, None)
                        self._last_gid_attempt_mono.pop(gid, None)
                        self._config_generation += 1
            for gw in gws.values():
                self._ensure_gateway_fresh_locked(gw)
            if authoritative:
                min_keep_gen = self._config_generation - 64
                for stale_gen in [g for g in self._last_batch_attempt_mono if g < min_keep_gen]:
                    self._last_batch_attempt_mono.pop(stale_gen, None)
                    self._last_batch_had_error.pop(stale_gen, None)

    def catalog_worker_stats(self) -> Dict[str, int]:
        """Return runtime-global worker pool and bounded queue metrics."""
        with self._lock:
            return {
                "active_workers": self._active_workers,
                "worker_threads": len(self._worker_threads),
                "pending_tasks": len(self._pending_tasks),
                "max_workers": self.max_catalog_workers,
                "max_queue_size": self.max_catalog_queue_size,
            }

    @property
    def config_generation(self) -> int:
        with self._lock:
            return self._config_generation

    def get_quirks(
        self,
        gateway: Union[GatewayConfig, str],
        *,
        dialect: Optional[str] = None,
        upstream_model: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if isinstance(gateway, GatewayConfig):
                self._ensure_gateway_fresh_locked(gateway)
                gid = gateway.id
            else:
                gid = gateway
            qkey = self._quirk_key(gid, dialect=dialect, upstream_model=upstream_model)
            return dict(self._quirks.get(qkey) or {})

    def update_quirks(
        self,
        gateway: Union[GatewayConfig, str],
        new_quirks: Dict[str, Any],
        *,
        dialect: Optional[str] = None,
        upstream_model: Optional[str] = None,
    ) -> None:
        with self._lock:
            if isinstance(gateway, GatewayConfig):
                self._ensure_gateway_fresh_locked(gateway)
                gid = gateway.id
            else:
                gid = gateway
            qkey = self._quirk_key(gid, dialect=dialect, upstream_model=upstream_model)
            cur = dict(self._quirks.get(qkey) or {})
            cur.update(new_quirks)
            self._quirks[qkey] = cur

    def clear_key_cache(self, gateway_id: Optional[str] = None) -> None:
        with self._lock:
            if gateway_id is None:
                self._key_cache.clear()
            else:
                self._key_cache.pop(gateway_id, None)

    def resolve_api_key(self, gateway: GatewayConfig) -> str:
        now = time.time()
        with self._lock:
            cfg_hash = self._ensure_gateway_fresh_locked(gateway)
            if gateway.api_key:
                return gateway.api_key
            if gateway.api_key_env:
                env_val = os.environ.get(gateway.api_key_env, "").strip()
                if env_val:
                    return env_val
            sref = gateway.secret_ref
            cmd = gateway.api_key_cmd
            if not sref and not cmd:
                return ""
            cached = self._key_cache.get(gateway.id)
            if cached and (now - cached[0]) < self.key_ttl_s and cached[1]:
                return cached[1]

        secret_val = ""
        if isinstance(sref, dict) and sref.get("backend"):
            backend = str(sref.get("backend") or "").strip().lower()
            if backend == "local_0600":
                secret_val = _resolve_local_0600_secret_ref(sref)
            elif backend == "openbao":
                secret_val = _resolve_openbao_secret_ref(sref)
            if secret_val:
                with self._lock:
                    if self._config_hashes.get(gateway.id) == cfg_hash:
                        self._key_cache[gateway.id] = (now, secret_val)
                return secret_val
            if not cmd:
                return ""

        cmd_env = _build_api_key_cmd_env()
        try:
            if isinstance(cmd, (list, tuple)):
                argv = [str(x) for x in cmd if str(x)]
                res = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False, env=cmd_env)
            else:
                cmd_str = str(cmd).strip()
                has_shell_ops = any(tok in cmd_str for tok in ("|", "&&", "||", ";", ">", "<", "$(", "`"))
                if has_shell_ops:
                    res = subprocess.run(
                        cmd_str, shell=True, capture_output=True, text=True, timeout=10, check=False, env=cmd_env
                    )
                else:
                    res = subprocess.run(
                        shlex.split(cmd_str), capture_output=True, text=True, timeout=10, check=False, env=cmd_env
                    )
            if res.returncode == 0:
                secret_val = (res.stdout or "").strip()
                if not secret_val:
                    logger.warning("api_key_cmd for gateway %s returned empty key", gateway.id)
            else:
                logger.warning("api_key_cmd for gateway %s exited rc=%d", gateway.id, res.returncode)
        except Exception as exc:
            logger.warning("Failed to resolve api_key_cmd for gateway %s: %s", gateway.id, type(exc).__name__)
            return ""

        if secret_val:
            with self._lock:
                if self._config_hashes.get(gateway.id) == cfg_hash:
                    self._key_cache[gateway.id] = (now, secret_val)
        return secret_val

    @staticmethod
    def _filtered_static_models(gateway: GatewayConfig) -> List[str]:
        filtered_static: List[str] = []
        seen_static = set()
        for mid in gateway.models:
            if mid not in seen_static and model_matches_filters(
                mid, gateway.include_models, gateway.exclude_models
            ):
                seen_static.add(mid)
                filtered_static.append(mid)
        return filtered_static

    def _publish_catalog_locked(
        self,
        gid: str,
        cfg_hash: str,
        expected_gen: Optional[int],
        ts_mono: float,
        models: Sequence[str],
    ) -> bool:
        if expected_gen is not None and self._config_generation != expected_gen:
            return False
        if self._config_hashes.get(gid) != cfg_hash:
            return False
        if not self._gateway_enabled.get(gid, False):
            return False
        self._catalog_cache[gid] = (ts_mono, list(models))
        self._catalog_hashes[gid] = cfg_hash
        return True

    def _read_cached_catalogs_locked(self, gateways: Dict[str, GatewayConfig]) -> Dict[str, List[str]]:
        catalogs: Dict[str, List[str]] = {}
        for gid, gw in (gateways or {}).items():
            if not gw.enabled:
                continue
            cfg_hash = self._config_hashes.get(gid)
            cached = self._catalog_cache.get(gid)
            cached_hash = self._catalog_hashes.get(gid)
            if cached is not None and cached_hash == cfg_hash:
                catalogs[gid] = [
                    m for m in cached[1]
                    if model_matches_filters(m, gw.include_models, gw.exclude_models)
                ]
            else:
                catalogs[gid] = self._filtered_static_models(gw)
        return catalogs

    def get_cached_gateway_catalogs(
        self,
        gateways: Dict[str, GatewayConfig],
        *,
        authoritative: bool = False,
    ) -> Dict[str, List[str]]:
        """Return defensive copies of cached or static gateway model lists with zero network/CLI I/O."""
        gws = gateways or {}
        self.sync_gateways(gws, authoritative=authoritative)
        with self._lock:
            return self._read_cached_catalogs_locked(gws)

    def _probe_gateway_models_network(
        self,
        gateway: GatewayConfig,
        *,
        timeout_s: float = 4.0,
        http_get: Optional[Callable[..., Any]] = None,
    ) -> Tuple[List[str], bool]:
        """Probe upstream `/models` outside `_lock`. Returns `(filtered_models, probe_succeeded)`."""
        raw_ids: List[str] = []
        url = build_upstream_url(gateway.base_url, "/models")
        headers = {"Accept": "application/json", **gateway.extra_headers}
        probe_ok = False
        try:
            api_key = self.resolve_api_key(gateway)
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"

            getter = http_get or requests.get
            if http_get is None:
                resp = requests.get(url, headers=headers, timeout=timeout_s, allow_redirects=False)
            else:
                try:
                    resp = getter(url, headers=headers, timeout=timeout_s, allow_redirects=False)
                except TypeError:
                    resp = getter(url, headers=headers, timeout=timeout_s)
            status_code = getattr(resp, "status_code", 0)
            if status_code == 200:
                payload = resp.json()
                entries: List[Any] = []
                if isinstance(payload, dict):
                    if isinstance(payload.get("data"), list):
                        entries = payload["data"]
                    elif isinstance(payload.get("models"), list):
                        entries = payload["models"]
                elif isinstance(payload, list):
                    entries = payload
                for ent in entries:
                    if isinstance(ent, dict) and ent.get("id"):
                        raw_ids.append(str(ent["id"]).strip())
                    elif isinstance(ent, str) and ent.strip():
                        raw_ids.append(ent.strip())
                probe_ok = True
            else:
                logger.warning("Gateway %s /models probe returned HTTP %s", gateway.id, status_code)
        except Exception as exc:
            logger.warning("Gateway %s /models probe failed (%s)", gateway.id, type(exc).__name__)

        for static_m in gateway.models:
            if static_m not in raw_ids:
                raw_ids.append(static_m)

        filtered: List[str] = []
        seen = set()
        for mid in raw_ids:
            if mid not in seen and model_matches_filters(mid, gateway.include_models, gateway.exclude_models):
                seen.add(mid)
                filtered.append(mid)
        return filtered, probe_ok

    def list_gateway_models(
        self,
        gateway: GatewayConfig,
        *,
        force_refresh: bool = False,
        timeout_s: float = 4.0,
        http_get: Optional[Callable[..., Any]] = None,
    ) -> List[str]:
        if not gateway.enabled:
            return []
        now = time.monotonic()
        with self._lock:
            cfg_hash = self._ensure_gateway_fresh_locked(gateway)
            gen_at_start = self._config_generation
            cached = self._catalog_cache.get(gateway.id)
            cached_hash = self._catalog_hashes.get(gateway.id)
            if (
                not force_refresh
                and cached is not None
                and cached_hash == cfg_hash
                and (now - cached[0]) < self.catalog_ttl_s
            ):
                return list(cached[1])

        # Fast static short-circuit BEFORE resolve_api_key() / HTTP probe (0 subprocesses, 0 HTTP)
        if gateway.static_models_only:
            filtered_static = self._filtered_static_models(gateway)
            with self._lock:
                self._publish_catalog_locked(
                    gateway.id, cfg_hash, gen_at_start, time.monotonic(), filtered_static
                )
            return list(filtered_static)

        filtered, probe_ok = self._probe_gateway_models_network(
            gateway, timeout_s=timeout_s, http_get=http_get
        )
        if probe_ok:
            with self._lock:
                self._publish_catalog_locked(
                    gateway.id, cfg_hash, gen_at_start, time.monotonic(), filtered
                )
            return list(filtered)

        with self._lock:
            cur_cached = self._catalog_cache.get(gateway.id)
            if (
                cur_cached is not None
                and self._config_hashes.get(gateway.id) == cfg_hash
                and self._gateway_enabled.get(gateway.id, False)
            ):
                return list(cur_cached[1])
        return self._filtered_static_models(gateway)

    def _needs_refresh_locked(
        self,
        gid: str,
        gw: GatewayConfig,
        now_mono: float,
        *,
        force_refresh: bool,
    ) -> bool:
        if not gw.enabled:
            return False
        cfg_hash = self._config_hashes.get(gid)
        if cfg_hash is None:
            return False
        cached = self._catalog_cache.get(gid)
        cached_hash = self._catalog_hashes.get(gid)
        if gw.static_models_only:
            if cached is None or cached_hash != cfg_hash:
                self._publish_catalog_locked(
                    gid, cfg_hash, self._config_generation, now_mono, self._filtered_static_models(gw)
                )
            return False
        if force_refresh:
            return True
        if cached is None or cached_hash != cfg_hash:
            return True
        return (now_mono - cached[0]) >= self.catalog_ttl_s

    def _gid_in_cooldown_locked(self, gid: str, gen: int, now_mono: float) -> bool:
        entry = self._last_gid_attempt_mono.get(gid)
        if entry is None or entry[0] != gen:
            return False
        return (now_mono - entry[1]) < self.catalog_refresh_cooldown_s

    def _finalize_batch_locked(self, batch: _CatalogRefreshBatch, now_mono: float) -> None:
        if batch.done_event.is_set():
            return
        if self._inflight_batches.get(batch.generation) is batch:
            self._inflight_batches.pop(batch.generation, None)
        self._last_batch_attempt_mono[batch.generation] = now_mono
        self._last_batch_had_error[batch.generation] = bool(batch.failed_gids or batch.timed_out)
        batch.done_event.set()

    def _prune_pending_tasks_locked(
        self,
        now_mono: float,
        *,
        replace_gen: Optional[int] = None,
        replace_gids: Optional[Set[str]] = None,
    ) -> None:
        if not self._pending_tasks:
            return
        kept: deque[_CatalogProbeTask] = deque()
        while self._pending_tasks:
            task = self._pending_tasks.popleft()
            batch = task.batch
            expired = now_mono >= batch.deadline_mono
            stale = (
                self._config_generation != task.batch.generation
                or self._config_hashes.get(task.gid) != task.cfg_hash
                or not self._gateway_enabled.get(task.gid, False)
            )
            superseded = (
                replace_gen is not None
                and replace_gids is not None
                and task.batch.generation == replace_gen
                and task.gid in replace_gids
            )
            if expired or stale or superseded:
                if expired:
                    batch.timed_out = True
                batch.remaining_tasks = max(0, batch.remaining_tasks - 1)
                if batch.remaining_tasks == 0:
                    self._finalize_batch_locked(batch, now_mono)
                continue
            kept.append(task)
        self._pending_tasks = kept

    def _pop_next_valid_task_locked(self) -> Optional[_CatalogProbeTask]:
        now_mono = time.monotonic()
        while self._pending_tasks:
            task = self._pending_tasks.popleft()
            batch = task.batch
            expired = now_mono >= batch.deadline_mono
            stale = (
                self._config_generation != task.batch.generation
                or self._config_hashes.get(task.gid) != task.cfg_hash
                or not self._gateway_enabled.get(task.gid, False)
            )
            if expired or stale:
                if expired:
                    batch.timed_out = True
                batch.remaining_tasks = max(0, batch.remaining_tasks - 1)
                if batch.remaining_tasks == 0:
                    self._finalize_batch_locked(batch, now_mono)
                continue
            return task
        return None

    def _execute_probe_task(self, task: _CatalogProbeTask) -> Tuple[List[str], bool]:
        gw = task.gateway
        if task.use_list_override:
            raw_models = (
                self.list_gateway_models(
                    gw, force_refresh=True, timeout_s=task.timeout_s, http_get=task.http_get
                )
                if task.http_get is not None
                else self.list_gateway_models(
                    gw, force_refresh=True, timeout_s=task.timeout_s
                )
            )
            filtered: List[str] = []
            seen_m: Set[str] = set()
            for m in raw_models or ():
                if m not in seen_m and model_matches_filters(
                    m, gw.include_models, gw.exclude_models
                ):
                    seen_m.add(m)
                    filtered.append(m)
            return filtered, True
        return self._probe_gateway_models_network(
            gw, timeout_s=task.timeout_s, http_get=task.http_get
        )

    def _catalog_worker_loop(self) -> None:
        cur_thread = threading.current_thread()
        while True:
            with self._lock:
                task = self._pop_next_valid_task_locked()
                while task is None:
                    self._idle_workers += 1
                    try:
                        self._worker_cv.wait(timeout=5.0)
                    finally:
                        self._idle_workers = max(0, self._idle_workers - 1)
                    task = self._pop_next_valid_task_locked()
                    if task is None:
                        self._worker_threads.discard(cur_thread)
                        return
                self._active_workers += 1

            probe_ok = False
            filtered: List[str] = []
            try:
                filtered, probe_ok = self._execute_probe_task(task)
            except Exception as exc:
                logger.warning(
                    "Gateway %s catalog probe failed (%s)", task.gid, type(exc).__name__
                )
                filtered = []
                probe_ok = False
            finally:
                now_done = time.monotonic()
                with self._lock:
                    self._active_workers = max(0, self._active_workers - 1)
                    batch = task.batch
                    if now_done <= batch.deadline_mono:
                        batch.probed_gids.add(task.gid)
                        if probe_ok:
                            self._publish_catalog_locked(
                                task.gid,
                                task.cfg_hash,
                                batch.generation,
                                now_done,
                                filtered,
                            )
                        else:
                            batch.failed_gids.add(task.gid)
                    else:
                        batch.timed_out = True
                    self._last_gid_attempt_mono[task.gid] = (batch.generation, now_done)
                    batch.remaining_tasks = max(0, batch.remaining_tasks - 1)
                    if batch.remaining_tasks == 0:
                        self._finalize_batch_locked(batch, now_done)

    def _enqueue_refresh_batch_locked(
        self,
        batch: _CatalogRefreshBatch,
        targets: List[Tuple[str, GatewayConfig, str]],
        *,
        timeout_s: float,
        http_get: Optional[Callable[..., Any]],
        use_list_override: bool,
        now_mono: float,
    ) -> None:
        replace_gids = {gid for gid, _, _ in targets}
        self._prune_pending_tasks_locked(
            now_mono,
            replace_gen=batch.generation,
            replace_gids=replace_gids,
        )
        for gid, gw, cfg_hash in targets:
            self._last_gid_attempt_mono[gid] = (batch.generation, now_mono)
            if len(self._pending_tasks) >= self.max_catalog_queue_size:
                batch.failed_gids.add(gid)
                continue
            self._pending_tasks.append(
                _CatalogProbeTask(
                    batch=batch,
                    gid=gid,
                    gateway=gw,
                    cfg_hash=cfg_hash,
                    timeout_s=timeout_s,
                    http_get=http_get,
                    use_list_override=use_list_override,
                )
            )
            batch.remaining_tasks += 1

        if batch.remaining_tasks == 0:
            self._finalize_batch_locked(batch, now_mono)
            return

        desired_workers = min(
            self.max_catalog_workers,
            self._active_workers + len(self._pending_tasks),
        )
        while len(self._worker_threads) < desired_workers:
            self._worker_seq += 1
            t = threading.Thread(
                target=self._catalog_worker_loop,
                name=f"gw-cat-probe-{self._worker_seq}",
                daemon=True,
            )
            self._worker_threads.add(t)
            t.start()
        self._worker_cv.notify_all()

    def refresh_gateway_catalogs(
        self,
        gateways: Dict[str, GatewayConfig],
        *,
        force_refresh: bool = False,
        non_blocking: bool = False,
        timeout_s: float = 3.5,
        max_deadline_s: Optional[float] = None,
        max_workers: Optional[int] = None,
        http_get: Optional[Callable[..., Any]] = None,
        authoritative: bool = False,
    ) -> Dict[str, List[str]]:
        """Single-flight, globally bounded-concurrency gateway catalog read/refresh."""
        del max_workers  # Global pool enforces runtime-wide max_catalog_workers <= K across batches.
        gws = gateways or {}
        self.sync_gateways(gws, authoritative=authoritative)
        enabled_items = [(gid, gw) for gid, gw in gws.items() if gw.enabled]
        if not enabled_items:
            return {}

        deadline_s = (
            self.catalog_batch_deadline_s
            if max_deadline_s is None
            else max(0.05, float(max_deadline_s))
        )
        use_list_override = "list_gateway_models" in self.__dict__

        if non_blocking and not force_refresh:
            with self._lock:
                now = time.monotonic()
                gen = self._config_generation
                existing_batch = self._inflight_batches.get(gen)
                if existing_batch is not None and now >= existing_batch.deadline_mono:
                    existing_batch.timed_out = True
                    self._finalize_batch_locked(existing_batch, now)
                    existing_batch = None
                targets = [
                    (gid, gw, self._config_hashes[gid])
                    for gid, gw in enabled_items
                    if self._needs_refresh_locked(gid, gw, now, force_refresh=False)
                    and not self._gid_in_cooldown_locked(gid, gen, now)
                ]
                if targets and existing_batch is None:
                    batch_to_run = _CatalogRefreshBatch(
                        generation=gen,
                        force=False,
                        started_mono=now,
                        deadline_mono=now + deadline_s,
                        target_gids={gid for gid, _, _ in targets},
                    )
                    self._inflight_batches[gen] = batch_to_run
                    self._last_batch_attempt_mono[gen] = now
                    self._enqueue_refresh_batch_locked(
                        batch_to_run,
                        targets,
                        timeout_s=timeout_s,
                        http_get=http_get,
                        use_list_override=use_list_override,
                        now_mono=now,
                    )
                return self._read_cached_catalogs_locked(gws)

        req_start_mono = time.monotonic()
        req_deadline_mono = req_start_mono + deadline_s
        probed_in_joined: Set[str] = set()
        for _ in range(2):
            existing_batch: Optional[_CatalogRefreshBatch] = None
            new_batch: Optional[_CatalogRefreshBatch] = None
            targets: List[Tuple[str, GatewayConfig, str]] = []
            with self._lock:
                now = time.monotonic()
                gen = self._config_generation
                existing_batch = self._inflight_batches.get(gen)
                if existing_batch is not None and now >= existing_batch.deadline_mono:
                    existing_batch.timed_out = True
                    self._finalize_batch_locked(existing_batch, now)
                    existing_batch = None
                if existing_batch is None:
                    for gid, gw in enabled_items:
                        if gid in probed_in_joined:
                            continue
                        if not self._needs_refresh_locked(gid, gw, now, force_refresh=force_refresh):
                            continue
                        if not force_refresh and self._gid_in_cooldown_locked(gid, gen, now):
                            continue
                        targets.append((gid, gw, self._config_hashes[gid]))
                    if not targets:
                        return self._read_cached_catalogs_locked(gws)
                    rem_s = req_deadline_mono - now
                    if rem_s <= 0:
                        return self._read_cached_catalogs_locked(gws)
                    new_batch = _CatalogRefreshBatch(
                        generation=gen,
                        force=force_refresh,
                        started_mono=now,
                        deadline_mono=min(now + deadline_s, req_deadline_mono),
                        target_gids={gid for gid, _, _ in targets},
                    )
                    self._inflight_batches[gen] = new_batch
                    self._last_batch_attempt_mono[gen] = now
                    self._enqueue_refresh_batch_locked(
                        new_batch,
                        targets,
                        timeout_s=timeout_s,
                        http_get=http_get,
                        use_list_override=use_list_override,
                        now_mono=now,
                    )

            if existing_batch is not None:
                while not existing_batch.done_event.is_set():
                    rem = min(req_deadline_mono, existing_batch.deadline_mono) - time.monotonic()
                    if rem <= 0:
                        break
                    existing_batch.done_event.wait(timeout=min(rem, 0.05))
                with self._lock:
                    now_after_wait = time.monotonic()
                    if now_after_wait >= existing_batch.deadline_mono and not existing_batch.done_event.is_set():
                        existing_batch.timed_out = True
                        self._finalize_batch_locked(existing_batch, now_after_wait)
                    probed_in_joined.update(existing_batch.probed_gids)
                    covered_all = all(
                        gid in existing_batch.target_gids for gid, _ in enabled_items
                    )
                if time.monotonic() >= req_deadline_mono:
                    break
                if not force_refresh and covered_all:
                    break
                continue

            if new_batch is not None:
                while not new_batch.done_event.is_set():
                    rem = min(req_deadline_mono, new_batch.deadline_mono) - time.monotonic()
                    if rem <= 0:
                        break
                    new_batch.done_event.wait(timeout=min(rem, 0.05))
                with self._lock:
                    now_after_batch = time.monotonic()
                    if now_after_batch >= new_batch.deadline_mono and not new_batch.done_event.is_set():
                        new_batch.timed_out = True
                        self._finalize_batch_locked(new_batch, now_after_batch)
                    # Prune any queued-not-started tasks belonging to expired batch immediately.
                    self._prune_pending_tasks_locked(now_after_batch)
                break

        with self._lock:
            return self._read_cached_catalogs_locked(gws)


_PI_API_TO_DIALECT: Dict[str, str] = {
    "openai-responses": "openai_responses",
    "openai_responses": "openai_responses",
    "anthropic-messages": "anthropic_messages",
    "anthropic_messages": "anthropic_messages",
    "openai-completions": "openai_strict",
    "openai_completions": "openai_strict",
    "openai": "openai_strict",
}
_ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_SENSITIVE_HEADER_NAMES = frozenset({"authorization", "x-api-key", "proxy-authorization", "cookie"})


def _map_pi_api_to_dialect(raw_api: Any, default: str = "openai_strict") -> str:
    s = str(raw_api or "").strip().lower()
    if not s:
        return default
    if s in _PI_API_TO_DIALECT:
        return _PI_API_TO_DIALECT[s]
    if s in DIALECT_PRESETS:
        return s
    return default


def convert_pi_models_to_gateways_doc(
    models_doc: Dict[str, Any],
    *,
    static_models_only: bool = True,
) -> Dict[str, Any]:
    """Convert a generic Pi `models.json` document into a `gateways.json` document (zero plaintext keys)."""
    if not isinstance(models_doc, dict):
        raise ValueError("models_doc must be a JSON object")
    providers = models_doc.get("providers")
    if not isinstance(providers, dict):
        return {"gateways": []}

    gateways_out: List[Dict[str, Any]] = []
    for raw_pid, pcfg in providers.items():
        if not isinstance(pcfg, dict):
            continue
        gid = str(raw_pid or "").strip().lower()
        if not gid or not _GW_ID_RE.match(gid):
            continue
        raw_base = pcfg.get("baseUrl") if pcfg.get("baseUrl") is not None else pcfg.get("base_url")
        try:
            base_url = _validate_base_url(raw_base, gid)
        except ValueError:
            continue

        prov_dialect = _map_pi_api_to_dialect(pcfg.get("api"), default="openai_strict")
        prov_compat = pcfg.get("compat") if isinstance(pcfg.get("compat"), dict) else {}
        force_adaptive = _as_bool(prov_compat.get("forceAdaptiveThinking"), False)
        thinking_level_map: Dict[str, Dict[str, Optional[str]]] = {}
        if isinstance(prov_compat.get("thinkingLevelMap"), dict):
            sub_tlm: Dict[str, Optional[str]] = {}
            for ek, ev in prov_compat["thinkingLevelMap"].items():
                ek_s = str(ek or "").strip().lower()
                if ek_s:
                    sub_tlm[ek_s] = None if ev is None else (str(ev).strip().lower() or None)
            if sub_tlm:
                thinking_level_map["*"] = sub_tlm

        model_ids: List[str] = []
        seen_models = set()
        model_dialects: Dict[str, str] = {}
        raw_models = pcfg.get("models")
        if isinstance(raw_models, list):
            for m_ent in raw_models:
                if isinstance(m_ent, str):
                    mid = m_ent.strip()
                    m_api = None
                    m_compat: Dict[str, Any] = {}
                elif isinstance(m_ent, dict):
                    mid = str(m_ent.get("id") or "").strip()
                    m_api = m_ent.get("api")
                    m_compat = m_ent.get("compat") if isinstance(m_ent.get("compat"), dict) else {}
                else:
                    continue
                if not mid or mid in seen_models:
                    continue
                seen_models.add(mid)
                model_ids.append(mid)
                if m_api:
                    md = _map_pi_api_to_dialect(m_api, default=prov_dialect)
                    if md != prov_dialect:
                        model_dialects[mid] = md
                if _as_bool(m_compat.get("forceAdaptiveThinking"), False):
                    force_adaptive = True
                raw_m_tlm = m_ent.get("thinkingLevelMap") if isinstance(m_ent, dict) else None
                if not isinstance(raw_m_tlm, dict):
                    raw_m_tlm = m_compat.get("thinkingLevelMap")
                if isinstance(raw_m_tlm, dict):
                    m_tlm: Dict[str, Optional[str]] = {}
                    for ek, ev in raw_m_tlm.items():
                        ek_s = str(ek or "").strip().lower()
                        if ek_s:
                            m_tlm[ek_s] = None if ev is None else (str(ev).strip().lower() or None)
                    if m_tlm:
                        thinking_level_map[mid] = m_tlm

        entry: Dict[str, Any] = {
            "id": gid,
            "name": str(pcfg.get("name") or gid).strip() or gid,
            "base_url": base_url,
            "dialect": prov_dialect,
            "enabled": True,
            "static_models_only": bool(static_models_only),
            "models": model_ids,
        }

        # Convert `!cmd ...` -> `api_key_cmd` argv list, or explicit `$VAR`/`${VAR}`/`api_key_env` -> `api_key_env`.
        # NEVER emit plaintext API keys!
        raw_env_key = str(pcfg.get("api_key_env") or "").strip()
        raw_key = str(pcfg.get("apiKey") or pcfg.get("api_key") or "").strip()
        if raw_key.startswith("!"):
            cmd_body = raw_key[1:].strip()
            if cmd_body:
                try:
                    argv = shlex.split(cmd_body)
                except ValueError:
                    argv = []
                if argv:
                    entry["api_key_cmd"] = argv
        elif raw_env_key and _ENV_VAR_NAME_RE.fullmatch(raw_env_key):
            entry["api_key_env"] = raw_env_key
        elif raw_key.startswith("${") and raw_key.endswith("}"):
            env_cand = raw_key[2:-1].strip()
            if _ENV_VAR_NAME_RE.fullmatch(env_cand):
                entry["api_key_env"] = env_cand
        elif raw_key.startswith("$"):
            env_cand = raw_key[1:].strip()
            if _ENV_VAR_NAME_RE.fullmatch(env_cand):
                entry["api_key_env"] = env_cand

        raw_headers = pcfg.get("headers")
        if isinstance(raw_headers, dict) and raw_headers:
            safe_headers: Dict[str, str] = {}
            for hk, hv in raw_headers.items():
                if hk is None or hv is None:
                    continue
                k_s = str(hk).strip()
                v_s = str(hv)
                if not k_s or k_s.lower() in _SENSITIVE_HEADER_NAMES:
                    continue
                if _has_control_chars(k_s) or _has_control_chars(v_s) or not _HEADER_NAME_RE.fullmatch(k_s):
                    continue
                safe_headers[k_s] = v_s
            if safe_headers:
                entry["extra_headers"] = safe_headers

        if model_dialects:
            entry["model_dialects"] = model_dialects
        if force_adaptive:
            entry["force_adaptive_thinking"] = True
        if thinking_level_map:
            entry["thinking_level_map"] = thinking_level_map

        gateways_out.append(entry)

    return {"gateways": gateways_out}


def _check_no_symlink_components(path: Path) -> None:
    """Reject any `..` traversal or symlink component along `path` without folding symlinks."""
    raw_str = str(path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Invalid target path")
    raw_p = Path(raw_str)
    if ".." in raw_p.parts:
        raise ValueError(f"Refusing path traversal '..' component: {raw_str}")
    if raw_p.is_absolute():
        cur = Path(raw_p.anchor)
        rel_parts = raw_p.parts[1:]
    else:
        cwd_p = Path(os.getcwd())
        cur = Path(cwd_p.anchor)
        rel_parts = cwd_p.parts[1:] + tuple(p for p in raw_p.parts if p != ".")
    for part in rel_parts:
        if not part or part == ".":
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink path component: {cur}")


def _open_parent_dir_fd_nofollow(target: Path) -> int:
    """Walk/create parent directories component-by-component with O_NOFOLLOW|O_DIRECTORY and return parent dir_fd."""
    raw_str = str(target)
    raw_p = Path(raw_str)
    if ".." in raw_p.parts:
        raise ValueError(f"Refusing path traversal '..' component: {raw_str}")
    if not raw_p.name or raw_p.name in (".", ".."):
        raise ValueError(f"Invalid target file name: {raw_str}")

    if raw_p.is_absolute():
        anchor = raw_p.anchor
        parent_parts = [p for p in raw_p.parts[1:-1] if p and p != "."]
    else:
        cwd_p = Path(os.getcwd())
        anchor = cwd_p.anchor
        parent_parts = [p for p in (cwd_p.parts[1:] + raw_p.parts[:-1]) if p and p != "."]

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow_dir_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(anchor, dir_flags)
    try:
        for part in parent_parts:
            if part in (".", "..") or "/" in part or "\x00" in part:
                raise ValueError(f"Invalid parent directory component: {part!r}")
            try:
                next_fd = os.open(part, nofollow_dir_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=dir_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, nofollow_dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    raise ValueError(f"Refusing symlink or non-directory component: {part}") from exc
            except OSError as exc:
                raise ValueError(f"Refusing symlink or non-directory component: {part}") from exc
            os.close(dir_fd)
            dir_fd = next_fd
        return dir_fd
    except Exception:
        os.close(dir_fd)
        raise


def atomic_write_json_0600_nofollow(path: Union[Path, str], doc: Any) -> None:
    """Atomically write JSON with `0o600` permissions using dir_fd-anchored O_NOFOLLOW operations."""
    target = Path(path)
    _check_no_symlink_components(target)
    if not target.name or target.name in (".", ".."):
        raise ValueError(f"Invalid target file name: {target}")

    raw_bytes = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_name = f".{target.name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    dir_fd = _open_parent_dir_fd_nofollow(target)
    tmp_created = False
    replaced = False
    try:
        try:
            t_st = os.lstat(target.name, dir_fd=dir_fd)
            if stat.S_ISLNK(t_st.st_mode) or not stat.S_ISREG(t_st.st_mode):
                raise ValueError(f"Refusing non-regular or symlink target: {target}")
        except FileNotFoundError:
            pass

        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        tmp_created = True
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(raw_bytes)
            written = 0
            while written < len(raw_bytes):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while writing JSON file")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)

        # Re-verify target is still not a symlink immediately prior to dir_fd-anchored atomic replace
        try:
            t_st2 = os.lstat(target.name, dir_fd=dir_fd)
            if stat.S_ISLNK(t_st2.st_mode) or not stat.S_ISREG(t_st2.st_mode):
                raise ValueError(f"Refusing non-regular or symlink target: {target}")
        except FileNotFoundError:
            pass

        os.replace(tmp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if tmp_created and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


class _AdapterHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class GatewayAdapterServer:
    """In-process or standalone OpenAI-compatible multi-gateway loopback adapter."""

    def __init__(
        self,
        gateways: Optional[Dict[str, GatewayConfig]] = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        runtime_state: Optional[GatewayRuntimeState] = None,
        default_gateway_id: Optional[str] = None,
        default_effort: Optional[str] = None,
        max_routes: int = 512,
        preheader_keepalive_after_s: float = 30.0,
        preheader_keepalive_interval_s: float = 15.0,
        max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES,
        max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES,
    ) -> None:
        self.host = host
        self.requested_port = int(port)
        self.runtime = runtime_state or GatewayRuntimeState()
        self.default_gateway_id = default_gateway_id
        self.default_effort = default_effort
        self.max_routes = max(1, int(max_routes))
        self.max_request_body_bytes = max(1024, int(max_request_body_bytes))
        self.max_response_body_bytes = max(1024, int(max_response_body_bytes))

        env_after = os.environ.get("AGY_GATEWAY_PREHEADER_KEEPALIVE_AFTER_S", "").strip()
        env_interval = os.environ.get("AGY_GATEWAY_PREHEADER_KEEPALIVE_INTERVAL_S", "").strip()
        if env_after and preheader_keepalive_after_s == 30.0:
            try:
                preheader_keepalive_after_s = float(env_after)
            except ValueError:
                pass
        if env_interval and preheader_keepalive_interval_s == 15.0:
            try:
                preheader_keepalive_interval_s = float(env_interval)
            except ValueError:
                pass
        self.preheader_keepalive_after_s = max(0.0, float(preheader_keepalive_after_s))
        self.preheader_keepalive_interval_s = max(0.01, float(preheader_keepalive_interval_s))

        self._lock = threading.Lock()
        self._gateways: Dict[str, GatewayConfig] = dict(gateways or {})
        self.runtime.sync_gateways(self._gateways)
        self._routes_by_token: "OrderedDict[str, RouteInfo]" = OrderedDict()
        self._token_by_key: Dict[Tuple[str, str, str], str] = {}
        self._httpd: Optional[_AdapterHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self.requested_port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def is_running(self) -> bool:
        return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    def update_gateways(self, gateways: Dict[str, GatewayConfig]) -> None:
        gws = dict(gateways or {})
        with self._lock:
            self._gateways = gws
        self.runtime.sync_gateways(gws)

    def get_gateway(self, gateway_id: str) -> Optional[GatewayConfig]:
        with self._lock:
            return self._gateways.get(gateway_id)

    def register_route(
        self,
        gateway_id: str,
        upstream_model: str,
        effort: Optional[str] = None,
        *,
        force_new: bool = False,
    ) -> RouteInfo:
        if not self.is_running():
            self.start()
        gid = gateway_id.strip().lower()
        umodel = upstream_model.strip()
        eff = (effort or "").strip().lower() or None
        key = (gid, umodel, eff or "")
        with self._lock:
            if gid not in self._gateways:
                raise KeyError(f"Unknown gateway id: {gid}")
            if not force_new:
                existing_tok = self._token_by_key.get(key)
                if existing_tok and existing_tok in self._routes_by_token:
                    self._routes_by_token.move_to_end(existing_tok)
                    return self._routes_by_token[existing_tok]
            token = secrets.token_urlsafe(18)
            route = RouteInfo(
                token=token,
                url=f"http://{self.host}:{self.port}/g/{token}/v1",
                local_api_key=LOCAL_PROXY_API_KEY,
                gateway_id=gid,
                upstream_model=umodel,
                effort=eff,
            )
            self._routes_by_token[token] = route
            self._routes_by_token.move_to_end(token)
            self._token_by_key[key] = token
            while len(self._routes_by_token) > self.max_routes:
                evicted_tok, evicted_route = self._routes_by_token.popitem(last=False)
                evicted_key = (evicted_route.gateway_id, evicted_route.upstream_model, evicted_route.effort or "")
                if self._token_by_key.get(evicted_key) == evicted_tok:
                    self._token_by_key.pop(evicted_key, None)
            return route

    def get_route(self, token: str) -> Optional[RouteInfo]:
        with self._lock:
            route = self._routes_by_token.get(token)
            if route is not None:
                self._routes_by_token.move_to_end(token)
            return route

    def start(self) -> int:
        with self._lock:
            if self._httpd is not None:
                return int(self._httpd.server_address[1])
            adapter = self

            class _Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return

                def _safe_write(self, data: bytes, *, flush: bool = True) -> bool:
                    try:
                        self.wfile.write(data)
                        if flush:
                            self.wfile.flush()
                        return True
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return False

                def _safe_flush(self) -> bool:
                    try:
                        self.wfile.flush()
                        return True
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return False

                def _send_raw(self, code: int, content_type: str, raw: bytes) -> bool:
                    try:
                        self.send_response(code)
                        self.send_header("Content-Type", content_type)
                        self.send_header("Content-Length", str(len(raw)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(raw)
                        self.wfile.flush()
                        return True
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return False

                def _send_json(self, code: int, obj: Any) -> None:
                    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                    self._send_raw(code, "application/json; charset=utf-8", raw)

                def _send_sse_headers(self) -> bool:
                    try:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("X-Accel-Buffering", "no")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return True
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return False

                def _send_sse_error(self, message: str, code: Any = 502, *, secret: str = "") -> bool:
                    safe_msg = redact_secret_text(str(message or "upstream error"), secret)
                    err_obj = {
                        "error": {
                            "message": safe_msg,
                            "type": "upstream_error",
                            "code": code,
                        }
                    }
                    # Prefix with UPSTREAM_ERROR so strict OpenAI SSE clients (including `agy`,
                    # which ignores top-level `error` keys in JSON SSE chunks) fail fast with
                    # the upstream status/message instead of treating the stream as empty output.
                    frame = f"data: UPSTREAM_ERROR {json.dumps(err_obj, ensure_ascii=False)}\n\n".encode("utf-8")
                    if not self._safe_write(frame, flush=False):
                        return False
                    return self._safe_write(b"data: [DONE]\n\n", flush=True)

                def _read_body(self) -> Tuple[Optional[bytes], bool]:
                    """Read bounded request body; returns `(bytes, too_large)`."""
                    try:
                        clen = int(self.headers.get("Content-Length") or "0")
                    except ValueError:
                        clen = 0
                    if clen <= 0:
                        return b"", False
                    if clen > adapter.max_request_body_bytes:
                        return None, True
                    return self.rfile.read(clen), False

                @staticmethod
                def _read_bounded_response(resp: Any, max_bytes: int) -> Tuple[Optional[bytes], bool]:
                    """Read bounded upstream body; returns `(bytes, too_large)`."""
                    raw_clen = resp.headers.get("Content-Length")
                    if raw_clen is not None:
                        try:
                            if int(raw_clen) > max_bytes:
                                return None, True
                        except ValueError:
                            pass
                    chunks: List[bytes] = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        total += len(chunk)
                        if total > max_bytes:
                            return None, True
                        chunks.append(chunk)
                    return b"".join(chunks), False

                def _resolve_request_target(
                    self,
                ) -> Tuple[Optional[GatewayConfig], Optional[RouteInfo], str, Optional[str]]:
                    path = urlparse(self.path).path
                    if path.startswith("/g/"):
                        parts = path.split("/", 4)
                        # /g/<token>/v1/<subpath>
                        if len(parts) < 4:
                            return None, None, "", "invalid route path"
                        tok = parts[2]
                        route = adapter.get_route(tok)
                        if route is None:
                            return None, None, "", "unknown route token"
                        gw = adapter.get_gateway(route.gateway_id)
                        if gw is None or not gw.enabled:
                            return None, route, "", "gateway disabled or missing"
                        rest = "/" + (parts[4] if len(parts) >= 5 else "")
                        if parts[3] != "v1":
                            rest = "/" + "/".join(parts[3:])
                        return gw, route, rest, None

                    # Direct /v1/... mode (CLI `serve`)
                    if path == "/health" or path == "/healthz":
                        return None, None, "__health__", None

                    gw = None
                    if adapter.default_gateway_id:
                        gw = adapter.get_gateway(adapter.default_gateway_id)
                    else:
                        with adapter._lock:
                            enabled = [g for g in adapter._gateways.values() if g.enabled]
                            if len(enabled) == 1:
                                gw = enabled[0]
                    if gw is None or not gw.enabled:
                        return None, None, "", "no active default gateway"
                    sub = path[3:] if path.startswith("/v1/") else ("/" if path == "/v1" else path)
                    return gw, None, sub, None

                def do_GET(self) -> None:  # noqa: N802
                    gw, route, sub, err = self._resolve_request_target()
                    if sub == "__health__":
                        self._send_json(200, {"status": "ok"})
                        return
                    if err or gw is None:
                        self._send_json(404, {"error": {"message": err or "not found"}})
                        return

                    if sub.rstrip("/") == "/models":
                        ids = adapter.runtime.list_gateway_models(gw)
                        if route and route.upstream_model and route.upstream_model not in ids:
                            ids = [route.upstream_model] + ids
                        data_items = [
                            {"id": mid, "object": "model", "owned_by": gw.id}
                            for mid in ids
                        ]
                        self._send_json(200, {"object": "list", "data": data_items})
                        return

                    target_url = build_upstream_url(gw.base_url, sub)
                    headers = {"Accept": "application/json", **gw.extra_headers}
                    api_key = adapter.runtime.resolve_api_key(gw)
                    if api_key:
                        headers["Authorization"] = f"Bearer {api_key}"
                    resp = None
                    try:
                        resp = requests.get(
                            target_url,
                            headers=headers,
                            timeout=min(30.0, gw.timeout_s),
                            allow_redirects=False,
                            stream=True,
                        )
                        if 300 <= resp.status_code < 400:
                            self._send_json(502, {"error": {"message": "upstream redirect blocked"}})
                            return
                        raw, too_large = self._read_bounded_response(resp, adapter.max_response_body_bytes)
                        if too_large or raw is None:
                            self._send_json(502, {"error": {"message": "upstream response body exceeds maximum allowed size"}})
                            return
                        if api_key:
                            raw = self._redact_bytes(raw, api_key)
                        ctype = resp.headers.get("Content-Type", "application/json")
                        self._send_raw(resp.status_code, ctype, raw)
                    except Exception as exc:
                        self._send_json(502, {"error": {"message": f"upstream GET error: {type(exc).__name__}"}})
                    finally:
                        self._close_resp_quiet(resp)

                @staticmethod
                def _close_resp_quiet(r: Any) -> None:
                    if r is not None:
                        try:
                            r.close()
                        except Exception:
                            pass

                @staticmethod
                def _extract_error_message(raw_bytes: bytes, status_code: int, *, secret: str = "") -> str:
                    err_text = redact_secret_text(raw_bytes.decode("utf-8", errors="replace").strip(), secret)
                    if err_text:
                        try:
                            parsed = json.loads(err_text)
                            if isinstance(parsed, dict):
                                err_obj = parsed.get("error")
                                if isinstance(err_obj, dict) and err_obj.get("message"):
                                    return redact_secret_text(str(err_obj["message"]), secret)
                                if parsed.get("message"):
                                    return redact_secret_text(str(parsed["message"]), secret)
                        except Exception:
                            pass
                        return err_text[:500]
                    return f"upstream returned HTTP {status_code}"

                @staticmethod
                def _redact_bytes(raw_bytes: bytes, secret: str) -> bytes:
                    if not secret or not raw_bytes:
                        return raw_bytes
                    try:
                        txt = raw_bytes.decode("utf-8", errors="replace")
                        red = redact_secret_text(txt, secret)
                        return red.encode("utf-8") if red != txt else raw_bytes
                    except Exception:
                        return raw_bytes

                def _perform_chat_attempts(
                    self,
                    gw: GatewayConfig,
                    target_url: str,
                    req_json: Dict[str, Any],
                    headers: Dict[str, str],
                    route_model: Optional[str],
                    route_effort: Optional[str],
                    *,
                    eff_dialect: str,
                    api_key: str = "",
                    cancel_ev: Optional[threading.Event] = None,
                ) -> Dict[str, Any]:
                    target_model = (route_model or str(req_json.get("model") or "")).strip()
                    quirks = adapter.runtime.get_quirks(gw, dialect=eff_dialect, upstream_model=target_model)
                    resp = None
                    last_err_text = ""
                    try:
                        max_attempts = 3 if eff_dialect not in ("openai_responses", "anthropic_messages") else 1
                        for attempt in range(max_attempts):
                            if cancel_ev is not None and cancel_ev.is_set():
                                return {"kind": "cancelled", "resp": None, "exc": None, "status": 0, "ctype": "", "body": b""}
                            if eff_dialect == "openai_responses":
                                fwd_json = openai_chat_to_responses_request(
                                    req_json,
                                    gw,
                                    upstream_model=route_model,
                                    effort=route_effort,
                                    quirks=quirks,
                                )
                            elif eff_dialect == "anthropic_messages":
                                fwd_json = openai_chat_to_anthropic_request(
                                    req_json,
                                    gw,
                                    upstream_model=route_model,
                                    effort=route_effort,
                                    quirks=quirks,
                                )
                            else:
                                fwd_json = transform_chat_request(
                                    req_json,
                                    gw,
                                    upstream_model=route_model,
                                    effort=route_effort,
                                    quirks=quirks,
                                )
                            try:
                                resp = requests.post(
                                    target_url,
                                    json=fwd_json,
                                    headers=headers,
                                    stream=True,
                                    allow_redirects=False,
                                    timeout=gw.timeout_s,
                                )
                            except Exception as exc:
                                return {"kind": "conn_error", "resp": None, "exc": exc, "status": 502, "ctype": "", "body": b""}

                            if cancel_ev is not None and cancel_ev.is_set():
                                self._close_resp_quiet(resp)
                                resp = None
                                return {"kind": "cancelled", "resp": None, "exc": None, "status": 0, "ctype": "", "body": b""}

                            if 300 <= resp.status_code < 400:
                                self._close_resp_quiet(resp)
                                resp = None
                                return {
                                    "kind": "redirect_blocked",
                                    "resp": None,
                                    "exc": None,
                                    "status": 502,
                                    "ctype": "application/json",
                                    "body": b"",
                                }

                            if (
                                eff_dialect not in ("openai_responses", "anthropic_messages")
                                and resp.status_code == 400
                                and gw.adaptive_400_fallback
                                and attempt < 2
                            ):
                                err_ctype = resp.headers.get("Content-Type", "application/json")
                                try:
                                    err_bytes, _ = self._read_bounded_response(resp, MAX_ERROR_BODY_BYTES)
                                    if err_bytes is None:
                                        err_bytes = b""
                                    last_err_text = redact_secret_text(
                                        err_bytes.decode("utf-8", errors="replace"), api_key
                                    )
                                except Exception:
                                    last_err_text = ""
                                finally:
                                    self._close_resp_quiet(resp)
                                    resp = None
                                new_quirks = infer_quirk_from_400(last_err_text, fwd_json, quirks, gw)
                                if new_quirks is not None:
                                    adapter.runtime.update_quirks(
                                        gw,
                                        new_quirks,
                                        dialect=eff_dialect,
                                        upstream_model=target_model,
                                    )
                                    quirks = new_quirks
                                    logger.info("Gateway %s adapted quirk on 400 retry %d", gw.id, attempt + 1)
                                    continue
                                return {
                                    "kind": "buffered_400",
                                    "resp": None,
                                    "exc": None,
                                    "status": 400,
                                    "ctype": err_ctype,
                                    "body": last_err_text.encode("utf-8"),
                                }
                            break

                        if resp is None:
                            return {"kind": "no_response", "resp": None, "exc": None, "status": 502, "ctype": "", "body": b""}
                        ctype_low = (resp.headers.get("Content-Type") or "").lower()
                        if resp.status_code != 200:
                            err_raw, _ = self._read_bounded_response(resp, MAX_ERROR_BODY_BYTES)
                            err_bytes_safe = self._redact_bytes(err_raw or b"", api_key)
                            err_ctype = resp.headers.get("Content-Type", "application/json")
                            status_code = resp.status_code
                            self._close_resp_quiet(resp)
                            resp = None
                            return {
                                "kind": "http_error",
                                "resp": None,
                                "exc": None,
                                "status": status_code,
                                "ctype": err_ctype,
                                "body": err_bytes_safe,
                            }
                        if "text/event-stream" not in ctype_low:
                            try:
                                body_bytes, too_large = self._read_bounded_response(
                                    resp, adapter.max_response_body_bytes
                                )
                            except Exception as exc:
                                return {"kind": "conn_error", "resp": None, "exc": exc, "status": 502, "ctype": "", "body": b""}
                            finally:
                                resp_ctype = resp.headers.get("Content-Type", "application/json")
                                self._close_resp_quiet(resp)
                                resp = None
                            if too_large or body_bytes is None:
                                return {
                                    "kind": "response_too_large",
                                    "resp": None,
                                    "exc": None,
                                    "status": 502,
                                    "ctype": "application/json",
                                    "body": b"",
                                }
                            return {
                                "kind": "json_body",
                                "resp": None,
                                "exc": None,
                                "status": 200,
                                "ctype": resp_ctype,
                                "body": body_bytes,
                            }
                        res = {
                            "kind": "sse_stream",
                            "resp": resp,
                            "exc": None,
                            "status": resp.status_code,
                            "ctype": ctype_low,
                            "body": b"",
                        }
                        resp = None
                        return res
                    finally:
                        self._close_resp_quiet(resp)

                def _stream_sse_with_keepalive(
                    self,
                    resp: Any,
                    norm: Any,
                    cancel_ev: Optional[threading.Event],
                    req_started_at: float,
                    keepalive_active: bool,
                    *,
                    api_key: str = "",
                ) -> None:
                    line_q: "queue.Queue[Tuple[str, Any]]" = queue.Queue(maxsize=256)
                    effective_cancel = cancel_ev if cancel_ev is not None else threading.Event()

                    def _put_item(item: Tuple[str, Any]) -> bool:
                        while not effective_cancel.is_set():
                            try:
                                line_q.put(item, timeout=0.2)
                                return True
                            except queue.Full:
                                continue
                        return False

                    def _reader() -> None:
                        terminal_sent = False
                        try:
                            for raw_line in resp.iter_lines(chunk_size=None, decode_unicode=False):
                                if effective_cancel.is_set():
                                    return
                                if raw_line is None:
                                    continue
                                if not _put_item(("line", raw_line)):
                                    return
                            terminal_sent = True
                            _put_item(("eof", None))
                        except Exception as exc:
                            logger.warning("Gateway SSE reader failed: %s", type(exc).__name__)
                            terminal_sent = True
                            _put_item(("err", exc))
                        finally:
                            if not terminal_sent and not effective_cancel.is_set():
                                _put_item(("err", RuntimeError("sse reader terminated unexpectedly")))

                    threading.Thread(target=_reader, daemon=True, name="agy-gw-sse-reader").start()
                    last_activity_at = time.monotonic() if keepalive_active else req_started_at
                    try:
                        while True:
                            if effective_cancel.is_set():
                                return
                            if keepalive_active:
                                wait_s = adapter.preheader_keepalive_interval_s
                            else:
                                elapsed = max(0.0, time.monotonic() - last_activity_at)
                                wait_s = max(0.01, adapter.preheader_keepalive_after_s - elapsed)
                            try:
                                kind, payload = line_q.get(timeout=wait_s)
                            except queue.Empty:
                                if not self._safe_write(b": keepalive\n\n", flush=True):
                                    effective_cancel.set()
                                    self._close_resp_quiet(resp)
                                    return
                                keepalive_active = True
                                last_activity_at = time.monotonic()
                                continue

                            if kind == "eof":
                                tail = norm.finalize()
                                if tail:
                                    if api_key:
                                        tail = self._redact_bytes(tail, api_key)
                                    if not self._safe_write(tail, flush=True):
                                        effective_cancel.set()
                                return
                            if kind == "err":
                                if not norm.saw_done:
                                    self._send_sse_error(
                                        f"upstream stream error: {type(payload).__name__}",
                                        code=502,
                                        secret=api_key,
                                    )
                                return
                            if kind == "line":
                                raw_line = payload
                                line_str = (
                                    bytes(raw_line).decode("utf-8", errors="replace")
                                    if isinstance(raw_line, (bytes, bytearray))
                                    else str(raw_line)
                                )
                                frame = norm.process_line(line_str)
                                if frame:
                                    if api_key:
                                        frame = self._redact_bytes(frame, api_key)
                                    if not self._safe_write(frame, flush=True):
                                        effective_cancel.set()
                                        self._close_resp_quiet(resp)
                                        return
                                    last_activity_at = time.monotonic()
                    finally:
                        if cancel_ev is None:
                            effective_cancel.set()

                def _write_chat_outcome(
                    self,
                    outcome: Dict[str, Any],
                    client_wants_stream: bool,
                    sse_headers_sent: bool,
                    cancel_ev: Optional[threading.Event] = None,
                    *,
                    eff_dialect: str = "openai_strict",
                    model_fallback: str = "unknown",
                    api_key: str = "",
                    req_started_at: Optional[float] = None,
                    keepalive_active: bool = False,
                ) -> None:
                    kind = outcome.get("kind")
                    resp = outcome.get("resp")
                    try:
                        if kind == "cancelled":
                            return
                        if kind == "conn_error":
                            msg = f"upstream connection failed: {type(outcome.get('exc')).__name__}"
                            if sse_headers_sent:
                                self._send_sse_error(msg, code=502, secret=api_key)
                            else:
                                self._send_json(502, {"error": {"message": redact_secret_text(msg, api_key)}})
                            return
                        if kind == "redirect_blocked":
                            msg = "upstream redirect blocked"
                            if sse_headers_sent:
                                self._send_sse_error(msg, code=502, secret=api_key)
                            else:
                                self._send_json(502, {"error": {"message": msg}})
                            return
                        if kind == "response_too_large":
                            msg = "upstream response body exceeds maximum allowed size"
                            if sse_headers_sent:
                                self._send_sse_error(msg, code=502, secret=api_key)
                            else:
                                self._send_json(502, {"error": {"message": msg}})
                            return
                        if kind == "buffered_400":
                            buf_body = self._redact_bytes(outcome.get("body") or b"", api_key)
                            if sse_headers_sent:
                                msg = self._extract_error_message(buf_body, 400, secret=api_key)
                                self._send_sse_error(msg, code=400, secret=api_key)
                            else:
                                self._send_raw(400, outcome.get("ctype") or "application/json", buf_body)
                            return
                        if kind == "http_error":
                            err_raw = self._redact_bytes(outcome.get("body") or b"", api_key)
                            status_code = int(outcome.get("status") or 502)
                            if sse_headers_sent:
                                msg = self._extract_error_message(err_raw, status_code, secret=api_key)
                                self._send_sse_error(msg, code=status_code, secret=api_key)
                            else:
                                self._send_raw(
                                    status_code,
                                    outcome.get("ctype") or "application/json",
                                    err_raw,
                                )
                            return
                        if kind == "no_response":
                            msg = "upstream returned no response"
                            if sse_headers_sent:
                                self._send_sse_error(msg, code=502, secret=api_key)
                            else:
                                self._send_json(502, {"error": {"message": msg}})
                            return

                        if kind == "sse_stream":
                            if resp is None:
                                msg = "upstream returned no stream"
                                if sse_headers_sent:
                                    self._send_sse_error(msg, code=502, secret=api_key)
                                else:
                                    self._send_json(502, {"error": {"message": msg}})
                                return
                            if not sse_headers_sent:
                                if not self._send_sse_headers():
                                    if cancel_ev is not None:
                                        cancel_ev.set()
                                    return
                            if eff_dialect == "openai_responses":
                                norm: Any = ResponsesSSETranslator(model_fallback=model_fallback)
                            elif eff_dialect == "anthropic_messages":
                                norm = AnthropicSSETranslator(model_fallback=model_fallback)
                            else:
                                norm = SSEStreamNormalizer()
                            if client_wants_stream and adapter.preheader_keepalive_after_s > 0:
                                self._stream_sse_with_keepalive(
                                    resp,
                                    norm,
                                    cancel_ev,
                                    req_started_at if req_started_at is not None else time.monotonic(),
                                    keepalive_active,
                                    api_key=api_key,
                                )
                                return
                            for raw_line in resp.iter_lines(chunk_size=None, decode_unicode=False):
                                if cancel_ev is not None and cancel_ev.is_set():
                                    return
                                if raw_line is None:
                                    continue
                                line_str = (
                                    bytes(raw_line).decode("utf-8", errors="replace")
                                    if isinstance(raw_line, (bytes, bytearray))
                                    else str(raw_line)
                                )
                                frame = norm.process_line(line_str)
                                if frame:
                                    if api_key:
                                        frame = self._redact_bytes(frame, api_key)
                                    if not self._safe_write(frame, flush=True):
                                        if cancel_ev is not None:
                                            cancel_ev.set()
                                        return
                            tail = norm.finalize()
                            if tail:
                                if api_key:
                                    tail = self._redact_bytes(tail, api_key)
                                if not self._safe_write(tail, flush=True) and cancel_ev is not None:
                                    cancel_ev.set()
                            return

                        # Non-streaming JSON response (`kind == "json_body"`)
                        body_bytes = self._redact_bytes(outcome.get("body") or b"", api_key)
                        try:
                            parsed_resp = json.loads(body_bytes.decode("utf-8"))
                        except Exception:
                            if sse_headers_sent:
                                self._send_sse_error("upstream returned non-JSON response", code=502, secret=api_key)
                            else:
                                self._send_raw(
                                    200,
                                    outcome.get("ctype") or "application/json",
                                    body_bytes,
                                )
                            return

                        if isinstance(parsed_resp, dict):
                            if eff_dialect == "openai_responses":
                                parsed_resp = responses_json_to_openai_chat(
                                    parsed_resp, model_fallback=model_fallback
                                )
                            elif eff_dialect == "anthropic_messages":
                                parsed_resp = anthropic_json_to_openai_chat(
                                    parsed_resp, model_fallback=model_fallback
                                )

                        if (client_wants_stream or sse_headers_sent) and isinstance(parsed_resp, dict):
                            frames = json_completion_to_sse_chunks(parsed_resp)
                            if not sse_headers_sent:
                                if not self._send_sse_headers():
                                    if cancel_ev is not None:
                                        cancel_ev.set()
                                    return
                            for frame in frames:
                                if api_key:
                                    frame = self._redact_bytes(frame, api_key)
                                if not self._safe_write(frame, flush=False):
                                    if cancel_ev is not None:
                                        cancel_ev.set()
                                    return
                            if not self._safe_flush() and cancel_ev is not None:
                                cancel_ev.set()
                            return

                        norm_json = normalize_completion_json(parsed_resp) if isinstance(parsed_resp, dict) else parsed_resp
                        out_raw = json.dumps(norm_json, ensure_ascii=False).encode("utf-8")
                        if api_key:
                            out_raw = self._redact_bytes(out_raw, api_key)
                        self._send_raw(200, "application/json; charset=utf-8", out_raw)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        if cancel_ev is not None:
                            cancel_ev.set()
                    finally:
                        self._close_resp_quiet(resp)

                def do_POST(self) -> None:  # noqa: N802
                    gw, route, sub, err = self._resolve_request_target()
                    if err or gw is None:
                        self._send_json(404, {"error": {"message": err or "not found"}})
                        return

                    raw_body, too_large = self._read_body()
                    if too_large or raw_body is None:
                        self._send_json(413, {"error": {"message": "request body exceeds maximum allowed size"}})
                        return
                    if sub.rstrip("/") != "/chat/completions":
                        target_url = build_upstream_url(gw.base_url, sub)
                        headers = {
                            "Content-Type": self.headers.get("Content-Type", "application/json"),
                            **gw.extra_headers,
                        }
                        api_key = adapter.runtime.resolve_api_key(gw)
                        if api_key:
                            headers["Authorization"] = f"Bearer {api_key}"
                        resp = None
                        try:
                            resp = requests.post(
                                target_url,
                                data=raw_body,
                                headers=headers,
                                timeout=gw.timeout_s,
                                allow_redirects=False,
                                stream=True,
                            )
                            if 300 <= resp.status_code < 400:
                                self._send_json(502, {"error": {"message": "upstream redirect blocked"}})
                                return
                            out_bytes, resp_too_large = self._read_bounded_response(
                                resp, adapter.max_response_body_bytes
                            )
                            if resp_too_large or out_bytes is None:
                                self._send_json(
                                    502, {"error": {"message": "upstream response body exceeds maximum allowed size"}}
                                )
                                return
                            if api_key:
                                out_bytes = self._redact_bytes(out_bytes, api_key)
                            self._send_raw(
                                resp.status_code,
                                resp.headers.get("Content-Type", "application/json"),
                                out_bytes,
                            )
                        except Exception as exc:
                            self._send_json(502, {"error": {"message": f"upstream POST error: {type(exc).__name__}"}})
                        finally:
                            self._close_resp_quiet(resp)
                        return

                    try:
                        req_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    except Exception:
                        self._send_json(400, {"error": {"message": "invalid JSON request body"}})
                        return
                    if not isinstance(req_json, dict):
                        self._send_json(400, {"error": {"message": "JSON request body must be an object"}})
                        return

                    client_wants_stream = bool(req_json.get("stream"))
                    route_model = route.upstream_model if route else None
                    route_effort = route.effort if route else adapter.default_effort
                    effective_model = (route_model or str(req_json.get("model") or "")).strip()
                    eff_dialect = gw.effective_dialect(effective_model)

                    if eff_dialect == "openai_responses":
                        target_url = build_upstream_url(gw.base_url, "/responses")
                    elif eff_dialect == "anthropic_messages":
                        target_url = build_upstream_url(gw.base_url, "/v1/messages")
                    else:
                        target_url = build_upstream_url(gw.base_url, "/chat/completions")

                    headers = {
                        "Content-Type": "application/json",
                        "Accept": "text/event-stream, application/json",
                        **gw.extra_headers,
                    }
                    api_key = adapter.runtime.resolve_api_key(gw)
                    if eff_dialect == "anthropic_messages":
                        if api_key:
                            headers["x-api-key"] = api_key
                        if not any(k.lower() == "anthropic-version" for k in headers):
                            headers["anthropic-version"] = ANTHROPIC_DEFAULT_VERSION
                    else:
                        if api_key:
                            headers["Authorization"] = f"Bearer {api_key}"

                    if not client_wants_stream or adapter.preheader_keepalive_after_s <= 0:
                        outcome = self._perform_chat_attempts(
                            gw,
                            target_url,
                            req_json,
                            headers,
                            route_model,
                            route_effort,
                            eff_dialect=eff_dialect,
                            api_key=api_key,
                        )
                        self._write_chat_outcome(
                            outcome,
                            client_wants_stream,
                            sse_headers_sent=False,
                            eff_dialect=eff_dialect,
                            model_fallback=effective_model or "unknown",
                            api_key=api_key,
                        )
                        return

                    done_ev = threading.Event()
                    cancel_ev = threading.Event()
                    outcome_lock = threading.Lock()
                    req_started_at = time.monotonic()
                    shared_outcome: Dict[str, Any] = {
                        "kind": None,
                        "resp": None,
                        "exc": None,
                        "status": 0,
                        "ctype": "",
                        "body": b"",
                    }

                    def _worker() -> None:
                        res: Dict[str, Any] = {
                            "kind": "conn_error",
                            "resp": None,
                            "exc": RuntimeError("worker terminated unexpectedly"),
                            "status": 502,
                            "ctype": "",
                            "body": b"",
                        }
                        try:
                            try:
                                res = self._perform_chat_attempts(
                                    gw,
                                    target_url,
                                    req_json,
                                    headers,
                                    route_model,
                                    route_effort,
                                    eff_dialect=eff_dialect,
                                    api_key=api_key,
                                    cancel_ev=cancel_ev,
                                )
                            except Exception as exc:
                                logger.warning(
                                    "Gateway %s upstream worker failed: %s",
                                    gw.id,
                                    type(exc).__name__,
                                )
                                res = {
                                    "kind": "conn_error",
                                    "resp": None,
                                    "exc": exc,
                                    "status": 502,
                                    "ctype": "",
                                    "body": b"",
                                }
                            with outcome_lock:
                                if cancel_ev.is_set():
                                    self._close_resp_quiet(res.get("resp") if isinstance(res, dict) else None)
                                    if isinstance(res, dict):
                                        res["resp"] = None
                                    shared_outcome["kind"] = "cancelled"
                                elif isinstance(res, dict):
                                    shared_outcome.update(res)
                                else:
                                    shared_outcome.update(
                                        {
                                            "kind": "conn_error",
                                            "resp": None,
                                            "exc": TypeError("unexpected worker outcome"),
                                            "status": 502,
                                            "ctype": "",
                                            "body": b"",
                                        }
                                    )
                        except Exception as exc:
                            logger.warning(
                                "Gateway %s worker publish failed: %s",
                                gw.id,
                                type(exc).__name__,
                            )
                            self._close_resp_quiet(res.get("resp") if isinstance(res, dict) else None)
                            with outcome_lock:
                                if cancel_ev.is_set():
                                    shared_outcome["kind"] = "cancelled"
                                else:
                                    shared_outcome.update(
                                        {
                                            "kind": "conn_error",
                                            "resp": None,
                                            "exc": exc,
                                            "status": 502,
                                            "ctype": "",
                                            "body": b"",
                                        }
                                    )
                        finally:
                            done_ev.set()

                    threading.Thread(target=_worker, daemon=True, name="agy-gw-upstream").start()

                    sse_headers_sent = False
                    try:
                        if not done_ev.wait(timeout=adapter.preheader_keepalive_after_s):
                            if not self._send_sse_headers():
                                cancel_ev.set()
                                return
                            sse_headers_sent = True
                            if not self._safe_write(b": keepalive\n\n", flush=True):
                                cancel_ev.set()
                                return
                            while not done_ev.wait(timeout=adapter.preheader_keepalive_interval_s):
                                if not self._safe_write(b": keepalive\n\n", flush=True):
                                    cancel_ev.set()
                                    return

                        with outcome_lock:
                            outcome = dict(shared_outcome)
                            shared_outcome["resp"] = None
                        self._write_chat_outcome(
                            outcome,
                            client_wants_stream,
                            sse_headers_sent=sse_headers_sent,
                            cancel_ev=cancel_ev,
                            eff_dialect=eff_dialect,
                            model_fallback=effective_model or "unknown",
                            api_key=api_key,
                            req_started_at=req_started_at,
                            keepalive_active=sse_headers_sent,
                        )
                    finally:
                        cancel_ev.set()
                        with outcome_lock:
                            leftover_resp = shared_outcome.get("resp")
                            shared_outcome["resp"] = None
                        self._close_resp_quiet(leftover_resp)

            self._httpd = _AdapterHTTPServer((self.host, self.requested_port), _Handler)
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="agy-gateway-adapter")
            self._thread.start()
            return self.port

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            th = self._thread
            self._httpd = None
            self._thread = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if th is not None and th.is_alive():
            th.join(timeout=2.0)


def _cli_serve(args: argparse.Namespace) -> int:
    gateways = load_gateways_config(gateways_file=args.config)
    if not gateways:
        print("No gateways configured.", file=sys.stderr)
        return 1
    default_gid = args.gateway
    if default_gid and default_gid not in gateways:
        print(f"Gateway not found: {default_gid}", file=sys.stderr)
        return 1
    srv = GatewayAdapterServer(
        gateways,
        host=args.host,
        port=args.port,
        default_gateway_id=default_gid,
        default_effort=args.effort,
    )
    bound_port = srv.start()
    print(f"Gateway adapter listening on http://{args.host}:{bound_port}/v1 (gateways={','.join(gateways)})", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        srv.stop()
        return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-gateway OpenAI-compatible adapter for agy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve", help="Run standalone loopback gateway adapter")
    sp.add_argument("--config", default=None, help="Path to gateways.json")
    sp.add_argument("--gateway", default=None, help="Default gateway ID for /v1/* requests")
    sp.add_argument("--effort", default=None, help="Default reasoning effort for /v1/* requests")
    sp.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    sp.add_argument("--port", type=int, default=0, help="Bind port (default: 0 ephemeral)")
    args = parser.parse_args(argv)
    if args.cmd == "serve":
        return _cli_serve(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
