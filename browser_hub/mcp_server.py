"""Pure-stdlib stdio MCP Server (JSON-RPC 2.0) for `browser_hub`.

Supports both newline-delimited JSON and `Content-Length:` framed stdio transport.
Exposes audited browser, takeover, profile, and egress pool tools (explicitly never
exposing arbitrary `run` or `cookies_get`). Cleans up all managed child process groups
on stdin EOF, SIGINT, or SIGTERM.
"""

from __future__ import annotations

import json
import math
import os
import signal
import sys
from pathlib import Path
from typing import Any, BinaryIO, Sequence

from . import __version__
from .adapters.camoufox import CamoufoxAdapter, CamoufoxError
from .adapters.egress_pool import EgressPoolAdapter, EgressPoolError
from .adapters.external_chromium import ExternalChromiumAdapter, ExternalChromiumError
from .config import BrowserHubConfig, ConfigSecurityError, load_config
from .sanitizer import (
    DEFAULT_TEXT_MAX_BYTES,
    redact_secrets_and_paths,
    reject_cli_token_args,
)
from .tool_discovery import (
    BM25ToolIndex,
    RevealedToolStore,
    SEARCH_TOOL_NAME,
    SEARCH_TOOLS_DEFINITION,
    build_scope_key,
    is_lazy_mode_value,
    validate_search_args,
)

from .upload_policy import scrub_upload_result, validate_upload_payload

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "browser_set_input_files",
        "description": "Upload allowlisted local files to one file input or a bounded, one-shot file chooser. Requires explicit session generation; hidden file inputs are supported.",
        "inputSchema": {
            "type": "object",
            "required": ["files", "session_gen"],
            "properties": {
                "files": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "session_gen": {"type": "integer", "minimum": 1},
                "selector": {"type": "string"},
                "chooser_id": {"type": "string"},
                "trigger_selector": {"type": "string"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 30000},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "owner_id": {"type": "string"},
                "bot": {"type": "string"},
                "user_id": {"type": "integer", "minimum": 1},
                "source": {"type": "string", "enum": ["tg_cmd", "external_harness"]},
            },
            "oneOf": [{"required": [key]} for key in ("selector", "chooser_id", "trigger_selector")],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_status",
        "description": "Get current browser session status (Camoufox Hub or external Chromium profile).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_start",
        "description": "Start or reuse a browser session without preempting active sessions or takeover by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "url": {"type": "string"},
                "ephemeral": {"type": "boolean"},
                "restart": {"type": "boolean"},
                "os": {"type": "string", "enum": ["windows", "macos", "linux"]},
                "locale": {"type": "string"},
                "window": {"type": "string"},
                "proxy": {"type": "string"},
                "proxy_bao": {"type": "string"},
                "confirm_override": {"type": "boolean"},
                "owner_id": {"type": "string"},
                "notify_channel": {"type": "string", "enum": ["telegram", "webui", "none"]},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_stop",
        "description": "Stop a running browser session.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "force": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_open",
        "description": "Navigate the active browser session to a validated http/https/about:blank URL.",
        "inputSchema": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": {"type": "string"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "wait_until": {"type": "string", "enum": ["load", "domcontentloaded", "networkidle", "commit"]},
                "timeout_ms": {"type": "integer"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_snapshot",
        "description": "Capture sanitized, bounded page text/DOM snapshot wrapped as untrusted content.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "selector": {"type": "string"},
                "max_bytes": {"type": "integer"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_screenshot",
        "description": "Save a page screenshot inside the controlled 0700 screenshot directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "filename": {"type": "string"},
                "full_page": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_click",
        "description": "Click an element selector or x,y coordinate in the active browser page.",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "timeout_ms": {"type": "integer"},
                "expected_screen_state": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_type",
        "description": "Type or fill text into the active browser page or a specific selector.",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string"},
                "selector": {"type": "string"},
                "submit": {"type": "boolean"},
                "delay_ms": {"type": "integer"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "expected_screen_state": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_press",
        "description": "Press a keyboard key in the active browser page.",
        "inputSchema": {
            "type": "object",
            "required": ["key"],
            "properties": {
                "key": {"type": "string"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "expected_screen_state": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_scroll",
        "description": "Scroll the active browser viewport.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dx": {"type": "number"},
                "dy": {"type": "number"},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "expected_screen_state": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_tabs",
        "description": "Inspect or manage browser tabs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "new", "switch", "close"]},
                "tab_index": {"type": "integer"},
                "url": {"type": "string"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_wait_human",
        "description": "Request and wait (bounded, default 120s) for human takeover handback without cancelling takeover on timeout.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "profile": {"type": "string"},
                "reason": {"type": "string"},
                "timeout_sec": {"type": "number"},
                "owner_id": {"type": "string"},
                "notify_channel": {"type": "string", "enum": ["telegram", "webui", "none"]},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_takeover_status",
        "description": "Poll current human takeover status, generation counters, and sanitized handback note.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_release_takeover",
        "description": "Release an active human takeover using strict expected_takeover_gen CAS validation.",
        "inputSchema": {
            "type": "object",
            "required": ["expected_takeover_gen"],
            "properties": {
                "expected_takeover_gen": {"type": "integer"},
                "reason": {"type": "string"},
                "instruction": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_profile_list",
        "description": "List configured persistent profiles for Camoufox or external Chromium.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_profile_create",
        "description": "Create or explicitly update a secondary browser profile (never accepts plaintext proxy credentials).",
        "inputSchema": {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "allow_google": {"type": "boolean"},
                "account": {"type": "string"},
                "os": {"type": "string", "enum": ["windows", "macos", "linux"]},
                "locale": {"type": "string"},
                "lang": {"type": "string"},
                "tz": {"type": "string"},
                "window": {"type": "string"},
                "user_agent": {"type": "string"},
                "proxy": {"type": "string"},
                "proxy_bao": {"type": "string"},
                "proxy_bypass": {"type": "string"},
                "ephemeral": {"type": "boolean"},
                "overwrite": {"type": "boolean"},
                "confirm_google_profile_change": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_profile_delete",
        "description": "Delete a stopped secondary browser profile (pinned 'default' profile cannot be deleted).",
        "inputSchema": {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string"},
                "engine": {"type": "string", "enum": ["camoufox", "chromium", "external_chromium"]},
                "purge_data": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "egress_list",
        "description": "List egress pool nodes and remote slot capacity (remote_slots_max/used/remaining).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_all": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "egress_draw",
        "description": "Draw and verify clean residential egress node(s) serialized by a cross-process flock.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "country": {"type": "string"},
                "want": {"type": "integer"},
                "max_tries": {"type": "integer"},
                "tiers": {"type": "string"},
                "min_mbps": {"type": "number"},
                "exclude_tiers": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "egress_verify",
        "description": "Re-verify one or more egress pool nodes.",
        "inputSchema": {
            "type": "object",
            "required": ["names"],
            "properties": {
                "names": {"type": "array", "items": {"type": "string"}},
                "country": {"type": "string"},
                "min_mbps": {"type": "number"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "egress_attach",
        "description": "Attach a clean egress node to a secondary browser profile (native proxy_bao by default on Chromium).",
        "inputSchema": {
            "type": "object",
            "required": ["name", "profile"],
            "properties": {
                "name": {"type": "string"},
                "profile": {"type": "string"},
                "engine": {"type": "string", "enum": ["chromium", "external_chromium", "camoufox"]},
                "via_local_bridge": {"type": "boolean"},
                "os": {"type": "string", "enum": ["windows", "macos", "linux"]},
                "locale": {"type": "string"},
                "tz": {"type": "string"},
                "window": {"type": "string"},
                "account": {"type": "string"},
                "persistent": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "egress_rm",
        "description": "Remove one or more egress pool nodes and clean up their local bridges.",
        "inputSchema": {
            "type": "object",
            "required": ["names"],
            "properties": {
                "names": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "egress_prune",
        "description": "Prune stale remote proxies and orphaned local bridges.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
)

ALLOWED_TOOL_NAMES: frozenset[str] = frozenset(t["name"] for t in TOOL_DEFINITIONS)
_TOOL_SCHEMA_MAP: dict[str, dict[str, Any]] = {t["name"]: t["inputSchema"] for t in TOOL_DEFINITIONS}

CORE_LAZY_TOOL_NAMES: tuple[str, ...] = (
    "browser_status",
    "browser_start",
    "browser_stop",
    "browser_open",
    "browser_snapshot",
)
_CORE_LAZY_TOOL_SET: frozenset[str] = frozenset(CORE_LAZY_TOOL_NAMES)

BROWSER_TOOL_SEARCH_ALIASES: dict[str, str] = {
    "browser_set_input_files": "上传文件 文件上传 选择文件 附件 表单上传 upload file chooser input",
    "browser_status": "浏览器状态 会话状态 检查状态",
    "browser_start": "启动浏览器 打开浏览器 新建会话",
    "browser_stop": "停止浏览器 关闭浏览器 退出会话",
    "browser_open": "打开网页 跳转链接 导航网址 navigate goto",
    "browser_snapshot": "页面快照 获取文本 读取网页 dom",
    "browser_screenshot": "截图 截屏 保存图片 capture",
    "browser_click": "点击 元素点击 坐标点击",
    "browser_type": "输入文本 打字 填写表单 填入",
    "browser_press": "按键 键盘 回车 press key",
    "browser_scroll": "滚动 页面滚动 下滑 上滑",
    "browser_tabs": "标签页 切换标签 新建标签 关闭标签",
    "browser_wait_human": "等待人工 人工接管 请求接管 验证码",
    "browser_takeover_status": "接管状态 人工接管状态 交回状态",
    "browser_release_takeover": "释放接管 结束接管 交回控制 解除接管 release handback",
    "browser_profile_list": "配置列表 档案列表 浏览器配置",
    "browser_profile_create": "创建配置 新建档案 更新配置",
    "browser_profile_delete": "删除配置 移除档案",
    "egress_list": "出口列表 代理列表 节点列表 容量",
    "egress_draw": "抽取出口 获取代理 提取住宅节点",
    "egress_verify": "验证出口 检测代理 校验节点",
    "egress_attach": "绑定出口 挂载代理 关联节点",
    "egress_rm": "删除出口 移除代理 清理节点",
    "egress_prune": "清理出口 修剪代理 回收孤立网桥",
}


def _validate_schema_value(prop_schema: dict[str, Any], val: Any, path: str) -> None:
    expected_type = prop_schema.get("type")
    if expected_type == "boolean":
        if not isinstance(val, bool):
            raise ValueError(f"Argument {path!r} must be a boolean")
    elif expected_type == "integer":
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"Argument {path!r} must be an integer")
    elif expected_type == "number":
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise ValueError(f"Argument {path!r} must be a finite number")
    elif expected_type == "string":
        if not isinstance(val, str):
            raise ValueError(f"Argument {path!r} must be a string")
    elif expected_type == "array":
        if not isinstance(val, list):
            raise ValueError(f"Argument {path!r} must be an array")
        item_schema = prop_schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(val):
                _validate_schema_value(item_schema, item, f"{path}[{idx}]")
    elif expected_type == "object":
        if not isinstance(val, dict):
            raise ValueError(f"Argument {path!r} must be an object")
        _validate_tool_arguments(prop_schema, val)

    enum_vals = prop_schema.get("enum")
    if enum_vals is not None:
        if not any(type(val) is type(ev) and val == ev for ev in enum_vals):
            raise ValueError(f"Argument {path!r} must be one of {enum_vals!r}")


def _validate_tool_arguments(schema: dict[str, Any], args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be a JSON object")

    properties = schema.get("properties")
    prop_map = properties if isinstance(properties, dict) else {}

    if schema.get("additionalProperties") is False:
        unknown = sorted(str(k) for k in args.keys() if k not in prop_map)
        if unknown:
            raise ValueError(f"Unknown argument(s) not allowed by schema: {', '.join(unknown)}")

    required = schema.get("required") or ()
    for req_key in required:
        if req_key not in args or args[req_key] is None:
            raise ValueError(f"Missing required argument: {req_key!r}")

    for key, val in args.items():
        prop_schema = prop_map.get(key)
        if isinstance(prop_schema, dict):
            _validate_schema_value(prop_schema, val, str(key))

    return args


def _normalize_engine(raw: Any, default_engine: str) -> str:
    val = str(raw or default_engine or "camoufox").strip().lower()
    if val in ("chromium", "external_chromium"):
        return "chromium"
    if val == "camoufox":
        return "camoufox"
    raise ValueError(f"Unsupported browser engine: {val!r}")


class BrowserHubMCPServer:
    """Stateful MCP JSON-RPC 2.0 dispatcher with deterministic process cleanup."""

    def __init__(
        self,
        config: BrowserHubConfig | None = None,
        *,
        camoufox: CamoufoxAdapter | None = None,
        chromium: ExternalChromiumAdapter | None = None,
        egress: EgressPoolAdapter | None = None,
        lazy_tools: bool | None = None,
        discovery_state_dir: str | Path | None = None,
        actor_id: str = "browser-hub-local",
        session_id: str | None = None,
    ) -> None:
        self.config = config if config is not None else load_config()
        self.camoufox = camoufox if camoufox is not None else CamoufoxAdapter(self.config)
        self.chromium = chromium if chromium is not None else ExternalChromiumAdapter(self.config)
        self.egress = egress if egress is not None else EgressPoolAdapter(self.config)
        if lazy_tools is None:
            raw_lazy = os.environ.get("BROWSER_HUB_LAZY_TOOLS")
            if raw_lazy is None:
                raw_lazy = os.environ.get("BROWSER_HUB_TOOL_DISCOVERY")
            self.lazy_tools = is_lazy_mode_value(raw_lazy)
        else:
            self.lazy_tools = bool(lazy_tools)
        raw_state_dir = (
            discovery_state_dir
            if discovery_state_dir is not None
            else (os.environ.get("BROWSER_HUB_DISCOVERY_STATE_DIR") or "").strip()
        )
        eff_state_dir = (
            Path(os.path.expanduser(str(raw_state_dir)))
            if raw_state_dir
            else (self.config.home_dir / ".cache" / "browser-hub" / "tool_discovery")
        )
        self.discovery_store = RevealedToolStore(eff_state_dir)
        raw_session = (
            session_id
            if session_id is not None
            else (os.environ.get("BROWSER_HUB_MCP_SESSION_ID") or "")
        )
        self._discovery_scope_key = build_scope_key(actor_id, raw_session)
        self._pending_notifications: list[dict[str, Any]] = []
        self._stop_requested = False

    def close(self) -> None:
        self.chromium.close_all()

    def pop_pending_notifications(self) -> list[dict[str, Any]]:
        """Return and clear queued JSON-RPC notifications (used in lazy discovery mode)."""
        pending = list(self._pending_notifications)
        self._pending_notifications.clear()
        return pending

    def _list_tools_payload(self) -> list[dict[str, Any]]:
        if not self.lazy_tools:
            return list(TOOL_DEFINITIONS)
        revealed_set = set(
            self.discovery_store.load_revealed(self._discovery_scope_key, ALLOWED_TOOL_NAMES)
        )
        out: list[dict[str, Any]] = []
        for tool in TOOL_DEFINITIONS:
            if tool["name"] in _CORE_LAZY_TOOL_SET:
                out.append(tool)
        out.append(SEARCH_TOOLS_DEFINITION)
        for tool in TOOL_DEFINITIONS:
            name = tool["name"]
            if name in revealed_set and name not in _CORE_LAZY_TOOL_SET:
                out.append(tool)
        return out

    def _call_search_tools(self, arguments: Any) -> dict[str, Any]:
        query, top_k = validate_search_args(arguments)
        index = BM25ToolIndex(TOOL_DEFINITIONS, aliases=BROWSER_TOOL_SEARCH_ALIASES)
        search_res = index.search(query, top_k=top_k)
        matched_names = [m["name"] for m in search_res["matches"]]
        all_revealed, newly_revealed = self.discovery_store.reveal_tools(
            self._discovery_scope_key,
            matched_names,
            ALLOWED_TOOL_NAMES,
        )
        newly_non_core = [n for n in newly_revealed if n not in _CORE_LAZY_TOOL_SET]
        revealed_set = set(all_revealed)
        matches_out = [
            {
                **m,
                "revealed": m["name"] in revealed_set or m["name"] in _CORE_LAZY_TOOL_SET,
                "newly_revealed": m["name"] in newly_non_core,
            }
            for m in search_res["matches"]
        ]
        list_changed = bool(newly_non_core)
        if list_changed:
            self._pending_notifications.append(
                {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
            )
        return {
            "ok": True,
            "query": query,
            "top_k": top_k,
            "matches": matches_out,
            "newly_revealed": newly_non_core,
            "revealed_count": len(revealed_set - _CORE_LAZY_TOOL_SET),
            "total_matches": search_res["total_matches"],
            "corpus_size": search_res["corpus_size"],
            "list_changed": list_changed,
        }

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if name not in ALLOWED_TOOL_NAMES:
            raise ValueError(f"Unknown or disallowed tool: {name!r}")
        raw_args = {} if arguments is None else arguments
        args = _validate_tool_arguments(_TOOL_SCHEMA_MAP[name], raw_args)

        if name == "browser_set_input_files":
            payload = validate_upload_payload(args)
            eng = _normalize_engine(payload.pop("engine", None), self.config.normalized_default_engine())
            adapter = self.chromium if eng == "chromium" else self.camoufox
            files = payload.pop("files")
            return scrub_upload_result(adapter.set_input_files(files, **payload))

        default_eng = self.config.normalized_default_engine()

        if name == "browser_status":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.status(profile=args.get("profile"))
            return self.camoufox.status()

        if name == "browser_start":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.start(
                    profile=args.get("profile"),
                    url=args.get("url"),
                    restart=args.get("restart", False),
                    proxy=args.get("proxy"),
                    proxy_bao=args.get("proxy_bao"),
                    confirm_override=args.get("confirm_override", False),
                )
            return self.camoufox.start(
                profile=args.get("profile"),
                url=args.get("url"),
                ephemeral=args.get("ephemeral", False),
                restart=args.get("restart", False),
                os_name=args.get("os"),
                locale=args.get("locale"),
                window=args.get("window"),
                proxy=args.get("proxy"),
                proxy_bao=args.get("proxy_bao"),
                confirm_override=args.get("confirm_override", False),
                owner_id=args.get("owner_id"),
                notify_channel=args.get("notify_channel"),
            )

        if name == "browser_stop":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.stop(profile=args.get("profile"))
            return self.camoufox.stop(force=args.get("force", False))

        if name == "browser_open":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.open(args.get("url", ""), profile=args.get("profile"))
            return self.camoufox.open(
                args.get("url", ""),
                wait_until=args.get("wait_until", "domcontentloaded"),
                timeout_ms=args.get("timeout_ms", 45000),
            )

        if name == "browser_snapshot":
            eng = _normalize_engine(args.get("engine"), default_eng)
            max_bytes = args.get("max_bytes", DEFAULT_TEXT_MAX_BYTES)
            if eng == "chromium":
                return self.chromium.snapshot(profile=args.get("profile"), max_bytes=max_bytes)
            return self.camoufox.snapshot(selector=args.get("selector", "body"), max_bytes=max_bytes)

        if name == "browser_screenshot":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.screenshot(
                    profile=args.get("profile"),
                    filename=args.get("filename"),
                    full_page=args.get("full_page", False),
                )
            return self.camoufox.screenshot(
                filename=args.get("filename"),
                full_page=args.get("full_page", False),
            )

        if name == "browser_click":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.click(
                    args.get("target", ""),
                    profile=args.get("profile"),
                    expected_screen_state=args.get("expected_screen_state"),
                )
            return self.camoufox.click(
                args.get("target", ""),
                timeout_ms=args.get("timeout_ms", 15000),
                expected_screen_state=args.get("expected_screen_state"),
            )

        if name == "browser_type":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.type_text(
                    args.get("text", ""),
                    profile=args.get("profile"),
                    selector=args.get("selector"),
                    submit=args.get("submit", False),
                    expected_screen_state=args.get("expected_screen_state"),
                )
            return self.camoufox.type_text(
                args.get("text", ""),
                selector=args.get("selector"),
                submit=args.get("submit", False),
                delay_ms=args.get("delay_ms", 20),
                expected_screen_state=args.get("expected_screen_state"),
            )

        if name == "browser_press":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.press(
                    args.get("key", ""),
                    profile=args.get("profile"),
                    expected_screen_state=args.get("expected_screen_state"),
                )
            return self.camoufox.press(
                args.get("key", ""),
                expected_screen_state=args.get("expected_screen_state"),
            )

        if name == "browser_scroll":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.scroll(
                    profile=args.get("profile"),
                    dx=args.get("dx", 0),
                    dy=args.get("dy", 400),
                    expected_screen_state=args.get("expected_screen_state"),
                )
            return self.camoufox.scroll(
                dx=args.get("dx", 0),
                dy=args.get("dy", 400),
                x=args.get("x"),
                y=args.get("y"),
                expected_screen_state=args.get("expected_screen_state"),
            )

        if name == "browser_tabs":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.tabs(
                    profile=args.get("profile"),
                    action=args.get("action", "list"),
                    tab_index=args.get("tab_index"),
                    url=args.get("url"),
                )
            return self.camoufox.tabs(
                action=args.get("action", "list"),
                tab_index=args.get("tab_index"),
                url=args.get("url"),
            )

        if name == "browser_wait_human":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.wait_human(
                    profile=args.get("profile"),
                    hub_status_fn=self.camoufox.raw_status,
                    hub_wait_human_fn=self.camoufox.wait_human,
                    reason=args.get("reason", ""),
                    timeout_sec=args.get("timeout_sec", 120.0),
                    owner_id=args.get("owner_id"),
                    notify_channel=args.get("notify_channel"),
                )
            return self.camoufox.wait_human(
                reason=args.get("reason", ""),
                timeout_sec=args.get("timeout_sec", 120.0),
                owner_id=args.get("owner_id"),
                notify_channel=args.get("notify_channel"),
            )

        if name == "browser_takeover_status":
            return self.camoufox.takeover_status()

        if name == "browser_release_takeover":
            return self.camoufox.release_takeover(
                expected_takeover_gen=args.get("expected_takeover_gen"),
                reason=args.get("reason", ""),
                instruction=args.get("instruction"),
            )

        if name == "browser_profile_list":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.profile_list()
            return self.camoufox.profile_list()

        if name == "browser_profile_create":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.profile_create(
                    args.get("name", ""),
                    proxy=args.get("proxy"),
                    proxy_bao=args.get("proxy_bao"),
                    tz=args.get("tz"),
                    lang=args.get("lang") or args.get("locale"),
                    window=args.get("window"),
                    user_agent=args.get("user_agent"),
                    account=args.get("account"),
                    proxy_bypass=args.get("proxy_bypass"),
                    overwrite=args.get("overwrite", False),
                    confirm_google_profile_change=args.get("confirm_google_profile_change"),
                )
            return self.camoufox.profile_create(
                args.get("name", ""),
                allow_google=args.get("allow_google", False),
                account=args.get("account"),
                os_name=args.get("os"),
                locale=args.get("locale") or args.get("lang"),
                window=args.get("window"),
                proxy=args.get("proxy"),
                proxy_bao=args.get("proxy_bao"),
                ephemeral=args.get("ephemeral", False),
                overwrite=args.get("overwrite", False),
                confirm_google_profile_change=args.get("confirm_google_profile_change"),
            )

        if name == "browser_profile_delete":
            eng = _normalize_engine(args.get("engine"), default_eng)
            if eng == "chromium":
                return self.chromium.profile_delete(
                    args.get("name", ""),
                    purge_data=args.get("purge_data", False),
                )
            return self.camoufox.profile_delete(args.get("name", ""))

        if name == "egress_list":
            return self.egress.egress_list(include_all=args.get("include_all", False))

        if name == "egress_draw":
            return self.egress.egress_draw(
                country=args.get("country", "US"),
                want=args.get("want", 1),
                max_tries=args.get("max_tries", 8),
                tiers=args.get("tiers", "1,2,3"),
                min_mbps=args.get("min_mbps", 0.5),
                exclude_tiers=args.get("exclude_tiers", "12,13,14"),
            )

        if name == "egress_verify":
            return self.egress.egress_verify(
                args.get("names", []),
                country=args.get("country", "US"),
                min_mbps=args.get("min_mbps", 0.5),
            )

        if name == "egress_attach":
            return self.egress.egress_attach(
                args.get("name", ""),
                profile=args.get("profile", ""),
                engine=args.get("engine", "chromium"),
                via_local_bridge=args.get("via_local_bridge", False),
                os_name=args.get("os"),
                locale=args.get("locale"),
                tz=args.get("tz"),
                window=args.get("window"),
                account=args.get("account"),
                persistent=args.get("persistent", False),
            )

        if name == "egress_rm":
            return self.egress.egress_rm(args.get("names", []))

        if name == "egress_prune":
            return self.egress.egress_prune(dry_run=args.get("dry_run", False))

        raise ValueError(f"Unhandled tool: {name!r}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: must be a JSON object"},
            }

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not isinstance(method, str) or not method:
            if req_id is None:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            client_proto = params.get("protocolVersion")
            proto = str(client_proto) if isinstance(client_proto, str) and client_proto.strip() else MCP_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": bool(self.lazy_tools)}},
                    "serverInfo": {"name": "browser-hub", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self._list_tools_payload()},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments")
            if tool_name == SEARCH_TOOL_NAME and self.lazy_tools:
                try:
                    result = self._call_search_tools(tool_args)
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                            "structuredContent": result,
                            "isError": False,
                        },
                    }
                except (PermissionError, ValueError, OSError) as exc:
                    err_payload = {
                        "ok": False,
                        "code": getattr(exc, "code", type(exc).__name__.upper()),
                        "error": redact_secrets_and_paths(str(exc)),
                    }
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                            "structuredContent": err_payload,
                            "isError": True,
                        },
                    }
            if not isinstance(tool_name, str) or tool_name not in ALLOWED_TOOL_NAMES:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": f"Unknown or disallowed tool: {tool_name!r}",
                    },
                }
            try:
                result = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                        "structuredContent": result,
                        "isError": False,
                    },
                }
            except (CamoufoxError, ExternalChromiumError, EgressPoolError, ConfigSecurityError, PermissionError, ValueError, FileNotFoundError) as exc:
                err_payload = {
                    "ok": False,
                    "code": getattr(exc, "code", type(exc).__name__.upper()),
                    "error": redact_secrets_and_paths(str(exc)),
                }
                if hasattr(exc, "available"):
                    err_payload["available"] = bool(getattr(exc, "available"))
                cur_ss = getattr(exc, "current_screen_state", None)
                if cur_ss is None and isinstance(getattr(exc, "data", None), dict):
                    cur_ss = exc.data.get("current_screen_state")
                if isinstance(cur_ss, str) and cur_ss:
                    err_payload["current_screen_state"] = cur_ss
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }
            except Exception as exc:
                err_payload = {
                    "ok": False,
                    "code": "INTERNAL_ERROR",
                    "error": redact_secrets_and_paths(str(exc)),
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }

        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(
        self,
        stdin: BinaryIO | None = None,
        stdout: BinaryIO | None = None,
        *,
        install_signals: bool = True,
    ) -> int:
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer

        prev_sigint = None
        prev_sigterm = None

        def _handle_stop_signal(_signum: int, _frame: Any) -> None:
            self._stop_requested = True
            raise SystemExit(0)

        if install_signals:
            try:
                prev_sigint = signal.signal(signal.SIGINT, _handle_stop_signal)
                prev_sigterm = signal.signal(signal.SIGTERM, _handle_stop_signal)
            except ValueError:
                install_signals = False

        try:
            while not self._stop_requested:
                msg, framing = _read_mcp_message(in_stream)
                if msg is None:
                    break
                if isinstance(msg, dict) and "__parse_error__" in msg:
                    resp: dict[str, Any] | None = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": str(msg["__parse_error__"])},
                    }
                else:
                    resp = self.handle_message(msg)
                if resp is not None:
                    _write_mcp_message(out_stream, resp, framing=framing)
                if self.lazy_tools:
                    for notif in self.pop_pending_notifications():
                        _write_mcp_message(out_stream, notif, framing=framing)
        except SystemExit:
            pass
        finally:
            self.close()
            if install_signals:
                try:
                    if prev_sigint is not None:
                        signal.signal(signal.SIGINT, prev_sigint)
                    if prev_sigterm is not None:
                        signal.signal(signal.SIGTERM, prev_sigterm)
                except ValueError:
                    pass
        return 0


def _read_mcp_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message supporting both `Content-Length:` and newline-delimited JSON."""
    while True:
        line = stream.readline()
        if not line:
            return None, "jsonl"
        stripped = line.strip()
        if not stripped:
            continue

        # Detect Content-Length / header framing
        lower = stripped.lower()
        if lower.startswith(b"content-length:") or (b":" in stripped and not stripped.startswith(b"{")):
            headers: dict[str, str] = {}
            cur_line = stripped
            while cur_line:
                if b":" in cur_line:
                    k, v = cur_line.split(b":", 1)
                    headers[k.decode("ascii", errors="ignore").strip().lower()] = v.decode(
                        "ascii", errors="ignore"
                    ).strip()
                nxt = stream.readline()
                if not nxt:
                    return None, "content-length"
                cur_line = nxt.strip()
            raw_len = headers.get("content-length")
            if raw_len is None or not raw_len.isdigit():
                return {"__parse_error__": "Missing or invalid Content-Length header"}, "content-length"
            length = int(raw_len)
            if length > 16 * 1024 * 1024:
                return {"__parse_error__": "Message exceeds maximum allowed size"}, "content-length"
            body = stream.read(length)
            if len(body) < length:
                return None, "content-length"
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return {"__parse_error__": f"Parse error: {exc}"}, "content-length"
            return parsed, "content-length"

        # Newline-delimited JSON mode
        try:
            parsed = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {"__parse_error__": f"Parse error: {exc}"}, "jsonl"
        return parsed, "jsonl"


def _write_mcp_message(stream: BinaryIO, payload: dict[str, Any], *, framing: str = "jsonl") -> None:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        reject_cli_token_args(raw_argv)
        cfg = load_config()
    except (ValueError, PermissionError, ConfigSecurityError) as exc:
        sys.stderr.write(f"ERROR: {redact_secrets_and_paths(str(exc))}\n")
        return 2
    server = BrowserHubMCPServer(cfg)
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
