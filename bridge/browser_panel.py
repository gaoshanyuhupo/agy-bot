"""Live-Browser `/browser` Telegram control panel, external Chromium & egress pool helpers.

Standalone-capable flat module (no top-level `import bridge`). When wired into
`bridge/bridge.py`, call `bind_host(_BRIDGE_HOST)` so all mutable state
(`_lb_default_owner_*`, `_lb_ext_*`, `BOT_META`, `_env_file`) remains a single
source of truth on `bridge.py` and all internal cross-calls resolve dynamically
for 100% `mock.patch.object(bridge, ...)` compatibility.
"""

from __future__ import annotations

from collections import deque
import datetime
import html as html_mod
import ipaddress
import json
import os
import re
import secrets
import signal
import ssl
import struct
import threading
import urllib.parse

_host = None


def bind_host(host):
    """Bind the runtime bridge host (`_BridgeGlobalsHost`) for lazy attribute resolution."""
    global _host
    _host = host
    return host


def _h(host=None):
    target = host if host is not None else _host
    if target is None:
        raise RuntimeError("browser_panel host is not bound; call bind_host(bridge_host) first")
    return target


_LB_EXT_ATTACH_TIMEOUT_SEC = 30.0
_LB_EXT_WATCH_STOP_GRACE_SEC = 6.0
_LB_BOT_FLAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$")
_LB_EXT_HOST_PATH_RE = re.compile(r"/(?:home|Users|root)/[^\s:'\"()<>]+")

_LB_EGRESS_ALLOWED_SCHEMES = frozenset({"socks5", "socks5h", "http", "https"})
_LB_EGRESS_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_LB_EGRESS_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_LB_EGRESS_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_LB_EGRESS_HEX_LABEL_RE = re.compile(r"^0[xX][0-9A-Fa-f]+$")
_LB_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LB_VAULT_REF_SEG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_LB_VAULT_REF_FIELD_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LB_WINDOW_RE = re.compile(r"^[1-9][0-9]{2,3}[xX,][1-9][0-9]{2,3}$")
_LB_TZ_RE = re.compile(r"^[A-Za-z0-9_/+.-]{1,64}$")
_LB_LANG_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$")
_LB_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_LB_SENSITIVE_LOOPBACK_PORTS = frozenset(
    {22, 23, 25, 53, 80, 443, 3306, 5432, 6379, 8200, 8201, 18795, 18796, 37701}
)
_LB_FORBIDDEN_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.goog", "metadata", "instance-data"}
)
_LB_DEFAULT_PROBE_URL = "https://cloudflare.com/cdn-cgi/trace"
_LB_DEDICATED_GOOGLE_BOUNDARY_KEYS = frozenset(
    {"user_data_dir", "persistent", "persistent_context", "ephemeral", "pinned", "allow_google", "account", "headless"}
)



def _live_browser_endpoint():
    base_url = (os.environ.get("AGY_LIVE_BROWSER_URL") or "http://127.0.0.1:18795").strip().rstrip("/")
    cfg_dir = (
        os.environ.get("AGY_LIVE_BROWSER_CONFIG_DIR")
        or os.path.join(os.path.expanduser("~"), ".config", "agy-live-browser")
    )
    tok_path = os.path.join(cfg_dir, "local.token")
    return base_url, tok_path


def _live_browser_request(method, path, json_body=None, timeout=(1.5, 4.0), params=None):
    h = _h()
    base_url, tok_path = h._live_browser_endpoint()
    try:
        with open(tok_path, "r", encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError:
        return False, "Live-Browser 未初始化或 local.token 不可读（服务可能未运行）"
    if not token:
        return False, "Live-Browser local.token 为空"

    url = f"{base_url}{path}"
    headers = {"X-Live-Token": token}
    m = method.upper()
    try:
        if m == "GET":
            req_kw = {"headers": headers, "timeout": timeout}
            if params:
                req_kw["params"] = params
            resp = h.requests.get(url, **req_kw)
        elif m == "DELETE":
            req_kw = {"headers": headers, "timeout": timeout}
            if params:
                req_kw["params"] = params
            resp = h.requests.delete(url, **req_kw)
        elif m == "PUT":
            resp = h.requests.put(url, headers=headers, json=json_body or {}, timeout=timeout)
        else:
            resp = h.requests.post(url, headers=headers, json=json_body or {}, timeout=timeout)
        try:
            payload = resp.json()
        except Exception:
            payload = {}
        if resp.status_code >= 400 or (isinstance(payload, dict) and payload.get("ok") is False):
            err_msg = (payload.get("error") if isinstance(payload, dict) else "") or f"HTTP {resp.status_code}"
            return False, str(err_msg)
        return True, payload if isinstance(payload, dict) else {}
    except h.requests.exceptions.Timeout:
        return False, "请求 Live-Browser 超时（浏览器可能正在启动或响应缓慢）"
    except h.requests.exceptions.RequestException:
        return False, "Live-Browser 服务未运行或本机端口不可达"
    except Exception as exc:
        return False, f"请求 Live-Browser 失败: {type(exc).__name__}"


def _lb_is_forbidden_agy_binary(path_str):
    try:
        name = os.path.basename(path_str).strip().lower()
        if name == "agy":
            return True
        resolved = os.path.realpath(path_str)
        if os.path.basename(resolved).strip().lower() == "agy":
            return True
    except OSError:
        return True
    return False


def _lb_external_cli():
    h = _h()
    raw = (os.environ.get("AGY_BROWSER_EXTERNAL_CLI") or "").strip()
    if not raw:
        return None
    cand = os.path.expanduser(raw)
    if h._lb_is_forbidden_agy_binary(cand):
        return None
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return cand
    return None


def _lb_external_label():
    h = _h()
    raw = (os.environ.get("AGY_BROWSER_EXTERNAL_LABEL") or "").strip()
    return h._sanitize_live_browser_field(raw, max_len=64) if raw else "External Chromium"


def _lb_kill_proc_group(proc):
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=2.0)
    except Exception:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def _lb_run_external_cli(args, timeout_sec=25.0):
    h = _h()
    cli = h._lb_external_cli()
    if not cli:
        return -1, "", "外部 Chromium 适配器未配置（AGY_BROWSER_EXTERNAL_CLI）"
    proc = None
    try:
        proc = h.subprocess.Popen(
            [cli, *args],
            stdin=h.subprocess.DEVNULL,
            stdout=h.subprocess.PIPE,
            stderr=h.subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        out_s, err_s = proc.communicate(timeout=timeout_sec)
        rc = int(proc.returncode) if proc.returncode is not None else -1
        return rc, out_s or "", h._lb_scrub_external_text(err_s or "", max_len=300)
    except h.subprocess.TimeoutExpired:
        h._lb_kill_proc_group(proc)
        return -1, "", f"外部浏览器 CLI 超时（>{timeout_sec:.0f}s）"
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            h._lb_kill_proc_group(proc)
        return -1, "", f"外部浏览器 CLI 执行失败: {type(exc).__name__}"


def _lb_parse_external_status_output(status_text):
    live_active = False
    live_inactive = False
    container_running = False
    cdp_disabled = False
    for raw_line in (status_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("live view:"):
            val = low.split(":", 1)[1].strip()
            if val == "inactive" or val.startswith(("inactive ", "inactive(")):
                live_inactive = True
            elif val == "active" or val.startswith(("active ", "active(")):
                live_active = True
        elif low.startswith("container:"):
            val = low.split(":", 1)[1].strip()
            if "(running" in val or " running," in val or " running)" in val:
                container_running = True
            if "cdp=disabled" in val:
                cdp_disabled = True
    return {
        "live_active": live_active,
        "live_inactive": live_inactive,
        "container_running": container_running,
        "cdp_disabled": cdp_disabled,
    }


def _lb_drain_watch_stderr(stream, buf):
    if stream is None:
        return
    read_fn = getattr(stream, "read", None)
    if not callable(read_fn):
        return
    pending = ""
    try:
        while True:
            chunk = read_fn(4096)
            if not chunk:
                break
            if isinstance(chunk, (bytes, bytearray)):
                text = chunk.decode("utf-8", errors="ignore")
            else:
                text = str(chunk)
            combined = pending + text
            if "\n" in combined or "\r" in combined:
                parts = re.split(r"[\r\n]+", combined)
                pending = parts.pop()
                for part in parts:
                    line = part.strip()
                    if line:
                        buf.append(line[:512])
            else:
                pending = combined[-1024:]
        tail = pending.strip()
        if tail:
            buf.append(tail[:512])
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _lb_scrub_external_text(raw, max_len=240):
    h = _h()
    text = str(raw or "").strip()
    if not text:
        return ""
    text = h._LB_USERINFO_RE.sub(r"\1***@", text)
    try:
        ga_mod = getattr(h, "google_accounts", None)
        if ga_mod is not None and hasattr(ga_mod, "redact_secrets"):
            text = ga_mod.redact_secrets(text)
    except Exception:
        pass
    text = _LB_EXT_HOST_PATH_RE.sub("[REDACTED]", text)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return " ".join(text.split())[:max_len]


def _lb_extract_json_error(lines):
    for line in reversed(lines):
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                err_val = parsed.get("error")
                if isinstance(err_val, str) and err_val.strip():
                    return err_val.strip()
    joined = "\n".join(lines)
    end = joined.rfind("}")
    end_attempts = 0
    while end != -1 and end_attempts < 4:
        end_attempts += 1
        pos = joined.rfind("{", 0, end)
        start_attempts = 0
        while pos != -1 and start_attempts < 16:
            start_attempts += 1
            try:
                parsed = json.loads(joined[pos : end + 1])
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                err_val = parsed.get("error")
                if isinstance(err_val, str) and err_val.strip():
                    return err_val.strip()
            pos = joined.rfind("{", 0, pos)
        end = joined.rfind("}", 0, end)
    return None


def _lb_scrub_external_stderr(buf, max_lines=3, max_len=240):
    h = _h()
    lines = [line for line in list(buf) if line]
    if not lines:
        return ""
    json_err = h._lb_extract_json_error(lines)
    if json_err:
        scrubbed = h._lb_scrub_external_text(json_err, max_len=max_len)
        if scrubbed:
            return scrubbed
    tail = lines[-max_lines:]
    return h._lb_scrub_external_text(" | ".join(tail), max_len=max_len)


def _lb_is_external_watch_active(profile=None):
    h = _h()
    with h._lb_ext_lock:
        proc = h._lb_ext_watch_proc
        meta = dict(h._lb_ext_watch_meta)
    if proc is None or proc.poll() is not None:
        return False
    if profile is None:
        return True
    return str(meta.get("profile") or "") == str(profile)


def _lb_stop_external_watch(stop_external_profile=False):
    h = _h()
    with h._lb_ext_lock:
        proc = h._lb_ext_watch_proc
        meta = dict(h._lb_ext_watch_meta)
        stderr_thread = h._lb_ext_watch_stderr_thread
        h._lb_ext_watch_proc = None
        h._lb_ext_watch_meta = {}
        h._lb_ext_watch_stderr_thread = None
        h._lb_ext_watch_stderr_buf.clear()
    if proc is None:
        return False
    if proc.poll() is None:
        # Send single-PID SIGTERM first (NEVER os.killpg(..., SIGTERM)) so child drivers
        # such as Playwright's internal Node driver remain alive to flush /internal/sync/stop.
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        except Exception:
            pass
        try:
            proc.wait(timeout=h._LB_EXT_WATCH_STOP_GRACE_SEC)
        except Exception:
            pid = getattr(proc, "pid", None)
            if isinstance(pid, int) and pid > 0:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            else:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=1.0)
            except (h.subprocess.TimeoutExpired, OSError):
                pass
    if stderr_thread is not None and stderr_thread.is_alive():
        try:
            stderr_thread.join(timeout=0.3)
        except Exception:
            pass
    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass
    if stop_external_profile:
        prof = str(meta.get("profile") or "").strip()
        if prof and h._lb_external_cli():
            h._lb_run_external_cli(["--profile", prof, "stop"], timeout_sec=10.0)
    return True


def _lb_list_external_profiles():
    h = _h()
    if not h._lb_external_cli():
        return []
    rc, out_txt, _err = h._lb_run_external_cli(["profile", "list", "--json"], timeout_sec=12.0)
    if rc != 0:
        return []
    try:
        parsed = json.loads(out_txt)
    except Exception:
        return []
    raw_list = parsed.get("profiles") if isinstance(parsed, dict) else parsed
    if not isinstance(raw_list, list):
        return []
    out = []
    for p in raw_list:
        if not isinstance(p, dict):
            continue
        name = h._sanitize_live_browser_field(p.get("name") or "", max_len=64)
        if not name:
            continue
        out.append({
            "engine": "external_chromium",
            "name": name,
            "pinned": bool(p.get("pinned")) or name == "default",
            "persistent": p.get("persistent") is not False,
            "allow_google": bool(p.get("allow_google") or p.get("pinned") or name == "default"),
            "egress": h._scrub_live_browser_egress(p.get("egress") or p.get("egress_display") or "direct"),
            "proxy_bao_ref": p.get("proxy_bao_ref") or p.get("bao_ref") or None,
            "os": h._sanitize_live_browser_field(p.get("os") or "linux", max_len=32),
            "tz": h._sanitize_live_browser_field(p.get("tz") or "", max_len=64),
            "lang": h._sanitize_live_browser_field(p.get("lang") or p.get("locale") or "", max_len=32),
            "window": h._sanitize_live_browser_field(p.get("window") or "", max_len=32),
            "account": h._sanitize_live_browser_field(p.get("account") or "", max_len=64),
        })
    return out


def _lb_show_external_profile(name):
    h = _h()
    if not h._lb_external_cli():
        return None
    rc, out_txt, _err = h._lb_run_external_cli(["profile", "show", name, "--json"], timeout_sec=10.0)
    if rc != 0:
        return None
    try:
        parsed = json.loads(out_txt)
    except Exception:
        return None
    if isinstance(parsed, dict):
        return parsed.get("profile") if isinstance(parsed.get("profile"), dict) else parsed
    return None


def _lb_list_all_bots():
    """Return ALL configured local bots from roster.json & team_config.json (zero exclusions)."""
    _bh = _h()
    bus_dir = _bh._effective_bus_dir()
    roster_raw = {}
    cfg_raw = {}
    try:
        r_path = os.path.join(bus_dir, "roster.json")
        if os.path.isfile(r_path):
            with open(r_path, "r", encoding="utf-8") as fh:
                roster_raw = json.load(fh)
    except Exception:
        roster_raw = {}
    try:
        c_path = os.path.join(bus_dir, "team_config.json")
        if os.path.isfile(c_path):
            with open(c_path, "r", encoding="utf-8") as fh:
                cfg_raw = json.load(fh)
    except Exception:
        cfg_raw = {}

    r_bots = roster_raw.get("bots") if isinstance(roster_raw, dict) and isinstance(roster_raw.get("bots"), dict) else {}
    c_bots = cfg_raw.get("bots") if isinstance(cfg_raw, dict) and isinstance(cfg_raw.get("bots"), dict) else {}
    now = _bh.time.time()
    handles = sorted(set(r_bots.keys()) | set(c_bots.keys()))
    items = []
    for bot_h in handles:
        raw_r = r_bots.get(bot_h) if isinstance(r_bots.get(bot_h), dict) else {}
        raw_c = c_bots.get(bot_h) if isinstance(c_bots.get(bot_h), dict) else {}
        try:
            merged = _bh.bot_bus._merge_bot_view(bot_h, raw_r, raw_c, now)
        except Exception:
            merged = {"handle": _bh.bot_bus.normalize_handle(bot_h), "display_name": bot_h, "role": "worker", "online": False, "busy": False}
        clean_h = _bh.bot_bus.normalize_handle(merged.get("handle") or bot_h)
        if not clean_h:
            continue
        raw_bid = raw_r.get("bot_id") if raw_r.get("bot_id") is not None else raw_c.get("bot_id")
        bid = _bh._parse_strict_int_no_bool(raw_bid)
        if bid is not None and bid <= 0:
            bid = None
        items.append({
            "handle": clean_h,
            "display_name": _bh._sanitize_live_browser_field(merged.get("display_name") or clean_h, max_len=64),
            "role": str(merged.get("role") or "worker").lower(),
            "bot_id": bid,
            "online": bool(merged.get("online")),
            "busy": bool(merged.get("busy")),
        })

    # Ensure current bot is always discoverable even in isolated test fixtures
    my_h = _bh.bot_bus.normalize_handle(_bh._current_bot_handle())
    if my_h and not any(b["handle"] == my_h for b in items):
        my_bid = _bh._current_bot_numeric_id()
        items.append({
            "handle": my_h,
            "display_name": _bh._sanitize_live_browser_field(_bh.BOT_META.get("display_name") or my_h, max_len=64),
            "role": str(_bh.BOT_META.get("role") or "worker").lower(),
            "bot_id": my_bid if my_bid > 0 else None,
            "online": True,
            "busy": False,
        })

    role_order = {"coordinator": 0, "peer": 1, "worker": 2}
    items.sort(key=lambda b: (0 if b["online"] else 1, role_order.get(b["role"], 9), b["handle"]))
    return items


def _lb_lookup_bot(raw_handle):
    h = _h()
    target = h.bot_bus.normalize_handle(str(raw_handle or ""))
    if not target:
        return None
    for b in h._lb_list_all_bots():
        if b["handle"] == target:
            return b
    return None


def _lb_get_default_owner_bot():
    h = _h()
    with h._lb_default_owner_lock:
        return h._lb_default_owner_bot, h._lb_default_owner_bot_id


def _lb_set_default_owner_bot(handle, bot_id=None):
    h = _h()
    with h._lb_default_owner_lock:
        h._lb_default_owner_bot = handle
        h._lb_default_owner_bot_id = bot_id if isinstance(bot_id, int) and bot_id > 0 else None


def _lb_validate_vault_ref(raw):
    if not isinstance(raw, str):
        raise ValueError("proxy_bao_ref 必须为字符串")
    s = raw.strip()
    if (
        not s
        or len(s) > 160
        or _LB_CTRL_RE.search(s)
        or any(ch.isspace() for ch in s)
        or ".." in s
        or s.startswith(("-", "/"))
        or s.endswith("/")
        or "//" in s
        or "\\" in s
    ):
        raise ValueError("proxy_bao_ref 格式非法")
    if "://" in s or "@" in s:
        raise ValueError("proxy_bao_ref 不允许包含 URL 协议或账密")
    path_part, sep, field_part = s.partition("#")
    if sep and not _LB_VAULT_REF_FIELD_RE.fullmatch(field_part):
        raise ValueError("proxy_bao_ref 字段片段非法")
    segs = path_part.split("/")
    if not segs or any(not seg or seg.startswith("-") or not _LB_VAULT_REF_SEG_RE.fullmatch(seg) for seg in segs):
        raise ValueError("proxy_bao_ref 包含非法路径段")
    return s


def _lb_validate_account(raw):
    if not isinstance(raw, str):
        raise ValueError("account 标签必须为字符串")
    acct_val = raw.strip()
    if (
        not acct_val
        or len(acct_val) > 128
        or _LB_CTRL_RE.search(acct_val)
        or any(ch.isspace() for ch in acct_val)
        or acct_val.startswith("-")
    ):
        raise ValueError("account 标签非法（最长 128 字符，禁止空白、控制字符或连字符前缀）")
    return acct_val


def _lb_egress_validate_slug(raw, *, require_custom_prefix=False):
    if not isinstance(raw, str):
        raise ValueError("节点名称必须为字符串")
    s = raw.strip().lower()
    if not s or ".." in s or "/" in s or "\\" in s or s.startswith("-") or _LB_CTRL_RE.search(s):
        raise ValueError("节点名称格式非法，禁止路径穿越、连字符前缀或控制字符")
    if require_custom_prefix and not s.startswith("custom-"):
        s = f"custom-{s}"
    if not _LB_EGRESS_SLUG_RE.fullmatch(s):
        raise ValueError("节点名称仅允许小写字母、数字、下划线与连字符（1-48 字符）")
    return s


def _lb_egress_validate_port(raw):
    if isinstance(raw, bool) or raw is None:
        raise ValueError("端口必须为 1..65535 整数")
    if isinstance(raw, str):
        s = raw.strip()
        if not s or not s.isascii() or not s.isdigit():
            raise ValueError("端口必须为 1..65535 整数")
        val = int(s)
    elif isinstance(raw, int):
        val = raw
    else:
        raise ValueError("端口必须为 1..65535 整数")
    if not (1 <= val <= 65535):
        raise ValueError("端口超出有效范围（1..65535）")
    return val


def _lb_egress_is_forbidden_target(host, port):
    clean_host = str(host or "").strip().lower().rstrip(".").strip("[]")
    if not clean_host:
        return True, "代理主机名不能为空"
    if "%" in clean_host:
        return True, "代理主机名禁止包含区域标识符"
    if clean_host in _LB_FORBIDDEN_METADATA_HOSTS or clean_host.endswith(".internal"):
        return True, "禁止指向内网元数据或受限主机"
    if clean_host == "localhost":
        if port in _LB_SENSITIVE_LOOPBACK_PORTS:
            return True, "禁止指向本机敏感服务端口"
        return False, ""
    try:
        ip_obj = ipaddress.ip_address(clean_host)
    except ValueError:
        return False, ""
    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
    for cand in candidates:
        if cand.is_link_local or cand.is_unspecified or cand.is_multicast:
            return True, "禁止指向链路本地（含云元数据）、未指定或多播地址"
        if cand.is_loopback and port in _LB_SENSITIVE_LOOPBACK_PORTS:
            return True, "禁止指向本机敏感回环服务端口"
        if isinstance(cand, ipaddress.IPv6Address) and cand.packed[:4] == bytes.fromhex("fd000ec2"):
            return True, "禁止指向云元数据地址"
    return False, ""


def _lb_egress_validate_host(raw):
    h = _h()
    if not isinstance(raw, str):
        raise ValueError("代理主机名必须为字符串")
    s = raw.strip().strip("[]")
    if not s or len(s) > 253 or any(ch.isspace() for ch in s) or _LB_CTRL_RE.search(s):
        raise ValueError("代理主机名包含非法字符或超长")
    if "/" in s or "@" in s or "?" in s or "#" in s or "%" in s:
        raise ValueError("代理主机名格式非法")
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        pass
    s_no_dot = s.rstrip(".")
    if not s_no_dot:
        raise ValueError("代理主机名格式非法")
    try:
        h.socket.inet_aton(s_no_dot)
    except OSError:
        pass
    else:
        raise ValueError("禁止使用非标准数值、缩写或进制混淆 IP 地址")
    for lbl in s_no_dot.split("."):
        if not lbl or lbl.isdigit() or _LB_EGRESS_HEX_LABEL_RE.fullmatch(lbl):
            raise ValueError("代理主机名禁止包含纯数字、八进制或十六进制混淆标签")
    if not _LB_EGRESS_HOSTNAME_RE.fullmatch(s):
        raise ValueError("代理主机名格式非法")
    return s.lower()


def _lb_egress_parse_manual_url(raw_url, slug_arg=None):
    h = _h()
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("代理 URL 不能为空")
    url_str = raw_url.strip()
    if len(url_str) > 1024 or _LB_CTRL_RE.search(url_str) or any(ch.isspace() for ch in url_str):
        raise ValueError("代理 URL 包含非法空白或控制字符")
    if "://" not in url_str:
        raise ValueError("代理 URL 必须包含协议头（如 socks5h://host:1080）")
    sp = urllib.parse.urlsplit(url_str)
    scheme = (sp.scheme or "").lower()
    if scheme not in _LB_EGRESS_ALLOWED_SCHEMES:
        raise ValueError(f"不支持的代理协议 {scheme!r}，仅允许 socks5/socks5h/http/https")
    if sp.path not in ("", "/") or sp.query or sp.fragment:
        raise ValueError("代理 URL 不允许包含路径、查询参数或锚点")
    host = h._lb_egress_validate_host(sp.hostname or "")
    try:
        parsed_port = sp.port
    except ValueError as exc:
        raise ValueError("代理端口无效") from exc
    if parsed_port is None:
        raise ValueError("代理 URL 必须显式指定端口")
    port = h._lb_egress_validate_port(parsed_port)
    forb, forb_reason = h._lb_egress_is_forbidden_target(host, port)
    if forb:
        raise ValueError(forb_reason)
    username = urllib.parse.unquote(sp.username) if sp.username is not None else ""
    password = urllib.parse.unquote(sp.password) if sp.password is not None else ""
    if len(username) > 256 or len(password) > 512 or _LB_CTRL_RE.search(username) or _LB_CTRL_RE.search(password):
        raise ValueError("代理账密长度超限或包含控制字符")
    if slug_arg and str(slug_arg).strip():
        slug = h._lb_egress_validate_slug(str(slug_arg), require_custom_prefix=True)
    else:
        host_tok = re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")[:20] or "node"
        slug = h._lb_egress_validate_slug(f"custom-{host_tok}-{port}-{secrets.token_hex(2)}", require_custom_prefix=True)
    host_fmt = f"[{host}]" if ":" in host else host
    server = f"{scheme}://{host_fmt}:{port}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vault_data = {
        "server": server,
        "host": host,
        "port": str(port),
        "username": username,
        "password": password,
        "scheme": scheme,
        "provider": "custom",
        "tag": slug,
        "exit_ip": "",
        "country": "",
        "region": "",
        "city": "",
        "isp": "",
        "asn": "",
        "ptr": "",
        "mbps": "",
        "latency_ms": "",
        "status": "unverified",
        "drawn_at": now_iso,
        "verified_at": "",
        "note": "",
    }
    return slug, vault_data


def _lb_egress_sanitize_node(slug, raw, ref):
    h = _h()
    if not isinstance(raw, dict):
        return None
    status = str(raw.get("status") or "unverified").strip()
    if status.lower() == "removed":
        return None
    scheme = str(raw.get("scheme") or "socks5h").strip().lower()
    if scheme not in _LB_EGRESS_ALLOWED_SCHEMES:
        scheme = "socks5h"
    host = str(raw.get("host") or "").strip()
    port_str = str(raw.get("port") or "").strip()
    raw_server = str(raw.get("server") or "").strip()
    has_url_auth = False
    if raw_server and "://" in raw_server:
        try:
            sp = urllib.parse.urlsplit(raw_server)
            if not host and sp.hostname:
                host = sp.hostname
            if not port_str and sp.port:
                port_str = str(sp.port)
            if sp.username or sp.password:
                has_url_auth = True
        except Exception:
            pass
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    clean_server = f"{scheme}://{host_fmt}:{port_str}" if (host and port_str.isdigit()) else (f"{scheme}://{host_fmt}" if host else "")
    has_auth = bool(has_url_auth or str(raw.get("username") or "") or str(raw.get("password") or ""))
    return {
        "name": slug,
        "ref": ref,
        "server": clean_server,
        "has_auth": has_auth,
        "provider": h._sanitize_live_browser_field(raw.get("provider") or ("custom" if slug.startswith("custom-") else "pool"), max_len=32),
        "exit_ip": h._sanitize_live_browser_field(raw.get("exit_ip") or "", max_len=64),
        "country": h._sanitize_live_browser_field(raw.get("country") or "", max_len=16),
        "city": h._sanitize_live_browser_field(raw.get("city") or "", max_len=64),
        "isp": h._sanitize_live_browser_field(raw.get("isp") or "", max_len=96),
        "mbps": h._sanitize_live_browser_field(raw.get("mbps") or "", max_len=32),
        "latency_ms": h._sanitize_live_browser_field(raw.get("latency_ms") or "", max_len=32),
        "status": h._sanitize_live_browser_field(status, max_len=64) or "unverified",
        "verified_at": h._sanitize_live_browser_field(raw.get("verified_at") or "", max_len=48),
        "deletable": bool(slug.startswith("custom-") or str(raw.get("provider") or "").lower() == "custom"),
    }


def _lb_egress_vault_coords():
    studio_cfg_dir = os.environ.get("AGY_STUDIO_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".config", "agy-studio")
    cfg = {}
    try:
        cfg_file = os.path.join(studio_cfg_dir, "openbao_config.json")
        if os.path.isfile(cfg_file) and not os.path.islink(cfg_file):
            with open(cfg_file, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                cfg = loaded
    except Exception:
        cfg = {}
    addr = (os.environ.get("VAULT_ADDR") or os.environ.get("BAO_ADDR") or str(cfg.get("addr") or "")).strip().rstrip("/")
    mount = (os.environ.get("AGY_EGRESS_VAULT_MOUNT") or str(cfg.get("kv_mount") or "secret")).strip().strip("/")
    prefix = (os.environ.get("AGY_EGRESS_VAULT_PREFIX") or "egress").strip().strip("/")
    ref_prefix = (os.environ.get("AGY_EGRESS_VAULT_REF_PREFIX") or prefix).strip().strip("/")
    token = (os.environ.get("VAULT_TOKEN") or os.environ.get("BAO_TOKEN") or "").strip()
    role_id = ""
    secret_id = ""
    if not token:
        # Check studio local credentials or ~/.bao_credentials.json (read-only, never logged)
        cred_candidates = [
            os.path.join(studio_cfg_dir, "openbao_credentials.json"),
            os.path.join(os.path.expanduser("~"), ".bao_credentials.json"),
        ]
        for cp in cred_candidates:
            try:
                if os.path.isfile(cp) and not os.path.islink(cp):
                    with open(cp, "r", encoding="utf-8") as fh:
                        cdata = json.load(fh)
                    if isinstance(cdata, dict):
                        if not addr and cdata.get("addr"):
                            addr = str(cdata["addr"]).strip().rstrip("/")
                        if cdata.get("token"):
                            token = str(cdata["token"]).strip()
                            break
                        if cdata.get("role_id") and cdata.get("secret_id"):
                            role_id = str(cdata["role_id"]).strip()
                            secret_id = str(cdata["secret_id"]).strip()
                            break
            except Exception:
                continue
    return {
        "addr": addr,
        "mount": mount or "secret",
        "prefix": prefix or "egress",
        "ref_prefix": ref_prefix or prefix or "egress",
        "token": token,
        "role_id": role_id,
        "secret_id": secret_id,
        "ready": bool(addr and (token or (role_id and secret_id))),
    }


def _lb_egress_vault_token(coords):
    h = _h()
    if coords.get("token"):
        return coords["token"]
    if coords.get("addr") and coords.get("role_id") and coords.get("secret_id"):
        resp = h.requests.post(
            f"{coords['addr']}/v1/auth/approle/login",
            json={"role_id": coords["role_id"], "secret_id": coords["secret_id"]},
            timeout=(3.0, 6.0),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            tok = ((resp.json() or {}).get("auth") or {}).get("client_token")
            if tok:
                return str(tok)
    raise RuntimeError("OpenBao 认证未就绪")


def _lb_egress_vault_list():
    h = _h()
    coords = h._lb_egress_vault_coords()
    if not coords["ready"]:
        return False, "OpenBao 未就绪，无法读取出口 IP 池", []
    try:
        tok = h._lb_egress_vault_token(coords)
        url = f"{coords['addr']}/v1/{coords['mount']}/metadata/{coords['prefix']}?list=true"
        r = h.requests.get(url, headers={"X-Vault-Token": tok, "Accept": "application/json"}, timeout=(3.0, 8.0), allow_redirects=False)
        if r.status_code == 404:
            return True, "", []
        if r.status_code != 200:
            return False, f"OpenBao LIST 失败 (HTTP {r.status_code})", []
        keys = ((r.json() or {}).get("data") or {}).get("keys") or []
        nodes = []
        for k in keys:
            slug = str(k).strip().rstrip("/")
            if not slug or "/" in slug:
                continue
            ok_g, raw = h._lb_egress_vault_get(slug, coords=coords, tok=tok)
            if ok_g and isinstance(raw, dict):
                san = h._lb_egress_sanitize_node(slug, raw, ref=f"{coords['ref_prefix']}/{slug}")
                if san:
                    nodes.append(san)
        nodes.sort(key=lambda n: (0 if n.get("status") == "clean" else 1, n.get("name") or ""))
        return True, "", nodes
    except Exception as exc:
        return False, h._scrub_live_browser_egress(f"OpenBao 访问失败: {type(exc).__name__}", max_len=160), []


def _lb_egress_vault_get(slug, *, coords=None, tok=None):
    h = _h()
    coords = coords or h._lb_egress_vault_coords()
    if not coords["ready"]:
        return False, None
    tok = tok or h._lb_egress_vault_token(coords)
    url = f"{coords['addr']}/v1/{coords['mount']}/data/{coords['prefix']}/{slug}"
    r = h.requests.get(url, headers={"X-Vault-Token": tok, "Accept": "application/json"}, timeout=(3.0, 8.0), allow_redirects=False)
    if r.status_code == 404:
        return False, None
    if r.status_code != 200:
        raise RuntimeError(f"OpenBao GET 失败 (HTTP {r.status_code})")
    data = ((r.json() or {}).get("data") or {}).get("data")
    return (True, data) if isinstance(data, dict) else (False, None)


def _lb_egress_vault_put(slug, data, *, merge=False):
    h = _h()
    coords = h._lb_egress_vault_coords()
    if not coords["ready"]:
        raise RuntimeError("OpenBao 未就绪，无法安全写入出口节点")
    tok = h._lb_egress_vault_token(coords)
    payload = dict(data)
    if merge:
        ok_g, existing = h._lb_egress_vault_get(slug, coords=coords, tok=tok)
        if ok_g and isinstance(existing, dict):
            merged = dict(existing)
            merged.update(payload)
            payload = merged
    url = f"{coords['addr']}/v1/{coords['mount']}/data/{coords['prefix']}/{slug}"
    r = h.requests.post(
        url,
        headers={"X-Vault-Token": tok, "Content-Type": "application/json"},
        json={"data": payload},
        timeout=(3.0, 8.0),
        allow_redirects=False,
    )
    if r.status_code not in (200, 204):
        raise RuntimeError(f"OpenBao PUT 失败 (HTTP {r.status_code})")
    return payload, f"{coords['ref_prefix']}/{slug}"


def _lb_egress_probe_sync(scheme, host, port, username="", password="", timeout_sec=12.0):
    """Pure-stdlib SOCKS5 / HTTP CONNECT proxy probe with DNS pinning anti-SSRF guard."""
    h = _h()
    probe_url = (os.environ.get("AGY_EGRESS_PROBE_URL") or _LB_DEFAULT_PROBE_URL).strip()
    sp = urllib.parse.urlsplit(probe_url)
    if (sp.scheme or "").lower() != "https" or not sp.hostname:
        sp = urllib.parse.urlsplit(_LB_DEFAULT_PROBE_URL)
    target_host = sp.hostname or "cloudflare.com"
    target_port = sp.port or 443
    target_path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")

    clean_host = h._lb_egress_validate_host(host)
    clean_port = h._lb_egress_validate_port(port)
    forb, forb_reason = h._lb_egress_is_forbidden_target(clean_host, clean_port)
    if forb:
        raise ValueError(forb_reason)

    infos = h.socket.getaddrinfo(clean_host, clean_port, type=h.socket.SOCK_STREAM)
    if not infos:
        raise RuntimeError("代理主机 DNS 解析无结果")
    pinned_ip = None
    for info in infos:
        sa = info[4]
        if not sa:
            continue
        ip_s = str(sa[0]).split("%", 1)[0]
        ip_forb, ip_reason = h._lb_egress_is_forbidden_target(ip_s, clean_port)
        if ip_forb:
            raise ValueError(f"代理目标解析到受限地址（{ip_reason}）")
        if pinned_ip is None:
            pinned_ip = ip_s
    if not pinned_ip:
        raise RuntimeError("代理主机未解析到有效 IP")

    t0 = h.time.monotonic()
    sock = h.socket.create_connection((pinned_ip, clean_port), timeout=timeout_sec)
    sock.settimeout(timeout_sec)
    try:
        def _recv_exact(s_obj, n):
            buf = b""
            while len(buf) < n:
                chunk = s_obj.recv(n - len(buf))
                if not chunk:
                    raise RuntimeError("代理连接意外断开")
                buf += chunk
            return buf

        if scheme in ("socks5", "socks5h"):
            has_auth = bool(username or password)
            sock.sendall(b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00")
            vm = _recv_exact(sock, 2)
            if vm[0] != 5 or vm[1] == 0xFF:
                raise RuntimeError("SOCKS5 握手被拒绝")
            if vm[1] == 0x02:
                ub = username.encode("utf-8")
                pb = password.encode("utf-8")
                if len(ub) > 255 or len(pb) > 255:
                    raise RuntimeError("SOCKS5 认证凭据超出 255 字节限制")
                sock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
                ar = _recv_exact(sock, 2)
                if ar[1] != 0:
                    raise RuntimeError("SOCKS5 认证失败")
            elif vm[1] != 0x00:
                raise RuntimeError(f"不支持的 SOCKS5 认证方式 ({vm[1]})")
            hb = target_host.encode("ascii")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port))
            hdr = _recv_exact(sock, 4)
            if hdr[0] != 5 or hdr[1] != 0:
                raise RuntimeError(f"SOCKS5 CONNECT 失败 (rep={hdr[1]})")
            if hdr[3] == 1:
                _recv_exact(sock, 6)
            elif hdr[3] == 3:
                alen = _recv_exact(sock, 1)[0]
                _recv_exact(sock, alen + 2)
            elif hdr[3] == 4:
                _recv_exact(sock, 18)
        else:
            import base64
            hdrs = [f"CONNECT {target_host}:{target_port} HTTP/1.1", f"Host: {target_host}:{target_port}"]
            if username or password:
                b64 = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                hdrs.append(f"Proxy-Authorization: Basic {b64}")
            hdrs.append("\r\n")
            sock.sendall("\r\n".join(hdrs).encode("ascii"))
            rbuf = b""
            while b"\r\n\r\n" not in rbuf and len(rbuf) < 8192:
                ch = sock.recv(1024)
                if not ch:
                    break
                rbuf += ch
            first = rbuf.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            if " 200" not in first:
                raise RuntimeError(f"HTTP 代理 CONNECT 被拒 ({first[:48]})")

        ssl_ctx = ssl.create_default_context()
        tls_sock = ssl_ctx.wrap_socket(sock, server_hostname=target_host)
        try:
            req = (
                f"GET {target_path} HTTP/1.1\r\nHost: {target_host}\r\n"
                "User-Agent: agy-bridge-egress-probe/1.0\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(req)
            chunks = []
            tot = 0
            while tot < 32768:
                ch = tls_sock.recv(4096)
                if not ch:
                    break
                chunks.append(ch)
                tot += len(ch)
            raw_resp = b"".join(chunks)
        finally:
            try:
                tls_sock.close()
            except Exception:
                pass
        latency_ms = int(round((h.time.monotonic() - t0) * 1000))
        if b"\r\n\r\n" not in raw_resp:
            raise RuntimeError("探针 HTTP 响应格式异常")
        head_b, body_b = raw_resp.split(b"\r\n\r\n", 1)
        status_parts = head_b.split(b"\r\n", 1)[0].decode("ascii", errors="ignore").split()
        code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
        if not (200 <= code < 300):
            raise RuntimeError(f"探针返回 HTTP {code}")
        body_txt = body_b.decode("utf-8", errors="ignore").strip()
        meta = {"exit_ip": "", "country": "", "region": "", "city": "", "isp": "", "latency_ms": str(latency_ms)}
        if body_txt.startswith("{"):
            try:
                obj = json.loads(body_txt)
                if isinstance(obj, dict):
                    meta["exit_ip"] = str(obj.get("ip") or obj.get("query") or "")
                    meta["country"] = str(obj.get("country") or obj.get("countryCode") or "")
                    meta["city"] = str(obj.get("city") or "")
                    meta["isp"] = str(obj.get("isp") or obj.get("org") or "")
            except Exception:
                pass
        else:
            for ln in body_txt.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kl = k.strip().lower()
                    if kl == "ip":
                        meta["exit_ip"] = v.strip()
                    elif kl == "loc":
                        meta["country"] = v.strip()
                    elif kl == "colo":
                        meta["region"] = v.strip()
        return meta
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _lb_egress_pool_cli():
    h = _h()
    raw = (os.environ.get("AGY_EGRESS_POOL_CLI") or "").strip()
    if not raw:
        return None
    cand = os.path.expanduser(raw)
    if h._lb_is_forbidden_agy_binary(cand):
        return None
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return cand
    return None


def _lb_egress_run_pool_cli(args, timeout_sec=120.0):
    h = _h()
    cli = h._lb_egress_pool_cli()
    if not cli:
        return -1, "", "未配置住宅 IP 池适配器（AGY_EGRESS_POOL_CLI）"
    proc = None
    try:
        proc = h.subprocess.Popen(
            [cli, *args],
            stdin=h.subprocess.DEVNULL,
            stdout=h.subprocess.PIPE,
            stderr=h.subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        out_s, err_s = proc.communicate(timeout=timeout_sec)
        rc = int(proc.returncode) if proc.returncode is not None else -1
        return (
            rc,
            h._scrub_live_browser_egress(out_s or "", max_len=400),
            h._scrub_live_browser_egress(err_s or "", max_len=300),
        )
    except h.subprocess.TimeoutExpired:
        h._lb_kill_proc_group(proc)
        return -1, "", f"出口池 CLI 超时（>{timeout_sec:.0f}s）"
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            h._lb_kill_proc_group(proc)
        return -1, "", f"出口池 CLI 执行失败: {type(exc).__name__}"


def _resolve_live_browser_direct_app_url(st_data=None):
    env_url = (os.environ.get("AGY_LIVE_BROWSER_DIRECT_APP_URL") or "").strip()
    if env_url.startswith("https://"):
        return env_url
    if isinstance(st_data, dict):
        st_url = str(st_data.get("direct_app_url") or "").strip()
        if st_url.startswith("https://"):
            return st_url
    cfg_dir = (
        os.environ.get("AGY_LIVE_BROWSER_CONFIG_DIR")
        or os.path.join(os.path.expanduser("~"), ".config", "agy-live-browser")
    )
    cfg_path = os.path.join(cfg_dir, "config.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        if isinstance(cfg, dict):
            cfg_url = str(cfg.get("direct_app_url") or "").strip()
            if cfg_url.startswith("https://"):
                return cfg_url
    except Exception:
        pass
    return ""


def _resolve_bot_username():
    h = _h()
    handle = str(h.BOT_META.get("handle") or "").strip().lstrip("@")
    if handle:
        return handle
    env_uname = (os.environ.get("AGY_TG_BOT_USERNAME") or "").strip().lstrip("@")
    return env_uname


def _lb_validate_launch_url(raw):
    if raw is None or not str(raw).strip():
        return None
    s = str(raw).strip()
    if len(s) > 2048 or _LB_CTRL_RE.search(s) or any(ch.isspace() for ch in s) or s.startswith("-"):
        raise ValueError("url 包含非法空白、控制字符或连字符前缀")
    if s.lower() == "about:blank":
        return s
    sp = urllib.parse.urlsplit(s)
    if (sp.scheme or "").lower() not in ("http", "https") or not sp.hostname:
        raise ValueError("仅允许 http://、https:// 或 about:blank 地址")
    return s


def _lb_validate_credential_free_proxy(raw):
    h = _h()
    if raw is None or not str(raw).strip():
        return None
    s = str(raw).strip()
    if len(s) > 512 or _LB_CTRL_RE.search(s) or any(ch.isspace() for ch in s):
        raise ValueError("proxy URL 包含非法字符")
    if "://" not in s:
        raise ValueError("proxy URL 必须包含协议头（如 socks5h://host:1080）")
    sp = urllib.parse.urlsplit(s)
    if (sp.scheme or "").lower() not in _LB_EGRESS_ALLOWED_SCHEMES:
        raise ValueError("不支持的 proxy 协议")
    if sp.username is not None or sp.password is not None or "@" in (sp.netloc or ""):
        raise ValueError("禁止直接传入含 user:pass@ 的裸代理 URL，请先通过 /browser egress add 安全存入 OpenBao 再引用")
    if sp.path not in ("", "/") or sp.query or sp.fragment:
        raise ValueError("proxy URL 不允许包含路径、查询参数或锚点")
    host = h._lb_egress_validate_host(sp.hostname or "")
    try:
        parsed_port = sp.port
    except ValueError as exc:
        raise ValueError("proxy 端口无效") from exc
    if parsed_port is None:
        raise ValueError("proxy URL 必须包含有效端口")
    port = h._lb_egress_validate_port(parsed_port)
    forb, forb_reason = h._lb_egress_is_forbidden_target(host, port)
    if forb:
        raise ValueError(forb_reason)
    host_fmt = f"[{host}]" if ":" in host else host
    return f"{sp.scheme.lower()}://{host_fmt}:{port}"


def _lb_resolve_owner_bot_for_launch(status_data=None):
    h = _h()
    def_h, def_id = h._lb_get_default_owner_bot()
    if def_h:
        return def_h, def_id
    if isinstance(status_data, dict) and status_data.get("owner_bot"):
        st_h = h.bot_bus.normalize_handle(str(status_data.get("owner_bot") or ""))
        st_id = h._parse_strict_int_no_bool(status_data.get("owner_bot_id"))
        if st_h:
            return st_h, (st_id if st_id and st_id > 0 else None)
    my_h = h.bot_bus.normalize_handle(h._current_bot_handle())
    my_id = h._current_bot_numeric_id()
    return (my_h or None), (my_id if my_id > 0 else None)


def _lb_launch_external_chromium(*, bot_hint, owner_uid, profile="default", launch_url=None, owner_bot=None, owner_bot_id=None, manual_launch=True):
    h = _h()
    cli = h._lb_external_cli()
    if not cli:
        return False, "外部 Chromium 适配器未配置（AGY_BROWSER_EXTERNAL_CLI）"
    if not _LB_PROFILE_NAME_RE.fullmatch(profile) or ".." in profile:
        return False, "Profile 名称非法"
    try:
        launch_url = h._lb_validate_launch_url(launch_url)
    except ValueError as exc:
        return False, str(exc)
    status_params = {"source": "tg_cmd", "chat_scope": "private", "bot": bot_hint}
    if owner_uid is not None:
        status_params["user_id"] = str(owner_uid)
    ok_st, st_data = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=status_params)
    if (ok_st and isinstance(st_data, dict) and st_data.get("running")) or h._lb_is_external_watch_active():
        return False, "已有活跃浏览器会话，请先执行 /browser stop 再拉起外部 Chromium"
    prof_info = {"name": "default", "pinned": True, "egress": "direct"} if profile == "default" else h._lb_show_external_profile(profile)
    if prof_info is None:
        return False, f"外部 Chromium Profile '{profile}' 不存在"

    # 1. Inspect external profile status: reject active live bridge, self-heal idle no-CDP container
    rc_st, out_st, _err_st = h._lb_run_external_cli(["--profile", profile, "status"], timeout_sec=15.0)
    if rc_st == 0:
        st_flags = h._lb_parse_external_status_output(out_st)
        if st_flags["live_active"]:
            return False, f"外部 Chromium Profile '{profile}' 已有活跃的 Live 直播桥在运行，请先停止后再试"
        if st_flags["container_running"] and st_flags["cdp_disabled"] and st_flags["live_inactive"]:
            rc_stop, out_stop, err_stop = h._lb_run_external_cli(["--profile", profile, "stop"], timeout_sec=20.0)
            if rc_stop != 0:
                detail = err_stop or h._lb_scrub_external_text(out_stop, max_len=200) or f"stop exited {rc_stop}"
                return False, f"回收无 CDP 闲置容器失败: {detail}"

    # 2. Spawn `live --watch` directly (NEVER `start`/`open`, NEVER `--wait-human`!)
    h._lb_stop_external_watch()
    watch_cmd = [cli, "--profile", profile, "live", "--watch"]
    if launch_url and launch_url.lower() != "about:blank":
        watch_cmd.extend(["--url", launch_url])
    has_ambient_tg_bot = bool(
        (os.environ.get("AGY_TG_BOT_TOKEN") or "").strip()
        or (os.environ.get("AGY_TG_ENV_FILE") or "").strip()
    )
    if not has_ambient_tg_bot:
        bh = str(bot_hint or "").strip()
        if _LB_BOT_FLAG_RE.fullmatch(bh):
            watch_cmd.extend(["--bot", bh])
    if isinstance(owner_uid, int) and not isinstance(owner_uid, bool) and owner_uid > 0:
        watch_cmd.extend(["--user-id", str(owner_uid)])

    try:
        watch_proc = h.subprocess.Popen(
            watch_cmd,
            stdin=h.subprocess.DEVNULL,
            stdout=h.subprocess.PIPE,
            stderr=h.subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception as exc:
        return False, f"启动外部 Chromium 直播桥失败: {type(exc).__name__}"

    stderr_buf = deque(maxlen=40)
    stderr_thread = None
    proc_stream = getattr(watch_proc, "stdout", None) or getattr(watch_proc, "stderr", None)
    if proc_stream is not None and callable(getattr(proc_stream, "read", None)):
        stderr_thread = threading.Thread(
            target=h._lb_drain_watch_stderr,
            args=(proc_stream, stderr_buf),
            name="lb-ext-stderr-drain",
            daemon=True,
        )
        stderr_thread.start()

    egress_display = h._scrub_live_browser_egress(prof_info.get("egress") or prof_info.get("egress_display") or "direct")
    with h._lb_ext_lock:
        h._lb_ext_watch_proc = watch_proc
        h._lb_ext_watch_stderr_buf = stderr_buf
        h._lb_ext_watch_stderr_thread = stderr_thread
        h._lb_ext_watch_meta = {
            "profile": profile,
            "owner_bot": owner_bot,
            "owner_bot_id": owner_bot_id,
            "egress": egress_display,
        }

    deadline = h.time.monotonic() + h._LB_EXT_ATTACH_TIMEOUT_SEC
    attached = False
    while h.time.monotonic() < deadline:
        if watch_proc.poll() is not None:
            if stderr_thread is not None and stderr_thread.is_alive():
                try:
                    stderr_thread.join(timeout=0.3)
                except Exception:
                    pass
            diag = h._lb_scrub_external_stderr(stderr_buf)
            exit_rc = watch_proc.returncode
            h._lb_stop_external_watch()
            if diag:
                return False, f"外部 Chromium live --watch 提前退出（code={exit_rc}）: {diag}"
            return False, f"外部 Chromium live --watch 提前退出（code={exit_rc}）"
        ok_poll, poll_st = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=status_params)
        if ok_poll and isinstance(poll_st, dict) and poll_st.get("running") and poll_st.get("engine_mode") == "sync_external":
            attached = True
            break
        h.time.sleep(0.2)

    if not attached:
        diag = h._lb_scrub_external_stderr(stderr_buf)
        h._lb_stop_external_watch()
        if diag:
            return False, f"等待外部 Chromium 附着 Live-Browser Hub 超时: {diag}"
        return False, "等待外部 Chromium 附着 Live-Browser Hub 超时"

    ob_body = {
        "engine": "external_chromium",
        "egress": egress_display or "direct",
        "source": "tg_cmd",
        "chat_scope": "private",
        "bot": bot_hint,
    }
    if owner_uid is not None:
        ob_body["user_id"] = owner_uid
    if owner_bot:
        ob_body["owner_bot"] = owner_bot
        if owner_bot_id:
            ob_body["owner_bot_id"] = owner_bot_id
    h._live_browser_request("POST", "/internal/owner-bot", json_body=ob_body, timeout=(2.0, 5.0))

    if manual_launch:
        tk_body = {
            "active": True,
            "reason": "manual_launch",
            "manual_launch": True,
            "source": "tg_cmd",
            "chat_scope": "private",
            "bot": bot_hint,
        }
        if owner_uid is not None:
            tk_body["user_id"] = owner_uid
        h._live_browser_request("POST", "/internal/takeover", json_body=tk_body, timeout=(2.0, 6.0))
    return True, {"engine": "external_chromium", "profile": profile, "owner_bot": owner_bot}


def _lb_egress_verify_node_sync(slug):
    """Verify a single OpenBao egress node (SSRF-guarded) and persist updated metadata."""
    h = _h()
    clean_slug = h._lb_egress_validate_slug(slug, require_custom_prefix=False)
    ok_g, node_raw = h._lb_egress_vault_get(clean_slug)
    if not ok_g or not isinstance(node_raw, dict) or str(node_raw.get("status") or "").lower() == "removed":
        return False, f"出口节点 {clean_slug} 不存在"

    host = str(node_raw.get("host") or "").strip()
    port_s = str(node_raw.get("port") or "").strip()
    if (not host or not port_s) and node_raw.get("server"):
        sp = urllib.parse.urlsplit(str(node_raw["server"]))
        host = host or (sp.hostname or "")
        port_s = port_s or (str(sp.port) if sp.port else "")
    clean_host = h._lb_egress_validate_host(host)
    clean_port = h._lb_egress_validate_port(port_s)
    forb, forb_msg = h._lb_egress_is_forbidden_target(clean_host, clean_port)
    if forb:
        return False, forb_msg

    scheme = str(node_raw.get("scheme") or "socks5h").strip().lower()
    if scheme not in _LB_EGRESS_ALLOWED_SCHEMES:
        scheme = "socks5h"
    username = str(node_raw.get("username") or "")
    password = str(node_raw.get("password") or "")
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        meta = h._lb_egress_probe_sync(scheme, clean_host, clean_port, username, password)
        merged, ref = h._lb_egress_vault_put(
            clean_slug,
            {
                "exit_ip": meta.get("exit_ip", ""),
                "country": meta.get("country", ""),
                "region": meta.get("region", ""),
                "city": meta.get("city", ""),
                "isp": meta.get("isp", ""),
                "latency_ms": meta.get("latency_ms", ""),
                "status": "clean",
                "verified_at": now_iso,
            },
            merge=True,
        )
        return True, h._lb_egress_sanitize_node(clean_slug, merged, ref)
    except Exception as exc:
        reason = h._scrub_live_browser_egress(f"{type(exc).__name__}: {exc}", max_len=48)
        try:
            merged, ref = h._lb_egress_vault_put(
                clean_slug,
                {"status": f"dead:{reason}", "verified_at": now_iso},
                merge=True,
            )
            h._lb_egress_sanitize_node(clean_slug, merged, ref)
        except Exception:
            pass
        return False, h._scrub_live_browser_egress(str(exc) or type(exc).__name__, max_len=160)


def _lb_build_ai_picker_panel(chat_id, from_user=None):
    h = _h()
    bots = h._lb_list_all_bots()
    bot_hint = h._live_browser_bot_hint()
    owner_uid = h._live_browser_owner_uid(chat_id, from_user=from_user)
    params = {"source": "tg_cmd", "chat_scope": "private"}
    if bot_hint:
        params["bot"] = str(bot_hint)
    if owner_uid is not None:
        params["user_id"] = str(owner_uid)
    ok_st, st_data = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=params)
    cur_owner = None
    if ok_st and isinstance(st_data, dict) and not st_data.get("session_restricted"):
        cur_owner = st_data.get("owner_bot")
    if not cur_owner:
        cur_owner, _ = h._lb_get_default_owner_bot()
    cur_norm = h.bot_bus.normalize_handle(str(cur_owner or ""))

    lines = [
        "<b>🤖 选择浏览器操作 AI（全量 Roster · 支持运行中热改绑）</b>",
        "━━━━━━━━━━━━━━━━━━━━",
        f"• <b>当前绑定 AI：</b><code>@{html_mod.escape(cur_norm or h._current_bot_handle() or '未指定')}</code>",
        "",
    ]
    buttons = []
    row = []
    for b in bots:
        bot_h = b["handle"]
        online_dot = "🟢" if b.get("online") else "⚪"
        role_tag = b.get("role") or "worker"
        sel = " ✅" if (cur_norm and bot_h == cur_norm) else ""
        lines.append(f"{online_dot} <code>@{html_mod.escape(bot_h)}</code> ({html_mod.escape(b['display_name'])} · {html_mod.escape(role_tag)}){sel}")
        row.append({"text": f"{'✅ ' if sel else ''}@{bot_h[:22]}", "callback_data": f"browser:set_ai:{bot_h[:45]}"})
        if len(row) == 2:
            buttons.append(row)
            row = []
    if row:
        buttons.append(row)
    buttons.append([{"text": "⬅️ 返回控制面板", "callback_data": "browser:refresh"}])
    return "\n".join(lines), {"inline_keyboard": buttons}


def _lb_build_egress_panel():
    h = _h()
    ok_l, err_l, nodes = h._lb_egress_vault_list()
    draw_ok = bool(h._lb_egress_pool_cli())
    lines = [
        "<b>🌐 出口 IP 池（OpenBao 脱敏视图）</b>",
        "━━━━━━━━━━━━━━━━━━━━",
    ]
    if not ok_l:
        lines.append(f"⚠️ <i>{html_mod.escape(err_l)}</i>")
    elif not nodes:
        lines.append("· <i>暂无已录入出口节点</i>")
    else:
        for n in nodes[:15]:
            st = str(n.get("status") or "unverified")
            badge = "🟢" if st == "clean" else ("🔴" if st.startswith("dead") else "🟡")
            loc = " ".join(x for x in (n.get("country"), n.get("city")) if x)
            extra = " · ".join(x for x in (loc, n.get("exit_ip"), f"{n['latency_ms']}ms" if n.get("latency_ms") else "", n.get("isp")) if x)
            auth_mark = "🔑" if n.get("has_auth") else "🔓"
            lines.append(
                f"{badge} <code>{html_mod.escape(n['name'])}</code> [{html_mod.escape(n['provider'])}] {auth_mark} "
                f"<code>{html_mod.escape(n['server'] or n['ref'])}</code>"
                + (f"\n   <i>{html_mod.escape(extra)}</i>" if extra else "")
            )
    lines.append("")
    lines.append("💡 <b>私聊命令：</b>")
    lines.append("• <code>/browser egress add [slug] socks5h://user:pass@host:port</code>（自动删原消息防留痕）")
    lines.append("• <code>/browser egress verify &lt;name&gt;</code> · <code>/browser egress del &lt;custom-name&gt;</code>")
    if draw_ok:
        lines.append("• <code>/browser egress draw [US]</code> · <code>/browser egress prune</code>")
    kb = {
        "inline_keyboard": [
            [
                {"text": "🔄 刷新出口池", "callback_data": "browser:egress_list"},
                {"text": "⬅️ 返回控制面板", "callback_data": "browser:refresh"},
            ]
        ]
    }
    return "\n".join(lines), kb


def build_browser_panel(chat_id, from_user=None):
    h = _h()
    is_private = False
    try:
        is_private = int(chat_id) > 0
    except Exception:
        is_private = False

    bot_hint = h._live_browser_bot_hint()
    owner_uid = h._live_browser_owner_uid(chat_id, from_user=from_user)
    status_params = {
        "source": "tg_cmd",
        "chat_scope": "private" if is_private else "group",
    }
    try:
        status_params["chat_id"] = str(int(chat_id))
    except Exception:
        pass
    if bot_hint:
        status_params["bot"] = str(bot_hint)
    if owner_uid is not None:
        status_params["user_id"] = str(owner_uid)

    ok_st, st_data = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=status_params)
    if not ok_st:
        if not is_private:
            text = (
                "<b>🎭 Live-Browser 控制面板</b>\n"
                "━━━━━━━━━━━━━━━━━━━━\n"
                "⚪ <b>状态：</b>暂不可用（群聊已脱敏隔离，请前往私聊查看详情）"
            )
            kb = {"inline_keyboard": [[{"text": "🔄 刷新状态", "callback_data": "browser:refresh"}]]}
            return text, kb
        text = (
            "<b>🎭 Live-Browser 控制面板</b>\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"⚪ <b>状态：</b>离线 / 不可达\n"
            f"<i>{html_mod.escape(str(st_data))}</i>\n\n"
            "💡 可先启动 <code>agy-live-browser</code> 服务后再点击下方刷新。"
        )
        kb = {"inline_keyboard": [[{"text": "🔄 刷新状态", "callback_data": "browser:refresh"}]]}
        return text, kb

    pub_url = str(st_data.get("public_url") or "").strip().rstrip("/")
    direct_app_url = h._resolve_live_browser_direct_app_url(st_data)

    # Delivery-scope redaction: group chats NEVER display private session details
    # (title, URL, profile, OS, egress, or profile list), even when invoked by the session owner.
    if not is_private:
        engine_mode_grp = str(st_data.get("engine_mode") or "idle")
        is_busy_grp = (
            bool(st_data.get("running"))
            or bool(st_data.get("session_restricted"))
            or engine_mode_grp != "idle"
        )
        state_badge_grp = (
            "🔒 已占用 / 运行中（群聊已脱敏隔离，详情请前往私聊查看）"
            if is_busy_grp
            else "⚪ 待机中 (idle)"
        )
        lines = [
            "<b>🎭 Live-Browser 控制面板</b>",
            "━━━━━━━━━━━━━━━━━━━━",
            f"• <b>运行状态：</b>{state_badge_grp}",
            "• <b>隐私保护：</b><i>群聊仅展示安全占用/空闲状态，不展示会话标题、网址、指纹或出口信息，请前往私聊查看与控制。</i>",
        ]
        buttons = []
        if direct_app_url.startswith("https://"):
            buttons.append([{"text": "🖥 打开实时画面 (Direct App)", "url": direct_app_url}])
            lines.append("\n💡 <i>群聊支持点击上方 Direct Link 入口打开实时画面。</i>")
        elif pub_url.startswith("https://"):
            bot_uname = h._resolve_bot_username()
            if bot_uname:
                buttons.append([{
                    "text": "🖥 去私聊一键打开实时画面",
                    "url": f"https://t.me/{bot_uname}?start=browser",
                }])
            lines.append("\n💡 <i>群聊受 Telegram 限制不显示 web_app 按钮，点击上方按钮可一键跳转私聊查看详情并打开实时画面。</i>")
        buttons.append([{"text": "🔄 刷新状态", "callback_data": "browser:refresh"}])
        return "\n".join(lines), {"inline_keyboard": buttons}

    ok_prof, prof_data = h._live_browser_request("GET", "/internal/profiles", timeout=(1.5, 3.0), params=status_params)
    profiles = (
        prof_data.get("profiles")
        if ok_prof and isinstance(prof_data, dict) and isinstance(prof_data.get("profiles"), list)
        else st_data.get("profiles") or []
    )

    caller_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
    can_write = caller_role == "admin"

    restricted = bool(st_data.get("session_restricted"))
    running = bool(st_data.get("running")) and not restricted
    engine_mode = str(st_data.get("engine_mode") or "idle")
    active_engine = "" if restricted else str(st_data.get("engine") or ("external_chromium" if engine_mode == "sync_external" else ("camoufox" if running else "")))
    active_prof = "" if restricted else str(st_data.get("profile") or "")
    pinned = False if restricted else bool(st_data.get("pinned"))
    os_name = "" if restricted else str(st_data.get("os") or "windows")
    egress = "" if restricted else h._scrub_live_browser_egress(st_data.get("egress") or "direct")
    takeover = False if restricted else bool(st_data.get("takeover"))
    manual_launch_flag = False if restricted else bool(st_data.get("manual_launch"))
    ai_busy = False if restricted else bool(st_data.get("ai_busy"))
    cur_url = "" if restricted else str(st_data.get("url") or "")
    cur_title = "" if restricted else str(st_data.get("title") or "")
    bound_ai = "" if restricted else str(st_data.get("owner_bot") or h._lb_get_default_owner_bot()[0] or h._current_bot_handle() or "")

    if restricted:
        state_badge = "🔒 已占用（其他授权会话或本机 CLI 持有，详情已隔离）"
    elif engine_mode == "async_hosted":
        state_badge = "🟢 运行中 (async_hosted)"
    elif engine_mode == "sync_external":
        state_badge = "🔵 外部脚本联动 (sync_external)"
    else:
        state_badge = "⚪ 待机中 (idle)"

    lines = [
        "<b>🎭 Live-Browser 多指纹控制面板</b>",
        "━━━━━━━━━━━━━━━━━━━━",
        f"• <b>运行状态：</b>{state_badge}",
    ]
    if not restricted and bound_ai:
        lines.append(f"• <b>绑定操作 AI：</b><code>@{html_mod.escape(bound_ai.lstrip('@'))}</code>")
    if restricted:
        lines.append("• <b>当前会话：</b><i>由其他授权用户或本机 CLI 持有，当前页面与指纹信息已脱敏隔离</i>")
    elif running and active_prof:
        lock_icon = "🔒 " if pinned else ""
        eng_label = h._lb_external_label() if active_engine == "external_chromium" else "Camoufox"
        lines.append(
            f"• <b>当前指纹：</b>{lock_icon}<code>{html_mod.escape(active_prof)}</code>"
            f" · <code>{html_mod.escape(eng_label)}</code> · <code>{html_mod.escape(os_name)}</code> · <code>{html_mod.escape(egress)}</code>"
        )
        if takeover and manual_launch_flag:
            ctrl_label = "🖐 手动拉起接管中（AI 已唤醒待命）"
        elif takeover:
            ctrl_label = "🖐 人工接管中"
        elif ai_busy:
            ctrl_label = "🤖 AI 操作中"
        else:
            ctrl_label = "👀 AI / 观看模式"
        lines.append(f"• <b>控制权：</b>{ctrl_label}")
        if cur_title:
            lines.append(f"• <b>页面标题：</b>{html_mod.escape(cur_title[:70])}")
        if cur_url:
            lines.append(f"• <b>当前网址：</b><code>{html_mod.escape(cur_url[:110])}</code>")
    else:
        lines.append("• <b>当前指纹：</b><i>未启动（可点击下方按钮手动拉起或切换 AI）</i>")

    lines.append("")
    lines.append(f"<b>可用指纹列表 ({len(profiles)})：</b>")
    if profiles:
        for p in profiles[:12]:
            pname = str(p.get("name") or "")
            p_pinned = bool(p.get("pinned"))
            p_os = str(p.get("os") or "windows")
            p_egress = h._scrub_live_browser_egress(p.get("egress_display") or p.get("egress") or "direct")
            p_persist = "Pinned" if p_pinned else ("Persistent" if p.get("persistent", True) else "Ephemeral")
            is_cur = running and not restricted and (bool(p.get("active")) or (active_prof and pname == active_prof))
            mark = "🟢 " if is_cur else ("🔒 " if p_pinned else "· ")
            lines.append(
                f"{mark}<code>{html_mod.escape(pname)}</code> ({p_persist} · {html_mod.escape(p_os)} · <code>{html_mod.escape(p_egress)}</code>)"
            )
    else:
        lines.append("· <i>暂无已配置指纹</i>")

    buttons = []
    if pub_url.startswith("https://"):
        buttons.append([{"text": "🖥 打开 Live-Browser Mini App", "web_app": {"url": pub_url}}])

    action_btns = []
    if restricted or not can_write:
        buttons.append([{"text": "🔄 刷新状态", "callback_data": "browser:refresh"}])
    elif running and engine_mode == "async_hosted":
        for p in profiles[:8]:
            pname = str(p.get("name") or "")
            if not pname or (active_prof and pname == active_prof) or p.get("active"):
                continue
            action_btns.append({"text": f"🔄 切到 {pname[:18]}", "callback_data": f"browser:switch:{pname[:45]}"})
        for i in range(0, len(action_btns), 2):
            buttons.append(action_btns[i:i + 2])
        ctrl_btn = (
            {"text": "▶️ 交还给 AI", "callback_data": "browser:handback"}
            if takeover
            else {"text": "🖐 人工接管", "callback_data": "browser:takeover"}
        )
        buttons.append([
            ctrl_btn,
            {"text": "🤖 切换操作 AI", "callback_data": "browser:ai_menu"},
        ])
        buttons.append([
            {"text": "⏹ 停止浏览器", "callback_data": "browser:stop"},
            {"text": "🔄 刷新状态", "callback_data": "browser:refresh"},
        ])
    elif running and engine_mode == "sync_external":
        ctrl_btn = (
            {"text": "▶️ 交还给 AI", "callback_data": "browser:handback"}
            if takeover
            else {"text": "🖐 人工接管", "callback_data": "browser:takeover"}
        )
        buttons.append([
            ctrl_btn,
            {"text": "🤖 切换操作 AI", "callback_data": "browser:ai_menu"},
        ])
        buttons.append([
            {"text": "⏹ 停止浏览器", "callback_data": "browser:stop"},
            {"text": "🔄 刷新状态", "callback_data": "browser:refresh"},
        ])
    elif not running:
        for p in profiles[:8]:
            pname = str(p.get("name") or "")
            if not pname:
                continue
            action_btns.append({"text": f"🚀 启动 {pname[:18]}", "callback_data": f"browser:start:{pname[:45]}"})
        for i in range(0, len(action_btns), 2):
            buttons.append(action_btns[i:i + 2])
        launch_row = [{"text": "🖐 手动拉起 Camoufox", "callback_data": "browser:launch:camoufox:default"}]
        if h._lb_external_cli():
            launch_row.append({"text": f"🖐 手动拉起 {h._lb_external_label()[:12]}", "callback_data": "browser:launch:external_chromium:default"})
        buttons.append(launch_row)
        buttons.append([
            {"text": "🤖 切换操作 AI", "callback_data": "browser:ai_menu"},
            {"text": "🌐 出口 IP 池", "callback_data": "browser:egress_list"},
        ])
        buttons.append([{"text": "🔄 刷新状态", "callback_data": "browser:refresh"}])
    else:
        buttons.append([{"text": "🔄 刷新状态", "callback_data": "browser:refresh"}])

    if pub_url.startswith("https://") and can_write:
        buttons.append([
            {"text": "📌 设为左下角菜单", "callback_data": "browser:menu_set"},
            {"text": "↩️ 恢复默认菜单", "callback_data": "browser:menu_reset"},
        ])

    return "\n".join(lines), {"inline_keyboard": buttons}


def _live_browser_owner_uid(chat_id, from_user=None):
    """Extract strictly positive owner Telegram user_id (DM chat_id in private chats, sender user_id in groups)."""
    h = _h()
    try:
        cid = int(chat_id)
    except Exception:
        cid = 0
    if cid > 0:
        return cid
    uid = h.access_control.extract_user_id(from_user)
    if uid is not None and int(uid) > 0:
        return int(uid)
    return None


def cmd_browser(chat_id, arg, thread_id=None, scope_key=None, from_user=None, msg_id=0):
    h = _h()
    norm_tid = h._normalize_thread_id(thread_id)
    raw = (arg or "").strip()
    parts = raw.split()
    sub = parts[0].lower() if parts else ""

    if not raw or sub in ("status", "list", "panel"):
        text, kb = h.build_browser_panel(chat_id, from_user=from_user)
        h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
        return

    try:
        is_private = int(chat_id) > 0
    except Exception:
        is_private = False
    chat_scope = "private" if is_private else "group"

    # BM3 Hard Security Guard: `/browser egress add ...` NEVER touches Vault or echoes input in group chats,
    # and in private chats ALWAYS attempts `deleteMessage` on the credential-bearing message regardless of outcome!
    if sub == "egress":
        eg_sub = parts[1].lower() if len(parts) > 1 else "list"
        if eg_sub == "add":
            if not is_private:
                h.send(
                    chat_id,
                    "🔒 <b>已拦截：</b>禁止在群聊中录入代理凭据，请立即撤回消息并前往管理员私聊执行 <code>/browser egress add</code>。",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
                return
            try:
                strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
                if strict_role != "admin":
                    h.send(chat_id, "🔒 仅管理员私聊可执行出口 IP 录入。", parse_mode="HTML", thread_id=norm_tid)
                    return
                if len(parts) < 3:
                    h.send(
                        chat_id,
                        "用法：<code>/browser egress add [slug] socks5h://[user:pass@]host:port</code>",
                        parse_mode="HTML",
                        thread_id=norm_tid,
                    )
                    return
                if len(parts) == 3:
                    slug_arg, url_arg = None, parts[2]
                else:
                    slug_arg, url_arg = parts[2], parts[3]
                try:
                    slug, vault_data = h._lb_egress_parse_manual_url(url_arg, slug_arg=slug_arg)
                    saved, ref = h._lb_egress_vault_put(slug, vault_data, merge=False)
                    san = h._lb_egress_sanitize_node(slug, saved, ref)
                except Exception as exc:
                    err_clean = h._scrub_live_browser_egress(str(exc) or type(exc).__name__, max_len=200)
                    h.send(chat_id, f"❌ 录入出口节点失败：{html_mod.escape(err_clean)}", parse_mode="HTML", thread_id=norm_tid)
                    return
                h.send(
                    chat_id,
                    "✅ <b>出口节点已安全写入 OpenBao（原消息已自动清理）：</b>\n"
                    f"• <b>节点名：</b><code>{html_mod.escape(san['name'])}</code>\n"
                    f"• <b>Vault 引用：</b><code>{html_mod.escape(san['ref'])}</code>\n"
                    f"• <b>代理地址：</b><code>{html_mod.escape(san['server'])}</code>\n"
                    f"• <b>认证：</b>{'已加密托管 (has_auth=true)' if san['has_auth'] else '无账密'}\n"
                    f"• <b>状态：</b><code>{html_mod.escape(san['status'])}</code>（可执行 <code>/browser egress verify {html_mod.escape(san['name'])}</code> 测活）",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
            finally:
                if msg_id and int(msg_id) > 0:
                    try:
                        h.tg("deleteMessage", chat_id=chat_id, message_id=int(msg_id))
                    except Exception:
                        pass
            return

        if not is_private:
            h.send(
                chat_id,
                "🔒 出口 IP 池管理仅限管理员私聊使用（群聊已脱敏隔离）。",
                parse_mode="HTML",
                thread_id=norm_tid,
            )
            return
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if strict_role != "admin":
            h.send(chat_id, "🔒 仅管理员私聊可操作出口 IP 池。", parse_mode="HTML", thread_id=norm_tid)
            return

        if eg_sub in ("list", "ls"):
            text, kb = h._lb_build_egress_panel()
            h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
            return

        if eg_sub == "verify":
            if len(parts) < 3:
                h.send(chat_id, "用法：<code>/browser egress verify &lt;name&gt;</code>", parse_mode="HTML", thread_id=norm_tid)
                return
            target_slug = parts[2].strip()
            ok_v, res_v = h._lb_egress_verify_node_sync(target_slug)
            if not ok_v:
                h.send(chat_id, f"❌ 测活失败：{html_mod.escape(str(res_v))}", parse_mode="HTML", thread_id=norm_tid)
                return
            h.send(
                chat_id,
                "✅ <b>出口节点测活完成：</b>\n"
                f"• <b>节点：</b><code>{html_mod.escape(res_v['name'])}</code>\n"
                f"• <b>状态：</b><code>{html_mod.escape(res_v['status'])}</code>\n"
                f"• <b>出口 IP：</b><code>{html_mod.escape(res_v.get('exit_ip') or '未知')}</code>\n"
                f"• <b>地区 / 延迟：</b><code>{html_mod.escape(res_v.get('country') or '-')}</code> · <code>{html_mod.escape(res_v.get('latency_ms') or '-')}ms</code>",
                parse_mode="HTML",
                thread_id=norm_tid,
            )
            return

        if eg_sub == "draw":
            country = (parts[2].strip().upper() if len(parts) > 2 else "US")
            if not _LB_EGRESS_COUNTRY_RE.fullmatch(country):
                h.send(chat_id, "❌ country 必须为两位 ISO 国家代码（如 US、JP、GB）", parse_mode="HTML", thread_id=norm_tid)
                return
            if not h._lb_egress_pool_cli():
                h.send(
                    chat_id,
                    "ℹ️ 当前未配置住宅 IP 池适配器（<code>AGY_EGRESS_POOL_CLI</code>），仅支持手工录入 SOCKS5 与内置测活。",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
                return
            rc_d, out_d, err_d = h._lb_egress_run_pool_cli(["draw", "--country", country, "--want", "1"])
            if rc_d != 0:
                h.send(chat_id, f"❌ 抽取住宅 IP 失败：{html_mod.escape(err_d or out_d or f'rc={rc_d}')}", parse_mode="HTML", thread_id=norm_tid)
                return
            h.send(
                chat_id,
                f"✅ <b>已触发抽取 {html_mod.escape(country)} 住宅 IP：</b>\n<code>{html_mod.escape((out_d or 'done')[:320])}</code>",
                parse_mode="HTML",
                thread_id=norm_tid,
            )
            return

        if eg_sub == "prune":
            if not h._lb_egress_pool_cli():
                h.send(
                    chat_id,
                    "ℹ️ 当前未配置住宅 IP 池适配器（<code>AGY_EGRESS_POOL_CLI</code>）。",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
                return
            rc_p, out_p, err_p = h._lb_egress_run_pool_cli(["prune"])
            if rc_p != 0:
                h.send(chat_id, f"❌ 清理闲置节点失败：{html_mod.escape(err_p or out_p or f'rc={rc_p}')}", parse_mode="HTML", thread_id=norm_tid)
                return
            h.send(
                chat_id,
                f"✅ <b>出口池清理完成：</b>\n<code>{html_mod.escape((out_p or 'done')[:320])}</code>",
                parse_mode="HTML",
                thread_id=norm_tid,
            )
            return

        if eg_sub in ("del", "delete", "rm"):
            if len(parts) < 3:
                h.send(chat_id, "用法：<code>/browser egress del &lt;custom-name&gt;</code>", parse_mode="HTML", thread_id=norm_tid)
                return
            try:
                slug = h._lb_egress_validate_slug(parts[2], require_custom_prefix=False)
                ok_g, existing = h._lb_egress_vault_get(slug)
                if not ok_g or not isinstance(existing, dict) or str(existing.get("status") or "").lower() == "removed":
                    h.send(chat_id, f"❌ 出口节点 <code>{html_mod.escape(slug)}</code> 不存在", parse_mode="HTML", thread_id=norm_tid)
                    return
                if not (slug.startswith("custom-") or str(existing.get("provider") or "").lower() == "custom"):
                    h.send(chat_id, "❌ 仅允许作废手工录入的 <code>custom-*</code> 出口节点", parse_mode="HTML", thread_id=norm_tid)
                    return
                h._lb_egress_vault_put(
                    slug,
                    {
                        "status": "removed",
                        "username": "",
                        "password": "",
                        "removed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    },
                    merge=True,
                )
            except Exception as exc:
                h.send(chat_id, f"❌ 作废节点失败：{html_mod.escape(h._scrub_live_browser_egress(str(exc)))}", parse_mode="HTML", thread_id=norm_tid)
                return
            h.send(chat_id, f"✅ 已安全作废出口节点 <code>{html_mod.escape(slug)}</code>", parse_mode="HTML", thread_id=norm_tid)
            return

        h.send(
            chat_id,
            "<b>🌐 /browser egress 用法：</b>\n"
            "• <code>/browser egress list</code>\n"
            "• <code>/browser egress add [slug] socks5h://[user:pass@]host:port</code>\n"
            "• <code>/browser egress verify &lt;name&gt;</code>\n"
            "• <code>/browser egress draw [US]</code> · <code>/browser egress prune</code>\n"
            "• <code>/browser egress del &lt;custom-name&gt;</code>",
            parse_mode="HTML",
            thread_id=norm_tid,
        )
        return

    bot_hint = h._live_browser_bot_hint()
    if not bot_hint:
        h.send(chat_id, "❌ 无法识别当前 Bot 身份，已拒绝操作（fail-closed）", parse_mode="HTML", thread_id=norm_tid)
        return
    owner_uid = h._live_browser_owner_uid(chat_id, from_user=from_user)

    # BM5: Full Bot Roster AI selection & atomic hot-rebind
    if sub == "ai":
        if not is_private:
            h.send(chat_id, "🔒 请前往管理员私聊选择或改绑浏览器操作 AI。", parse_mode="HTML", thread_id=norm_tid)
            return
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if strict_role != "admin":
            h.send(chat_id, "🔒 仅管理员私聊可切换操作 AI。", parse_mode="HTML", thread_id=norm_tid)
            return
        if len(parts) < 2:
            text, kb = h._lb_build_ai_picker_panel(chat_id, from_user=from_user)
            h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
            return
        target_bot = h._lb_lookup_bot(parts[1])
        if target_bot is None:
            h.send(chat_id, f"❌ 未在团队 Roster 中找到 AI：<code>{html_mod.escape(parts[1])}</code>", parse_mode="HTML", thread_id=norm_tid)
            return
        ob_body = {
            "owner_bot": target_bot["handle"],
            "source": "tg_cmd",
            "chat_scope": "private",
            "bot": bot_hint,
        }
        if owner_uid is not None:
            ob_body["user_id"] = owner_uid
        if target_bot.get("bot_id"):
            ob_body["owner_bot_id"] = target_bot["bot_id"]
        ok_ob, res_ob = h._live_browser_request("POST", "/internal/owner-bot", json_body=ob_body, timeout=(2.0, 6.0))
        if not ok_ob:
            h.send(chat_id, f"❌ 改绑操作 AI 失败：{html_mod.escape(str(res_ob))}", parse_mode="HTML", thread_id=norm_tid)
            return
        h._lb_set_default_owner_bot(target_bot["handle"], target_bot.get("bot_id"))
        running_now = bool(isinstance(res_ob, dict) and res_ob.get("running"))
        mode_hint = "（运行中原子热改绑，未重启浏览器）" if running_now else "（已设为默认操作 AI）"
        h.send(
            chat_id,
            f"✅ <b>浏览器操作 AI 已绑定为：</b><code>@{html_mod.escape(target_bot['handle'])}</code> {mode_hint}",
            parse_mode="HTML",
            thread_id=norm_tid,
        )
        return

    # BM6: Manual launch without AI -> takeover=true + immediate standby wakeup to bound AI
    if sub == "launch":
        if not is_private:
            h.send(chat_id, "🔒 请前往管理员私聊执行手动拉起浏览器。", parse_mode="HTML", thread_id=norm_tid)
            return
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if strict_role != "admin":
            h.send(chat_id, "🔒 仅管理员私聊可手动拉起浏览器。", parse_mode="HTML", thread_id=norm_tid)
            return
        rest_args = parts[1:]
        engine = "camoufox"
        profile = "default"
        launch_url = None
        if rest_args:
            first_low = rest_args[0].lower()
            if first_low in ("camoufox", "external_chromium", "chromium", "chrome"):
                engine = "camoufox" if first_low == "camoufox" else "external_chromium"
                if len(rest_args) > 1:
                    profile = rest_args[1].strip()
                if len(rest_args) > 2:
                    launch_url = rest_args[2].strip()
            else:
                profile = rest_args[0].strip()
                if len(rest_args) > 1:
                    launch_url = rest_args[1].strip()
        try:
            if not _LB_PROFILE_NAME_RE.fullmatch(profile) or ".." in profile:
                raise ValueError("Profile 名称非法")
            launch_url = h._lb_validate_launch_url(launch_url)
        except ValueError as exc:
            h.send(chat_id, f"❌ 参数非法：{html_mod.escape(str(exc))}", parse_mode="HTML", thread_id=norm_tid)
            return
        status_params = {"source": "tg_cmd", "chat_scope": "private", "bot": bot_hint}
        if owner_uid is not None:
            status_params["user_id"] = str(owner_uid)
        ok_st0, st0 = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=status_params)
        bound_h, bound_id = h._lb_resolve_owner_bot_for_launch(st0 if ok_st0 else None)
        if engine == "external_chromium":
            ok_ext, res_ext = h._lb_launch_external_chromium(
                bot_hint=bot_hint,
                owner_uid=owner_uid,
                profile=profile,
                launch_url=launch_url,
                owner_bot=bound_h,
                owner_bot_id=bound_id,
                manual_launch=True,
            )
            if not ok_ext:
                h.send(chat_id, f"❌ 手动拉起外部 Chromium 失败：{html_mod.escape(str(res_ext))}", parse_mode="HTML", thread_id=norm_tid)
                return
        else:
            body = {
                "profile": profile,
                "engine": "camoufox",
                "manual_launch": True,
                "bot": bot_hint,
                "source": "tg_cmd",
                "chat_scope": "private",
            }
            if owner_uid is not None:
                body["user_id"] = owner_uid
            if launch_url:
                body["url"] = launch_url
            if bound_h:
                body["owner_bot"] = bound_h
            if bound_id:
                body["owner_bot_id"] = bound_id
            ok_l, res_l = h._live_browser_request("POST", "/internal/start", json_body=body, timeout=(2.5, 25.0))
            if not ok_l:
                h.send(chat_id, f"❌ 手动拉起浏览器失败：{html_mod.escape(str(res_l))}", parse_mode="HTML", thread_id=norm_tid)
                return
        text, kb = h.build_browser_panel(chat_id, from_user=from_user)
        h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
        return

    # BM7: Handback to bound AI with optional instruction/handback_note
    if sub == "handback":
        if not is_private:
            h.send(chat_id, "🔒 请前往管理员私聊交还浏览器给 AI。", parse_mode="HTML", thread_id=norm_tid)
            return
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if strict_role != "admin":
            h.send(chat_id, "🔒 仅管理员私聊可执行交还给 AI。", parse_mode="HTML", thread_id=norm_tid)
            return
        raw_note = raw[len(parts[0]):].strip()
        clean_note = h._sanitize_live_browser_handback_note(raw_note) if raw_note else ""
        hb_body = {
            "active": False,
            "reason": "tg_handback",
            "source": "tg_cmd",
            "chat_scope": "private",
            "bot": bot_hint,
        }
        if owner_uid is not None:
            hb_body["user_id"] = owner_uid
        if clean_note:
            hb_body["instruction"] = clean_note
            hb_body["handback_note"] = clean_note
        ok_hb, res_hb = h._live_browser_request("POST", "/internal/takeover", json_body=hb_body, timeout=(2.0, 8.0))
        if not ok_hb:
            h.send(chat_id, f"❌ 交还给 AI 失败：{html_mod.escape(str(res_hb))}", parse_mode="HTML", thread_id=norm_tid)
            return
        bound_h = (res_hb.get("owner_bot") if isinstance(res_hb, dict) else None) or h._lb_get_default_owner_bot()[0] or h._current_bot_handle()
        note_hint = f"\n📝 <b>附言指令：</b>{html_mod.escape(clean_note[:160])}" if clean_note else ""
        h.send(
            chat_id,
            f"▶️ <b>已交还给 AI：</b><code>@{html_mod.escape(str(bound_h or '').lstrip('@'))}</code>{note_hint}",
            parse_mode="HTML",
            thread_id=norm_tid,
        )
        return

    # Dual-engine profiles view & CRUD
    if sub == "profiles":
        if not is_private:
            h.send(chat_id, "🔒 群聊已脱敏隔离，请前往管理员私聊查看双引擎 Profile 列表。", parse_mode="HTML", thread_id=norm_tid)
            return
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if strict_role != "admin":
            h.send(chat_id, "🔒 仅管理员私聊可查看详细 Profile 目录。", parse_mode="HTML", thread_id=norm_tid)
            return
        eng_filter = parts[1].lower() if len(parts) > 1 else "all"
        if eng_filter not in ("all", "camoufox", "external_chromium"):
            h.send(chat_id, "用法：<code>/browser profiles [camoufox|external_chromium]</code>", parse_mode="HTML", thread_id=norm_tid)
            return
        status_params = {"source": "tg_cmd", "chat_scope": "private", "bot": bot_hint}
        if owner_uid is not None:
            status_params["user_id"] = str(owner_uid)
        lines = ["<b>🎭 双引擎 Profile 列表</b>", "━━━━━━━━━━━━━━━━━━━━"]
        if eng_filter in ("all", "camoufox"):
            ok_p, pdata = h._live_browser_request("GET", "/internal/profiles", timeout=(1.5, 3.0), params=status_params)
            cf_list = (pdata.get("profiles") or []) if ok_p and isinstance(pdata, dict) else []
            lines.append(f"<b>Camoufox ({len(cf_list)})：</b>")
            for p in cf_list[:12]:
                mark = "🔒 " if p.get("pinned") else ("⭐ " if p.get("allow_google") else "· ")
                eg = h._scrub_live_browser_egress(p.get("egress_display") or p.get("egress") or "direct")
                lines.append(f"{mark}<code>{html_mod.escape(str(p.get('name') or ''))}</code> ({html_mod.escape(str(p.get('os') or 'windows'))} · <code>{html_mod.escape(eg)}</code>)")
        if eng_filter in ("all", "external_chromium"):
            ext_list = h._lb_list_external_profiles()
            lines.append(f"\n<b>{html_mod.escape(h._lb_external_label())} ({len(ext_list)})：</b>")
            if not h._lb_external_cli():
                lines.append("· <i>未配置外部 Chromium 适配器</i>")
            else:
                for p in ext_list[:12]:
                    mark = "🔒 " if p.get("pinned") else ("⭐ " if p.get("allow_google") else "· ")
                    lines.append(f"{mark}<code>{html_mod.escape(p['name'])}</code> (<code>{html_mod.escape(p['egress'])}</code>)")
        h.send(chat_id, "\n".join(lines), parse_mode="HTML", thread_id=norm_tid)
        return

    if sub == "profile":
        if not is_private:
            h.send(chat_id, "🔒 Profile 配置仅限管理员私聊执行。", parse_mode="HTML", thread_id=norm_tid)
            return
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if strict_role != "admin":
            h.send(chat_id, "🔒 仅管理员私聊可修改 Profile 配置。", parse_mode="HTML", thread_id=norm_tid)
            return
        p_act = parts[1].lower() if len(parts) > 1 else ""
        if p_act not in ("set", "egress", "del", "delete") or len(parts) < 4:
            h.send(
                chat_id,
                "<b>🎭 /browser profile 用法：</b>\n"
                "• <code>/browser profile set &lt;camoufox|external_chromium&gt; &lt;name&gt; [os=.. locale=.. window=.. egress=.. --confirm-google]</code>\n"
                "• <code>/browser profile egress &lt;camoufox|external_chromium&gt; &lt;name&gt; &lt;direct|node|proxy&gt; [--confirm-google]</code>\n"
                "• <code>/browser profile del &lt;camoufox|external_chromium&gt; &lt;name&gt;</code>",
                parse_mode="HTML",
                thread_id=norm_tid,
            )
            return
        eng = parts[2].strip().lower()
        pname = parts[3].strip()
        if eng not in ("camoufox", "external_chromium"):
            h.send(chat_id, "❌ 引擎仅允许 <code>camoufox</code> 或 <code>external_chromium</code>", parse_mode="HTML", thread_id=norm_tid)
            return
        if not _LB_PROFILE_NAME_RE.fullmatch(pname) or ".." in pname:
            h.send(chat_id, "❌ Profile 名称非法", parse_mode="HTML", thread_id=norm_tid)
            return
        if pname == "default":
            h.send(chat_id, "🔒 拒绝操作：主默认/Pinned Profile 不可修改、不可绑定代理或删除。", parse_mode="HTML", thread_id=norm_tid)
            return
        status_params = {"source": "tg_cmd", "chat_scope": "private", "bot": bot_hint}
        if owner_uid is not None:
            status_params["user_id"] = str(owner_uid)
        ok_st0, st0 = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=status_params)
        active_p = str(st0.get("profile") or "") if ok_st0 and isinstance(st0, dict) and st0.get("running") else ""
        active_e = str(st0.get("engine") or "") if ok_st0 and isinstance(st0, dict) and st0.get("running") else ""
        if (active_p == pname and (not active_e or active_e == eng)) or (eng == "external_chromium" and h._lb_is_external_watch_active(pname)):
            h.send(chat_id, f"❌ Profile <code>{html_mod.escape(pname)}</code> 正在运行中（409），请先执行 <code>/browser stop</code>。", parse_mode="HTML", thread_id=norm_tid)
            return

        if p_act in ("del", "delete"):
            if eng == "camoufox":
                ok_d, res_d = h._live_browser_request("DELETE", f"/internal/profiles/{pname}", params=status_params, timeout=(2.0, 8.0))
                if not ok_d:
                    h.send(chat_id, f"❌ 删除 Profile 失败：{html_mod.escape(str(res_d))}", parse_mode="HTML", thread_id=norm_tid)
                    return
            else:
                ext_p = h._lb_show_external_profile(pname)
                if ext_p is None:
                    h.send(chat_id, f"❌ 外部 Profile <code>{html_mod.escape(pname)}</code> 不存在", parse_mode="HTML", thread_id=norm_tid)
                    return
                if ext_p.get("pinned"):
                    h.send(chat_id, "🔒 主 Pinned Profile 禁止删除", parse_mode="HTML", thread_id=norm_tid)
                    return
                rc_d, out_d, err_d = h._lb_run_external_cli(["profile", "delete", pname])
                if rc_d != 0:
                    h.send(
                        chat_id,
                        f"❌ 删除外部 Profile 失败：{html_mod.escape(err_d or h._lb_scrub_external_text(out_d, max_len=240) or f'exit {rc_d}')}",
                        parse_mode="HTML",
                        thread_id=norm_tid,
                    )
                    return
            h.send(chat_id, f"✅ 已删除 {html_mod.escape(eng)} Profile <code>{html_mod.escape(pname)}</code>", parse_mode="HTML", thread_id=norm_tid)
            return

        # `set` or `egress`
        extra_tokens = parts[4:]
        confirm_google = "--confirm-google" in extra_tokens
        kv = {}
        if p_act == "egress":
            if not extra_tokens:
                h.send(chat_id, "用法：<code>/browser profile egress &lt;engine&gt; &lt;name&gt; &lt;direct|node|proxy&gt; [--confirm-google]</code>", parse_mode="HTML", thread_id=norm_tid)
                return
            kv["egress"] = extra_tokens[0]
        else:
            for tok in extra_tokens:
                if tok == "--confirm-google":
                    continue
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k.strip().lower()] = v.strip()

        bare_proxy = None
        vault_ref = None
        clear_egress = False
        try:
            eg_val = kv.get("egress") or kv.get("proxy") or kv.get("proxy_bao_ref") or kv.get("egress_node")
            if eg_val is not None:
                if eg_val.lower() in ("direct", "none", "-"):
                    clear_egress = True
                elif "://" in eg_val or "@" in eg_val:
                    bare_proxy = h._lb_validate_credential_free_proxy(eg_val)
                else:
                    clean_ref = h._lb_validate_vault_ref(eg_val)
                    slug = h._lb_egress_validate_slug(
                        clean_ref.rsplit("/", 1)[-1].split("#", 1)[0],
                        require_custom_prefix=False,
                    )
                    coords = h._lb_egress_vault_coords()
                    if coords["ready"]:
                        ok_g, node_raw = h._lb_egress_vault_get(slug, coords=coords)
                        if not ok_g or not isinstance(node_raw, dict) or str(node_raw.get("status") or "").lower() == "removed":
                            raise ValueError(f"出口节点 {eg_val!r} 不存在或已作废")
                        vault_ref = h._lb_validate_vault_ref(f"{coords['ref_prefix']}/{slug}")
                    else:
                        vault_ref = clean_ref
        except ValueError as exc:
            h.send(chat_id, f"❌ 出口参数非法：{html_mod.escape(h._scrub_live_browser_egress(str(exc)))}", parse_mode="HTML", thread_id=norm_tid)
            return

        if eng == "camoufox":
            ok_pl, pl_data = h._live_browser_request("GET", "/internal/profiles", timeout=(1.5, 3.0), params=status_params)
            existing = None
            if ok_pl and isinstance(pl_data, dict):
                for item in pl_data.get("profiles") or []:
                    if isinstance(item, dict) and item.get("name") == pname:
                        existing = item
                        break
            if existing is not None:
                if existing.get("pinned"):
                    h.send(chat_id, "🔒 主 Pinned Profile 不可修改", parse_mode="HTML", thread_id=norm_tid)
                    return
                if existing.get("allow_google") is True:
                    if not confirm_google:
                        h.send(chat_id, "⚠️ 修改专用 Google Profile 必须显式附加 <code>--confirm-google</code> 参数确认。", parse_mode="HTML", thread_id=norm_tid)
                        return
                    for bkey in _LB_DEDICATED_GOOGLE_BOUNDARY_KEYS:
                        if bkey in kv:
                            h.send(chat_id, f"❌ 专用 Google Profile 禁止修改安全边界字段 <code>{html_mod.escape(bkey)}</code>", parse_mode="HTML", thread_id=norm_tid)
                            return
            payload = {
                "name": pname,
                "overwrite": existing is not None or p_act == "egress",
                "source": "tg_cmd",
                "chat_scope": "private",
                "bot": bot_hint,
            }
            if owner_uid is not None:
                payload["user_id"] = owner_uid
            if existing is not None:
                for keep in ("os", "locale", "window", "mobile", "persistent", "allow_google", "account", "proxy", "proxy_bao_ref"):
                    if keep in existing and existing[keep] is not None:
                        payload[keep] = existing[keep]
                if "proxy_bao_ref" not in payload and existing.get("bao_ref"):
                    payload["proxy_bao_ref"] = existing["bao_ref"]
                if "proxy" not in payload and "proxy_bao_ref" not in payload:
                    raw_eg = str(existing.get("egress") or existing.get("egress_display") or "").strip()
                    if raw_eg and "://" in raw_eg and "@" not in raw_eg and raw_eg.lower() != "direct":
                        payload["proxy"] = raw_eg
            for f in ("os", "locale", "window", "account"):
                if f in kv and kv[f]:
                    payload[f] = kv[f]
            if "lang" in kv and kv["lang"] and "locale" not in kv:
                payload["locale"] = kv["lang"]
            if "allow_google" in kv and existing is None:
                payload["allow_google"] = kv["allow_google"].lower() in ("1", "true", "yes")
            if bare_proxy:
                payload["proxy"] = bare_proxy
                payload.pop("proxy_bao_ref", None)
            elif vault_ref:
                payload["proxy_bao_ref"] = vault_ref
                payload.pop("proxy", None)
            elif clear_egress:
                payload.pop("proxy", None)
                payload.pop("proxy_bao_ref", None)
            ok_up, res_up = h._live_browser_request("POST", "/internal/profiles", json_body=payload, timeout=(2.0, 10.0))
            if not ok_up:
                h.send(chat_id, f"❌ 保存 Camoufox Profile 失败：{html_mod.escape(h._scrub_live_browser_egress(str(res_up)))}", parse_mode="HTML", thread_id=norm_tid)
                return
            h.send(chat_id, f"✅ 已更新 Camoufox Profile <code>{html_mod.escape(pname)}</code>", parse_mode="HTML", thread_id=norm_tid)
            return

        # external_chromium profile set/egress
        existing_ext = h._lb_show_external_profile(pname)
        if existing_ext is not None:
            if existing_ext.get("pinned"):
                h.send(chat_id, "🔒 主 Pinned Profile 不可修改", parse_mode="HTML", thread_id=norm_tid)
                return
            if existing_ext.get("allow_google") is True or existing_ext.get("account"):
                if not confirm_google:
                    h.send(chat_id, "⚠️ 修改专用 Google Profile 必须显式附加 <code>--confirm-google</code> 参数确认。", parse_mode="HTML", thread_id=norm_tid)
                    return
                for bkey in _LB_DEDICATED_GOOGLE_BOUNDARY_KEYS:
                    if bkey in kv:
                        h.send(chat_id, f"❌ 专用 Google Profile 禁止修改安全边界字段 <code>{html_mod.escape(bkey)}</code>", parse_mode="HTML", thread_id=norm_tid)
                        return
        cli_args = ["profile", "create", pname]
        if existing_ext is not None or p_act == "egress":
            cli_args.append("--overwrite")
        if bare_proxy:
            cli_args.extend(["--proxy", bare_proxy])
        elif vault_ref:
            cli_args.extend(["--proxy-bao", vault_ref])
        if "tz" in kv and _LB_TZ_RE.fullmatch(kv["tz"]) and not kv["tz"].startswith("-"):
            cli_args.extend(["--tz", kv["tz"]])
        lang_v = kv.get("lang") or kv.get("locale")
        if lang_v and _LB_LANG_RE.fullmatch(lang_v):
            cli_args.extend(["--lang", lang_v])
        if "window" in kv and _LB_WINDOW_RE.fullmatch(kv["window"]):
            cli_args.extend(["--window", kv["window"]])
        if "account" in kv and kv["account"] and existing_ext is None:
            try:
                acct_val = h._lb_validate_account(kv["account"])
            except ValueError as exc:
                h.send(chat_id, f"❌ {html_mod.escape(str(exc))}", parse_mode="HTML", thread_id=norm_tid)
                return
            cli_args.extend(["--account", acct_val])
        rc_e, out_e, err_e = h._lb_run_external_cli(cli_args)
        if rc_e != 0:
            h.send(
                chat_id,
                f"❌ 保存外部 Profile 失败：{html_mod.escape(err_e or h._lb_scrub_external_text(out_e, max_len=240) or f'exit {rc_e}')}",
                parse_mode="HTML",
                thread_id=norm_tid,
            )
            return
        h.send(chat_id, f"✅ 已更新外部 Chromium Profile <code>{html_mod.escape(pname)}</code>", parse_mode="HTML", thread_id=norm_tid)
        return

    if sub == "switch":
        if len(parts) < 2:
            h.send(chat_id, "用法：<code>/browser switch &lt;profile&gt; [url]</code>", parse_mode="HTML", thread_id=norm_tid)
            return
        target = parts[1].strip()
        body = {"profile": target, "restart": True, "bot": bot_hint, "source": "tg_cmd", "chat_scope": chat_scope}
        if owner_uid is not None:
            body["user_id"] = owner_uid
        if len(parts) > 2:
            body["url"] = parts[2].strip()
        ok, res = h._live_browser_request("POST", "/internal/profiles/switch", json_body=body, timeout=(2.5, 25.0))
        if not ok:
            if not is_private:
                h.send(
                    chat_id,
                    "❌ 切换指纹未完成（群聊已脱敏隔离，不显示后端详情，请前往私聊执行与查看）",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
            else:
                h.send(chat_id, f"❌ 切换指纹失败：{html_mod.escape(str(res))}", parse_mode="HTML", thread_id=norm_tid)
            return
        text, kb = h.build_browser_panel(chat_id, from_user=from_user)
        h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
        return

    if sub == "start":
        body = {"bot": bot_hint, "source": "tg_cmd", "chat_scope": chat_scope}
        if owner_uid is not None:
            body["user_id"] = owner_uid
        if len(parts) > 1:
            body["profile"] = parts[1].strip()
        if len(parts) > 2:
            body["url"] = parts[2].strip()
        ok, res = h._live_browser_request("POST", "/internal/start", json_body=body, timeout=(2.5, 25.0))
        if not ok:
            if not is_private:
                h.send(
                    chat_id,
                    "❌ 启动浏览器未完成（群聊已脱敏隔离，不显示后端详情，请前往私聊执行与查看）",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
            else:
                h.send(chat_id, f"❌ 启动浏览器失败：{html_mod.escape(str(res))}", parse_mode="HTML", thread_id=norm_tid)
            return
        text, kb = h.build_browser_panel(chat_id, from_user=from_user)
        h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
        return

    if sub == "stop":
        if is_private and h._lb_stop_external_watch(stop_external_profile=True):
            text, kb = h.build_browser_panel(chat_id, from_user=from_user)
            h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
            return
        body = {"bot": bot_hint, "source": "tg_cmd", "chat_scope": chat_scope}
        if owner_uid is not None:
            body["user_id"] = owner_uid
        ok, res = h._live_browser_request("POST", "/internal/stop", json_body=body, timeout=(2.0, 10.0))
        if not ok:
            if not is_private:
                h.send(
                    chat_id,
                    "❌ 停止浏览器未完成（群聊已脱敏隔离，不显示后端详情，请前往私聊执行与查看）",
                    parse_mode="HTML",
                    thread_id=norm_tid,
                )
            else:
                h.send(chat_id, f"❌ 停止浏览器失败：{html_mod.escape(str(res))}", parse_mode="HTML", thread_id=norm_tid)
            return
        text, kb = h.build_browser_panel(chat_id, from_user=from_user)
        h.send(chat_id, text, parse_mode="HTML", reply_markup=kb, thread_id=norm_tid)
        return

    h.send(
        chat_id,
        "<b>🎭 /browser 用法：</b>\n"
        "• <code>/browser</code> — 查看状态、指纹列表与控制面板\n"
        "• <code>/browser ai [@handle]</code> — 选择/热改绑全量 Roster 操作 AI\n"
        "• <code>/browser launch [camoufox|external_chromium] [profile] [url]</code> — 无 AI 手动拉起并首帧唤醒\n"
        "• <code>/browser handback [下一步指令]</code> — 交还给当前绑定 AI（支持附言）\n"
        "• <code>/browser profiles [engine]</code> / <code>/browser profile set|egress|del ...</code>\n"
        "• <code>/browser egress list|add|verify|draw|prune|del ...</code>\n"
        "• <code>/browser switch &lt;name&gt; [url]</code> · <code>/browser start [name] [url]</code> · <code>/browser stop</code>",
        parse_mode="HTML",
        thread_id=norm_tid,
    )


def _live_browser_bot_hint():
    h = _h()
    env_name = os.path.basename(h._env_file or "")
    if env_name == ".env":
        return "main"
    if env_name.startswith(".env.") and len(env_name) > 5:
        return env_name[5:]
    bid = h.BOT_META.get("bot_id")
    if bid:
        return str(bid)
    tok = os.environ.get("AGY_TG_BOT_TOKEN", "")
    if ":" in tok:
        return tok.split(":", 1)[0]
    return None


def _handle_browser_callback(cb_id, chat_id, thread_id, msg_id, data, from_user=None):
    h = _h()
    sub = data[8:]
    if sub in ("takeover_on", "takeover_off", "card_refresh", "card_stop"):
        uid = h.access_control.extract_user_id(from_user)
        try:
            priv_cid = int(chat_id)
        except Exception:
            priv_cid = 0
        try:
            card_mid = int(msg_id) if msg_id is not None and not isinstance(msg_id, bool) else 0
        except Exception:
            card_mid = 0
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False)
        if strict_role != "admin" or priv_cid <= 0 or (uid is not None and priv_cid != uid):
            h.tg(
                "answerCallbackQuery",
                callback_query_id=cb_id,
                text="🔒 仅授权私聊实况卡片本人管理员可执行此操作",
                show_alert=True,
            )
            return
        if card_mid <= 0:
            h.tg(
                "answerCallbackQuery",
                callback_query_id=cb_id,
                text="🔒 缺少有效的实况卡片消息 ID，已拒绝操作",
                show_alert=True,
            )
            return
        bot_hint = h._live_browser_bot_hint()
        if not bot_hint:
            h.tg(
                "answerCallbackQuery",
                callback_query_id=cb_id,
                text="❌ 无法识别当前 Bot 身份，已拒绝操作",
                show_alert=True,
            )
            return
        if sub == "takeover_on":
            ok, res = h._live_browser_request(
                "POST",
                "/internal/takeover",
                json_body={
                    "active": True,
                    "reason": "从 Telegram 实况卡片点击接管",
                    "bot": bot_hint,
                    "user_id": priv_cid,
                    "chat_id": priv_cid,
                    "message_id": card_mid,
                    "from_card": True,
                    "source": "tg_card",
                },
                timeout=(1.5, 5.0),
            )
            if not ok:
                h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"接管失败: {res}"[:180], show_alert=True)
                return
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🟠 已切换为人工接管模式")
            return
        elif sub == "takeover_off":
            ok, res = h._live_browser_request(
                "POST",
                "/internal/takeover",
                json_body={
                    "active": False,
                    "bot": bot_hint,
                    "user_id": priv_cid,
                    "chat_id": priv_cid,
                    "message_id": card_mid,
                    "from_card": True,
                    "source": "tg_card",
                },
                timeout=(1.5, 5.0),
            )
            if not ok:
                h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"交还失败: {res}"[:180], show_alert=True)
                return
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="▶️ 已交还给 AI 继续执行")
            return
        elif sub == "card_refresh":
            ok, res = h._live_browser_request(
                "POST",
                "/internal/config",
                json_body={
                    "refresh_card": True,
                    "bot": bot_hint,
                    "chat_id": priv_cid,
                    "message_id": card_mid,
                    "from_card": True,
                    "source": "tg_card",
                },
                timeout=(1.5, 8.0),
            )
            if not ok:
                h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"刷新失败: {res}"[:180], show_alert=True)
                return
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="📸 实况卡片已刷新")
            return
        elif sub == "card_stop":
            ok, res = h._live_browser_request(
                "POST",
                "/internal/stop",
                json_body={
                    "bot": bot_hint,
                    "user_id": priv_cid,
                    "chat_id": priv_cid,
                    "message_id": card_mid,
                    "from_card": True,
                    "source": "tg_card",
                },
                timeout=(2.0, 10.0),
            )
            if not ok:
                h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"关闭失败: {res}"[:180], show_alert=True)
                return
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="⏹ 浏览器已安全关闭")
            return
    elif sub == "menu_set":
        try:
            is_priv = int(chat_id) > 0
        except Exception:
            is_priv = False
        if not is_priv:
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="仅私聊支持设置左下角菜单按钮", show_alert=True)
            return
        ok_st, st_data = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0))
        pub_url = str(st_data.get("public_url") or "").strip().rstrip("/") if ok_st and isinstance(st_data, dict) else ""
        if not pub_url.startswith("https://"):
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="尚未配置有效的 HTTPS Mini App 地址", show_alert=True)
            return
        r_menu = h.tg(
            "setChatMenuButton",
            chat_id=chat_id,
            menu_button={"type": "web_app", "text": "🖥 实时画面", "web_app": {"url": pub_url}},
        )
        if r_menu is not None and not h._tg_ok(r_menu):
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="设置左下角菜单失败", show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="📌 已将左下角菜单设为【🖥 实时画面】")
        return
    elif sub == "menu_reset":
        try:
            is_priv = int(chat_id) > 0
        except Exception:
            is_priv = False
        if not is_priv:
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="仅私聊支持恢复默认菜单按钮", show_alert=True)
            return
        r_menu = h.tg("setChatMenuButton", chat_id=chat_id, menu_button={"type": "default"})
        if r_menu is not None and not h._tg_ok(r_menu):
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="恢复默认菜单失败", show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="↩️ 已恢复默认命令菜单")
        return

    bot_hint = h._live_browser_bot_hint()
    if not bot_hint:
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="❌ 无法识别当前 Bot 身份，已拒绝操作", show_alert=True)
        return
    owner_uid = h._live_browser_owner_uid(chat_id, from_user=from_user)
    try:
        cb_is_private = int(chat_id) > 0
    except Exception:
        cb_is_private = False
    cb_chat_scope = "private" if cb_is_private else "group"
    if sub == "refresh":
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="浏览器状态已刷新")
    elif sub.startswith("switch:"):
        target = sub[7:].strip()
        body = {"profile": target, "restart": True, "bot": bot_hint, "source": "tg_cmd", "chat_scope": cb_chat_scope}
        if owner_uid is not None:
            body["user_id"] = owner_uid
        ok, res = h._live_browser_request(
            "POST",
            "/internal/profiles/switch",
            json_body=body,
            timeout=(2.5, 25.0),
        )
        if not ok:
            err_alert = "切换未完成，请前往私聊查看详情" if not cb_is_private else f"切换失败: {res}"[:180]
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text=err_alert, show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="已切换指纹" if not cb_is_private else f"已切换至指纹 {target}")
    elif sub.startswith("start:"):
        target = sub[6:].strip()
        body = {"bot": bot_hint, "source": "tg_cmd", "chat_scope": cb_chat_scope}
        if owner_uid is not None:
            body["user_id"] = owner_uid
        if target:
            body["profile"] = target
        ok, res = h._live_browser_request("POST", "/internal/start", json_body=body, timeout=(2.5, 25.0))
        if not ok:
            err_alert = "启动未完成，请前往私聊查看详情" if not cb_is_private else f"启动失败: {res}"[:180]
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text=err_alert, show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="浏览器已启动" if not cb_is_private else f"已启动指纹 {target or 'default'}")
    elif sub == "stop":
        if cb_is_private and h._lb_stop_external_watch(stop_external_profile=True):
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="外部 Chromium 已安全停止")
        else:
            body = {"bot": bot_hint, "source": "tg_cmd", "chat_scope": cb_chat_scope}
            if owner_uid is not None:
                body["user_id"] = owner_uid
            ok, res = h._live_browser_request("POST", "/internal/stop", json_body=body, timeout=(2.0, 10.0))
            if not ok:
                err_alert = "停止未完成，请前往私聊查看详情" if not cb_is_private else f"停止失败: {res}"[:180]
                h.tg("answerCallbackQuery", callback_query_id=cb_id, text=err_alert, show_alert=True)
                return
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="浏览器已安全停止")
    elif sub == "ai_menu":
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if not cb_is_private or strict_role != "admin":
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🔒 仅管理员私聊可切换操作 AI", show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="选择操作 AI")
        if msg_id:
            panel_text, panel_kb = h._lb_build_ai_picker_panel(chat_id, from_user=from_user)
            h.tg("editMessageText", chat_id=chat_id, message_id=msg_id, text=panel_text, parse_mode="HTML", reply_markup=panel_kb)
        return
    elif sub.startswith("set_ai:"):
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if not cb_is_private or strict_role != "admin":
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🔒 仅管理员私聊可切换操作 AI", show_alert=True)
            return
        target_bot = h._lb_lookup_bot(sub[7:].strip())
        if target_bot is None:
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="目标 AI 不在团队 Roster 中", show_alert=True)
            return
        ob_body = {
            "owner_bot": target_bot["handle"],
            "source": "tg_cmd",
            "chat_scope": "private",
            "bot": bot_hint,
        }
        if owner_uid is not None:
            ob_body["user_id"] = owner_uid
        if target_bot.get("bot_id"):
            ob_body["owner_bot_id"] = target_bot["bot_id"]
        ok_ob, res_ob = h._live_browser_request("POST", "/internal/owner-bot", json_body=ob_body, timeout=(2.0, 6.0))
        if not ok_ob:
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"改绑失败: {res_ob}"[:180], show_alert=True)
            return
        h._lb_set_default_owner_bot(target_bot["handle"], target_bot.get("bot_id"))
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"🤖 已绑定操作 AI: @{target_bot['handle']}"[:180])
    elif sub.startswith("launch:"):
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if not cb_is_private or strict_role != "admin":
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🔒 仅管理员私聊可手动拉起浏览器", show_alert=True)
            return
        launch_parts = sub[7:].split(":", 1)
        eng = (launch_parts[0] or "camoufox").strip().lower()
        prof = (launch_parts[1] if len(launch_parts) > 1 else "default").strip() or "default"
        if eng not in ("camoufox", "external_chromium") or not _LB_PROFILE_NAME_RE.fullmatch(prof):
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="拉起参数非法", show_alert=True)
            return
        st_params = {"source": "tg_cmd", "chat_scope": "private", "bot": bot_hint}
        if owner_uid is not None:
            st_params["user_id"] = str(owner_uid)
        ok_st0, st0 = h._live_browser_request("GET", "/internal/status", timeout=(1.5, 3.0), params=st_params)
        bound_h, bound_id = h._lb_resolve_owner_bot_for_launch(st0 if ok_st0 else None)
        if eng == "external_chromium":
            ok_l, res_l = h._lb_launch_external_chromium(
                bot_hint=bot_hint,
                owner_uid=owner_uid,
                profile=prof,
                owner_bot=bound_h,
                owner_bot_id=bound_id,
                manual_launch=True,
            )
        else:
            lbody = {
                "profile": prof,
                "engine": "camoufox",
                "manual_launch": True,
                "bot": bot_hint,
                "source": "tg_cmd",
                "chat_scope": "private",
            }
            if owner_uid is not None:
                lbody["user_id"] = owner_uid
            if bound_h:
                lbody["owner_bot"] = bound_h
            if bound_id:
                lbody["owner_bot_id"] = bound_id
            ok_l, res_l = h._live_browser_request("POST", "/internal/start", json_body=lbody, timeout=(2.5, 25.0))
        if not ok_l:
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"手动拉起失败: {res_l}"[:180], show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"🖐 已手动拉起 {eng}/{prof} 并唤醒 AI 待命"[:180])
    elif sub in ("handback", "takeover"):
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if not cb_is_private or strict_role != "admin":
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🔒 仅管理员私聊可切换接管权", show_alert=True)
            return
        want_active = sub == "takeover"
        tk_body = {
            "active": want_active,
            "reason": "tg_panel_takeover" if want_active else "tg_panel_handback",
            "source": "tg_cmd",
            "chat_scope": "private",
            "bot": bot_hint,
        }
        if owner_uid is not None:
            tk_body["user_id"] = owner_uid
        ok_t, res_t = h._live_browser_request("POST", "/internal/takeover", json_body=tk_body, timeout=(2.0, 8.0))
        if not ok_t:
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text=f"操作失败: {res_t}"[:180], show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🖐 已开启人工接管" if want_active else "▶️ 已交还给 AI")
    elif sub == "egress_list":
        strict_role = h._get_user_role(chat_id, from_user=from_user, allow_uid_fallback=False) if from_user is not None else "admin"
        if not cb_is_private or strict_role != "admin":
            h.tg("answerCallbackQuery", callback_query_id=cb_id, text="🔒 仅管理员私聊可查看出口 IP 池", show_alert=True)
            return
        h.tg("answerCallbackQuery", callback_query_id=cb_id, text="出口 IP 池已刷新")
        if msg_id:
            panel_text, panel_kb = h._lb_build_egress_panel()
            h.tg("editMessageText", chat_id=chat_id, message_id=msg_id, text=panel_text, parse_mode="HTML", reply_markup=panel_kb)
        return
    else:
        h.tg("answerCallbackQuery", callback_query_id=cb_id)
        return

    if msg_id:
        panel_text, panel_kb = h.build_browser_panel(chat_id, from_user=from_user)
        h.tg(
            "editMessageText",
            chat_id=chat_id,
            message_id=msg_id,
            text=panel_text,
            parse_mode="HTML",
            reply_markup=panel_kb,
        )

