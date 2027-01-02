"""Configuration, 0600 non-symlink token loading, and allowlist subprocess environment.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
from pathlib import Path
from typing import Any, Mapping

from .sanitizer import (
    assert_no_symlink_components,
    validate_hub_url,
    validate_owner_id,
    validate_profile_name,
)

DEFAULT_HUB_URL = "http://127.0.0.1:18795"
DEFAULT_OWNER_ID = "external-harness"
DEFAULT_NOTIFY_CHANNEL = "telegram"
DEFAULT_ENGINE = "camoufox"

VALID_NOTIFY_CHANNELS: frozenset[str] = frozenset({"telegram", "webui", "none"})
VALID_ENGINES: frozenset[str] = frozenset({"camoufox", "chromium", "external_chromium"})

SAFE_SUBPROCESS_ENV_KEYS: tuple[str, ...] = (
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
)

_FORBIDDEN_CONFIG_KEY_EXACT: frozenset[str] = frozenset(
    {
        "token",
        "bot_token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "auth_token",
        "access_token",
        "bearer",
        "private_key",
        "local_token",
    }
)

_FORBIDDEN_CONFIG_KEY_SUFFIXES: tuple[str, ...] = (
    "_token",
    "_api_key",
    "_apikey",
    "_password",
    "_passwd",
    "_secret",
    "_private_key",
)

_ALLOWED_CONFIG_PATH_KEYS: frozenset[str] = frozenset(
    {
        "local_token_file",
        "token_file",
    }
)


class ConfigSecurityError(PermissionError, ValueError):
    """Raised when config/token files violate symlink, permission, or zero-secret invariants."""


def _is_truthy(val: str | None) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _assert_private_regular_file(path: Path, label: str) -> Path:
    abs_path = Path(os.path.abspath(str(path.expanduser())))
    try:
        assert_no_symlink_components(abs_path)
    except PermissionError as exc:
        raise ConfigSecurityError(f"Refusing symlink in {label}: {exc}") from exc

    st = os.lstat(abs_path)
    if stat.S_ISLNK(st.st_mode):
        raise ConfigSecurityError(f"Refusing symlink {label}: {abs_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigSecurityError(f"Refusing non-regular {label}: {abs_path}")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077 != 0:
        raise ConfigSecurityError(
            f"Refusing insecure {label} permissions ({oct(mode)}): must be 0600 (mode & 0o077 == 0)"
        )
    return abs_path


def _assert_no_plaintext_secret_keys(obj: Any, *, prefix: str = "") -> None:
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            key = str(raw_key)
            low = key.strip().lower()
            full = f"{prefix}.{key}" if prefix else key
            if low not in _ALLOWED_CONFIG_PATH_KEYS:
                if low in _FORBIDDEN_CONFIG_KEY_EXACT or any(
                    low.endswith(suf) for suf in _FORBIDDEN_CONFIG_KEY_SUFFIXES
                ):
                    raise ConfigSecurityError(
                        f"Refusing plaintext credential key {full!r} in config.json; use a 0600 token file or Vault ref"
                    )
            _assert_no_plaintext_secret_keys(val, prefix=full)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_plaintext_secret_keys(item, prefix=f"{prefix}[{idx}]")


def _resolve_config_file_path(env: Mapping[str, str]) -> Path:
    explicit = (env.get("BROWSER_HUB_CONFIG_FILE") or "").strip()
    if explicit:
        return Path(os.path.expanduser(explicit))
    cfg_dir = (env.get("BROWSER_HUB_CONFIG_DIR") or "").strip()
    if cfg_dir:
        return Path(os.path.expanduser(cfg_dir)) / "config.json"
    home = Path(env.get("HOME") or str(Path.home()))
    return home / ".config" / "browser-hub" / "config.json"


def _normalize_optional_path(raw: Any) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    return os.path.expanduser(text)


def _parse_config_str_tuple(raw: Any, key: str, *, allow_comma: bool = False) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        if not raw:
            return ()
        items = [raw]
        seps = (",", os.pathsep) if allow_comma else (os.pathsep,)
        for sep in seps:
            items = [piece for item in items for piece in item.split(sep)]
        return tuple(items)
    if isinstance(raw, list):
        if any(not isinstance(item, str) for item in raw):
            raise ValueError(f"config.json {key} items must be strings")
        return tuple(raw)
    raise ValueError(f"config.json {key} must be a string or list of strings")


def _parse_config_optional_int(raw: Any, key: str) -> int | None:
    if raw is None:
        return None
    if type(raw) is not int:
        raise ValueError(f"config.json {key} must be an integer")
    return raw


@dataclasses.dataclass(frozen=True)
class BrowserHubConfig:
    hub_url: str = DEFAULT_HUB_URL
    allow_remote_hub: bool = False
    local_token_file: str | None = None
    external_chromium_cli: str | None = None
    egress_pool_cli: str | None = None
    owner_id: str = DEFAULT_OWNER_ID
    notify_channel: str = DEFAULT_NOTIFY_CHANNEL
    screenshot_dir: Path = dataclasses.field(
        default_factory=lambda: Path.home() / ".cache" / "browser-hub" / "screenshots"
    )
    default_engine: str = DEFAULT_ENGINE
    default_profile: str | None = None
    upload_roots: tuple[str, ...] = ()
    max_upload_files: int | None = None
    max_upload_mb: int | None = None
    max_upload_total_mb: int | None = None
    upload_deny_names: tuple[str, ...] = ()
    upload_deny_paths: tuple[str, ...] = ()
    config_file: Path | None = None
    home_dir: Path = dataclasses.field(default_factory=Path.home)

    def normalized_default_engine(self) -> str:
        return "chromium" if self.default_engine in ("chromium", "external_chromium") else "camoufox"


def load_config(env: Mapping[str, str] | None = None) -> BrowserHubConfig:
    """Load and strictly validate neutral `config.json` + `BROWSER_HUB_*` environment overrides."""
    src_env = os.environ if env is None else env
    home_dir = Path(src_env.get("HOME") or str(Path.home()))
    cfg_path = _resolve_config_file_path(src_env)

    file_data: dict[str, Any] = {}
    loaded_cfg_path: Path | None = None
    if os.path.lexists(cfg_path):
        checked_path = _assert_private_regular_file(cfg_path, "config.json")
        try:
            raw_parsed = json.loads(checked_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in config.json: {exc}") from exc
        if not isinstance(raw_parsed, dict):
            raise ValueError("config.json root must be a JSON object")
        _assert_no_plaintext_secret_keys(raw_parsed)
        file_data = raw_parsed
        loaded_cfg_path = checked_path

    allow_remote_raw = src_env.get("BROWSER_HUB_ALLOW_REMOTE_HUB")
    if allow_remote_raw is not None:
        allow_remote = _is_truthy(allow_remote_raw)
    else:
        raw_cfg_remote = file_data.get("allow_remote_hub", False)
        if not isinstance(raw_cfg_remote, bool):
            raise ValueError("config.json allow_remote_hub must be a boolean")
        allow_remote = raw_cfg_remote

    raw_hub_url = (src_env.get("BROWSER_HUB_URL") or "").strip() or str(
        file_data.get("hub_url") or DEFAULT_HUB_URL
    ).strip()
    hub_url = validate_hub_url(raw_hub_url, allow_remote=allow_remote)

    token_file = _normalize_optional_path(
        (src_env.get("BROWSER_HUB_TOKEN_FILE") or "").strip() or file_data.get("local_token_file")
    )
    external_cli = _normalize_optional_path(
        (src_env.get("BROWSER_HUB_EXTERNAL_CLI") or "").strip() or file_data.get("external_chromium_cli")
    )
    egress_cli = _normalize_optional_path(
        (src_env.get("BROWSER_HUB_EGRESS_CLI") or "").strip() or file_data.get("egress_pool_cli")
    )

    raw_owner_id = (src_env.get("BROWSER_HUB_OWNER_ID") or "").strip() or str(
        file_data.get("owner_id") or DEFAULT_OWNER_ID
    ).strip()
    owner_id = validate_owner_id(raw_owner_id)

    raw_channel = (
        (src_env.get("BROWSER_HUB_NOTIFY_CHANNEL") or "").strip()
        or str(
            file_data.get("notify_channel")
            or file_data.get("takeover_notify_channel")
            or DEFAULT_NOTIFY_CHANNEL
        ).strip()
    ).lower()
    if raw_channel not in VALID_NOTIFY_CHANNELS:
        raise ValueError(
            f"Invalid notify_channel {raw_channel!r}; expected one of {sorted(VALID_NOTIFY_CHANNELS)}"
        )

    raw_shot_dir = (src_env.get("BROWSER_HUB_SCREENSHOT_DIR") or "").strip() or str(
        file_data.get("screenshot_dir") or ""
    ).strip()
    screenshot_dir = (
        Path(os.path.expanduser(raw_shot_dir))
        if raw_shot_dir
        else (home_dir / ".cache" / "browser-hub" / "screenshots")
    )

    raw_engine = (
        (src_env.get("BROWSER_HUB_DEFAULT_ENGINE") or "").strip()
        or str(file_data.get("default_engine") or DEFAULT_ENGINE).strip()
    ).lower()
    if raw_engine not in VALID_ENGINES:
        raise ValueError(f"Invalid default_engine {raw_engine!r}; expected one of {sorted(VALID_ENGINES)}")

    raw_default_profile = (src_env.get("BROWSER_HUB_DEFAULT_PROFILE") or "").strip() or str(
        file_data.get("default_profile") or ""
    ).strip()
    default_profile: str | None = None
    if raw_default_profile:
        default_profile = validate_profile_name(raw_default_profile)
        if default_profile == "default":
            raise ValueError("default_profile must not be the pinned 'default' profile")

    upload_roots = _parse_config_str_tuple(file_data.get("upload_roots"), "upload_roots")
    max_upload_files = _parse_config_optional_int(file_data.get("max_upload_files"), "max_upload_files")
    max_upload_mb = _parse_config_optional_int(file_data.get("max_upload_mb"), "max_upload_mb")
    max_upload_total_mb = _parse_config_optional_int(file_data.get("max_upload_total_mb"), "max_upload_total_mb")
    upload_deny_names = _parse_config_str_tuple(
        file_data.get("upload_deny_names"), "upload_deny_names", allow_comma=True
    )
    upload_deny_paths = _parse_config_str_tuple(file_data.get("upload_deny_paths"), "upload_deny_paths")

    return BrowserHubConfig(
        hub_url=hub_url,
        allow_remote_hub=allow_remote,
        local_token_file=token_file,
        external_chromium_cli=external_cli,
        egress_pool_cli=egress_cli,
        owner_id=owner_id,
        notify_channel=raw_channel,
        screenshot_dir=screenshot_dir,
        default_engine=raw_engine,
        default_profile=default_profile,
        upload_roots=upload_roots,
        max_upload_files=max_upload_files,
        max_upload_mb=max_upload_mb,
        max_upload_total_mb=max_upload_total_mb,
        upload_deny_names=upload_deny_names,
        upload_deny_paths=upload_deny_paths,
        config_file=loaded_cfg_path,
        home_dir=home_dir,
    )


def load_local_token(
    config: BrowserHubConfig | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Load Hub `local.token` strictly enforcing non-symlink & 0600 permissions (fail-closed)."""
    src_env = os.environ if env is None else env
    cfg = config if config is not None else load_config(src_env)

    explicit_env = (src_env.get("BROWSER_HUB_TOKEN_FILE") or "").strip()
    explicit_path: Path | None = None
    if explicit_env:
        explicit_path = Path(os.path.expanduser(explicit_env))
    elif cfg.local_token_file:
        explicit_path = Path(os.path.expanduser(cfg.local_token_file))

    if explicit_path is not None:
        if not os.path.lexists(explicit_path):
            raise FileNotFoundError(f"Configured local.token file not found: {explicit_path}")
        checked = _assert_private_regular_file(explicit_path, "local.token")
        tok = checked.read_text(encoding="utf-8").strip()
        if not tok:
            raise ValueError("local.token file is empty")
        return tok

    candidates = (
        cfg.home_dir / ".config" / "browser-hub" / "local.token",
        cfg.home_dir / ".config" / "agy-live-browser" / "local.token",
    )
    for cand in candidates:
        if os.path.lexists(cand):
            checked = _assert_private_regular_file(cand, "local.token")
            tok = checked.read_text(encoding="utf-8").strip()
            if not tok:
                raise ValueError(f"local.token file is empty: {checked}")
            return tok

    raise FileNotFoundError(
        "local.token not found (checked ~/.config/browser-hub/local.token and ~/.config/agy-live-browser/local.token)"
    )


def build_clean_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build a strict allowlist subprocess environment.

    Keeps only safe base OS variables and prepends `$HOME/.local/bin:/usr/local/bin` to `PATH`.
    Automatically strips all proxy, linker, Python/shell injection, and engine-override env vars.
    """
    src = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}
    for key in SAFE_SUBPROCESS_ENV_KEYS:
        val = src.get(key)
        if val is not None and val != "":
            clean[key] = str(val)

    home = clean.get("HOME") or str(Path.home())
    clean["HOME"] = home

    existing_path = str(src.get("PATH") or "/usr/bin:/bin")
    desired_prefixes = [os.path.join(home, ".local", "bin"), "/usr/local/bin"]
    path_parts: list[str] = []
    seen: set[str] = set()
    for part in [*desired_prefixes, *existing_path.split(os.pathsep)]:
        if part and part not in seen:
            seen.add(part)
            path_parts.append(part)
    clean["PATH"] = os.pathsep.join(path_parts)
    return clean
