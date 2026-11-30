"""Neutral, pure-stdlib Browser Hub package (MCP Server + CLI + Adapters).

Provides unified, fail-closed control over:
- Hosted Camoufox Live Browser Hub (`CamoufoxAdapter`)
- Isolated External Chromium CLI (`ExternalChromiumAdapter`)
- Egress Node Pool CLI (`EgressPoolAdapter`)
"""

from __future__ import annotations

from .config import (
    BrowserHubConfig,
    ConfigSecurityError,
    build_clean_subprocess_env,
    load_config,
    load_local_token,
)
from .sanitizer import (
    DEFAULT_META_MAX_BYTES,
    DEFAULT_TEXT_MAX_BYTES,
    redact_secrets_and_paths,
    reject_cli_token_args,
    resolve_screenshot_path,
    sanitize_untrusted_text,
    validate_country_code,
    validate_hub_url,
    validate_navigation_url,
    validate_node_name,
    validate_owner_id,
    validate_profile_name,
    validate_proxy_args,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "BrowserHubConfig",
    "ConfigSecurityError",
    "DEFAULT_META_MAX_BYTES",
    "DEFAULT_TEXT_MAX_BYTES",
    "build_clean_subprocess_env",
    "load_config",
    "load_local_token",
    "redact_secrets_and_paths",
    "reject_cli_token_args",
    "resolve_screenshot_path",
    "sanitize_untrusted_text",
    "validate_country_code",
    "validate_hub_url",
    "validate_navigation_url",
    "validate_node_name",
    "validate_owner_id",
    "validate_profile_name",
    "validate_proxy_args",
]
