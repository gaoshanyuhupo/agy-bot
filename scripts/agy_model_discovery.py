#!/usr/bin/env python3
"""Discover canary models using the same CLI, environment and cwd as a real probe.

No host configuration, provider environment, or credentials are inferred or changed.
A failed or unparseable listing is an error, never a reason to skip a security probe.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import subprocess
from typing import Mapping, Sequence

CANARY_MODEL_PRIORITY = ("gemini-4-hydrogen-low", "gemini-4-carbon-low")
MODEL_DISCOVERY_TIMEOUT = 15.0
_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\-]*\Z")
_HEADERS = frozenset({"id", "model", "model id", "model_id", "slug"})
_DIAGNOSTIC_WORDS = frozenset({
    "error", "warning", "failed", "fatal", "unauthorized", "usage", "authentication",
    "login", "network", "please", "not",
})


class ModelDiscoveryError(RuntimeError):
    """An explicit failure to list or select a usable CLI model."""


@dataclass(frozen=True)
class ModelSelection:
    model: str
    available_models: tuple[str, ...]
    source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "model": self.model,
            "available_models": list(self.available_models),
            "selection_source": self.source,
        }


def _checked_model_id(value: object) -> str:
    if not isinstance(value, str) or not _MODEL_ID.fullmatch(value.strip()):
        raise ModelDiscoveryError("Invalid model identifier in agy models output")
    model_id = value.strip()
    if model_id.lower().rstrip(":") in _DIAGNOSTIC_WORDS:
        raise ModelDiscoveryError("Diagnostic text is not a model identifier")
    return model_id


def parse_agy_models(output: str) -> tuple[str, ...]:
    """Parse CLI ID/name rows (ANSI-safe), or an explicit JSON models inventory.

    The documented CLI emits two whitespace-aligned columns without a heading.
    Header/separator lines and bare slug rows are accepted, but arbitrary prose,
    unknown JSON schemas, and empty listings fail rather than inventing a model.
    Discovery order is retained so gateway-native fallback uses its first entry.
    """
    if not isinstance(output, str):
        raise ModelDiscoveryError("agy models output must be text")
    text = _ANSI_ESCAPE.sub("", output).strip()
    if not text:
        raise ModelDiscoveryError("agy models returned an empty model inventory")
    models: list[str] = []
    if text.startswith(("[", "{")):
        try:
            data = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise ModelDiscoveryError(f"Invalid JSON from agy models: {exc}") from exc
        if isinstance(data, dict):
            data = data.get("models")
        if not isinstance(data, list):
            raise ModelDiscoveryError("agy models JSON must be a model list or an object with a models list")
        for item in data:
            value = item.get("id") if isinstance(item, dict) else item
            models.append(_checked_model_id(value))
    else:
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line:
                continue
            if line.lower().rstrip(":") == "available models":
                continue
            if re.fullmatch(r"[-=+|\s]+", line):
                continue
            columns = re.split(r"\s{2,}|\t+", line, maxsplit=1)
            first = columns[0].strip()
            if len(columns) == 2 and first.lower() in _HEADERS:
                continue
            # Bare slugs can be a one-column listing, but ordinary prose cannot.
            if len(columns) == 1 and not re.search(r"[-._:/@+0-9]", first):
                raise ModelDiscoveryError(f"Unrecognized agy models row {line_number} (expected model ID/name columns)")
            try:
                models.append(_checked_model_id(first))
            except ModelDiscoveryError as exc:
                raise ModelDiscoveryError(f"Unrecognized agy models row {line_number} (expected model ID/name columns)") from exc
    unique = tuple(dict.fromkeys(models))
    if not unique:
        raise ModelDiscoveryError("agy models returned no usable model identifiers")
    return unique



def discover_agy_models(
    agy_bin: str,
    *,
    env: Mapping[str, str],
    cwd: str | Path,
    timeout: float = MODEL_DISCOVERY_TIMEOUT,
) -> tuple[str, ...]:
    """Run exactly ``[agy_bin, 'models']`` with the caller's invocation context."""
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ModelDiscoveryError(f"Model discovery timeout must be positive and finite, got {timeout!r}")
    cmd = [str(agy_bin), "models"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=dict(env),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ModelDiscoveryError(f"agy models discovery timed out after {timeout:g}s ({agy_bin})") from exc
    except (OSError, UnicodeError) as exc:
        raise ModelDiscoveryError(f"agy models discovery could not execute {agy_bin}: {type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        # CLI/provider diagnostics can contain credentials or an authenticated URL.
        # Report the exact failed phase/rc without copying untrusted process output.
        raise ModelDiscoveryError(
            f"agy models discovery failed with rc={proc.returncode} ({agy_bin}); "
            "check effective CLI authentication/provider connectivity"
        )
    try:
        return parse_agy_models(proc.stdout)
    except ModelDiscoveryError as exc:
        raise ModelDiscoveryError(f"agy models discovery parse failed ({agy_bin}): {exc}") from exc


def select_canary_model(
    available_models: Sequence[str],
    *,
    preferred_models: Sequence[str] = CANARY_MODEL_PRIORITY,
    override: str | None = None,
) -> ModelSelection:
    """Prefer hydrogen-low, then carbon-low, otherwise the first real inventory ID.

    An explicit override is intentional: it must be in the inventory and is never
    silently replaced by a fallback. No inherited model setting is used as one.
    """
    models = tuple(dict.fromkeys(_checked_model_id(model) for model in available_models))
    if not models:
        raise ModelDiscoveryError("Cannot select a canary model from an empty inventory")
    if override is not None:
        selected = _checked_model_id(override)
        if selected not in models:
            raise ModelDiscoveryError(f"Explicit canary model {selected!r} is not available in agy models inventory")
        return ModelSelection(selected, models, "explicit")
    for preferred in preferred_models:
        if preferred in models:
            return ModelSelection(preferred, models, "priority")
    return ModelSelection(models[0], models, "first-available")


def discover_canary_model(
    agy_bin: str,
    *,
    env: Mapping[str, str],
    cwd: str | Path,
    timeout: float = MODEL_DISCOVERY_TIMEOUT,
    preferred_models: Sequence[str] = CANARY_MODEL_PRIORITY,
    override: str | None = None,
) -> ModelSelection:
    return select_canary_model(
        discover_agy_models(agy_bin, env=env, cwd=cwd, timeout=timeout),
        preferred_models=preferred_models,
        override=override,
    )
