# syntax=docker/dockerfile:1

# Stage 1: Build Studio WebUI static bundle (outputs webui/dist only)
FROM node:22-slim AS webui-builder

WORKDIR /src/webui

COPY webui/package.json webui/package-lock.json ./
RUN npm ci

COPY webui/ ./
RUN npm run build

# Stage 2: Minimal non-root Python runtime (strict whitelist COPY, zero secrets)
FROM python:3.12-slim AS runtime

ARG INSTALL_CHANNELS_EXTRA=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/app \
    PYTHONPATH=/app \
    AGY_TG_WORKDIR=/app/workspace

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 agy \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /app --shell /bin/bash agy

WORKDIR /app

# Strict whitelist COPY — never COPY . . and never bake host-private/systemd/secrets
COPY pyproject.toml README.md ./
COPY bridge/ ./bridge/
COPY browser_hub/ ./browser_hub/
COPY studio/ ./studio/
COPY scripts/security_audit.py ./scripts/security_audit.py
COPY config/ ./config/
COPY hooks/ ./hooks/
COPY --from=webui-builder /src/webui/dist ./webui/dist

RUN if [ "${INSTALL_CHANNELS_EXTRA}" = "1" ]; then \
        pip install --no-cache-dir ".[studio,channels,feishu]"; \
    else \
        pip install --no-cache-dir ".[studio]"; \
    fi \
    && mkdir -p /app/workspace /app/.gemini/antigravity-cli /app/.config/agy-studio /app/.pi/agent /app/channels /var/lib/agy/bot-bus \
    && chown -R agy:agy /app /var/lib/agy

USER agy

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-m", "bridge.cli", "--help"]

CMD ["python", "/app/bridge/bridge.py"]
