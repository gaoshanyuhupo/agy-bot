# Controlled local file uploads

`browser_set_input_files` (MCP) and `browser-hub set-input-files` assign local
files to exactly one real file input, an existing native chooser, or a chooser
opened by an explicit trigger. Hidden file inputs are supported.

Uploads are **disabled by default**. Configure roots and quotas on both the
calling agent and the trusted execution service/SyncLiveBridge producer:

```bash
export BROWSER_HUB_UPLOAD_ROOTS=/srv/media-outbox
export BROWSER_HUB_MAX_UPLOAD_FILES=10
export BROWSER_HUB_MAX_UPLOAD_MB=100
export BROWSER_HUB_MAX_UPLOAD_TOTAL_MB=200
```

Roots are colon-separated absolute directories. Empty primary configuration
never falls back to a legacy value. Legacy `AGY_LIVE_BROWSER_UPLOAD_ROOTS`,
`AGY_LIVE_BROWSER_MAX_UPLOAD_FILES`, `AGY_LIVE_BROWSER_MAX_UPLOAD_MB`, and
`AGY_LIVE_BROWSER_MAX_UPLOAD_TOTAL_MB` are accepted when their primary variable
is absent. Invalid quota values log a fixed warning and use finite defaults.
Leading-zero quotas (for example `010`) are invalid and use the default.
File count is capped at 50; single-file and total limits are capped at 1024 MiB.
`BROWSER_HUB_MAX_UPLOAD_RESIDENT_MB` (staging resident quota) is capped at 2048 MiB.
By default, the staging resident quota is `min(1280 MiB, 2 * max_total_bytes)` so a
single 1024 MiB upload works out of the box, while two concurrent 1024 MiB uploads
require explicitly setting `BROWSER_HUB_MAX_UPLOAD_RESIDENT_MB=2048`.

When `BROWSER_HUB_UPLOAD_ROOTS` and `AGY_LIVE_BROWSER_UPLOAD_ROOTS` are absent
from the caller's environment, the CLI/adapter may fall back to optional
`upload_roots`, `max_upload_files`, `max_upload_mb`, and `max_upload_total_mb`
keys in the `0600` non-symlink `config.json` (an explicitly empty env var still
disables uploads, and invalid/empty quota env vars fall back to safe defaults
rather than `config.json`). Optional `upload_deny_names` and `upload_deny_paths`
keys in `config.json` are always monotonically merged with environment exclusions
and cannot be cleared by environment overrides. The local hub service remains
the final authoritative enforcer.

Sensitive directories, credentials, browser profiles, symlinks (including
ancestors), non-regular files, traversal, missing and empty files are rejected,
even beneath a broad root. Keep roots narrow and operator-controlled.

## Dynamic host-sensitive exclusions

Configure exclusions on **every policy-evaluating process**, including the
calling agent, trusted execution service and local SyncLiveBridge producer:

```bash
export BROWSER_HUB_UPLOAD_DENY_NAMES=pinned-acct-demo,private-workspace
export BROWSER_HUB_UPLOAD_DENY_PATHS=/srv/private-data:/opt/host-state
```

- `BROWSER_HUB_UPLOAD_DENY_NAMES` accepts comma- or `os.pathsep`-separated
  single file/directory components. Any component at any depth matching a name
  case-insensitively is denied. `pinned-acct-demo-public` does not match
  `pinned-acct-demo`.
- `BROWSER_HUB_UPLOAD_DENY_PATHS` accepts `os.pathsep`-separated absolute paths.
  A path equal to, or beneath, a denied path is rejected using exact component
  boundaries and filesystem case sensitivity, not string-prefix matching.
- Legacy `AGY_LIVE_BROWSER_UPLOAD_DENY_NAMES` and
  `AGY_LIVE_BROWSER_UPLOAD_DENY_PATHS` values are **merged**, not overridden;
  an empty primary exclusion cannot erase a legacy exclusion.
- Nonempty `AGY_LIVE_BROWSER_PINNED_PROFILE` and `BROWSER_HUB_PINNED_PROFILE`
  values automatically add denied names. Nonempty
  `AGY_LIVE_BROWSER_PINNED_PROFILE_DIR` and `GOOGLE_PROFILE_DIR` values
  automatically add denied absolute paths. All configured values are merged;
  no personal account name is embedded in the policy.
- Empty optional exclusion variables add nothing. Any nonempty malformed
  primary, legacy or pinned-profile exclusion disables uploads (`roots = ()`,
  `UPLOAD_DISABLED`), even if another source is valid. Empty list components,
  relative paths, traversal, NUL/control characters and invalid name components
  are rejected, with a fixed warning that never logs configuration values.
- Denials take priority over all allowed roots, including `/` and an explicitly
  allowed nested directory. The entire batch is checked before any source is
  opened, read, or passed to browser APIs. A standalone protected directory is
  denied even when there is no `*-profiles` ancestor.

## CLI

First inspect the existing session and use its explicit `session_gen`. Do not
restart a browser or release human takeover to upload.

```bash
browser-hub set-input-files --engine camoufox --session-gen 12 \
  --owner-id external-harness --selector 'input[type="file"]' \
  --json -- /srv/media-outbox/video.mp4

browser-hub set-input-files --engine external_chromium --profile work \
  --session-gen 12 --owner-id external-harness \
  --trigger-selector 'button.upload' --json -- /srv/media-outbox/video.mp4
```

For Telegram-owned sessions pass the correct `--bot`, positive private
`--user-id`, and `--source tg_cmd`; the live admin role and session ownership are
verified on the server. Local-token possession does not authorize impersonating
a Telegram owner. Never put credentials in arguments.

## MCP

```json
{
  "name": "browser_set_input_files",
  "arguments": {
    "engine": "camoufox",
    "session_gen": 12,
    "owner_id": "external-harness",
    "selector": "input[type=\"file\"]",
    "files": ["/srv/media-outbox/video.mp4"]
  }
}
```

Supply exactly one of `selector`, `chooser_id`, or `trigger_selector`. Selectors
must be CSS, not script/XPath/CLI expressions. File inputs must match exactly
one element and allow `multiple` when supplying more than one file. Chooser
capabilities are owner/session/page/navigation-bound, expire, and are consumed
at most once. Optional `timeout_ms` is a strict integer from 1 through 30000.

## Execution and trust boundaries

- Only literal loopback hubs (`127.0.0.1` / `::1`) accept path-only uploads.
  Remote hubs are rejected; no remote byte-transfer protocol is implied.
- The authenticated endpoint is `POST /internal/upload`, never a public upload
  route. The existing authenticated multipart Mini App upload remains separate.
- Camoufox uses the original hosted page under execution/takeover locks.
- External Chromium requires an **already attached, updated local
  SyncLiveBridge producer**. A generation/lease-bound job is delivered only to
  that producer's exact page token/navigation epoch. It does not start a
  browser, guess a CDP target, invoke an external upload CLI, or switch tabs.
  Older producers without upload identity support fail closed.
- The execution side revalidates policy, atomically opens every source
  component with `O_NOFOLLOW | O_NONBLOCK`, preflights the whole batch, then
  copies with streaming byte limits into private temporary snapshots. Only
  generic safe snapshot filenames (preserving a safe extension) reach the
  browser. Snapshots are removed in `finally` paths.
- Owner, role, generation, takeover and page/navigation bindings are checked
  before reads and at browser execution boundaries. The final guarded
  `set_input_files` / `set_files` invocation is the commit point. A file already
  handed to a website cannot be retracted by later revocation; a returned error
  after a driver/connection failure is not proof that a website received no
  bytes. Check website state before retrying.
- Responses expose counts and fixed error categories, not original filenames,
  host paths, file content or driver exception text.

## Offline verification

The upload suites use fake pages, choosers and HTTP/producer requests only. No
real browser launch or website upload is needed. Public-export tests conditionally
load the private exporter only when it exists; no test module installs a global
browser-import hook. Independent QA and approved deployment are still required
before production use.
