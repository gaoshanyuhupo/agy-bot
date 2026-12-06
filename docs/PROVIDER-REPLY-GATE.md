# Provider-scoped reply preflight (Bridge)

## What it protects

Optional, **default off** preflight for Bridge `run_agy` task submissions (Telegram,
Web Studio and channel paths using this entrypoint), each same-model retry/model
fallback and the empty-reply continuation. At the configured threshold the Bridge
sends a native **bare `/compact`**, verifies its result, then sends the pending task
exactly once. It does not change model budgets, CLI iterations or gateway headers.

This is **not native CLI request-level enforcement**: one task's internal tool loop,
subagents, one-shot/bot-bus/scheduled isolated subprocesses and the dedicated
federation dispatcher do not pass through this guard. It cannot reset or prove the
reset of a provider's remote session/account lifetime counter.

## Configuration

Set these in the Bridge instance's environment, then apply the normal graceful
reload/deployment procedure. Do not copy repository code over divergent live files
without reviewing the drift. No credentials belong in these settings.

```dotenv
# Default: {} (disabled). Keys are exact configured gateway IDs, not model names.
AGY_TG_PROVIDER_MAX_REPLIES={"relay-example":80}
# Optional only for a native/non-gateway route with an explicitly known identity:
AGY_TG_NATIVE_MODEL_PROVIDERS={"exact-cli-model":"relay-example"}
```

- A gateway session's actual `_gateway_id` is authoritative, even if a model name
  looks like a different provider. Existing gateway resolution remains unchanged.
- Native routes require an **exact** effective CLI model mapping (or `"default"`
  for the CLI's unspecified default). Model substrings are never inferred.
- Gateway IDs are the IDs already configured in `AGY_TG_GATEWAYS_JSON` or
  `AGY_TG_GATEWAYS_FILE`; this feature does not create/change gateway credentials,
  URLs, wire protocols, transports or access policies.
- Limits must be positive JSON **integers**. Bool, strings, floats, zero, negative,
  NaN, duplicate keys and malformed/non-object JSON are rejected. Mapping values
  must reference a configured limit key. A nonempty invalid setting blocks task
  submission with a generic diagnostic; it does not silently disable the guard.
- Empty limits and empty native mapping leave legacy behavior unchanged. Remove
  a provider's key to disable its limit; `0`/`false` are invalid, not disable flags.
- Scope `auto_compact=false` or readonly/readonly_guest blocks at the threshold;
  it never skips the gate or escalates privileges to compact.

## Exact metric and threshold

`N` is a **transcript-derived proxy**, not the final upstream role/message count:

1. Count every `PLANNER_RESPONSE` after the latest valid, nonempty `DONE`
   `CHECKPOINT`, including tool-call-only planning responses.
2. Add **one summary reserve** for that checkpoint. Without a checkpoint the
   reserve is zero. Extra explicitly labelled synthetic `role=assistant` entries
   conservatively count too.
3. A response containing five parallel tool calls counts once; user inputs and
   tool-result records do not count. Replies made using previous models count.
4. Pending user input is not counted. Thus `N=79` with limit80 sends without
   reply-triggered compaction; `N=80` compacts before the next task. After a
   checkpoint, 78 planner responses + reserve1 =79; 79 + reserve1 =80.

The existing token preflight still applies below the reply threshold. For a
configured route, its existing token/step/cooldown rules are checked on the same
actual acquired session/CID and execution scope, and share the strict native
compaction proof path. Readonly/readonly_guest and disabled auto-compaction do
not gain token-triggered compaction; they still block at the reply threshold.

Native compaction may retain material that this transcript does not expose as
wire assistant messages. This approximation cannot certify a strict provider
message limit. The limit should include operational margin appropriate to the
provider, and cannot protect a long native tool loop within a single task.

## Verification and failure behavior

- Reads only the actual execution scope/CID's compact transcript using the
  existing UUID/path/no-symlink/regular-file protections. No transcript writes,
  summary fabrication, deletion, rewriting or fake counter reset.
- Missing/malformed/incomplete existing history, empty completed checkpoints,
  unknown transcript capability and histories beyond the 64MiB/4MiB-per-entry
  read bounds block rather than being counted as zero. Only a genuinely new
  session with no original or actual CID may start without history.
- Uses the **already acquired session** for both compact and task; it does not
  reacquire, switch provider, change trust/readonly/origin/worktree or use a stale
  session after compaction. There is one attempt, bounded to 120 seconds, per
  gate invocation. Compaction itself is exempt from recursive preflight.
- Null/SUCCESS status alone is not proof. Require a newly appended same-CID,
  `DONE`, nonempty, error-free checkpoint, an unchanged original byte prefix/inode,
  and no trailing history error. A checkpoint bearing `error` never resets `N`.
  Reply-triggered compaction requires a real decrease in `N` and `N < limit`.
  Token-only preflight still requires `N < limit`, but allows summary reserve1
  to remain1 when replies were already below the limit.
- ERROR/403/EOF/exception/timeout/cancel/preemption/no progress stays blocked;
  gate errors cannot become recovered success or ordinary model fallback.
  Empty-reply continuation failure is displayed as an error, not a success
  fallback summary. Diagnostics never echo upstream errors/URLs or raw settings.
- Bridge state stores only CID, byte length, hash, inode/device and an in-flight
  or failure boundary—not prompts/summaries/secrets. Evidence is persisted by
  CID with compatible scope mirrors: moving the same CID between Telegram/Web
  scopes, rebinding all scopes to another CID, or reloading cannot discard its
  failure fence. Recovery updates only that CID, not unrelated conversations.
  On reload, the count is rebuilt from the transcript and the saved evidence
  checks append-only continuity. A failed/interrupted checkpoint cannot silently
  unblock the next call. Missing evidence on first opt-in cannot retroactively
  detect historical tampering; that first baseline trusts the native transcript's
  valid structure.
- A later independently successful native `/compact` may repair a failed
  boundary. If the Bridge crashed mid-verification, the first retry fences off
  the interrupted operation; run manual `/compact` **after** that diagnostic.
  A changed/truncated/replaced history requires operator review or an explicitly
  chosen new conversation; the Bridge never rotates it automatically.
- On configured routes, existing manual/token `/compact` also requires fresh
  checkpoint proof; failures stay fenced. Unconfigured routes keep existing
  compaction and transient recovery behavior. Manual commands with instructions
  retain their CLI behavior (may continue); the **automatic gate always uses
  bare `/compact`**.

The native CLI owns compaction transactions. The Bridge does not roll back native
writes on failure and does not promise that native compaction retained every
original detail; it never edits history itself and checks prefix preservation.

## Offline verification

```bash
python3 -m unittest discover -s tests -p test_provider_reply_gate.py -v
```

Production gates require all six real-provider CLI hook E2E cases to execute;
`AGY_SKIP_REAL_AGY_E2E=1` is rejected, not accepted as a pass or skip receipt.
The runner discovers models from the same isolated CLI/environment used for each
probe (Hydrogen low, Carbon low, then the first available model). Authentication,
network or discovery failures remain explicit failures. Bridge scope does not run
the separate real-CLI hooks canary; production security scope requires it too.

Tests use synthetic histories, fake sessions, mocked transports and isolated state;
no provider/network credentials, real browser or live transcript is needed.
