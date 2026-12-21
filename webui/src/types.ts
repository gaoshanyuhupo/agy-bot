export type UserRole = "admin" | "readonly";
export type AuthMode = "password" | "legacy";

export interface StudioSession {
  ok: boolean;
  authenticated: boolean;
  auth_mode?: AuthMode;
  bot: string;
  user_id: number;
  role: UserRole;
  auth_track: "password" | "telegram" | "magic_link";
  username?: string;
  must_change_password?: boolean;
  csrf_token: string;
  user?: {
    id: number;
    first_name?: string;
    last_name?: string;
    username?: string;
  };
}

export interface ApiErrorPayload {
  ok: false;
  source?: "studio_auth" | "upstream" | "studio_api";
  error: string;
  auth_mode?: AuthMode;
  retry_after?: number;
}

export interface BotRosterItem {
  handle: string;
  display_name: string;
  role: "coordinator" | "worker" | "peer" | string;
  driver?: string;
  online: boolean;
  busy: boolean;
  current_job: string | null;
  queue_depth: number;
  specialty: string;
  model_mode: string;
  effective_model: string;
  active_model: string;
  default_effort?: string;
  default_project: string;
  last_seen: number;
}

export interface BotsResponse {
  ok: boolean;
  readonly: boolean;
  total: number;
  online: number;
  busy: number;
  bots: BotRosterItem[];
}

export interface JobItem {
  job_id: string;
  group_id: string;
  label: string;
  from_bot: string;
  target_bot: string;
  status: "queued" | "running" | "done" | "error" | "cancelled" | string;
  project: string;
  model: string;
  effort: string;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  duration_sec: number | null;
  has_summary?: boolean;
  has_error?: boolean;
  error_code?: string;
}

export interface JobsResponse {
  ok: boolean;
  readonly: boolean;
  total: number;
  counts: Record<string, number>;
  jobs: JobItem[];
}

export interface JobDetail extends JobItem {
  cancel_requested?: boolean;
  progress?: string;
  prompt: string;
  result: string;
  error: string;
  truncated?: boolean;
  truncated_fields?: string[];
}

export interface JobDetailResponse {
  ok: boolean;
  job: JobDetail;
}

export interface JobDispatchAssignment {
  bot: string;
  prompt: string;
  label?: string;
  project?: string;
  model?: string;
  effort?: string;
}

export type JobDispatchPayload =
  | JobDispatchAssignment
  | { assignments: JobDispatchAssignment[] };

export interface JobDispatchResponse {
  ok: boolean;
  group_id: string;
  jobs: JobItem[];
}

export interface JobCancelResponse {
  ok: boolean;
  job_id: string;
  already_terminal: boolean;
  cancelled?: boolean;
  status: string;
  via_ipc?: boolean;
}

export interface JobRetryResponse {
  ok: boolean;
  retried_from: string;
  job_id: string;
  job: JobItem;
}

export interface ScheduleAvailableBot {
  handle: string;
  display_name: string;
  driver: string;
  instance_id: string;
  online: boolean;
}

export interface SystemTimerItem {
  unit: string;
  state: string;
  next_run_at: number | null;
  next_run_iso: string | null;
  next_run_local?: string | null;
  last_run_at: number | null;
  last_run_iso: string | null;
  last_run_local?: string | null;
  summary: string;
}

export interface ScheduleItem {
  id: string;
  name: string;
  enabled: boolean;
  read_only_cli?: boolean;
  schedule_type: string;
  schedule_expr: string;
  task_type: string;
  model: string;
  project: string;
  bot?: string;
  bot_handle?: string;
  bot_display_name?: string;
  bot_driver?: string;
  silent_if_empty?: boolean;
  prompt?: string;
  next_run_at: string | null;
  next_run_local: string | null;
  countdown: string;
  last_run_at: string | null;
  last_run_local: string | null;
  last_status: string;
  run_count: number;
  has_last_error?: boolean;
  last_error_code?: string;
}

export interface SchedulesResponse {
  ok: boolean;
  readonly: boolean;
  tz_label: string;
  total: number;
  active: number;
  paused: number;
  schedules: ScheduleItem[];
  available_bots?: ScheduleAvailableBot[];
  system_timers?: SystemTimerItem[];
}

export interface ScheduleCreatePayload {
  name: string;
  schedule_expr: string;
  task_type: "prompt" | "reminder";
  prompt: string;
  project?: string;
  model?: string;
  enabled?: boolean;
  silent_if_empty?: boolean;
  bot?: string;
}

export interface SchedulePatchPayload {
  name?: string;
  schedule_expr?: string;
  task_type?: "prompt" | "reminder";
  prompt?: string;
  project?: string;
  model?: string;
  enabled?: boolean;
  silent_if_empty?: boolean;
  bot?: string;
}

export interface ScheduleMutationResponse {
  ok: boolean;
  schedule: ScheduleItem;
}

export interface ScheduleDeleteResponse {
  ok: boolean;
  deleted: boolean;
  id: string;
}

export interface ScheduleRunResponse {
  ok: boolean;
  queued: boolean;
  schedule_id: string;
  bot: string;
}

export type StudioEventType =
  | "connected"
  | "job_updated"
  | "schedule_updated"
  | "bots_updated"
  | "federation_updated"
  | "gateways_updated"
  | "accounts_updated"
  | "workbench_state_updated"
  | "session_updated"
  | "room_message"
  | "room_typing"
  | "room_activity"
  | "attention_updated"
  | "resync_required"
  | "auth_error";

export interface SessionUpdatedEvent {
  ver: number;
  type: "session_updated" | "resync_required";
  cid?: string;
  bot?: string;
  source?: string;
  status?: string;
  busy?: boolean;
  updated_at?: number;
}

export interface StudioEventEnvelope {
  type: StudioEventType;
  seq?: number;
  data: Record<string, unknown>;
}

export type EventStreamStatus = "connecting" | "connected" | "reconnecting" | "disconnected";

export interface CostAgg {
  input_tokens: number;
  cache_read_tokens: number;
  output_tokens: number;
  total_tokens: number;
  calls: number;
  cache_hit_pct: number;
  cost_usd: number;
  nocache_usd: number;
  saved_usd: number;
  save_pct: number;
}

export interface DailyCostRow extends CostAgg {
  date: string;
  label: string;
}

export interface ModelCostRow extends CostAgg {
  family: string;
  label: string;
}

export interface QuotaGroup {
  name: string;
  buckets: {
    name: string;
    window: string;
    remaining_pct: number;
    reset_countdown: string;
  }[];
}

export interface AccountCostRow extends CostAgg {
  account_id: string;
  alias: string;
  plan_tier: string;
  plan_label: string;
}

export interface PlanCostRow extends CostAgg {
  plan_tier: string;
  plan_label: string;
  accounts: string[];
  account_count: number;
}

export type PlanTierId = "ultra" | "pro" | "enterprise" | "free" | "unknown" | string;

export type AccountSourceName = "identity" | "token" | "tier" | "quota" | "catalog";
export type AccountSourceOutcome =
  | "unknown" | "success" | "transient_error" | "auth_required" | "permission_denied"
  | "eligibility_blocked" | "verification_required" | "rate_limited" | "collector_unsupported" | "schema_error";
export type AccountSourceFreshness = "never" | "fresh" | "stale" | "invalidated";

export interface AccountSourceState {
  outcome: AccountSourceOutcome;
  freshness: AccountSourceFreshness;
  quality: "unknown" | "partial" | "complete";
  attempted_at: string;
  succeeded_at: string;
  observed_at: string;
  expires_at: string;
  next_attempt_at: string;
  safe_error_code: string;
  source_kind: string;
  source_version: string;
}

export type AccountSources = Record<AccountSourceName, AccountSourceState>;
export type AccountReceiptStatus = "started" | "joined" | "cached" | "cooldown" | "blocked";
export interface AccountRefreshReceipt {
  status: AccountReceiptStatus;
  next_attempt_at?: string;
  sources: Partial<Record<AccountSourceName, { status: AccountReceiptStatus; next_attempt_at?: string }>>;
}

export interface AccountQuotaFraction {
  state: "explicit" | "schema_default" | "missing" | "invalid";
  value?: number;
}

export interface AccountQuotaBucket {
  id: string;
  name: string;
  window: string;
  bucket_id?: string;
  display_name?: string;
  window_raw?: string;
  window_class?: string;
  fraction: AccountQuotaFraction;
  remaining_fraction: number | null;
  remaining_pct: number | null;
  reset_time: string | null;
  reset_at?: string | null;
  amount?: { value: number; unit?: string };
  model_ids?: string[];
  mapping_source?: string;
  observed_at?: string;
  disabled?: boolean;
}

export interface AccountQuotaGroup {
  name: string;
  group_id?: string;
  display_name?: string;
  mapping_evidence?: string;
  model_ids?: string[];
  buckets: AccountQuotaBucket[];
}

export interface AccountQuotaSummary {
  has_quota: boolean;
  fetched_at_iso: string;
  freshness?: AccountSourceFreshness;
  outcome?: AccountSourceOutcome;
  last_success_at?: string;
  gemini_5h_pct: number | null;
  gemini_5h_reset_at: string | null;
  gemini_weekly_pct: number | null;
  gemini_weekly_reset_at: string | null;
  claude_gpt_5h_pct: number | null;
  claude_gpt_5h_reset_at: string | null;
  claude_gpt_weekly_pct: number | null;
  claude_gpt_weekly_reset_at: string | null;
  groups: AccountQuotaGroup[];
}

export interface AccountTierFact {
  raw_id?: string;
  raw_name?: string;
  source_kind?: string;
  observed_at?: string;
}
export interface AccountTierState extends AccountTierFact {
  classification_state: "pending" | "failed" | "unrecognized" | "recognized";
  normalized_class: PlanTierId;
  effective_tier?: AccountTierFact;
  paid_tier?: AccountTierFact;
  license_tier?: AccountTierFact;
}

export type AccountEntitlement = "unknown" | "explicitly_allowed" | "explicitly_denied";
export interface AccountCatalogModel {
  id: string;
  display_name?: string;
  provenance: string;
  selectable?: boolean;
  disabled?: boolean;
  alias_of?: string;
  entitlement: AccountEntitlement;
  entitlement_evidence?: string;
  quota_bucket_refs?: string[];
  observed_at?: string;
}
export interface AccountCatalog {
  models: AccountCatalogModel[];
  entitlement: AccountEntitlement;
  observed_at?: string;
}

export interface WeeklyResetUtcConfig {
  weekday: number;
  hour: number;
  minute?: number;
}

export interface GoogleAccountItem {
  schema_version?: number;
  sources?: AccountSources;
  tier?: AccountTierState;
  catalog?: AccountCatalog;
  account_id: string;
  alias: string;
  email_masked: string;
  plan_tier: PlanTierId;
  plan_label: string;
  is_active: boolean;
  is_duplicate: boolean;
  duplicate_of: string | null;
  status: "ready" | "pending_login" | "logged_out" | string;
  auth_method?: string;
  is_host_adopted?: boolean;
  paid_tier_id?: string;
  current_tier_id?: string;
  last_checked_at?: string;
  last_error?: string;
  created_at?: string;
  updated_at?: string;
  quota_summary: AccountQuotaSummary;
  weekly_reset_utc?: WeeklyResetUtcConfig | null;
}

export interface PlanPoolMetric {
  accounts_with_data: number;
  total_remaining_fraction: number;
  avg_remaining_pct: number | null;
  max_remaining_pct: number | null;
  exhausted_count: number;
  earliest_reset_at: string | null;
}

export interface PlanTierQuotaSummary {
  plan_tier: PlanTierId;
  plan_label: string;
  unique_accounts: number;
  slot_count: number;
  duplicate_slots: number;
  account_ids: string[];
  pools: {
    gemini_5h: PlanPoolMetric;
    gemini_weekly: PlanPoolMetric;
    claude_gpt_5h: PlanPoolMetric;
    claude_gpt_weekly: PlanPoolMetric;
  };
}

export interface MultiPlanQuotaSummary {
  active_account_id: string | null;
  total_unique_accounts: number;
  total_slots: number;
  duplicate_slot_count: number;
  for_group?: boolean;
  tiers: PlanTierQuotaSummary[];
}

export interface AccountRecommendationBucket {
  model_group: "claude_gpt" | "gemini" | string;
  recommended: GoogleAccountItem | null;
  reason: string;
  candidates: GoogleAccountItem[];
}

export interface GoogleAccountsResponse {
  ok: boolean;
  active_account_id: string | null;
  accounts: GoogleAccountItem[];
  by_plan: MultiPlanQuotaSummary;
  recommendation: {
    claude_gpt: AccountRecommendationBucket;
    gemini: AccountRecommendationBucket;
  };
  quota_probe_disabled?: boolean;
  quota_probe_notice?: string;
  can_edit: boolean;
  updated_at: string;
}

export interface GoogleAccountAddPayload {
  account_id: string;
  alias?: string;
}

export interface GoogleAccountPatchPayload {
  alias?: string;
  weekly_reset_utc_weekday?: number;
  weekly_reset_utc_hour?: number;
  weekly_reset_utc_minute?: number;
}

export interface AccountQuotaTierStatus {
  sources?: AccountSources;
  receipt?: AccountRefreshReceipt;
  quota_ok: boolean;
  tier_ok: boolean;
  eligibility_blocked: boolean;
  quota_error?: string;
  tier_error?: string;
}

export interface GoogleAccountMutationResponse {
  ok: boolean;
  account?: GoogleAccountItem;
  account_id?: string;
  was_active?: boolean;
  quota_tier?: AccountQuotaTierStatus;
  snapshot: GoogleAccountsResponse;
}

export interface GoogleAccountActivateResponse {
  ok: boolean;
  previous_account_id: string | null;
  active_account_id: string;
  switched: boolean;
  account: GoogleAccountItem;
  recycle_results?: {
    handle: string;
    ok: boolean;
    status: number | string;
    recycled?: boolean;
    error?: string;
  }[];
  snapshot: GoogleAccountsResponse;
}

export interface GoogleAccountRefreshAllResponse {
  ok: boolean;
  quota_tier?: Record<string, AccountQuotaTierStatus>;
  all_succeeded: boolean;
  refreshed: GoogleAccountItem[];
  errors: Record<string, string>;
  snapshot: GoogleAccountsResponse;
}

export interface GoogleLoginFlowState {
  flow_id: string;
  account_id: string;
  alias: string;
  status: "awaiting_code" | "submitting" | "completed" | "cancelled" | "expired" | "failed" | string;
  created_at: number;
  expires_at: number;
  auth_url?: string;
  error: string;
  account?: GoogleAccountItem | null;
}

export interface GoogleLoginFlowResponse {
  ok: boolean;
  flow: GoogleLoginFlowState;
  snapshot?: GoogleAccountsResponse;
}

export interface CostsResponse {
  ok: boolean;
  readonly: boolean;
  scope: "all" | "agent" | "sched";
  tz_label: string;
  week_window: {
    start_local: string;
    end_local: string;
    remaining: string;
  };
  today: CostAgg;
  week: CostAgg;
  month: CostAgg;
  d7: CostAgg;
  d30: CostAgg;
  daily_14d: DailyCostRow[];
  by_model_week: ModelCostRow[];
  by_model_month: ModelCostRow[];
  by_account_month?: AccountCostRow[];
  by_plan_month?: PlanCostRow[];
  accounts_quota?: MultiPlanQuotaSummary;
  filter?: {
    account_id: string | null;
    plan_tier: string | null;
  };
  quota_groups: QuotaGroup[];
}

export type BrowserEngineId = "camoufox" | "external_chromium";
export type BrowserOwnerKind = "agy_bot" | "external_harness" | "human" | string;
export type BrowserTakeoverNotifyChannel = "telegram" | "webui" | "none" | string;
export type BrowserGooglePolicy = "dedicated_only" | "persistent_open" | "all_open" | string;

export interface BrowserHandbackRecord {
  session_gen?: number | null;
  takeover_gen?: number | null;
  released_source?: string;
  handback_note?: string;
  ts?: number | null;
}

export interface BrowserStatusResponse {
  ok: boolean;
  readonly: boolean;
  reachable: boolean;
  running: boolean;
  session_restricted?: boolean;
  engine_mode: string;
  engine?: BrowserEngineId | string;
  profile?: string | null;
  pinned?: boolean;
  egress?: string;
  os?: string;
  takeover?: boolean;
  takeover_reason?: string;
  manual_launch?: boolean;
  owner_bot?: string | null;
  owner_bot_id?: number | null;
  owner_kind?: BrowserOwnerKind;
  owner_id?: string | null;
  takeover_notify_channel?: BrowserTakeoverNotifyChannel | null;
  google_policy?: BrowserGooglePolicy;
  last_handback?: BrowserHandbackRecord | null;
  ai_busy?: boolean;
  url?: string;
  title?: string;
  vw?: number;
  vh?: number;
  quality_preset?: string;
  viewers?: number;
  tabs_count?: number;
  source?: string;
  error?: string;
}

export type BrowserStatusData = BrowserStatusResponse;

export interface BrowserEngineInfo {
  id: BrowserEngineId;
  label: string;
  available: boolean;
}

export interface BrowserEnginesResponse {
  ok: boolean;
  can_edit: boolean;
  engines: BrowserEngineInfo[];
  active_session: {
    running: boolean;
    engine_mode: string;
    engine: string;
    profile: string | null;
    egress: string;
    takeover: boolean;
    manual_launch: boolean;
    owner_bot: string | null;
    owner_bot_id: number | null;
    owner_kind?: BrowserOwnerKind;
    owner_id?: string | null;
    takeover_notify_channel?: BrowserTakeoverNotifyChannel | null;
    google_policy?: BrowserGooglePolicy;
  };
}

export interface BrowserBotItem {
  handle: string;
  display_name: string;
  role: "coordinator" | "worker" | "peer" | string;
  bot_id: number | null;
  online: boolean;
  busy: boolean;
  specialty: string;
}

export interface BrowserBotsResponse {
  ok: boolean;
  can_edit: boolean;
  total: number;
  bots: BrowserBotItem[];
  active_owner_bot: string | null;
  active_owner_bot_id: number | null;
  default_owner_bot: string | null;
  default_owner_bot_id: number | null;
  owner_kind?: BrowserOwnerKind;
  owner_id?: string | null;
  takeover_notify_channel?: BrowserTakeoverNotifyChannel | null;
  google_policy?: BrowserGooglePolicy;
}

export interface BrowserOwnerBotResponse {
  ok: boolean;
  owner_bot: string;
  owner_bot_id: number | null;
  running: boolean;
  session_gen?: number | null;
  takeover_gen?: number | null;
  engine?: string;
}

export interface BrowserProfileItem {
  engine: BrowserEngineId;
  name: string;
  pinned: boolean;
  persistent: boolean;
  allow_google: boolean;
  egress: string;
  proxy_bao_ref?: string | null;
  os?: string;
  locale?: string;
  lang?: string;
  tz?: string;
  window?: string | [number, number];
  mobile?: boolean;
  account?: string;
  source?: string;
  active: boolean;
  editable: boolean;
  deletable: boolean;
}

export interface BrowserProfilesResponse {
  ok: boolean;
  can_edit: boolean;
  camoufox_available: boolean;
  external_chromium_available: boolean;
  external_chromium_label: string;
  active_profile?: string | null;
  active_engine?: string | null;
  profiles: BrowserProfileItem[];
  by_engine: {
    camoufox: BrowserProfileItem[];
    external_chromium: BrowserProfileItem[];
  };
}

export interface BrowserProfileUpsertPayload {
  engine?: BrowserEngineId;
  name?: string;
  overwrite?: boolean;
  confirm_google_profile_change?: boolean;
  os?: string;
  locale?: string;
  lang?: string;
  tz?: string;
  window?: string;
  mobile?: boolean;
  persistent?: boolean;
  allow_google?: boolean;
  account?: string;
  proxy?: string | null;
  proxy_bao_ref?: string | null;
  egress_node?: string | null;
}

export interface BrowserProfileMutationResponse {
  ok: boolean;
  profile: BrowserProfileItem;
}

export interface BrowserProfileDeleteResponse {
  ok: boolean;
  engine: BrowserEngineId;
  deleted: string;
}

export interface BrowserLaunchPayload {
  engine: BrowserEngineId;
  profile?: string;
  url?: string;
  owner_bot?: string;
  manual_launch?: boolean;
  restart?: boolean;
}

export interface BrowserLaunchResponse {
  ok: boolean;
  engine: BrowserEngineId;
  state: Record<string, unknown>;
}

export interface BrowserStopResponse {
  ok: boolean;
  stopped: boolean;
  engine?: string;
  state?: Record<string, unknown>;
}

export interface BrowserTakeoverPayload {
  active: boolean;
  reason?: string;
  instruction?: string;
  handback_note?: string;
  expected_session_gen?: number;
  expected_takeover_gen?: number;
}

export interface BrowserTakeoverResponse {
  ok: boolean;
  owner_kind?: BrowserOwnerKind;
  owner_id?: string | null;
  last_handback?: BrowserHandbackRecord | null;
  state: Record<string, unknown>;
}

export interface EgressNodeItem {
  name: string;
  slug: string;
  ref: string;
  scheme: string;
  host: string;
  port: number | null;
  server: string;
  display: string;
  has_auth: boolean;
  provider: string;
  tag: string;
  exit_ip: string;
  country: string;
  region: string;
  city: string;
  isp: string;
  asn: string;
  ptr: string;
  mbps: string;
  latency_ms: string;
  status: string;
  drawn_at: string;
  verified_at: string;
  note: string;
  deletable: boolean;
}

export interface EgressNodesResponse {
  ok: boolean;
  can_edit: boolean;
  vault_ready: boolean;
  vault_error: string;
  draw_supported: boolean;
  prune_supported: boolean;
  draw_running: boolean;
  verify_running: number;
  nodes: EgressNodeItem[];
  total: number;
}

export interface EgressNodeCreatePayload {
  name?: string;
  slug?: string;
  proxy_url?: string;
  scheme?: string;
  host?: string;
  port?: number | string;
  username?: string;
  password?: string;
  note?: string;
}

export interface EgressNodeCreateResponse {
  ok: boolean;
  node: EgressNodeItem;
}

export interface EgressNodeDeleteResponse {
  ok: boolean;
  deleted: string;
}

export interface EgressJobItem {
  job_id: string;
  kind: "verify" | "draw" | "prune" | string;
  target: string;
  status: "queued" | "running" | "done" | "failed" | string;
  created_at: string;
  finished_at: string | null;
  result?: Record<string, unknown> | null;
  error?: string;
}

export interface EgressJobResponse {
  ok: boolean;
  job: EgressJobItem;
}

export interface EgressJobsResponse {
  ok: boolean;
  jobs: EgressJobItem[];
}

export interface EgressDrawPayload {
  country?: string;
  want?: number;
  max_tries?: number;
}

export interface EgressPrunePayload {
  dry_run?: boolean;
}

export interface OverviewResponse {
  ok: boolean;
  readonly: boolean;
  generated_at: number;
  viewer: {
    bot: string;
    user_id: number;
    role: UserRole;
    auth_track: string;
  };
  summary: {
    bots_total: number;
    bots_online: number;
    bots_busy: number;
    jobs_total: number;
    jobs_running: number;
    jobs_queued: number;
    jobs_error: number;
    schedules_total: number;
    schedules_active: number;
    today_cost_usd: number;
    today_tokens: number;
    today_cache_hit_pct: number;
    week_cost_usd: number;
    week_saved_usd: number;
    month_cost_usd: number;
  };
  browser: BrowserStatusResponse;
  recent_jobs: JobItem[];
}

export interface BrowserTabInfo {
  index: number;
  title: string;
  url: string;
  active?: boolean;
}

export interface LiveBrowserState {
  running: boolean;
  session_restricted?: boolean;
  restricted_reason?: string;
  engine_mode: string;
  engine?: BrowserEngineId | string;
  session_gen: number;
  takeover_gen: number;
  profile: string | null;
  pinned: boolean;
  egress: string;
  os: string;
  takeover: boolean;
  takeover_reason: string;
  manual_launch?: boolean;
  owner_bot?: string | null;
  owner_bot_id?: number | null;
  owner_kind?: BrowserOwnerKind;
  owner_id?: string | null;
  takeover_notify_channel?: BrowserTakeoverNotifyChannel | null;
  google_policy?: BrowserGooglePolicy;
  last_handback?: BrowserHandbackRecord | null;
  ai_status: string;
  ai_busy: boolean;
  url: string;
  title: string;
  vw: number;
  vh: number;
  tabs: BrowserTabInfo[];
  cursor?: {
    x?: number;
    y?: number;
    actor?: string;
    kind?: string;
    ts?: number;
  };
  quality_preset: "smooth" | "balanced" | "hd" | string;
  viewers: number;
}

export type NavTab =
  | "workspace"
  | "attention"
  | "schedules"
  | "bots"
  | "models"
  | "openbao"
  | "overview"
  | "settings"
  | "browser";

export type OpenBaoSource = "host_auto" | "custom" | "unconfigured";
export type OpenBaoAuthMode = "host_card" | "token" | "approle";

export interface OpenBaoConfigResponse {
  ok: boolean;
  enabled: boolean;
  source: OpenBaoSource;
  addr: string;
  kv_mount: string;
  gateway_path_prefix: string;
  auth_mode: OpenBaoAuthMode;
  auth_label: string;
  credential_configured: boolean;
  credential_hint: string;
  fallback_mode: "local_0600" | string;
  security_card_status: "reserved" | string;
  can_edit: boolean;
  host_auto_available?: boolean;
  bao_cli_available?: boolean;
  updated_at?: number | null;
}

export interface OpenBaoConfigUpdatePayload {
  enabled?: boolean;
  addr?: string;
  kv_mount?: string;
  gateway_path_prefix?: string;
  auth_mode?: OpenBaoAuthMode;
  auth_label?: string;
  token?: string;
  role_id?: string;
  secret_id?: string;
  clear_credentials?: boolean;
  reset_to_host_auto?: boolean;
}

export interface OpenBaoTestPayload {
  addr?: string;
  auth_mode?: OpenBaoAuthMode;
}

export interface OpenBaoTestResponse {
  ok: boolean;
  reachable: boolean;
  initialized: boolean | null;
  sealed: boolean | null;
  latency_ms: number;
  auth_verified?: boolean | null;
  message: string;
}

export type GatewayDialectId =
  | "new_api"
  | "cpa"
  | "openrouter"
  | "deepseek"
  | "zhipu"
  | "ark"
  | "litellm"
  | "openai_2api"
  | "openai_strict";

export type GatewayEffortMode = "body" | "model_paren" | "none";
export type GatewayMaxTokensField = "max_completion_tokens" | "max_tokens" | "omit";
export type GatewayCredentialKind = "api_key" | "api_key_env" | "server_cmd_readonly" | "none";
export type GatewaySecretBackend =
  | "openbao"
  | "local_0600"
  | "env"
  | "host_cmd_readonly"
  | "security_card"
  | "legacy_plaintext"
  | "none";

export interface GatewaySecretRefSummary {
  backend: string;
  kv_mount?: string;
  path?: string;
  slot?: string;
  version?: number | null;
  status?: string;
}

export interface GatewayItem {
  id: string;
  name: string;
  base_url: string;
  dialect: GatewayDialectId;
  enabled: boolean;
  credential_kind: GatewayCredentialKind;
  secret_backend: GatewaySecretBackend;
  has_api_key: boolean;
  api_key_hint: string;
  api_key_env: string;
  read_only_cmd: boolean;
  secret_ref_summary: GatewaySecretRefSummary | null;
  include_models: string[];
  exclude_models: string[];
  models: string[];
  supports_reasoning_effort: boolean;
  effort_mode: GatewayEffortMode;
  flatten_system_content: boolean;
  strip_stream_options: boolean;
  max_tokens_field: GatewayMaxTokensField;
  max_tokens_cap: number | null;
  adaptive_400_fallback: boolean;
  timeout_s: number;
  extra_headers: Record<string, string>;
  updated_at?: number | null;
}

export interface GatewaySecretStoreStatus {
  active_backend: "openbao" | "local_0600" | string;
  openbao_ready: boolean;
  fallback_mode: string;
  security_card_status: string;
  backends: { backend_id: string; priority: number; status: string }[];
}

export interface GatewaysListResponse {
  ok: boolean;
  can_edit: boolean;
  total: number;
  gateways: GatewayItem[];
  secret_store: GatewaySecretStoreStatus;
}

export interface GatewayMutationPayload {
  id?: string;
  name?: string;
  base_url?: string;
  dialect?: GatewayDialectId;
  enabled?: boolean;
  credential_kind?: "api_key" | "api_key_env" | "none";
  api_key?: string;
  api_key_env?: string;
  clear_api_key?: boolean;
  preferred_secret_backend?: "openbao" | "local_0600";
  include_models?: string[];
  exclude_models?: string[];
  models?: string[];
  supports_reasoning_effort?: boolean;
  effort_mode?: GatewayEffortMode;
  flatten_system_content?: boolean;
  strip_stream_options?: boolean;
  max_tokens_field?: GatewayMaxTokensField;
  max_tokens_cap?: number | null;
  adaptive_400_fallback?: boolean;
  timeout_s?: number;
  extra_headers?: Record<string, string>;
}

export interface GatewayMutationResponse {
  ok: boolean;
  gateway: GatewayItem;
  secret_backend: string;
  fallback_used?: boolean;
}

export interface GatewayDeleteResponse {
  ok: boolean;
  deleted: boolean;
  id: string;
  secret_deleted?: boolean;
}

export interface GatewayProbePayload {
  gateway_id?: string;
  base_url?: string;
  dialect?: GatewayDialectId;
  credential_kind?: "api_key" | "api_key_env" | "none";
  api_key?: string;
  api_key_env?: string;
  include_models?: string[];
  exclude_models?: string[];
  models?: string[];
  extra_headers?: Record<string, string>;
}

export interface GatewayProbeResponse {
  ok: boolean;
  reachable: boolean;
  http_status: number | null;
  latency_ms: number;
  endpoint: string;
  truncated?: boolean;
  discovered_models: string[];
  discovered_count: number;
  exposed_models: string[];
  exposed_count: number;
  message: string;
}

export interface SessionWorktreeInfo {
  active: boolean;
  worktree_id?: string;
  branch?: string;
  project_id?: string;
  reason?: string;
  created_at?: number;
  dirty_count?: number;
  commits_ahead?: number;
  busy?: boolean;
}

export interface SessionChildRunItem {
  job_id: string;
  bot: string;
  worker_cid: string;
  label: string;
  status: string;
  project_id: string;
  updated_at: number;
  tainted: boolean;
}

export interface SessionSummaryItem {
  cid: string;
  title: string;
  auto_title?: string;
  title_source?: "auto" | "human_intent" | "fallback" | string;
  preview: string;
  updated_at: string;
  project_id: string;
  source: string;
  source_kind?: string;
  source_label?: string;
  bot: string;
  busy: boolean;
  worktree?: SessionWorktreeInfo | null;
  child_count?: number;
  child_runs?: SessionChildRunItem[];
}

export interface SessionsResponse {
  ok: boolean;
  total: number;
  sessions: SessionSummaryItem[];
}

export type AttachmentKind =
  | "image"
  | "pdf"
  | "document"
  | "code"
  | "audio"
  | "video"
  | "archive";

export interface ChatAttachmentItem {
  id: string;
  name: string;
  kind: AttachmentKind | string;
  mime?: string;
  size?: number;
  size_label?: string;
  preview_url: string;
}

export interface UploadAttachmentResponse {
  ok: boolean;
  attachment: ChatAttachmentItem;
}

export interface ChatToolCall {
  name: string;
  duration_seconds?: number | null;
  active?: boolean;
}

export type ExecutionMode = "queue" | "interrupt";

export interface ChatMessageItem {
  id: string;
  role: "user" | "assistant";
  content: string;
  attachments?: ChatAttachmentItem[];
  context_files?: string[];
  thinking?: string;
  tool_calls?: ChatToolCall[];
  status?: string;
  truncated?: boolean;
  created_at?: string;
  byte_offset?: number;
  execution_mode?: ExecutionMode;
  interrupted_prev?: boolean;
}

export interface SessionMessagesResponse {
  ok: boolean;
  cid: string;
  messages: ChatMessageItem[];
  has_more: boolean;
  next_before: number | null;
  total_returned: number;
}

export interface ModelOption {
  id: string;
  label: string;
}

export interface ProjectOption {
  id: string;
  name: string;
}

export interface ModelsResponse {
  ok: boolean;
  bot: string;
  active_model: string;
  effective_model?: string;
  model_mode?: string;
  default_effort?: string;
  default_project: string;
  efforts: string[];
  models: ModelOption[];
  projects: ProjectOption[];
  ipc_online: boolean;
}

export interface ChatSendPayload {
  bot?: string;
  prompt: string;
  cid?: string | null;
  project?: string | null;
  model?: string | null;
  effort?: string | null;
  sync_tg?: boolean;
  worktree?: boolean;
  attachments?: string[];
  context_files?: string[];
  execution_mode?: ExecutionMode;
}

export interface ActiveSessionTurnResponse {
  ok: boolean;
  active: boolean;
  cid: string;
  bot?: string;
  turn_id?: string;
  source?: "tg" | "web" | string;
  status?: string;
  prompt_preview?: string;
}

export interface ChatSendResponse {
  ok: boolean;
  turn_id: string;
  bot: string;
  cid: string | null;
  status: string;
  display_prompt?: string;
  attachments?: ChatAttachmentItem[];
  context_files?: string[];
  execution_mode?: ExecutionMode;
  interrupted_turn_id?: string | null;
  worktree?: SessionWorktreeInfo | null;
}

export interface ChatAbortResponse {
  ok: boolean;
  turn_id: string;
  aborted: boolean;
  bot: string;
}

// Phase B M1: Workspace Files, Git Diff & Undo/Redo
export interface WorkspaceProjectItem {
  id: string;
  name: string;
  is_git: boolean;
}

export interface ProjectsResponse {
  ok: boolean;
  projects: WorkspaceProjectItem[];
}

export interface FileTreeNode {
  name: string;
  path: string;
  type: "dir" | "file";
  size: number | null;
  has_children?: boolean;
  children?: FileTreeNode[];
}

export interface FileTreeResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  dir: string;
  truncated: boolean;
  total: number;
  entries: FileTreeNode[];
}

export interface FileContentResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  path: string;
  is_binary: boolean;
  size: number;
  language: string;
  content: string;
  lines: number;
  truncated: boolean;
}

export interface GitDiffFileEntry {
  path: string;
  status: string;
  staged: string;
}

export interface FileDiffResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  is_git: boolean;
  scope: "all" | "staged" | "unstaged";
  path: string;
  files: GitDiffFileEntry[];
  diff: string;
  truncated: boolean;
}

export interface UndoCheckpointChange {
  path: string;
  action: string;
}

export interface UndoCheckpointItem {
  entry_id: string;
  ts: number;
  cid: string;
  project_id: string;
  worktree_id?: string | null;
  prompt: string;
  truncated: boolean;
  changes_count: number;
  changes: UndoCheckpointChange[];
  is_top: boolean;
}

export interface UndoCheckpointsResponse {
  ok: boolean;
  ipc_online: boolean;
  bot: string;
  undo_stack: UndoCheckpointItem[];
  redo_stack: UndoCheckpointItem[];
}

export interface UndoActionResponse {
  ok: boolean;
  action: "undo" | "redo";
  bot: string;
  entry_id: string;
  cid: string;
  project_id: string;
  worktree_id?: string | null;
  applied: UndoCheckpointChange[];
  remaining_undo: number;
  remaining_redo: number;
}

export interface CheckpointDiffFileItem {
  path: string;
  action: string;
  is_binary: boolean;
  added: number;
  deleted: number;
  diff: string;
  truncated: boolean;
  missing_blob?: boolean;
}

export interface CheckpointDiffResponse {
  ok: boolean;
  bot: string;
  entry_id: string;
  ts: number;
  cid: string;
  project_id: string;
  worktree_id?: string | null;
  prompt: string;
  added: number;
  deleted: number;
  files: CheckpointDiffFileItem[];
  diff: string;
  truncated: boolean;
}

export interface WorktreeSummaryItem {
  worktree_id: string;
  project_id: string;
  branch: string;
  cid: string;
  bot: string;
  dirty_count: number;
  commits_ahead: number;
  busy: boolean;
  created_at: number;
}

export interface WorktreesResponse {
  ok: boolean;
  project_id: string;
  is_git: boolean;
  worktrees: WorktreeSummaryItem[];
}

export interface WorktreeCleanupResponse {
  ok: boolean;
  project_id: string;
  worktree_id: string;
  branch: string;
  branch_deleted: boolean;
  cleaned: boolean;
}

export interface GitStatusResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  is_git: boolean;
  branch: string;
  detached: boolean;
  upstream: string;
  ahead: number;
  behind: number;
  staged: string[];
  unstaged: string[];
  untracked: string[];
  is_protected_branch: boolean;
  has_remote: boolean;
  gh_available: boolean;
}

export interface GitCommitPayload {
  project_id: string;
  worktree_id?: string | null;
  message: string;
  stage_mode: "all" | "staged" | "paths";
  paths?: string[];
}

export interface GitCommitResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  commit_sha: string;
  full_sha: string;
  branch: string;
  files_committed: string[];
}

export interface GitPushPayload {
  project_id: string;
  worktree_id?: string | null;
  confirm_protected?: boolean;
}

export interface GitPushResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  remote: string;
  branch: string;
  output: string;
}

export interface GitPrPayload {
  project_id: string;
  worktree_id?: string | null;
  title: string;
  body?: string;
  base?: string;
  draft?: boolean;
}

export interface GitPrResponse {
  ok: boolean;
  project_id: string;
  worktree_id?: string | null;
  pr_url: string;
  head: string;
  base: string;
  draft: boolean;
}

// Phase B M1: Bot Team Control Plane
export interface BotSkillItem {
  name: string;
  scope: string;
  description: string;
}

export interface BotMcpServerItem {
  name: string;
  transport: string;
  enabled: boolean;
}

export interface BotConfigResponse {
  ok: boolean;
  ipc_online: boolean;
  can_edit: boolean;
  handle: string;
  display_name: string;
  role: string;
  specialty: string;
  model_mode: "default" | "follow" | "custom";
  configured_model: string;
  effective_model: string;
  dm_model: string;
  env_default_model: string;
  default_effort: string;
  default_project: string;
  efforts: string[];
  models: ModelOption[];
  projects: ProjectOption[];
  skills: BotSkillItem[];
  mcp_servers: BotMcpServerItem[];
  busy: boolean;
  queue_depth: number;
}

export interface BotConfigPatchPayload {
  model_mode?: "default" | "follow" | "custom";
  model?: string;
  default_effort?: string;
  default_project?: string;
}

export interface BotReloadResponse {
  ok: boolean;
  bot: string;
  scheduled: boolean;
  self_check: string;
  cooldown_sec?: number;
}

export type BotProfileDocName = "SOUL.md" | "RULES.md" | "MEMORY.md";

export interface BotSkillsPolicy {
  mode: "allowlist" | "all";
  enabled_catalog_skills: string[];
}

export interface BotProfileSkillItem {
  slug: string;
  name: string;
  scope: string;
  description: string;
  size_bytes: number;
  updated_at: number;
  owner?: string;
  enabled?: boolean;
}

export interface BotTeamMemoryRow {
  handle: string;
  project: string;
  observations_count: number;
  summaries_count: number;
  instincts_count: number;
}

export interface BotMemoryStats {
  memory_project: string;
  memory_scope: "isolated" | "coordinator_all" | string;
  observations_count: number;
  summaries_count: number;
  instincts_count: number;
  active_instincts_preview: string;
  team_memory?: BotTeamMemoryRow[];
  total_observations?: number;
  total_summaries?: number;
  total_instincts?: number;
}

export interface BotProfileResponse {
  ok: boolean;
  ipc_online: boolean;
  can_edit: boolean;
  handle: string;
  role: string;
  rev: number;
  max_doc_bytes: number;
  specialty: string;
  memory_project: string;
  memory_scope: string;
  updated_at: number;
  updated_by: string;
  docs: Record<BotProfileDocName, string>;
  doc_bytes: Record<BotProfileDocName, number>;
  skills_policy: BotSkillsPolicy;
  own_skills: BotProfileSkillItem[];
  catalog_skills: BotProfileSkillItem[];
  team_skills: BotProfileSkillItem[];
  effective_skills: BotProfileSkillItem[];
  memory_stats: BotMemoryStats;
}

export interface BotProfileUpdatePayload {
  expected_rev: number;
  doc?: BotProfileDocName;
  content?: string;
  docs?: Partial<Record<BotProfileDocName, string>>;
  skills_policy?: BotSkillsPolicy;
  specialty?: string;
}

export interface BotSkillDetailResponse {
  ok: boolean;
  handle: string;
  slug: string;
  rev: number;
  name: string;
  description: string;
  content: string;
  size_bytes: number;
  max_doc_bytes: number;
  can_edit: boolean;
}

export interface BotSkillPutPayload {
  expected_rev: number;
  content: string;
}

export interface BotSkillDeleteResponse {
  ok: boolean;
  deleted: boolean;
  handle: string;
  slug: string;
  rev: number;
}

export interface TeamMemberDetail {
  id: string;
  display_name: string;
  source: "local" | "pi" | "federation";
  kind: string;
  role?: string;
  online: boolean;
  can_receive: boolean;
  can_mention: boolean;
  disabled_reason?: string;
}

// Phase B M2: Web Multi-Bot Chat Rooms, Unified Attention Queue & Multi-Pane Workbench
export interface RoomSummary {
  room_id: string;
  title: string;
  topic: string;
  team_id?: string;
  team_bound?: boolean;
  mode?: "tg_mirror" | "web_room";
  mirror_bound?: boolean;
  default_bot?: string;
  participants?: string[];
  mentionable_bots?: string[];
  participant_details?: TeamMemberDetail[];
  created_at: number;
  updated_at: number;
  last_seq: number;
  message_count: number;
}

export interface RoomsResponse {
  ok: boolean;
  total: number;
  max_rooms: number;
  rooms: RoomSummary[];
}

export type RoomMessageStageTag = "ack" | "dispatch" | "delivery" | "error" | "reply";

export interface RoomMessageItem {
  seq: number;
  msg_id: string;
  room_id: string;
  ts: number;
  sender_type: "human" | "bot" | "system";
  sender: string;
  sender_role?: string;
  source?: "tg" | "web" | string;
  stage_tag?: RoomMessageStageTag | string;
  job_id?: string;
  content: string;
  attachments?: ChatAttachmentItem[];
  context_files?: string[];
  truncated?: boolean;
  mentions: string[];
  chain_id: string;
  hop: number;
  status: string;
  blocked_reason: string;
}

export interface RoomActivityBotItem {
  handle: string;
  display_name: string;
  role: string;
  state: "thinking" | "running" | "queued" | "idle" | string;
  stage_label: string;
  current_job_id: string | null;
  current_job_label?: string;
  queue_depth?: number;
  started_at: number | null;
  elapsed_s: number;
}

export interface RoomActivityJobItem {
  job_id: string;
  group_id: string;
  bot: string;
  from_bot: string;
  label: string;
  status: "queued" | "running" | "done" | "failed" | "cancelled" | string;
  progress?: string;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  duration_s: number | null;
}

export interface RoomActivityDispatchInfo {
  phase: string;
  target_bots: string[];
  dispatched_at: number;
  stage_label?: string;
}

export interface RoomActivityResponse {
  ok: boolean;
  room_id: string;
  mode?: "tg_mirror" | "web_room" | string;
  mirror_bound: boolean;
  server_ts?: number;
  active_bots: RoomActivityBotItem[];
  recent_jobs: RoomActivityJobItem[];
  recent_dispatch?: RoomActivityDispatchInfo | null;
}

export interface RoomMessagesResponse {
  ok: boolean;
  room: RoomSummary;
  room_id: string;
  latest_seq: number;
  total: number;
  messages: RoomMessageItem[];
}

export interface RoomCreateResponse {
  ok: boolean;
  room: RoomSummary;
}

export interface RoomSendResponse {
  ok: boolean;
  mode?: "tg_mirror" | "web_room";
  mirror_bound?: boolean;
  team_id?: string;
  routed?: boolean;
  warning?: string;
  failed_bots?: string[];
  execution_mode?: ExecutionMode;
  message: RoomMessageItem;
  dispatched_bots: string[];
  external_jobs?: {
    agent_id: string;
    job_id: string;
    dispatch_mode: string;
    status: string;
  }[];
  blocked_bots: string[];
  blocked_reason: string;
}

export interface RoomLiveEvent {
  ver: number;
  type:
    | "room_message"
    | "room_typing"
    | "room_activity"
    | "job_updated"
    | "bots_updated"
    | "resync_required";
  room_id?: string;
  bot?: string;
  from_bot?: string;
  display_name?: string;
  role?: string;
  typing?: boolean;
  busy?: boolean;
  phase?: string;
  target_bots?: string[];
  job_id?: string;
  group_id?: string;
  status?: string;
  label?: string;
  stage_label?: string;
  duration_s?: number | null;
  queue_depth?: number;
  source?: string;
  ts?: number;
  message?: RoomMessageItem;
}

export type AttentionKind = "plan" | "action" | "undo_force" | "browser_takeover";
export type AttentionRiskLevel = "medium" | "high";
export type AttentionStatus = "pending" | "approved" | "rejected" | "expired";

export interface AttentionItem {
  item_id: string;
  kind: AttentionKind;
  risk_level: AttentionRiskLevel;
  status: AttentionStatus;
  readonly_signal?: boolean;
  title: string;
  summary: string;
  origin?: string;
  page_title?: string;
  takeover_reason?: string;
  owner_kind?: BrowserOwnerKind;
  owner_id?: string | null;
  takeover_notify_channel?: BrowserTakeoverNotifyChannel | null;
  bot: string;
  cid: string;
  project_id: string;
  room_id: string;
  created_at: number;
  expires_at: number | null;
  decided_at: number | null;
  decided_by: string | null;
  decision_note?: string;
}

export interface AttentionResponse {
  ok: boolean;
  total: number;
  pending_count: number;
  has_browser_takeover: boolean;
  items: AttentionItem[];
}

export interface AttentionDecideResponse {
  ok: boolean;
  item: AttentionItem;
  decision: "approved" | "rejected";
  notify?: {
    notified: boolean;
    bot?: string;
    reason?: string;
  };
}

export type PaneKind = "chat" | "room" | "jobs_attention" | "files" | "browser";

export interface WorkbenchPaneConfig {
  id: string;
  kind: PaneKind;
  bot?: string;
  project?: string;
  roomId?: string;
}

export interface WorkbenchLayoutPrefs {
  paneCount: 1 | 2 | 3 | 4;
  layoutMode: "1" | "2" | "3" | "4";
  panes: WorkbenchPaneConfig[];
}

export interface WorkbenchCustomProjectItem {
  id: string;
  name: string;
  createdAt?: number;
}

export interface WorkbenchSidebarState {
  customProjects: WorkbenchCustomProjectItem[];
  projectRenames: Record<string, string>;
  hiddenProjectIds: string[];
  hiddenSessionCids: string[];
  pinnedSessionCids: string[];
  archivedSessionCids: string[];
  unreadSessionCids: string[];
  sessionRenames: Record<string, string>;
  showArchived: boolean;
}

export interface WorkbenchStateResponse {
  ok: boolean;
  version: number;
  updated_at: number | null;
  state: WorkbenchSidebarState;
  can_edit: boolean;
}

export interface WorkbenchStateUpdatePayload {
  expected_version?: number;
  state: WorkbenchSidebarState;
}

export type BrowserOwner = "none" | "tab" | "drawer" | `pane:${string}`;

// External Agent Bidirectional Federation Control Plane
export type FederationAgentKind =
  | "hermes_local"
  | "hermes_remote"
  | "muse_remote"
  | "http_a2a"
  | "pull_worker"
  | "agy_local"
  | "mcp_inbound_only";

export interface FederationAgentCapabilities {
  coordinator_peer: boolean;
  host_server_invoke: boolean;
  allowed_teams: string[];
  can_dispatch: boolean;
  can_receive: boolean;
}

export interface FederationAgentItem {
  agent_id: string;
  display_name: string;
  kind: string;
  driver: string;
  profile: string;
  endpoint_url: string;
  secret_ref: string;
  has_secret_ref?: boolean;
  transport: string;
  capabilities: FederationAgentCapabilities;
  trust_level: string;
  enabled: boolean;
  revoked: boolean;
  active_token_count: number;
  has_active_token: boolean;
  metadata?: Record<string, unknown>;
  created_at?: number;
  updated_at?: number;
}

export interface FederationTeamItem {
  team_id: string;
  display_name: string;
  description?: string;
  leader_agent_id: string;
  co_leaders: string[];
  members: string[];
  metadata?: Record<string, unknown>;
  leader_can_dispatch?: boolean | null;
  warnings?: string[];
  room_id?: string;
  room_mode?: "tg_mirror" | "web_room";
  mirror_bound?: boolean;
  is_default?: boolean;
  builtin?: boolean;
  member_details?: TeamMemberDetail[];
  created_at?: number;
  updated_at?: number;
}

export interface FederationHubHealth {
  ok: boolean;
  reachable: boolean;
  status: string;
  service: string;
  reason?: string;
  http_status?: number;
  latency_ms: number | null;
  checked_at: string;
}

export interface FederationHubConfig {
  loopback_valid: boolean;
  host: string;
  port: number;
  public_url: string;
  loopback_mcp_url: string;
  mcp_url: string;
}

export interface FederationOverviewResponse {
  ok: boolean;
  can_edit: boolean;
  agents: FederationAgentItem[];
  teams: FederationTeamItem[];
  counts: {
    agents_total: number;
    agents_enabled: number;
    agents_revoked: number;
    agents_coordinator_peer: number;
    agents_host_invoke: number;
    teams_total: number;
  };
  hub_health: FederationHubHealth;
  hub_config: FederationHubConfig;
  updated_at: string;
}

export interface FederationAgentCreatePayload {
  agent_id: string;
  display_name?: string;
  kind: FederationAgentKind;
  driver?: string;
  profile?: string;
  endpoint_url?: string;
  secret_ref?: string;
  transport?: string;
  capabilities?: Partial<FederationAgentCapabilities>;
  trust_level?: string;
  enabled?: boolean;
  metadata?: Record<string, unknown>;
  overwrite?: boolean;
  mint_token?: boolean;
  token_label?: string;
}

export interface FederationAgentPatchPayload {
  display_name?: string;
  kind?: FederationAgentKind;
  driver?: string;
  profile?: string;
  endpoint_url?: string;
  secret_ref?: string;
  transport?: string;
  capabilities?: Partial<FederationAgentCapabilities>;
  trust_level?: string;
  enabled?: boolean;
  revoked?: boolean;
  metadata?: Record<string, unknown>;
}

export interface FederationAgentMutationResponse {
  ok: boolean;
  agent: FederationAgentItem;
  token?: string;
  token_id?: string;
  token_created_at?: number;
}

export interface FederationTokenResponse {
  ok: boolean;
  agent_id: string;
  token_id: string;
  token: string;
  revoked_previous?: number;
  created_at: number;
  agent?: FederationAgentItem | null;
}

export interface FederationTeamCreatePayload {
  team_id: string;
  display_name?: string;
  description?: string;
  leader_agent_id?: string;
  co_leaders?: string[];
  members?: string[];
  metadata?: Record<string, unknown>;
  overwrite?: boolean;
}

export interface FederationTeamPatchPayload {
  display_name?: string;
  description?: string;
  leader_agent_id?: string;
  co_leaders?: string[];
  members?: string[];
  metadata?: Record<string, unknown>;
}

export interface FederationTeamMutationResponse {
  ok: boolean;
  team: FederationTeamItem;
  leader_can_dispatch: boolean | null;
  warnings: string[];
}

export interface FederationAuditEntry {
  ts?: number;
  event?: string;
  actor_id?: string;
  action?: string;
  outcome?: string;
  http_status?: number;
  reason?: string;
  detail?: Record<string, unknown>;
}

export interface FederationAuditResponse {
  ok: boolean;
  entries: FederationAuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

// External Agent Federation Workbench
export type FederationRuntimeStatus = "online" | "stale" | "offline" | "disabled" | "revoked";
export type FederationDispatchMode = "pull" | "push" | "inbound_only" | "local_only";
export type FederationTimelineSource = "studio" | "telegram" | "bus" | "pull";

export interface FederationPullQueueCounts {
  queued: number;
  claimed: number;
  done: number;
  error: number;
  cancelled: number;
  total: number;
}

export interface FederationBusJobCounts {
  queued: number;
  running: number;
  done: number;
  error: number;
  cancelled: number;
  total: number;
}

export interface FederationWorkbenchAgentItem extends FederationAgentItem {
  runtime_status: FederationRuntimeStatus;
  adapter_type: string;
  dispatch_mode: FederationDispatchMode;
  can_dispatch: boolean;
  dispatch_disabled_reason?: string;
  pull_queue_counts: FederationPullQueueCounts;
  bus_job_counts: FederationBusJobCounts;
  leader_events_count: number;
  last_activity_at: number | null;
  last_heartbeat_at?: number | null;
  last_heartbeat_action?: string;
}

export interface FederationWorkbenchResponse {
  ok: boolean;
  agents: FederationWorkbenchAgentItem[];
  hub_config: FederationHubConfig;
  can_edit: boolean;
  role: UserRole | string;
  updated_at: string;
}

export interface FederationTimelineJobItem {
  job_id: string;
  status: "queued" | "claimed" | "running" | "done" | "error" | "cancelled" | string;
  source: FederationTimelineSource;
  stores: string[];
  bridged: boolean;
  label: string;
  from_actor: string;
  team_id: string;
  group_id: string;
  project_id?: string;
  conversation_id?: string;
  conversation_title?: string;
  display_prompt?: string;
  context_turns?: number;
  prompt: string;
  result_text: string;
  error: string;
  cancel_reason: string;
  created_at: number | null;
  started_at: number | null;
  claimed_at: number | null;
  finished_at: number | null;
  elapsed_s: number | null;
  is_active: boolean;
  can_cancel: boolean;
}

export interface FederationPullInboxItem {
  job_id: string;
  status: string;
  source: FederationTimelineSource;
  label: string;
  prompt_preview: string;
  created_at: number | null;
  claimed_at: number | null;
  can_cancel: boolean;
}

export interface FederationLeaderEventSummary {
  event_id: string;
  type: string;
  created_at: number | null;
  group_id: string;
  team_id: string;
  job_ids: string[];
  jobs_count: number;
  status: string;
  status_counts?: Record<string, number>;
  tainted: boolean;
}

export interface FederationWorkbenchTimelineResponse {
  ok: boolean;
  agent: FederationWorkbenchAgentItem;
  timeline: FederationTimelineJobItem[];
  total: number;
  limit: number;
  has_active_jobs: boolean;
  pull_inbox: FederationPullInboxItem[];
  leader_events: FederationLeaderEventSummary[];
  can_edit: boolean;
  role: UserRole | string;
  updated_at: string;
}

export interface FederationWorkbenchDispatchPayload {
  prompt: string;
  label?: string;
  timeout_s?: number;
  project_id?: string;
  conversation_id?: string;
  conversation_title?: string;
  include_context?: boolean;
}

export interface FederationWorkbenchDispatchResponse {
  ok: boolean;
  agent_id: string;
  dispatch_mode: FederationDispatchMode;
  job: FederationTimelineJobItem;
}

export interface FederationWorkbenchCancelResponse {
  ok: boolean;
  agent_id: string;
  job_id: string;
  status: string;
  already_terminal: boolean;
  cancelled: boolean;
  job: FederationTimelineJobItem;
}

export interface FederationWorkbenchProject {
  id: string;
  name: string;
  description?: string;
  createdAt?: number;
}

export interface FederationWorkbenchConversation {
  id: string;
  agentId: string;
  projectId: string;
  title: string;
  createdAt?: number;
  updatedAt?: number;
}

export interface FederationWorkbenchUiPrefs {
  sidebarCollapsed: boolean;
  showArchived: boolean;
  onlyPinned: boolean;
  onlyUnread: boolean;
  telemetryOpen: boolean;
  selectedAgentId: string;
  selectedProjectId: string;
  selectedConversationId: string;
}

export interface FederationWorkbenchState {
  customProjects: FederationWorkbenchProject[];
  conversations: FederationWorkbenchConversation[];
  pinnedConversationIds: string[];
  archivedConversationIds: string[];
  hiddenConversationIds: string[];
  collapsedProjectIds: string[];
  hiddenProjectIds: string[];
  renamedProjects: Record<string, string>;
  renamedConversations: Record<string, string>;
  readAtByConversation: Record<string, number>;
  uiPrefs: FederationWorkbenchUiPrefs;
}

export interface FederationWorkbenchStateResponse {
  ok: boolean;
  version: number;
  updated_at: number | null;
  can_edit: boolean;
  state: FederationWorkbenchState;
}

export interface FederationWorkbenchStateUpdatePayload {
  expected_version?: number;
  state: FederationWorkbenchState;
}

export interface FederationChatroomMessageItem {
  seq: number;
  msg_id: string;
  ts: number;
  sender_type: "human" | "bot" | "system" | string;
  sender: string;
  sender_role: string;
  sender_kind?: "human" | "local_bot" | "external_agent" | string;
  source: "web" | "tg" | "federation" | string;
  content: string;
  truncated?: boolean;
  mentions?: string[];
  stage_tag?: string;
  job_id?: string;
}

export interface FederationChatroomParticipant {
  id: string;
  handle: string;
  display_name: string;
  kind: "local_bot" | "external_agent" | string;
  role: string;
  adapter_type?: string;
  dispatch_mode?: string;
  online: boolean;
  can_mention: boolean;
  runtime_status: string;
}

export interface FederationChatroomMessagesResponse {
  ok: boolean;
  bound: boolean;
  title: string;
  mirror_status: "connected" | "unbound" | "coordinator_offline" | string;
  participants: FederationChatroomParticipant[];
  messages: FederationChatroomMessageItem[];
  last_seq: number;
  has_more: boolean;
  can_edit: boolean;
}

export interface FederationChatroomSendResponse {
  ok: boolean;
  mirrored: boolean;
  seq: number;
  message?: FederationChatroomMessageItem | null;
  routed_local: string[];
  routed_external: string[];
  external_jobs: {
    agent_id: string;
    job_id: string;
    dispatch_mode: string;
    status: string;
  }[];
}

declare global {
  interface Window {
    Telegram?: {
      WebApp?: {
        initData?: string;
        platform?: string;
        ready?: () => void;
        expand?: () => void;
      };
    };
  }
}

/** Public STT configuration. Secrets are never returned by the server. */
export interface SttConfig {
  mode: "auto" | "browser" | "server";
  language: string;
  provider_type: "gateway" | "custom";
  gateway_id: string;
  base_url: string;
  model: string;
  has_api_key: boolean;
  api_key_masked: string;
  secret_backend_ready: boolean;
  limits: {
    max_audio_bytes: number;
    max_multipart_bytes: number;
    max_concurrent: number;
    max_response_bytes: number;
  };
}
export type SttConfigPatch = Partial<Pick<SttConfig,
  "mode" | "language" | "provider_type" | "gateway_id" | "base_url" | "model"
>> & { api_key?: string };
