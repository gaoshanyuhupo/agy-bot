import type {
  AccountQuotaBucket,
  AccountQuotaTierStatus,
  AccountRefreshReceipt,
  AccountSourceName,
  AccountSourceState,
  GoogleAccountItem,
} from "../types";

// Fixed public contract shared with the backend; never render upstream diagnostics.
export const ELIGIBILITY_LOCATION_ERROR = "Account is not eligible for Antigravity in its current location";

const SOURCE_LABELS: Record<AccountSourceName, string> = {
  identity: "身份", token: "令牌", tier: "档位", quota: "额度", catalog: "模型目录",
};
const OUTCOME_LABELS: Record<string, string> = {
  unknown: "未确认", success: "采集成功", transient_error: "采集失败",
  auth_required: "需要重新授权", permission_denied: "权限受限", eligibility_blocked: "资格或位置受限",
  verification_required: "需要人工验证，已停止自动采集", rate_limited: "请求受限，等待冷却",
  collector_unsupported: "当前采集器不支持", schema_error: "输出格式未识别",
};
const RECEIPT_LABELS: Record<string, string> = {
  started: "已执行采集", joined: "已合并现有采集", cached: "复用已有快照", cooldown: "等待冷却", blocked: "采集已阻断",
};

const BEIJING_OFFSET_MS = 8 * 60 * 60 * 1000;
const HOURS_PER_WEEK = 7 * 24;

export function formatAccountTime(iso?: string | null): string {
  if (!iso) return "未记录";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return "未记录";
  const bj = new Date(ms + BEIJING_OFFSET_MS);
  if (!Number.isFinite(bj.getTime())) return "未记录";
  return bj.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " 北京时间");
}

function shiftWeeklyHours(weekday: number, hour: number, deltaHours: number): { weekday: number; hour: number } {
  const safeWeekday = Number.isFinite(weekday) ? Math.trunc(weekday) : 0;
  const safeHour = Number.isFinite(hour) ? Math.trunc(hour) : 0;
  const total = (((safeWeekday * 24 + safeHour + deltaHours) % HOURS_PER_WEEK) + HOURS_PER_WEEK) % HOURS_PER_WEEK;
  return {
    weekday: Math.floor(total / 24),
    hour: total % 24,
  };
}

export function utcWeeklyToBeijing(weekday: number, hour: number): { weekday: number; hour: number } {
  return shiftWeeklyHours(weekday, hour, 8);
}

export function beijingWeeklyToUtc(weekday: number, hour: number): { weekday: number; hour: number } {
  return shiftWeeklyHours(weekday, hour, -8);
}

export function sourceIsCurrent(source?: AccountSourceState): boolean {
  return Boolean(source?.outcome === "success" && source.freshness === "fresh" &&
    Number.isFinite(Date.parse(source.expires_at)) && Date.parse(source.expires_at) > Date.now());
}

function accountRestrictionReason(account: GoogleAccountItem): string | null {
  const blocked = ["auth_required", "permission_denied", "eligibility_blocked", "verification_required"];
  for (const name of ["identity", "token", "tier", "quota", "catalog"] as const) {
    const source = account.sources?.[name];
    if (source && blocked.includes(source.outcome)) return `${SOURCE_LABELS[name]}：${sourceReason(source)}`;
  }
  if (account.last_error === ELIGIBILITY_LOCATION_ERROR) return "资格或位置受限诊断尚未解除";
  if (account.status !== "ready") return "账号尚未就绪，待重新确认";
  return null;
}

export function accountQuotaIsCurrent(account: GoogleAccountItem): boolean {
  return sourceIsCurrent(account.sources?.quota) && !accountRestrictionReason(account);
}

export function sourceReason(source?: AccountSourceState): string {
  if (!source) return "未采集或未确认";
  if (source.outcome === "success" && !sourceIsCurrent(source)) {
    return source.freshness === "invalidated" ? "归属已失效，待重新确认" : "历史观察已过期，待刷新确认";
  }
  return OUTCOME_LABELS[source.outcome] || "未确认";
}

export function refreshReceiptMessage(receipt?: AccountRefreshReceipt): string | null {
  if (!receipt) return null;
  const label = RECEIPT_LABELS[receipt.status] || "采集状态未确认";
  const parts = Object.entries(receipt.sources || {}).map(([name, rec]) =>
    `${SOURCE_LABELS[name as AccountSourceName] || "来源"}：${RECEIPT_LABELS[rec.status] || "未确认"}` +
    (rec.next_attempt_at ? `（最早重试 ${formatAccountTime(rec.next_attempt_at)}）` : ""));
  return [label + (receipt.next_attempt_at ? `（最早重试 ${formatAccountTime(receipt.next_attempt_at)}）` : ""), ...parts].join(" · ");
}

export function accountRefreshWarning(status?: AccountQuotaTierStatus): string | null {
  if (status?.eligibility_blocked || status?.quota_error === ELIGIBILITY_LOCATION_ERROR ||
      Object.values(status?.sources || {}).some((source) => source.outcome === "eligibility_blocked")) {
    return "已同步身份，但本次采集收到资格或位置受限诊断；历史额度不能代表当前可用性。";
  }
  if (Object.values(status?.sources || {}).some((source) => source.outcome === "verification_required")) {
    return "本次采集需要人工验证，已停止自动采集；请通过官方流程处理。";
  }
  if (!status || status.quota_error || status.tier_error || !status.quota_ok || !status.tier_ok) {
    if (status?.quota_ok && !status.tier_ok) return "已同步身份与额度，但无法确认档位，请查看来源状态。";
    if (status?.tier_ok && !status.quota_ok) return "已同步身份与档位，但无法确认当前额度，请查看来源状态。";
    return "已同步身份，但无法确认档位与当前额度，请查看来源状态。";
  }
  return null;
}

export function AccountDiagnostic({ error }: { error: string }) {
  const blocked = error === ELIGIBILITY_LOCATION_ERROR;
  return (
    <div className={`account-diagnostic ${blocked ? "account-diagnostic-warning" : "account-diagnostic-error"}`} role="status">
      <strong>{blocked ? "资格或位置受限" : "账号同步异常"}</strong>
      <span>{blocked
        ? "本次采集收到资格或位置不支持的诊断，不能据此确认账号绑定国家或当前额度。"
        : "部分来源未确认；请查看各来源状态，必要时通过官方流程重新授权。"}</span>
      {blocked && <span>请按官方说明核查资格；此状态不会通过切换账号、网络或协议自动重试。</span>}
    </div>
  );
}

export function AccountSourceDetails({ account, embedded = false }: { account: GoogleAccountItem; embedded?: boolean }) {
  const grid = (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1.5">
      {(Object.keys(SOURCE_LABELS) as AccountSourceName[]).map((name) => {
        const source = account.sources?.[name];
        return <div key={name} className="rounded border border-slate-700 p-2" data-source={name} data-source-current={sourceIsCurrent(source)}>
          <strong>{SOURCE_LABELS[name]}：{sourceReason(source)}</strong>
          <div>最后成功：{formatAccountTime(source?.succeeded_at)}</div>
          <div>最近尝试：{formatAccountTime(source?.attempted_at)}</div>
          <div>来源：{source?.source_kind || "未确认"}{source?.source_version ? ` · ${source.source_version}` : ""}</div>
          {source?.next_attempt_at && <div>最早重试：{formatAccountTime(source.next_attempt_at)}</div>}
        </div>;
      })}
    </div>
  );
  if (embedded) {
    return (
      <div className="text-xs text-slate-400 space-y-1.5">
        <div className="font-medium text-slate-300">身份 / 令牌 / 档位 / 额度 / 目录来源状态</div>
        {grid}
      </div>
    );
  }
  return (
    <details className="text-xs text-slate-400 space-y-2">
      <summary className="cursor-pointer">身份 / 令牌 / 档位 / 额度 / 目录来源状态</summary>
      {grid}
    </details>
  );
}

export function accountTierLabel(account: GoogleAccountItem): string {
  if (account.plan_tier !== "unknown") return `${account.plan_label}${sourceIsCurrent(account.sources?.tier) ? "" : "（上次观测）"}`;
  switch (account.tier?.classification_state) {
    case "failed": return "Unknown · 采集失败";
    case "unrecognized": return "Unknown · 未识别档位";
    default: return "Unknown · 待确认";
  }
}

export function AccountTierDetails({ account }: { account: GoogleAccountItem }) {
  const tier = account.tier;
  if (!tier) return null;
  return <div className="text-xs text-slate-400" data-tier-classification={tier.classification_state}>
    档位来源：{account.sources?.tier?.source_kind || "未确认"}（有效档位不等于账单订阅）
    {(tier.raw_id || tier.raw_name) && <span> · 原始标识：{[tier.raw_id, tier.raw_name].filter(Boolean).join(" / ")}</span>}
    {([['effective_tier', '有效档位'], ['paid_tier', '付费档位'], ['license_tier', '许可档位']] as const).map(([key, label]) => {
      const fact = tier[key];
      return fact && <div key={key}>{label}：{[fact.raw_id, fact.raw_name].filter(Boolean).join(" / ") || "未返回"} · 来源：{fact.source_kind || "未确认"} · 观测：{formatAccountTime(fact.observed_at)}</div>;
    })}
  </div>;
}

function resetObservation(iso: string | null): string {
  if (!iso) return "";
  const formatted = formatAccountTime(iso);
  if (formatted === "未记录") return "";
  return `服务报告重置：${formatted}` +
    (Date.parse(iso) <= Date.now() ? "（已到报告时刻，待刷新确认）" : "");
}

interface QuotaMiniBarProps {
  label: string;
  pct: number | null;
  resetAt: string | null;
  poolHint?: string;
  hasQuota?: boolean;
  source?: AccountSourceState;
  historical?: boolean;
  disabled?: boolean;
  fractionState?: AccountQuotaBucket["fraction"]["state"];
  historyReason?: string;
}

export function QuotaMiniBar({ label, pct, resetAt, poolHint, hasQuota = true, source, historical = false, disabled, fractionState, historyReason }: QuotaMiniBarProps) {
  const valid = typeof pct === "number" && Number.isFinite(pct) && pct >= 0 && pct <= 100;
  if (!hasQuota || !valid || fractionState === "missing" || fractionState === "invalid") {
    return (
      <div className="account-quota account-quota-missing" data-quota-state={fractionState === "invalid" ? "invalid" : hasQuota ? "missing" : "identity-only"}>
        <div className="account-quota-heading"><span>{label}</span><span>{disabled ? "明确禁用" : fractionState === "invalid" ? "本次值无效 / 未确认" : hasQuota ? "本次未返回 / 未确认" : "仅身份同步 · 额度未确认"}</span></div>
      </div>
    );
  }
  const stale = historical || Boolean(source && !sourceIsCurrent(source));
  const restricted = disabled === true || Boolean(source && ["auth_required", "permission_denied", "eligibility_blocked", "verification_required", "rate_limited"].includes(source.outcome));
  const state = stale || restricted ? "historical" : pct === 0 ? "exhausted" : pct <= 15 ? "critical" : pct <= 45 ? "low" : "available";
  const reset = resetObservation(resetAt);
  const unavailableStyle = state === "historical" ? { backgroundColor: "var(--account-quota-muted)" } : undefined;
  return (
    <div className="account-quota" data-quota-state={state}>
      <div className="account-quota-heading">
        <span>{label}</span>
        <span className="account-quota-value">
          {`${pct.toFixed(1).replace(/\.0$/, "")}%`}{state === "historical" ? " · 上次观测（非当前可用额度）" : pct === 0 ? " · 已耗尽" : " · 剩余"}
          {fractionState === "schema_default" ? " · schema 定义的默认零值" : ""}
          {poolHint ? ` · ${poolHint}` : ""}{reset ? ` · ${reset}` : ""}
        </span>
      </div>
      {state === "historical" && <div className="text-xs text-slate-400">最后成功：{formatAccountTime(source?.succeeded_at)} · {disabled ? "明确禁用" : historyReason || sourceReason(source)}</div>}
      <div className="account-quota-track" role="progressbar" aria-label={`${label} ${state === "historical" ? "上次观测，非当前可用额度" : "剩余额度"}`} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
        <div className={`account-quota-fill account-quota-fill-${state}`} style={{ width: `${pct}%`, ...unavailableStyle }} />
      </div>
    </div>
  );
}

function bucketFractionPct(bucket: AccountQuotaBucket): number | null {
  const fraction = bucket.fraction;
  return fraction && ["explicit", "schema_default"].includes(fraction.state) && typeof fraction.value === "number"
    ? fraction.value * 100
    : null;
}

export function AccountQuotaCompact({ account }: { account: GoogleAccountItem }) {
  const quota = account.quota_summary;
  const source = account.sources?.quota;
  const current = accountQuotaIsCurrent(account);
  const reason = accountRestrictionReason(account) || sourceReason(source);
  const groups = quota.groups || [];
  const entries = groups.flatMap((group, groupIndex) => {
    const groupLabel = group.display_name || group.name || group.group_id || "";
    return group.buckets.map((bucket, bucketIndex) => {
      const bucketLabel = bucket.display_name || bucket.name || bucket.bucket_id || bucket.id || "未命名额度桶";
      const label = groupLabel && groupLabel !== bucketLabel && !bucketLabel.includes(groupLabel)
        ? `${groupLabel} · ${bucketLabel}`
        : bucketLabel;
      return {
        key: `${group.group_id || group.name || groupIndex}-${bucket.bucket_id || bucket.id || bucketIndex}`,
        label,
        pct: bucketFractionPct(bucket),
        resetAt: bucket.reset_at || bucket.reset_time,
        disabled: bucket.disabled,
        fractionState: bucket.fraction?.state || ("missing" as const),
      };
    });
  });

  if (entries.length > 0) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2" data-quota-compact={current ? "current" : "historical"}>
        {entries.map((entry) => (
          <QuotaMiniBar
            key={entry.key}
            label={entry.label}
            pct={entry.pct}
            resetAt={entry.resetAt}
            source={source}
            historical={!current}
            disabled={entry.disabled}
            fractionState={entry.fractionState}
            historyReason={reason}
          />
        ))}
      </div>
    );
  }

  if (quota.has_quota) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2" data-quota-compact="historical">
        <QuotaMiniBar label="Gemini 5h（旧摘要）" pct={quota.gemini_5h_pct} resetAt={quota.gemini_5h_reset_at} source={source} historical />
        <QuotaMiniBar label="Gemini weekly（旧摘要）" pct={quota.gemini_weekly_pct} resetAt={quota.gemini_weekly_reset_at} source={source} historical />
        <QuotaMiniBar label="Claude / GPT 5h（旧摘要）" pct={quota.claude_gpt_5h_pct} resetAt={quota.claude_gpt_5h_reset_at} source={source} historical />
        <QuotaMiniBar label="Claude / GPT weekly（旧摘要）" pct={quota.claude_gpt_weekly_pct} resetAt={quota.claude_gpt_weekly_reset_at} source={source} historical />
      </div>
    );
  }

  return <p className="text-xs text-slate-400">额度本次未返回 / 未确认</p>;
}

export function AccountQuotaDetails({ account, embedded = false }: { account: GoogleAccountItem; embedded?: boolean }) {
  const quota = account.quota_summary;
  const source = account.sources?.quota;
  const current = accountQuotaIsCurrent(account);
  const reason = accountRestrictionReason(account) || sourceReason(source);
  const groups = quota.groups || [];
  if (groups.length === 0 && !quota.has_quota) return <p className="text-xs text-slate-300">额度本次未返回 / 未确认；不代表套餐不提供。</p>;
  const content = groups.length > 0 ? groups.map((group, index) => <div key={`${group.group_id || group.name}-${index}`} className="space-y-2">
    <div className="text-xs text-slate-300">{group.display_name || group.name || group.group_id || "未命名分组"}{group.mapping_evidence ? ` · 映射：${group.mapping_evidence}` : ""}</div>
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">{group.buckets.map((bucket, bucketIndex) => {
      const fraction = bucket.fraction;
      const pct = bucketFractionPct(bucket);
      return <div key={`${bucket.bucket_id || bucket.id}-${bucketIndex}`}>
        <QuotaMiniBar label={bucket.display_name || bucket.name || bucket.bucket_id || bucket.id || "未命名额度桶"} pct={pct} resetAt={bucket.reset_at || bucket.reset_time} source={source} historical={!current} disabled={bucket.disabled} fractionState={fraction?.state || "missing"} historyReason={reason} />
        <div className="text-[11px] text-slate-400">窗口（原始）：{bucket.window_raw || bucket.window || "未返回"} · 桶：{bucket.bucket_id || bucket.id || "未返回"}
          {bucket.model_ids?.length ? ` · 关联模型：${bucket.model_ids.join(", ")}` : " · 模型映射未确认"}
          {bucket.mapping_source ? ` · 来源：${bucket.mapping_source}` : ""}
          {bucket.amount ? ` · 数量：${bucket.amount.value} ${bucket.amount.unit || "（单位未确认，不换算百分比）"}` : ""}
        </div>
      </div>;
    })}</div>
  </div>) : <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
    <QuotaMiniBar label="Gemini 5h（旧摘要）" pct={quota.gemini_5h_pct} resetAt={quota.gemini_5h_reset_at} source={source} historical />
    <QuotaMiniBar label="Gemini weekly（旧摘要）" pct={quota.gemini_weekly_pct} resetAt={quota.gemini_weekly_reset_at} source={source} historical />
    <QuotaMiniBar label="Claude / GPT 5h（旧摘要）" pct={quota.claude_gpt_5h_pct} resetAt={quota.claude_gpt_5h_reset_at} source={source} historical />
    <QuotaMiniBar label="Claude / GPT weekly（旧摘要）" pct={quota.claude_gpt_weekly_pct} resetAt={quota.claude_gpt_weekly_reset_at} source={source} historical />
  </div>;
  return <section className="space-y-2" aria-label="额度观察">
    <div className="text-xs text-slate-400">额度最后成功：{formatAccountTime(source?.succeeded_at || quota.last_success_at)} · {reason} · 共享池不得相加为总额度</div>
    {current ? content : embedded ? <div className="space-y-2"><div className="text-xs text-slate-400">上次观测（历史数据，不代表当前可用额度）</div>{content}</div> : <details className="text-slate-400"><summary className="cursor-pointer text-xs">查看上次观测（历史数据，不代表当前可用额度）</summary><div className="space-y-3 pt-2">{content}</div></details>}
  </section>;
}

export function AccountCatalogDetails({ account, embedded = false }: { account: GoogleAccountItem; embedded?: boolean }) {
  const catalog = account.catalog;
  const source = account.sources?.catalog;
  const body = (
    <div className="pt-1.5 space-y-2">
      <div>目录观测：{formatAccountTime(catalog?.observed_at || source?.observed_at)} · 来源：{source?.source_kind || "未确认"}</div>
      {!catalog?.models.length && <p>本次未返回 / 未采集模型目录；不能据此断定无模型权益。</p>}
      {catalog?.models.map((model) => <div key={model.id} className="rounded border border-slate-700 p-2" data-model-disabled={model.disabled === true}>
        <strong>{model.display_name || model.id}</strong> · {model.id} · {model.provenance === "static" ? "静态配置" : model.provenance === "alias" ? "别名映射" : model.provenance?.startsWith("native") ? "客户端列出" : "目录来源未确认"}（{model.provenance || "来源未确认"}）
        <div>{model.selectable === true ? "客户端可选" : model.selectable === false ? "客户端未列为可选" : "可选状态未确认"} · {model.disabled === true ? "明确禁用" : model.disabled === false ? "未标记禁用" : "禁用状态未确认"} · {model.entitlement === "explicitly_denied" ? "明确拒绝授权" : model.entitlement === "explicitly_allowed" ? "来源明确允许授权（不保证当前调用成功）" : "授权未确认"}</div>
        {model.alias_of && <div>别名指向：{model.alias_of}</div>}
        <div>观测：{formatAccountTime(model.observed_at || catalog.observed_at)}{model.quota_bucket_refs?.length ? ` · 共享额度桶：${model.quota_bucket_refs.join(", ")}` : " · 未返回模型额度映射"}</div>
      </div>)}
    </div>
  );
  if (embedded) {
    return (
      <div className="text-xs text-slate-400">
        <div className="font-medium text-slate-300">模型目录：{sourceReason(source)} · 授权未确认不等于可调用</div>
        {body}
      </div>
    );
  }
  return <details className="text-xs text-slate-400">
    <summary className="cursor-pointer">模型目录：{sourceReason(source)} · 授权未确认不等于可调用</summary>
    {body}
  </details>;
}
