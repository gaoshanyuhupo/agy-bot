import type { AccountQuotaTierStatus } from "../types";

// Fixed public contract shared with the backend; never render upstream diagnostics.
export const ELIGIBILITY_LOCATION_ERROR = "Account is not eligible for Antigravity in its current location";

export function accountRefreshWarning(status?: AccountQuotaTierStatus): string | null {
  if (status?.eligibility_blocked || status?.quota_error === ELIGIBILITY_LOCATION_ERROR) {
    return "已同步身份，但无法拉取套餐与额度（当前账号绑定地区暂不支持 Antigravity）。";
  }
  if (!status || status.quota_error || status.tier_error || !status.quota_ok || !status.tier_ok) {
    if (status?.quota_ok && !status.tier_ok) return "已同步身份与额度，但无法拉取套餐，请稍后重试。";
    if (status?.tier_ok && !status.quota_ok) return "已同步身份与套餐，但无法拉取额度，请稍后重试。";
    return "已同步身份，但无法拉取套餐与额度，请稍后重试。";
  }
  return null;
}

export function AccountDiagnostic({ error }: { error: string }) {
  const blocked = error === ELIGIBILITY_LOCATION_ERROR;
  return (
    <div className={`account-diagnostic ${blocked ? "account-diagnostic-warning" : "account-diagnostic-error"}`} role="status">
      <strong>{blocked ? "地区资格受限" : "账号同步异常"}</strong>
      <span>{blocked
        ? "身份凭据有效，但当前账号绑定地区暂不支持 Antigravity，无法拉取套餐与额度。"
        : "请重新同步身份或重新授权；若仍失败，请联系管理员核查。"}</span>
      {blocked && (
        <span>请在 Google 账号设置中核查关联国家/地区；如有误，按 Google 官方指引申请更正。</span>
      )}
    </div>
  );
}

function formatResetCountdown(iso: string | null): string {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "";
  const diffMs = ts - Date.now();
  if (diffMs <= 0) return "即将重置";
  const totalMin = Math.floor(diffMs / 60_000);
  const days = Math.floor(totalMin / (24 * 60));
  const hours = Math.floor((totalMin % (24 * 60)) / 60);
  const mins = totalMin % 60;
  if (days > 0) return `${days}d ${hours}h 后重置`;
  if (hours > 0) return `${hours}h ${mins}m 后重置`;
  return `${mins}m 后重置`;
}

interface QuotaMiniBarProps {
  label: string;
  pct: number | null;
  resetAt: string | null;
  poolHint?: string;
  hasQuota?: boolean;
}

export function QuotaMiniBar({ label, pct, resetAt, poolHint, hasQuota = true }: QuotaMiniBarProps) {
  // A missing bucket is not a zero balance; an identity-only account cannot
  // establish which windows the plan provides. Neither renders a progress track.
  if (!hasQuota || pct === null) {
    return (
      <div className="account-quota account-quota-missing" data-quota-state={hasQuota ? "missing" : "identity-only"}>
        <div className="account-quota-heading">
          <span>{label}</span>
          <span>{hasQuota ? "该套餐无此项" : "仅身份同步"}</span>
        </div>
      </div>
    );
  }
  const countdown = formatResetCountdown(resetAt);
  const state = pct === 0 ? "exhausted" : pct <= 15 ? "critical" : pct <= 45 ? "low" : "available";
  return (
    <div className="account-quota" data-quota-state={state}>
      <div className="account-quota-heading">
        <span>{label}</span>
        <span className="account-quota-value">
          {`${pct.toFixed(0)}%`}{pct === 0 ? " · 已耗尽" : " · 剩余"}
          {poolHint ? ` · ${poolHint}` : ""}
          {countdown ? ` · ${countdown}` : ""}
        </span>
      </div>
      <div className="account-quota-track" role="progressbar" aria-label={`${label} 剩余额度`} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
        <div className={`account-quota-fill account-quota-fill-${state}`} style={{ width: `${Math.max(2, Math.min(100, pct))}%` }} />
      </div>
    </div>
  );
}
