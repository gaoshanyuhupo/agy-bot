import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  Bot,
  Clock,
  DollarSign,
  Globe,
  RefreshCw,
} from "lucide-react";
import { StudioApiError, fetchCosts, fetchOverview, formatTokens, formatUsd } from "../api";
import type {
  CostsResponse,
  GoogleAccountsResponse,
  NavTab,
  OverviewResponse,
  StudioSession,
} from "../types";
import type { AttentionSubTab } from "./AttentionCenterView";
import { GoogleAccountsPanel } from "./GoogleAccountsPanel";

const PLAN_FILTER_OPTIONS = [
  { value: "all", label: "全部套餐" },
  { value: "ultra", label: "Google AI Ultra" },
  { value: "pro", label: "Google AI Pro" },
  { value: "enterprise", label: "Enterprise" },
  { value: "free", label: "Free" },
  { value: "unknown", label: "Unknown" },
];

export interface OverviewNavigateOptions {
  attentionTab?: AttentionSubTab;
  hash?: string;
  workspaceTarget?: string;
}

interface OverviewViewProps {
  session?: StudioSession;
  onNavigate: (tab: NavTab, options?: OverviewNavigateOptions) => void;
  eventVersion?: number;
  accountsEventVer?: number;
  costsAnchorVer?: number;
  onSessionRevoked?: (reason: string) => void;
}

function hasCostsHash(): boolean {
  const h = window.location.hash || "";
  return h === "#costs" || h.endsWith("#costs");
}

export function OverviewView({
  session,
  onNavigate,
  eventVersion = 0,
  accountsEventVer = 0,
  costsAnchorVer = 0,
  onSessionRevoked,
}: OverviewViewProps) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Merged billing & usage ledger state
  const [scope, setScope] = useState<"all" | "agent" | "sched">("all");
  const [accountFilter, setAccountFilter] = useState<string>("all");
  const [planFilter, setPlanFilter] = useState<string>("all");
  const [accountOptions, setAccountOptions] = useState<{ id: string; label: string }[]>([]);
  const [costsData, setCostsData] = useState<CostsResponse | null>(null);
  const [costsLoading, setCostsLoading] = useState(true);
  const [costsError, setCostsError] = useState<string | null>(null);
  const [costsHighlighted, setCostsHighlighted] = useState(false);

  const costsSectionRef = useRef<HTMLElement | null>(null);
  const highlightTimerRef = useRef<number | null>(null);

  const handleAuthErr = useCallback(
    (err: unknown): boolean => {
      if (
        err instanceof StudioApiError &&
        (err.status === 401 || err.status === 403) &&
        err.source === "studio_auth"
      ) {
        onSessionRevoked?.(err.message || "会话已失效，请重新登录");
        return true;
      }
      return false;
    },
    [onSessionRevoked],
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchOverview();
      setData(res);
    } catch (e) {
      if (!handleAuthErr(e)) {
        setError(e instanceof Error ? e.message : "加载总览失败");
      }
    } finally {
      setLoading(false);
    }
  }, [handleAuthErr]);

  const loadCosts = useCallback(async () => {
    setCostsLoading(true);
    setCostsError(null);
    try {
      const resp = await fetchCosts(scope, {
        account_id: accountFilter === "all" ? undefined : accountFilter,
        plan_tier: planFilter === "all" ? undefined : planFilter,
      });
      setCostsData(resp);
    } catch (e) {
      if (!handleAuthErr(e)) {
        setCostsError(e instanceof Error ? e.message : "加载用量账单失败");
      }
    } finally {
      setCostsLoading(false);
    }
  }, [scope, accountFilter, planFilter, handleAuthErr]);

  useEffect(() => {
    void load();
  }, [load, eventVersion]);

  useEffect(() => {
    void loadCosts();
  }, [loadCosts, accountsEventVer]);

  const scrollToCostsSection = useCallback((updateUrl = false) => {
    if (updateUrl && window.location.hash !== "#costs") {
      window.history.replaceState({}, "", "/overview#costs");
    }
    const target = costsSectionRef.current;
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    setCostsHighlighted(true);
    if (highlightTimerRef.current !== null) {
      window.clearTimeout(highlightTimerRef.current);
    }
    highlightTimerRef.current = window.setTimeout(() => {
      setCostsHighlighted(false);
      highlightTimerRef.current = null;
    }, 1800);
  }, []);

  useEffect(() => {
    return () => {
      if (highlightTimerRef.current !== null) {
        window.clearTimeout(highlightTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (costsAnchorVer > 0 || hasCostsHash()) {
      const raf = window.requestAnimationFrame(() => {
        scrollToCostsSection(false);
      });
      return () => window.cancelAnimationFrame(raf);
    }
    return undefined;
  }, [costsAnchorVer, scrollToCostsSection]);

  useEffect(() => {
    const onHashChange = () => {
      if (hasCostsHash()) {
        scrollToCostsSection(false);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => {
      window.removeEventListener("hashchange", onHashChange);
    };
  }, [scrollToCostsSection]);

  const handleAccountsLoaded = useCallback((snap: GoogleAccountsResponse) => {
    const opts = snap.accounts.map((a) => ({
      id: a.account_id,
      label: `${a.alias || a.account_id} (${a.plan_label})`,
    }));
    setAccountOptions(opts);
  }, []);

  const maxDailyCost = Math.max(
    0.01,
    ...(costsData?.daily_14d.map((d) => d.cost_usd) || [0.01]),
  );

  const byAccountMonth = costsData?.by_account_month || [];
  const byPlanMonth = costsData?.by_plan_month || [];

  return (
    <div className="p-5 md:p-6 max-w-6xl mx-auto space-y-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">系统总览</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            实时聚合多 Bot 节点、派工流水、定时任务、账号配额、用量账单与 Live-Browser 状态
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            void load();
            void loadCosts();
          }}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading || costsLoading ? "animate-spin" : ""}`} />
          刷新
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {data && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
            <button
              type="button"
              onClick={() => onNavigate("bots")}
              className="text-left rounded-xl border border-slate-800 bg-slate-900/70 hover:border-slate-700 p-4 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>在线 Bot 节点</span>
                <Bot className="w-4 h-4 text-sky-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold text-slate-100">
                  {data.summary.bots_online}
                </span>
                <span className="text-xs text-slate-500">
                  / {data.summary.bots_total} 总计 · {data.summary.bots_busy} 忙碌
                </span>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate("attention", { attentionTab: "jobs" })}
              className="text-left rounded-xl border border-slate-800 bg-slate-900/70 hover:border-slate-700 p-4 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>派工单队列</span>
                <Activity className="w-4 h-4 text-emerald-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold text-slate-100">
                  {data.summary.jobs_running + data.summary.jobs_queued}
                </span>
                <span className="text-xs text-slate-500">
                  活跃 · {data.summary.jobs_total} 历史 · {data.summary.jobs_error} 异常
                </span>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate("schedules")}
              className="text-left rounded-xl border border-slate-800 bg-slate-900/70 hover:border-slate-700 p-4 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>定时任务</span>
                <Clock className="w-4 h-4 text-amber-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold text-slate-100">
                  {data.summary.schedules_active}
                </span>
                <span className="text-xs text-slate-500">
                  运行中 / {data.summary.schedules_total} 总计
                </span>
              </div>
            </button>

            <button
              type="button"
              onClick={() => scrollToCostsSection(true)}
              className="text-left rounded-xl border border-slate-800 bg-slate-900/70 hover:border-slate-700 p-4 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>今日估算费用</span>
                <DollarSign className="w-4 h-4 text-violet-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold text-slate-100">
                  {formatUsd(data.summary.today_cost_usd)}
                </span>
                <span className="text-xs text-slate-500">
                  {formatTokens(data.summary.today_tokens)} · 缓存{" "}
                  {data.summary.today_cache_hit_pct}%
                </span>
              </div>
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Live Browser card */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                    <Globe className="w-4 h-4 text-sky-400" />
                    Live-Browser 实时引擎
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] font-medium ${
                      data.browser.running
                        ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                        : data.browser.reachable
                          ? "bg-slate-800 text-slate-300"
                          : "bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    {data.browser.running
                      ? data.browser.takeover
                        ? "人工接管中"
                        : "运行中"
                      : data.browser.reachable
                        ? "待机中"
                        : "离线"}
                  </span>
                </div>
                <dl className="mt-3 space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <dt className="text-slate-500">运行模式</dt>
                    <dd className="text-slate-200 font-mono">
                      {data.browser.engine_mode}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500">活动指纹</dt>
                    <dd className="text-slate-200 font-mono">
                      {data.browser.profile || "—"}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500">画质 / 在线观看</dt>
                    <dd className="text-slate-200 font-mono">
                      {data.browser.quality_preset || "balanced"} ·{" "}
                      {data.browser.viewers ?? 0} 人
                    </dd>
                  </div>
                  {data.browser.url && (
                    <div className="pt-1 text-slate-400 truncate font-mono text-[11px]">
                      {data.browser.url}
                    </div>
                  )}
                </dl>
              </div>
              <button
                type="button"
                onClick={() => onNavigate("browser")}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium py-2 transition-colors cursor-pointer"
              >
                打开全屏浏览器工作台
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Recent Jobs card */}
            <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex items-center justify-between mb-3">
                <span className="text-sm font-semibold text-slate-100">
                  最近派工记录
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate("attention", { attentionTab: "jobs" })}
                  className="text-xs text-sky-400 hover:text-sky-300 cursor-pointer"
                >
                  查看全部 →
                </button>
              </div>
              {data.recent_jobs.length === 0 ? (
                <div className="py-8 text-center text-xs text-slate-500">
                  暂无团队派工记录
                </div>
              ) : (
                <div className="divide-y divide-slate-800/80">
                  {data.recent_jobs.map((j) => (
                    <div
                      key={j.job_id}
                      className="py-2.5 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-slate-200 truncate">
                          {j.label || j.job_id}
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono mt-0.5">
                          {j.from_bot} → {j.target_bot}
                          {j.project ? ` · ${j.project}` : ""}
                        </div>
                      </div>
                      <span
                        className={`shrink-0 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                          j.status === "done"
                            ? "bg-emerald-500/15 text-emerald-300"
                            : j.status === "running"
                              ? "bg-sky-500/15 text-sky-300"
                              : j.status === "error"
                                ? "bg-rose-500/15 text-rose-300"
                                : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {j.status}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {/* Merged Costs, Quota & Multi-Account Section (#costs anchor) */}
      <section
        id="costs"
        ref={costsSectionRef}
        className={`border-t border-slate-800/80 pt-6 space-y-6 scroll-mt-4 rounded-2xl transition-all duration-300 ${
          costsHighlighted ? "ring-2 ring-sky-500/60 ring-offset-4 ring-offset-slate-950" : ""
        }`}
      >
        {/* Multi-Google-Account & Multi-Plan Quota Panel */}
        <GoogleAccountsPanel
          session={session}
          eventVersion={accountsEventVer}
          onAccountsChanged={() => {
            void load();
            void loadCosts();
          }}
          onAccountsLoaded={handleAccountsLoaded}
          onSessionRevoked={onSessionRevoked}
        />

        {/* Usage & Cache Billing Ledger */}
        <div className="border-t border-slate-800/80 pt-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-100">用量与缓存账单</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                账本统计 · 时区 {costsData?.tz_label || "UTC+8"}
                {costsData?.week_window.remaining
                  ? ` · 本周配额 ${costsData.week_window.remaining}`
                  : ""}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {/* Account Filter */}
              <select
                aria-label="按账号筛选"
                value={accountFilter}
                onChange={(e) => setAccountFilter(e.target.value)}
                className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
              >
                <option value="all">全部账号</option>
                {accountOptions.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
                <option value="unassigned">未归属 (历史)</option>
              </select>

              {/* Plan Filter */}
              <select
                aria-label="按套餐筛选"
                value={planFilter}
                onChange={(e) => setPlanFilter(e.target.value)}
                className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
              >
                {PLAN_FILTER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>

              <div className="flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5">
                {(
                  [
                    ["all", "全部"],
                    ["agent", "仅主对话"],
                    ["sched", "定时任务"],
                  ] as const
                ).map(([sc, lbl]) => (
                  <button
                    key={sc}
                    type="button"
                    onClick={() => setScope(sc)}
                    className={`px-2.5 py-1 rounded-md text-xs cursor-pointer ${
                      scope === sc
                        ? "bg-sky-600 text-white"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => void loadCosts()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200 cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${costsLoading ? "animate-spin" : ""}`} />
                刷新账单
              </button>
            </div>
          </div>

          {costsError && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
              {costsError}
            </div>
          )}

          {costsData && (
            <>
              {/* Week & Month Period Cards (Today Cost KPI kept once at page top) */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {(
                  [
                    ["本周配额周期", costsData.week],
                    ["本月累计", costsData.month],
                  ] as const
                ).map(([title, agg]) => (
                  <div
                    key={title}
                    className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2"
                  >
                    <div className="text-xs text-slate-400">{title}</div>
                    <div className="flex items-baseline justify-between">
                      <span className="text-2xl font-semibold text-slate-100">
                        {formatUsd(agg.cost_usd)}
                      </span>
                      <span className="text-xs text-emerald-400 font-mono">
                        缓存省 {formatUsd(agg.saved_usd)}
                      </span>
                    </div>
                    <div className="text-xs text-slate-400 font-mono">
                      {formatTokens(agg.total_tokens)} tok · 缓存命中 {agg.cache_hit_pct}% ·{" "}
                      {agg.calls} 次
                    </div>
                  </div>
                ))}
              </div>

              {/* 14-day Bar Chart */}
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                <div className="text-sm font-semibold text-slate-100 mb-4">
                  近 14 天费用趋势 (USD)
                </div>
                <div className="grid grid-cols-14 gap-1.5 items-end h-36 pt-2">
                  {costsData.daily_14d.map((d) => {
                    const pct = Math.max(4, Math.round((d.cost_usd / maxDailyCost) * 100));
                    return (
                      <div
                        key={d.date}
                        className="flex flex-col items-center gap-1.5 h-full justify-end"
                        title={`${d.date}: ${formatUsd(d.cost_usd)} (${formatTokens(d.total_tokens)})`}
                      >
                        <div
                          className="w-full max-w-6 rounded-t bg-sky-500/75 hover:bg-sky-400 transition-colors"
                          style={{ height: `${pct}%` }}
                        />
                        <span className="text-[10px] font-mono text-slate-500">
                          {d.label.slice(3)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Per-Account & Per-Plan Monthly Comparison Tables */}
              {(byAccountMonth.length > 0 || byPlanMonth.length > 0) && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
                    <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-slate-100">
                      本月各账号费用与 Token 对比
                    </div>
                    {byAccountMonth.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">暂无账号费用记录</div>
                    ) : (
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-800 text-slate-400 bg-slate-950/40">
                          <tr>
                            <th className="px-3.5 py-2 font-medium">账号</th>
                            <th className="px-3.5 py-2 font-medium">套餐</th>
                            <th className="px-3.5 py-2 font-medium">Token</th>
                            <th className="px-3.5 py-2 font-medium">费用</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 font-mono">
                          {byAccountMonth.map((row) => (
                            <tr key={row.account_id}>
                              <td className="px-3.5 py-2 font-sans text-slate-200">
                                {row.alias}
                              </td>
                              <td className="px-3.5 py-2 font-sans text-slate-400">
                                {row.plan_label}
                              </td>
                              <td className="px-3.5 py-2 text-slate-300">
                                {formatTokens(row.total_tokens)}
                              </td>
                              <td className="px-3.5 py-2 text-slate-100">
                                {formatUsd(row.cost_usd)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
                    <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-slate-100">
                      本月各套餐费用与 Token 汇总
                    </div>
                    {byPlanMonth.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">暂无套餐费用记录</div>
                    ) : (
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-800 text-slate-400 bg-slate-950/40">
                          <tr>
                            <th className="px-3.5 py-2 font-medium">套餐</th>
                            <th className="px-3.5 py-2 font-medium">账号数</th>
                            <th className="px-3.5 py-2 font-medium">Token</th>
                            <th className="px-3.5 py-2 font-medium">费用</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 font-mono">
                          {byPlanMonth.map((row) => (
                            <tr key={row.plan_tier}>
                              <td className="px-3.5 py-2 font-sans text-slate-200">
                                {row.plan_label}
                              </td>
                              <td className="px-3.5 py-2 text-slate-400">{row.account_count}</td>
                              <td className="px-3.5 py-2 text-slate-300">
                                {formatTokens(row.total_tokens)}
                              </td>
                              <td className="px-3.5 py-2 text-slate-100">
                                {formatUsd(row.cost_usd)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>
              )}

              {/* Model Breakdown */}
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-slate-100">
                  本月模型费用构成
                </div>
                {costsData.by_model_month.length === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500">
                    本月暂无账本记录
                  </div>
                ) : (
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400 bg-slate-950/40">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">模型家族</th>
                        <th className="px-4 py-2.5 font-medium">总 Token</th>
                        <th className="px-4 py-2.5 font-medium">缓存命中率</th>
                        <th className="px-4 py-2.5 font-medium">估算费用</th>
                        <th className="px-4 py-2.5 font-medium">缓存节省</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono">
                      {costsData.by_model_month.map((m) => (
                        <tr key={m.family}>
                          <td className="px-4 py-2.5 font-sans text-slate-200">
                            {m.label}
                          </td>
                          <td className="px-4 py-2.5 text-slate-300">
                            {formatTokens(m.total_tokens)}
                          </td>
                          <td className="px-4 py-2.5 text-emerald-400">
                            {m.cache_hit_pct}%
                          </td>
                          <td className="px-4 py-2.5 text-slate-100">
                            {formatUsd(m.cost_usd)}
                          </td>
                          <td className="px-4 py-2.5 text-slate-400">
                            {formatUsd(m.saved_usd)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>

              {/* Cached Plan Quota */}
              {costsData.quota_groups.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {costsData.quota_groups.map((grp) => (
                    <div
                      key={grp.name}
                      className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3"
                    >
                      <div className="text-sm font-semibold text-slate-100">
                        {grp.name}
                      </div>
                      {grp.buckets.map((b) => (
                        <div key={`${grp.name}-${b.name}`} className="space-y-1">
                          <div className="flex justify-between text-xs">
                            <span className="text-slate-300">{b.name}</span>
                            <span className="font-mono text-slate-400">
                              余 {b.remaining_pct}% · {b.reset_countdown}
                            </span>
                          </div>
                          <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                            <div
                              className="h-full rounded-full bg-sky-500"
                              style={{ width: `${Math.max(2, b.remaining_pct)}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  );
}
