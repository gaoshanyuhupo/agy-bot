import { useCallback, useEffect, useRef, useState } from "react";
import { Activity, Bell, FileCode } from "lucide-react";
import { StudioApiError, fetchAttention } from "../api";
import type { StudioSession } from "../types";
import { AttentionPanel } from "./AttentionPanel";
import { FilesDiffPanel } from "./FilesDiffPanel";
import { JobsView } from "./JobsView";

export type AttentionSubTab = "pending" | "jobs" | "files";

export interface AttentionCenterViewProps {
  session: StudioSession;
  initialSubTab?: AttentionSubTab;
  requestedSubTabVer?: number;
  attentionEventVer?: number;
  jobsEventVer?: number;
  pendingAttentionCount?: number;
  onOpenBrowser?: () => void;
  onPendingCountChange?: (count: number) => void;
  onSessionRevoked: (reason: string) => void;
}

const SUB_TABS: {
  id: AttentionSubTab;
  label: string;
  desc: string;
  icon: typeof Bell;
}[] = [
  { id: "pending", label: "待审批", desc: "权限审批队列与浏览器接管", icon: Bell },
  { id: "jobs", label: "派工流水", desc: "任务筛选、详情抽屉与手动派单", icon: Activity },
  { id: "files", label: "文件审查", desc: "项目文件树、Git Diff 与撤回重做", icon: FileCode },
];

export function normalizeAttentionSubTab(raw: string | null | undefined): {
  tab: AttentionSubTab;
  isValid: boolean;
  hadParam: boolean;
} {
  if (raw == null) {
    return { tab: "pending", isValid: true, hadParam: false };
  }
  if (raw === "pending" || raw === "jobs" || raw === "files") {
    return { tab: raw, isValid: true, hadParam: true };
  }
  return { tab: "pending", isValid: false, hadParam: true };
}

export function buildAttentionSubTabUrl(tab: AttentionSubTab): string {
  return `/attention?tab=${tab}`;
}

export function parseAttentionLocation(
  search: string,
  hash = "",
): {
  tab: AttentionSubTab;
  hasTab: boolean;
  needsCleanUrl: boolean;
} {
  let effectiveSearch = search;
  if (!effectiveSearch && hash.startsWith("#/attention?")) {
    effectiveSearch = hash.slice("#/attention".length);
  }
  const params = new URLSearchParams(effectiveSearch);
  const hasTab = params.has("tab");
  const rawTab = hasTab ? params.get("tab") : null;
  const normalized = normalizeAttentionSubTab(rawTab);
  const hasUnexpectedParams = Array.from(params.keys()).some((k) => k !== "tab");
  return {
    tab: normalized.tab,
    hasTab,
    needsCleanUrl: !normalized.isValid || hasUnexpectedParams,
  };
}

function isAttentionRouteLocation(): boolean {
  const path = window.location.pathname.replace(/^\/+|\/+$/g, "");
  return path === "attention" || window.location.hash.startsWith("#/attention");
}

export function AttentionCenterView({
  session,
  initialSubTab,
  requestedSubTabVer = 0,
  attentionEventVer = 0,
  jobsEventVer = 0,
  pendingAttentionCount = 0,
  onOpenBrowser,
  onPendingCountChange,
  onSessionRevoked,
}: AttentionCenterViewProps) {
  const [subTab, setSubTab] = useState<AttentionSubTab>(() => {
    const parsed = parseAttentionLocation(window.location.search, window.location.hash);
    if (isAttentionRouteLocation() && parsed.hasTab) {
      return parsed.tab;
    }
    if (initialSubTab) {
      return normalizeAttentionSubTab(initialSubTab).tab;
    }
    return parsed.tab;
  });

  const mountedRef = useRef(true);
  const lastReqVerRef = useRef(requestedSubTabVer);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Sanitize invalid/malicious `?tab=` on mount (fail-closed -> pending) & listen to popstate
  useEffect(() => {
    const syncFromLocation = () => {
      if (!isAttentionRouteLocation()) return;
      const parsed = parseAttentionLocation(window.location.search, window.location.hash);
      if (parsed.needsCleanUrl) {
        window.history.replaceState({}, "", buildAttentionSubTabUrl(parsed.tab));
      }
      setSubTab(parsed.tab);
    };

    if (isAttentionRouteLocation()) {
      const initialParsed = parseAttentionLocation(window.location.search, window.location.hash);
      if (initialParsed.needsCleanUrl) {
        window.history.replaceState({}, "", buildAttentionSubTabUrl(initialParsed.tab));
        setSubTab(initialParsed.tab);
      }
    }

    window.addEventListener("popstate", syncFromLocation);
    return () => {
      window.removeEventListener("popstate", syncFromLocation);
    };
  }, []);

  // Respond when parent explicitly routes to a sub-tab (e.g. OverviewView -> jobs)
  useEffect(() => {
    if (requestedSubTabVer !== lastReqVerRef.current) {
      lastReqVerRef.current = requestedSubTabVer;
      if (initialSubTab) {
        setSubTab(normalizeAttentionSubTab(initialSubTab).tab);
      }
    }
  }, [initialSubTab, requestedSubTabVer]);

  // Keep pendingAttentionCount fresh via SSE/initial sync even when viewing `jobs` or `files`
  const syncPendingCountSilently = useCallback(async () => {
    try {
      const res = await fetchAttention("pending");
      if (!mountedRef.current) return;
      onPendingCountChange?.(res.pending_count || 0);
    } catch (err) {
      if (!mountedRef.current) return;
      if (
        err instanceof StudioApiError &&
        (err.status === 401 || err.status === 403) &&
        err.source === "studio_auth"
      ) {
        onSessionRevoked(err.message || "会话已失效，请重新登录");
      }
    }
  }, [onPendingCountChange, onSessionRevoked]);

  useEffect(() => {
    if (subTab !== "pending") {
      void syncPendingCountSilently();
    }
  }, [subTab, attentionEventVer, syncPendingCountSilently]);

  const handleSelectSubTab = (nextTab: AttentionSubTab) => {
    const safeTab = normalizeAttentionSubTab(nextTab).tab;
    setSubTab(safeTab);
    const nextUrl = buildAttentionSubTabUrl(safeTab);
    const currentUrl = `${window.location.pathname}${window.location.search}`;
    if (currentUrl !== nextUrl) {
      window.history.pushState({}, "", nextUrl);
    }
  };

  return (
    <div className="flex-1 min-h-0 min-w-0 flex flex-col bg-slate-950 overflow-hidden">
      {/* Unified Attention Center Header & Sub-Tab Bar */}
      <div className="shrink-0 px-4 py-2.5 border-b border-slate-800/90 bg-slate-900/80 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2 min-w-0">
          <Bell className="w-4 h-4 text-amber-400 shrink-0" />
          <h2 className="text-sm font-semibold text-slate-100 truncate">审批中心</h2>
          {pendingAttentionCount > 0 && (
            <span
              data-testid="attention-center-pending-badge"
              className="px-1.5 py-0.5 rounded-full bg-amber-500/20 text-amber-300 text-[10px] font-mono shrink-0"
            >
              {pendingAttentionCount} 待审批
            </span>
          )}
        </div>

        <div
          role="tablist"
          aria-label="审批中心子页签"
          className="inline-flex items-center rounded-lg border border-slate-800 bg-slate-950/90 p-0.5 gap-0.5"
        >
          {SUB_TABS.map((item) => {
            const Icon = item.icon;
            const active = subTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                data-testid={`attention-subtab-${item.id}`}
                title={item.desc}
                onClick={() => handleSelectSubTab(item.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-sky-500/20 text-sky-300 border border-sky-500/35"
                    : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent"
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{item.label}</span>
                {item.id === "pending" && pendingAttentionCount > 0 && (
                  <span className="px-1.5 py-0.2 rounded-full bg-amber-500/20 text-amber-300 text-[10px] font-mono">
                    {pendingAttentionCount}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Sub-Tab Stage: preserves independent AttentionPanel / JobsView / FilesDiffPanel contracts */}
      {subTab === "pending" ? (
        <AttentionPanel
          session={session}
          eventVersion={attentionEventVer}
          onOpenBrowser={onOpenBrowser}
          onPendingCountChange={onPendingCountChange}
          onSessionRevoked={onSessionRevoked}
        />
      ) : subTab === "jobs" ? (
        <div className="flex-1 min-h-0 overflow-y-auto">
          <JobsView
            session={session}
            eventVersion={jobsEventVer}
            onSessionRevoked={onSessionRevoked}
          />
        </div>
      ) : (
        <FilesDiffPanel
          session={session}
          onSessionRevoked={onSessionRevoked}
        />
      )}
    </div>
  );
}
