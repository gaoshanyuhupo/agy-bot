import type { SessionSummaryItem } from "./types";

const INTERNAL_NOISE_LINE_RE =
  /^\s*\[(?:AGY_MEMORY_READONLY|ACB_COORDINATOR_ROLE|ACB_FAST_GROUP_CHAT|ACB_TEAM_DELEGATION|ACB_SCHEDULED_TASK|群聊近期上下文|TG\b)/i;
const LEADING_WRAPPER_TAG_RE =
  /^\s*\[(?:AGY_MEMORY_READONLY[^\]]*|ACB_COORDINATOR_ROLE[^\]]*|ACB_FAST_GROUP_CHAT[^\]]*|ACB_TEAM_DELEGATION[^\]]*|ACB_SCHEDULED_TASK[^\]]*|TG[^\]]*)\]\s*/i;
const WRAPPER_META_ONLY_RE =
  /^(?:(?:bot|role|job|from|to|label|chat_id|topic_id)=[^\s]+\s*)+$/i;

export type SessionSourceKind =
  | "tg_bbw_group"
  | "tg_dev_group"
  | "tg_dm"
  | "web"
  | "unknown";

export interface SessionSourceBadge {
  kind: SessionSourceKind;
  label: "TG·BBW群" | "TG·开发群" | "TG·私聊" | "Web" | "来源未知";
  className: string;
}

const BADGE_BY_LABEL: Record<string, SessionSourceBadge> = {
  "TG·BBW群": {
    kind: "tg_bbw_group",
    label: "TG·BBW群",
    className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  },
  "TG·开发群": {
    kind: "tg_dev_group",
    label: "TG·开发群",
    className: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  },
  "TG·私聊": {
    kind: "tg_dm",
    label: "TG·私聊",
    className: "border-violet-500/30 bg-violet-500/10 text-violet-300",
  },
  Web: {
    kind: "web",
    label: "Web",
    className: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  },
  来源未知: {
    kind: "unknown",
    label: "来源未知",
    className: "border-slate-700/80 bg-slate-800/70 text-slate-400",
  },
};

const BADGE_BY_KIND: Record<string, SessionSourceBadge> = {
  tg_bbw_group: BADGE_BY_LABEL["TG·BBW群"],
  tg_dev_group: BADGE_BY_LABEL["TG·开发群"],
  tg_dm: BADGE_BY_LABEL["TG·私聊"],
  web: BADGE_BY_LABEL.Web,
  unknown: BADGE_BY_LABEL["来源未知"],
};

/** Resolve strictly allowlisted plain-text source badge; never guesses from title/body text. */
export function resolveSessionSourceBadge(item: Pick<SessionSummaryItem, "source_label" | "source_kind" | "source">): SessionSourceBadge {
  const lbl = typeof item.source_label === "string" ? item.source_label.trim() : "";
  if (lbl && Object.prototype.hasOwnProperty.call(BADGE_BY_LABEL, lbl)) {
    return BADGE_BY_LABEL[lbl];
  }
  const kind = typeof item.source_kind === "string" ? item.source_kind.trim() : "";
  if (kind && Object.prototype.hasOwnProperty.call(BADGE_BY_KIND, kind)) {
    return BADGE_BY_KIND[kind];
  }
  if (item.source === "web") {
    return BADGE_BY_LABEL.Web;
  }
  return BADGE_BY_LABEL["来源未知"];
}

export function formatSessionDisplayTitle(item: SessionSummaryItem): string {
  const autoTitle = (item.auto_title || "").trim();
  if (autoTitle && !INTERNAL_NOISE_LINE_RE.test(autoTitle)) {
    return autoTitle;
  }
  if (item.title_source === "fallback") {
    return "未命名会话";
  }
  const rawTitle = (item.title || "").trim();
  const rawPreview = (item.preview || "").trim();
  if (!rawPreview && (!rawTitle || rawTitle === item.cid.slice(0, 12))) {
    return "未命名会话";
  }
  if (rawTitle && !INTERNAL_NOISE_LINE_RE.test(rawTitle)) {
    return rawTitle;
  }

  const sourceText = rawPreview || rawTitle;
  if (sourceText) {
    const lines = sourceText.split(/\r?\n/);
    for (const rawLine of lines) {
      let line = rawLine.trim();
      if (!line) continue;
      if (/^\[群聊近期上下文/.test(line)) continue;
      let guard = 0;
      while (LEADING_WRAPPER_TAG_RE.test(line) && guard < 4) {
        line = line.replace(LEADING_WRAPPER_TAG_RE, "").trim();
        guard += 1;
      }
      if (!line) continue;
      if (/^\[(?:ACB_|AGY_MEMORY_READONLY|群聊近期上下文)/i.test(line)) continue;
      if (WRAPPER_META_ONLY_RE.test(line)) continue;
      if (/^bot=@?\S+/i.test(line)) {
        const afterMeta = line.replace(/^(?:(?:bot|role|job|from|to)=[^\s]+\s*)+/i, "").trim();
        if (!afterMeta) continue;
        line = afterMeta;
      }
      return line.slice(0, 80);
    }
  }

  return "未命名会话";
}

export function resolveSessionDisplayTitle(
  item: SessionSummaryItem,
  sessionRenames: Record<string, string>,
): string {
  const manual = Object.prototype.hasOwnProperty.call(sessionRenames, item.cid)
    ? (sessionRenames[item.cid] || "").trim()
    : "";
  if (manual) {
    return manual;
  }
  return formatSessionDisplayTitle(item);
}

function parseSortableTimestampMs(raw?: string | null): number {
  const s = (raw || "").trim();
  if (!s) return 0;
  const normalized =
    /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}/.test(s) && !s.includes("T")
      ? s.replace(" ", "T")
      : s;
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : 0;
}

export function sortSidebarSessions(
  arr: SessionSummaryItem[],
  pinnedCidSet: Set<string>,
): SessionSummaryItem[] {
  return [...arr].sort((a, b) => {
    const aPinned = pinnedCidSet.has(a.cid) ? 0 : 1;
    const bPinned = pinnedCidSet.has(b.cid) ? 0 : 1;
    if (aPinned !== bPinned) return aPinned - bPinned;
    const aMs = parseSortableTimestampMs(a.updated_at);
    const bMs = parseSortableTimestampMs(b.updated_at);
    if (aMs !== bMs) return bMs - aMs;
    const cmpTime = (b.updated_at || "").localeCompare(a.updated_at || "");
    if (cmpTime !== 0) return cmpTime;
    return (b.cid || "").localeCompare(a.cid || "");
  });
}

export interface SortableProjectGroup {
  id: string;
  rawName: string;
}

function projectRank(id: string, rawName: string): number {
  const lowName = rawName.trim().toLowerCase();
  if (id === "bbw") return 0;
  if (lowName === "agy-cli-bot") return 1;
  if (lowName === "fed-chat-workspace") return 2;
  if (id === "default-cli-project") return 99;
  return 10;
}

/** Stable canonical project sorting (never jumps when new messages arrive). */
export function sortSidebarProjectGroups<T extends SortableProjectGroup>(groups: T[]): T[] {
  return [...groups].sort((a, b) => {
    const ra = projectRank(a.id, a.rawName);
    const rb = projectRank(b.id, b.rawName);
    if (ra !== rb) return ra - rb;
    const nameCmp = a.rawName.trim().toLowerCase().localeCompare(b.rawName.trim().toLowerCase());
    if (nameCmp !== 0) return nameCmp;
    return a.id.localeCompare(b.id);
  });
}
