import type {
  BotRosterItem,
  FederationAgentItem,
  FederationAgentKind,
} from "../types";

export type BotsMainSubTab = "members" | "teams";
export type MemberSourceFilter = "all" | "local" | "federation";

export interface OneTimeTokenModalState {
  agentId: string;
  tokenId: string;
  tokenValue: string;
  actionLabel: string;
  revokedPrevious?: number;
}

export interface UnifiedTeamCandidate {
  id: string;
  displayName: string;
  rawHandle: string;
  source: "local" | "federation";
  memberSource?: "local" | "pi" | "federation";
  kindLabel: string;
  online: boolean;
  canReceive?: boolean;
  disabledReason?: string;
}

export const AGENT_KIND_OPTIONS: {
  value: FederationAgentKind;
  label: string;
  desc: string;
  needsProfile: boolean;
  needsEndpoint: boolean;
}[] = [
  {
    value: "hermes_local",
    label: "Hermes 本机多实例",
    desc: "直连本机 Hermes 多 Profile 并行协作",
    needsProfile: true,
    needsEndpoint: false,
  },
  {
    value: "hermes_remote",
    label: "Hermes 远程服务器",
    desc: "独立服务器 Hermes 节点（支持多实例路由）",
    needsProfile: false,
    needsEndpoint: true,
  },
  {
    value: "muse_remote",
    label: "Muse 外部节点",
    desc: "远程 Muse / OpenAI 兼容外部节点",
    needsProfile: false,
    needsEndpoint: true,
  },
  {
    value: "http_a2a",
    label: "HTTP / A2A 远程节点",
    desc: "标准双向 HTTP 推送外部节点",
    needsProfile: false,
    needsEndpoint: true,
  },
  {
    value: "pull_worker",
    label: "内网 Pull 节点",
    desc: "无公网入口，内网主动拉取并回传任务",
    needsProfile: false,
    needsEndpoint: false,
  },
  {
    value: "mcp_inbound_only",
    label: "MCP 主动接入节点",
    desc: "通过 MCP / REST 主动连入的外部节点",
    needsProfile: false,
    needsEndpoint: false,
  },
  {
    value: "agy_local",
    label: "AGY 本机关联节点",
    desc: "关联至多团队编排的本机节点",
    needsProfile: false,
    needsEndpoint: false,
  },
];

export function formatFederationKindLabel(
  kind?: string,
  transport?: string,
  driver?: string,
): string {
  const k = (kind || "").trim().toLowerCase();
  const tr = (transport || "").trim().toLowerCase();
  const drv = (driver || "").trim().toLowerCase();
  if (tr === "pull_worker" || drv === "pull_worker" || k === "pull_worker") {
    return "内网 Pull 节点";
  }
  switch (k) {
    case "hermes_local":
      return "Hermes 本机多实例";
    case "hermes_remote":
      return "Hermes 远程服务器";
    case "muse_remote":
      return "Muse 外部节点";
    case "http_a2a":
      return "HTTP / A2A 远程节点";
    case "mcp_inbound_only":
      return "MCP 主动接入节点";
    case "agy_local":
      return "AGY 本机关联节点";
    case "pi_local":
      return "PI 本机节点";
    default:
      return "外部联邦节点";
  }
}

export function normalizeBotsSubTab(raw: string | null | undefined): {
  tab: BotsMainSubTab;
  isValid: boolean;
  hadParam: boolean;
} {
  if (raw == null) {
    return { tab: "members", isValid: true, hadParam: false };
  }
  if (raw === "members" || raw === "teams") {
    return { tab: raw, isValid: true, hadParam: true };
  }
  return { tab: "members", isValid: false, hadParam: true };
}

export function buildBotsSubTabUrl(tab: BotsMainSubTab): string {
  return tab === "teams" ? "/bots?tab=teams" : "/bots";
}

export function parseBotsLocation(
  search: string,
  hash = "",
): {
  tab: BotsMainSubTab;
  hasTab: boolean;
  needsCleanUrl: boolean;
} {
  let effectiveSearch = search;
  if (!effectiveSearch && hash.startsWith("#/bots?")) {
    effectiveSearch = hash.slice("#/bots".length);
  }
  const params = new URLSearchParams(effectiveSearch);
  const hasTab = params.has("tab");
  const rawTab = hasTab ? params.get("tab") : null;
  const normalized = normalizeBotsSubTab(rawTab);
  const hasUnexpectedParams = Array.from(params.keys()).some((k) => k !== "tab");
  return {
    tab: normalized.tab,
    hasTab,
    needsCleanUrl: !normalized.isValid || hasUnexpectedParams,
  };
}

export function normalizeBotIdForTeam(raw: string): string {
  return (raw || "").trim().replace(/^@+/, "").toLowerCase();
}

export function parseTeamAgentCsv(raw: string): string[] {
  return Array.from(
    new Set(
      (raw || "")
        .split(/[,\s]+/)
        .map((s) => normalizeBotIdForTeam(s))
        .filter(Boolean),
    ),
  );
}

export function buildUnifiedTeamCandidates(
  localBots: BotRosterItem[],
  fedAgents: FederationAgentItem[],
): UnifiedTeamCandidate[] {
  const revokedIds = new Set<string>();
  for (const ag of fedAgents) {
    if (ag.revoked) {
      revokedIds.add(normalizeBotIdForTeam(ag.agent_id));
    }
  }

  const result: UnifiedTeamCandidate[] = [];
  const seen = new Set<string>();

  for (const bot of localBots) {
    const id = normalizeBotIdForTeam(bot.handle);
    if (!id || seen.has(id) || revokedIds.has(id)) continue;
    seen.add(id);
    const isPi = (bot.driver || "").trim().toLowerCase() === "pi";
    result.push({
      id,
      displayName: bot.display_name || bot.handle,
      rawHandle: bot.handle,
      source: "local",
      memberSource: isPi ? "pi" : "local",
      kindLabel: isPi ? "PI 本机节点" : bot.role === "coordinator" ? "本机总指挥" : "本机 Bot",
      online: Boolean(bot.online),
      canReceive: true,
      disabledReason: bot.online ? "" : "当前离线",
    });
  }

  for (const ag of fedAgents) {
    if (ag.revoked) continue;
    const id = normalizeBotIdForTeam(ag.agent_id);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const kindLow = (ag.kind || "").trim().toLowerCase();
    const canRecvFlag = ag.capabilities?.can_receive !== false;
    const canReceive = Boolean(ag.enabled && !ag.revoked && kindLow !== "mcp_inbound_only" && canRecvFlag);
    let disabledReason = "";
    if (!ag.enabled) {
      disabledReason = "节点已停用";
    } else if (kindLow === "mcp_inbound_only") {
      disabledReason = "仅入站 MCP 节点不可接收主动派工";
    } else if (!canRecvFlag) {
      disabledReason = "节点未开启接收派工权限";
    }
    result.push({
      id,
      displayName: ag.display_name || ag.agent_id,
      rawHandle: ag.agent_id,
      source: "federation",
      memberSource: "federation",
      kindLabel: formatFederationKindLabel(ag.kind, ag.transport, ag.driver),
      online: Boolean(ag.enabled && !ag.revoked),
      canReceive,
      disabledReason,
    });
  }

  return result;
}

export function formatTs(ts?: number): string {
  if (!ts || !Number.isFinite(ts)) return "-";
  try {
    return new Date(ts * 1000).toLocaleString();
  } catch {
    return String(ts);
  }
}
