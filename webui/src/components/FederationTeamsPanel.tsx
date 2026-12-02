import { useMemo, useState } from "react";
import { ArrowUpRight, Edit3, Lock, Plus, Shield, Trash2, Users, X } from "lucide-react";
import type {
  FederationTeamCreatePayload,
  FederationTeamItem,
  FederationTeamPatchPayload,
} from "../types";
import {
  type UnifiedTeamCandidate,
  normalizeBotIdForTeam,
  parseTeamAgentCsv,
} from "./federationHelpers";

const TEAM_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const TEAM_ID_FORMAT_HINT =
  "格式规范：2–64 位小写字母、数字、连字符 (-) 或下划线 (_)，须以字母或数字开头，不可含空格（例如 n8n-team）";

function validateTeamIdInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "请输入团队 ID（team_id）";
  }
  if (/\s/.test(trimmed)) {
    return "team_id 不可包含空格，请使用 2–64 位小写字母、数字、连字符 (-) 或下划线 (_)";
  }
  const lowered = trimmed.toLowerCase();
  if (!TEAM_ID_PATTERN.test(lowered)) {
    return "team_id 格式无效：需为 2–64 位小写字母、数字、连字符或下划线，须以字母或数字开头（例如 n8n-team）";
  }
  return null;
}

function suggestTeamSlugFromName(displayName: string): string {
  const slug = displayName
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .slice(0, 64);
  if (slug.length >= 2 && TEAM_ID_PATTERN.test(slug)) {
    return slug;
  }
  return "";
}

interface FederationTeamsPanelProps {
  teams: FederationTeamItem[];
  candidates: UnifiedTeamCandidate[];
  isAdmin: boolean;
  busyKey: string | null;
  onCreateTeam: (payload: FederationTeamCreatePayload) => Promise<boolean | void>;
  onUpdateTeam: (teamId: string, payload: FederationTeamPatchPayload) => Promise<boolean | void>;
  onQuickLeaderChange: (team: FederationTeamItem, nextLeaderId: string) => Promise<void>;
  onDeleteTeam: (teamId: string) => Promise<void>;
  onOpenTeamWorkspace?: (team: FederationTeamItem) => void;
}

export function FederationTeamsPanel({
  teams,
  candidates,
  isAdmin,
  busyKey,
  onCreateTeam,
  onUpdateTeam,
  onQuickLeaderChange,
  onDeleteTeam,
  onOpenTeamWorkspace,
}: FederationTeamsPanelProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingTeamId, setEditingTeamId] = useState<string | null>(null);
  const [teamIdInput, setTeamIdInput] = useState("");
  const [teamNameInput, setTeamNameInput] = useState("");
  const [teamDescInput, setTeamDescInput] = useState("");
  const [teamLeaderInput, setTeamLeaderInput] = useState("");
  const [teamCoLeadersInput, setTeamCoLeadersInput] = useState("");
  const [teamMembersInput, setTeamMembersInput] = useState("");
  const [teamIdTouched, setTeamIdTouched] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  const liveTeamIdError = useMemo(() => {
    if (editingTeamId || !teamIdTouched) return null;
    return validateTeamIdInput(teamIdInput);
  }, [editingTeamId, teamIdTouched, teamIdInput]);

  const candidateMap = useMemo(() => {
    const map = new Map<string, UnifiedTeamCandidate>();
    for (const c of candidates) {
      map.set(c.id, c);
    }
    return map;
  }, [candidates]);

  const openCreateModal = () => {
    setEditingTeamId(null);
    setTeamIdInput("");
    setTeamNameInput("");
    setTeamDescInput("");
    setTeamLeaderInput(candidates[0]?.id || "");
    setTeamCoLeadersInput("");
    setTeamMembersInput("");
    setTeamIdTouched(false);
    setModalError(null);
    setModalOpen(true);
  };

  const openEditModal = (team: FederationTeamItem) => {
    if (team.is_default || team.builtin) return;
    setEditingTeamId(team.team_id);
    setTeamIdInput(team.team_id);
    setTeamNameInput(team.display_name || team.team_id);
    setTeamDescInput(team.description || "");
    setTeamLeaderInput(normalizeBotIdForTeam(team.leader_agent_id || ""));
    setTeamCoLeadersInput((team.co_leaders || []).map(normalizeBotIdForTeam).join(", "));
    setTeamMembersInput((team.members || []).map(normalizeBotIdForTeam).join(", "));
    setTeamIdTouched(false);
    setModalError(null);
    setModalOpen(true);
  };

  const toggleIdInCsv = (currentCsv: string, id: string): string => {
    const list = parseTeamAgentCsv(currentCsv);
    const norm = normalizeBotIdForTeam(id);
    if (!norm) return list.join(", ");
    if (list.includes(norm)) {
      return list.filter((x) => x !== norm).join(", ");
    }
    return [...list, norm].join(", ");
  };

  const selectedMemberSet = useMemo(
    () => new Set(parseTeamAgentCsv(teamMembersInput)),
    [teamMembersInput],
  );

  const handleSubmit = async () => {
    if (!isAdmin) return;
    setModalError(null);

    if (!editingTeamId) {
      setTeamIdTouched(true);
      const idErr = validateTeamIdInput(teamIdInput);
      if (idErr) {
        setModalError(idErr);
        return;
      }
    }

    const normLeader = normalizeBotIdForTeam(teamLeaderInput);
    const coLeaders = parseTeamAgentCsv(teamCoLeadersInput);
    const members = parseTeamAgentCsv(teamMembersInput);
    const trimmedDesc = teamDescInput.trim().slice(0, 240);

    try {
      let ok: boolean | void;
      if (editingTeamId) {
        ok = await onUpdateTeam(editingTeamId, {
          display_name: teamNameInput.trim() || editingTeamId,
          description: trimmedDesc,
          leader_agent_id: normLeader,
          co_leaders: coLeaders,
          members,
        });
      } else {
        ok = await onCreateTeam({
          team_id: teamIdInput.trim().toLowerCase(),
          display_name: teamNameInput.trim() || undefined,
          description: trimmedDesc || undefined,
          leader_agent_id: normLeader || undefined,
          co_leaders: coLeaders,
          members,
        });
      }
      if (ok === false) {
        setModalError(editingTeamId ? "更新团队失败，请检查参数后重试" : "创建团队失败，请检查参数后重试");
        return;
      }
      setModalOpen(false);
    } catch (err) {
      setModalError(
        err instanceof Error && err.message
          ? err.message
          : editingTeamId
            ? "更新团队失败，请稍后重试"
            : "创建团队失败，请检查 team_id 格式或稍后重试",
      );
    }
  };

  const renderAgentBadge = (rawId: string, team?: FederationTeamItem) => {
    const norm = normalizeBotIdForTeam(rawId);
    const cand = candidateMap.get(norm);
    const detail = team?.member_details?.find(
      (d) => normalizeBotIdForTeam(d.id) === norm,
    );
    const effSource = detail?.source || cand?.memberSource || cand?.source || "federation";
    const sourceText =
      effSource === "pi" ? "PI" : effSource === "local" ? "本机" : "联邦";
    const cantReceive = detail ? !detail.can_receive : cand?.canReceive === false;
    const reasonTip = detail?.disabled_reason || cand?.disabledReason || "";
    return (
      <span
        key={norm}
        title={cantReceive && reasonTip ? `${norm}：${reasonTip}` : undefined}
        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono ${
          cantReceive
            ? "bg-slate-900 text-slate-400 border border-slate-700/80 opacity-80"
            : effSource === "pi"
              ? "bg-teal-500/15 text-teal-200 border border-teal-500/30"
              : effSource === "local"
                ? "bg-cyan-500/15 text-cyan-200 border border-cyan-500/30"
                : "bg-violet-500/15 text-violet-200 border border-violet-500/30"
        }`}
      >
        <span>{detail?.display_name || (cand ? cand.displayName : norm)}</span>
        <span className="text-[9px] font-sans opacity-80">[{sourceText}]</span>
        {cantReceive && (
          <span className="text-[9px] font-sans text-amber-300">不可接单</span>
        )}
      </span>
    );
  };

  return (
    <div data-testid="federation-teams-panel" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-slate-400">
          本机 Team Bot 与未吊销外部联邦节点同池编排，支持任意成员担任动态负责人与实时换帅。
        </p>
        {isAdmin && (
          <button
            type="button"
            onClick={openCreateModal}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-medium text-white cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            新建团队
          </button>
        )}
      </div>

      {!isAdmin && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200 flex items-center gap-2">
          <Lock className="w-3.5 h-3.5 shrink-0" />
          <span>当前为只读角色（readonly），多团队编排与动态换帅控件已锁定。</span>
        </div>
      )}

      {teams.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center space-y-2">
          <Users className="w-5 h-5 text-slate-500 mx-auto" />
          <div className="text-sm text-slate-300">尚未创建多团队编排</div>
          <div className="text-xs text-slate-500">
            可将本机 Team Bot 与外部联邦同权节点编组为多个独立团队，并随时动态换帅。
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          {teams.map((team) => {
            const normLeader = normalizeBotIdForTeam(team.leader_agent_id || "");
            const isProtectedDefault = Boolean(team.is_default || team.builtin);
            const isTgMirrorRoom = team.room_mode === "tg_mirror" || Boolean(team.mirror_bound);
            return (
              <div
                key={team.team_id}
                data-testid={`team-card-${team.team_id}`}
                className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-2 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-semibold text-sm text-slate-100">
                        {team.display_name || team.team_id}
                      </span>
                      <code className="text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-sky-300">
                        {team.team_id}
                      </code>
                      {isProtectedDefault && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-medium bg-amber-500/15 text-amber-200 border border-amber-500/35">
                          <Shield className="w-2.5 h-2.5" />
                          默认主团队 · 受保护
                        </span>
                      )}
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-medium border ${
                          isTgMirrorRoom
                            ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                            : "bg-sky-500/15 text-sky-300 border-sky-500/35"
                        }`}
                      >
                        {isTgMirrorRoom ? "TG 工作群镜像" : "独立 Web 团队房间"}
                      </span>
                    </div>

                    {team.description && (
                      <p className="text-xs text-slate-400 leading-relaxed">{team.description}</p>
                    )}

                    <div className="space-y-1.5 text-xs text-slate-400">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">负责人：</span>
                        {normLeader ? renderAgentBadge(normLeader, team) : <span>未指派</span>}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">联席负责人：</span>
                        {team.co_leaders.length > 0 ? (
                          team.co_leaders.map((id) => renderAgentBadge(id, team))
                        ) : (
                          <span>无</span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">成员 ({team.members.length})：</span>
                        {team.members.length > 0 ? (
                          team.members.map((id) => renderAgentBadge(id, team))
                        ) : (
                          <span>无</span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {onOpenTeamWorkspace && (
                      <button
                        type="button"
                        data-testid={`open-team-workspace-${team.team_id}`}
                        onClick={() => onOpenTeamWorkspace(team)}
                        className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 px-2.5 py-1 text-[11px] font-medium text-sky-200 cursor-pointer"
                      >
                        进入协作室
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    )}
                    {isAdmin && !isProtectedDefault && (
                      <>
                        <label className="text-[11px] text-slate-400 flex items-center gap-1.5">
                          快速换帅:
                          <select
                            aria-label={`切换团队 ${team.team_id} 负责人`}
                            value={normLeader}
                            disabled={busyKey === `leader:${team.team_id}`}
                            onChange={(e) =>
                              void onQuickLeaderChange(team, normalizeBotIdForTeam(e.target.value))
                            }
                            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
                          >
                            <option value="">-- 选择负责人 --</option>
                            {candidates.map((cand) => {
                              const tag =
                                cand.memberSource === "pi"
                                  ? "PI"
                                  : cand.source === "local"
                                    ? "本机"
                                    : "联邦";
                              return (
                                <option key={cand.id} value={cand.id}>
                                  [{tag}] {cand.displayName} ({cand.id})
                                </option>
                              );
                            })}
                          </select>
                        </label>
                        <button
                          type="button"
                          onClick={() => openEditModal(team)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 hover:bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 cursor-pointer"
                        >
                          <Edit3 className="w-3 h-3" />
                          编辑
                        </button>
                        <button
                          type="button"
                          disabled={busyKey === `team-del:${team.team_id}`}
                          onClick={() => void onDeleteTeam(team.team_id)}
                          title="删除团队"
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 hover:border-rose-500/40 hover:text-rose-300 px-2 py-1 text-[11px] text-slate-400 cursor-pointer"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Create / Edit Team Modal */}
      {modalOpen && isAdmin && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4 max-h-[90vh] overflow-y-auto shadow-2xl">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">
                {editingTeamId ? `编辑团队 (${editingTeamId})` : "新建协作团队"}
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              {modalError && (
                <div
                  role="alert"
                  className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200 leading-relaxed"
                >
                  {modalError}
                </div>
              )}

              <label className="block space-y-1">
                <span className="text-slate-400">团队 ID (team_id)</span>
                <input
                  type="text"
                  disabled={Boolean(editingTeamId)}
                  value={teamIdInput}
                  onChange={(e) => {
                    setTeamIdTouched(true);
                    setTeamIdInput(e.target.value);
                    if (modalError) setModalError(null);
                  }}
                  placeholder="例如 n8n-team"
                  className={`w-full rounded-lg border bg-slate-950 px-2.5 py-1.5 text-slate-100 font-mono disabled:opacity-60 ${
                    liveTeamIdError ? "border-rose-500/70" : "border-slate-700"
                  }`}
                />
                {liveTeamIdError ? (
                  <p className="text-[11px] text-rose-300">{liveTeamIdError}</p>
                ) : (
                  <p className="text-[11px] text-slate-500">{TEAM_ID_FORMAT_HINT}</p>
                )}
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">团队名称</span>
                <input
                  type="text"
                  value={teamNameInput}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    setTeamNameInput(nextVal);
                    if (!editingTeamId && !teamIdTouched) {
                      const suggested = suggestTeamSlugFromName(nextVal);
                      if (suggested) {
                        setTeamIdInput(suggested);
                      }
                    }
                  }}
                  placeholder="例如 N8N 自动化团队"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">团队简介（可选，最多 240 字符）</span>
                <input
                  type="text"
                  maxLength={240}
                  value={teamDescInput}
                  onChange={(e) => setTeamDescInput(e.target.value)}
                  placeholder="例如 负责自动化流程编排与外部节点联调"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">动态负责人（本机 / PI / 未吊销联邦节点同池可选）</span>
                <select
                  value={teamLeaderInput}
                  onChange={(e) => setTeamLeaderInput(normalizeBotIdForTeam(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                >
                  <option value="">-- 暂不指派 --</option>
                  {candidates.map((cand) => {
                    const tag =
                      cand.memberSource === "pi"
                        ? "PI"
                        : cand.source === "local"
                          ? "本机"
                          : "联邦";
                    return (
                      <option key={cand.id} value={cand.id}>
                        [{tag}] {cand.displayName} ({cand.id} · {cand.kindLabel})
                        {cand.canReceive === false ? " · 不可接单" : ""}
                      </option>
                    );
                  })}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">联席负责人（逗号分隔，自动去除前导 @ 并转小写）</span>
                <input
                  type="text"
                  value={teamCoLeadersInput}
                  onChange={(e) => setTeamCoLeadersInput(e.target.value)}
                  placeholder="例如 coordinator_bot, hermes_ops_1"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">团队成员（支持本机 / PI / 联邦多选，点击下方候选池切换）</span>
                <input
                  type="text"
                  value={teamMembersInput}
                  onChange={(e) => setTeamMembersInput(e.target.value)}
                  placeholder="例如 worker_bot, pi_bot, pull_worker_1"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              {candidates.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  <div className="text-[11px] text-slate-500">
                    点击多选 / 取消团队成员（支持同一 Bot 加入多个 Team）：
                  </div>
                  <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
                    {candidates.map((cand) => {
                      const isPicked = selectedMemberSet.has(cand.id);
                      const tag =
                        cand.memberSource === "pi"
                          ? "PI"
                          : cand.source === "local"
                            ? "本机"
                            : "联邦";
                      return (
                        <button
                          key={cand.id}
                          type="button"
                          title={
                            cand.canReceive === false && cand.disabledReason
                              ? `${cand.id}（${cand.disabledReason}）`
                              : `${cand.displayName} (${tag})`
                          }
                          onClick={() =>
                            setTeamMembersInput((prev) => toggleIdInCsv(prev, cand.id))
                          }
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] border cursor-pointer ${
                            isPicked
                              ? "border-sky-400/70 bg-sky-500/25 text-sky-100 font-medium"
                              : cand.memberSource === "pi"
                                ? "border-teal-500/30 bg-teal-500/10 text-teal-200 hover:bg-teal-500/20"
                                : cand.source === "local"
                                  ? "border-cyan-500/30 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20"
                                  : "border-violet-500/30 bg-violet-500/10 text-violet-200 hover:bg-violet-500/20"
                          }`}
                        >
                          <span>{isPicked ? "✓" : "+"} {cand.id}</span>
                          <span className="text-[9px] opacity-75">[{tag}]</span>
                          {cand.canReceive === false && (
                            <span className="text-[9px] text-amber-300">不可接单</span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                disabled={busyKey === "team-submit"}
                onClick={() => void handleSubmit()}
                className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-50"
              >
                保存团队
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
