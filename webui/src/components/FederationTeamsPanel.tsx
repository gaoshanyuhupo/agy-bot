import { useMemo, useState } from "react";
import { Edit3, Lock, Plus, Trash2, Users, X } from "lucide-react";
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
}: FederationTeamsPanelProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingTeamId, setEditingTeamId] = useState<string | null>(null);
  const [teamIdInput, setTeamIdInput] = useState("");
  const [teamNameInput, setTeamNameInput] = useState("");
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
    setTeamLeaderInput(candidates[0]?.id || "");
    setTeamCoLeadersInput("");
    setTeamMembersInput("");
    setTeamIdTouched(false);
    setModalError(null);
    setModalOpen(true);
  };

  const openEditModal = (team: FederationTeamItem) => {
    setEditingTeamId(team.team_id);
    setTeamIdInput(team.team_id);
    setTeamNameInput(team.display_name || team.team_id);
    setTeamLeaderInput(normalizeBotIdForTeam(team.leader_agent_id || ""));
    setTeamCoLeadersInput((team.co_leaders || []).map(normalizeBotIdForTeam).join(", "));
    setTeamMembersInput((team.members || []).map(normalizeBotIdForTeam).join(", "));
    setTeamIdTouched(false);
    setModalError(null);
    setModalOpen(true);
  };

  const appendIdToCsv = (currentCsv: string, id: string): string => {
    const list = parseTeamAgentCsv(currentCsv);
    const norm = normalizeBotIdForTeam(id);
    if (!norm) return list.join(", ");
    if (list.includes(norm)) return list.join(", ");
    return [...list, norm].join(", ");
  };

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

    try {
      let ok: boolean | void;
      if (editingTeamId) {
        ok = await onUpdateTeam(editingTeamId, {
          display_name: teamNameInput.trim() || editingTeamId,
          leader_agent_id: normLeader,
          co_leaders: coLeaders,
          members,
        });
      } else {
        ok = await onCreateTeam({
          team_id: teamIdInput.trim().toLowerCase(),
          display_name: teamNameInput.trim() || undefined,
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

  const renderAgentBadge = (rawId: string) => {
    const norm = normalizeBotIdForTeam(rawId);
    const cand = candidateMap.get(norm);
    return (
      <span
        key={norm}
        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-mono ${
          cand?.source === "local"
            ? "bg-cyan-500/15 text-cyan-200 border border-cyan-500/30"
            : cand?.source === "federation"
              ? "bg-violet-500/15 text-violet-200 border border-violet-500/30"
              : "bg-slate-800 text-slate-300 border border-slate-700"
        }`}
      >
        <span>{cand ? cand.displayName : norm}</span>
        {cand && (
          <span className="text-[9px] font-sans opacity-80">
            {cand.source === "local" ? "Team" : "联邦"}
          </span>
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
            return (
              <div
                key={team.team_id}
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
                    </div>

                    <div className="space-y-1.5 text-xs text-slate-400">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">负责人：</span>
                        {normLeader ? renderAgentBadge(normLeader) : <span>未指派</span>}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">联席负责人：</span>
                        {team.co_leaders.length > 0 ? (
                          team.co_leaders.map((id) => renderAgentBadge(id))
                        ) : (
                          <span>无</span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">成员 ({team.members.length})：</span>
                        {team.members.length > 0 ? (
                          team.members.map((id) => renderAgentBadge(id))
                        ) : (
                          <span>无</span>
                        )}
                      </div>
                    </div>
                  </div>

                  {isAdmin && (
                    <div className="flex flex-wrap items-center gap-2">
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
                          {candidates.map((cand) => (
                            <option key={cand.id} value={cand.id}>
                              [{cand.source === "local" ? "Team" : "联邦"}] {cand.displayName} (
                              {cand.id})
                            </option>
                          ))}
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
                    </div>
                  )}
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
                  placeholder="例如 运维自动化团队"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">动态负责人（本机 Team + 未吊销联邦节点同池可选）</span>
                <select
                  value={teamLeaderInput}
                  onChange={(e) => setTeamLeaderInput(normalizeBotIdForTeam(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                >
                  <option value="">-- 暂不指派 --</option>
                  {candidates.map((cand) => (
                    <option key={cand.id} value={cand.id}>
                      [{cand.source === "local" ? "Team" : "联邦"}] {cand.displayName} ({cand.id} ·{" "}
                      {cand.kindLabel})
                    </option>
                  ))}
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
                <span className="text-slate-400">团队成员（逗号分隔，或点击下方候选池快速加入）</span>
                <input
                  type="text"
                  value={teamMembersInput}
                  onChange={(e) => setTeamMembersInput(e.target.value)}
                  placeholder="例如 worker_bot, pull_worker_1"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              {candidates.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  <div className="text-[11px] text-slate-500">点击快速加入成员：</div>
                  <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                    {candidates.map((cand) => (
                      <button
                        key={cand.id}
                        type="button"
                        onClick={() =>
                          setTeamMembersInput((prev) => appendIdToCsv(prev, cand.id))
                        }
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] border cursor-pointer ${
                          cand.source === "local"
                            ? "border-cyan-500/30 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20"
                            : "border-violet-500/30 bg-violet-500/10 text-violet-200 hover:bg-violet-500/20"
                        }`}
                      >
                        <span>+ {cand.id}</span>
                        <span className="text-[9px] opacity-75">
                          {cand.source === "local" ? "Team" : "联邦"}
                        </span>
                      </button>
                    ))}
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
