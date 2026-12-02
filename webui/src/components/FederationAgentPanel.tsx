import { useEffect, useState } from "react";
import {
  Ban,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Edit3,
  FileText,
  KeyRound,
  Lock,
  MessageSquare,
  Network,
  RefreshCw,
  RotateCw,
  Shield,
  Trash2,
  X,
} from "lucide-react";
import type {
  FederationAgentCreatePayload,
  FederationAgentItem,
  FederationAgentKind,
  FederationAgentPatchPayload,
  FederationAuditEntry,
  FederationOverviewResponse,
} from "../types";
import {
  AGENT_KIND_OPTIONS,
  type OneTimeTokenModalState,
  formatFederationKindLabel,
  formatTs,
  parseTeamAgentCsv,
} from "./federationHelpers";

interface FederationAgentDetailPanelProps {
  agent: FederationAgentItem;
  isAdmin: boolean;
  busyKey: string | null;
  onOpenInWorkspace?: (agentId: string) => void;
  onEdit: (agent: FederationAgentItem) => void;
  onToggleEnabled: (agent: FederationAgentItem) => Promise<void>;
  onToggleCapability: (
    agent: FederationAgentItem,
    capKey: "can_dispatch" | "can_receive",
  ) => Promise<void>;
  onMintToken: (agentId: string) => Promise<void>;
  onRotateToken: (agentId: string) => Promise<void>;
  onRevoke: (agentId: string) => Promise<void>;
  onDelete: (agentId: string) => Promise<void>;
}

export function FederationAgentDetailPanel({
  agent,
  isAdmin,
  busyKey,
  onOpenInWorkspace,
  onEdit,
  onToggleEnabled,
  onToggleCapability,
  onMintToken,
  onRotateToken,
  onRevoke,
  onDelete,
}: FederationAgentDetailPanelProps) {
  const caps = agent.capabilities;
  const kindLabel = formatFederationKindLabel(agent.kind, agent.transport, agent.driver);
  const isReadonlyGuest = agent.trust_level === "readonly_guest";

  return (
    <section
      data-testid="federation-agent-detail-panel"
      className={`rounded-xl border p-5 space-y-5 ${
        agent.revoked
          ? "border-rose-500/35 bg-rose-950/15"
          : "border-slate-800 bg-slate-900/75"
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800/80 pb-3">
        <div className="space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <Network className="w-4 h-4 text-violet-400 shrink-0" />
            <h3 className="text-sm font-semibold text-slate-100">
              外部节点管理：{agent.display_name || agent.agent_id}
            </h3>
            <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-violet-500/15 text-violet-300 border border-violet-500/35">
              联邦
            </span>
            <code className="text-xs font-mono text-slate-400">({agent.agent_id})</code>
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                agent.revoked
                  ? "bg-rose-500/20 text-rose-300 border border-rose-500/30"
                  : agent.enabled
                    ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                    : "bg-slate-800 text-slate-400 border border-slate-700"
              }`}
            >
              {agent.revoked ? "已吊销" : agent.enabled ? "已启用" : "已停用"}
            </span>
            {isReadonlyGuest && (
              <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-amber-500/15 text-amber-300 border border-amber-500/30">
                只读访客
              </span>
            )}
          </div>
          <div className="text-xs text-slate-400 flex flex-wrap gap-x-4 gap-y-1">
            <span>接入方式：{kindLabel}</span>
            <span>有效凭据：{agent.active_token_count} 个</span>
            {agent.profile && <span>实例 Profile：{agent.profile}</span>}
            {agent.endpoint_url && <span className="font-mono">端点：{agent.endpoint_url}</span>}
            {agent.secret_ref ? (
              <span className="font-mono">OpenBao 引用：{agent.secret_ref}</span>
            ) : agent.has_secret_ref ? (
              <span>OpenBao 引用：已配置（仅管理员可见路径）</span>
            ) : null}
            {caps.allowed_teams.length > 0 && (
              <span>限定团队：{caps.allowed_teams.join(", ")}</span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {onOpenInWorkspace && (
            <button
              type="button"
              onClick={() => onOpenInWorkspace(agent.agent_id)}
              className="inline-flex items-center gap-1 rounded-lg border border-violet-500/40 bg-violet-500/15 hover:bg-violet-500/25 px-2.5 py-1.5 text-xs font-medium text-violet-200 cursor-pointer"
            >
              <MessageSquare className="w-3.5 h-3.5" />
              工作台对话
            </button>
          )}
          {isAdmin && (
            <>
              <button
                type="button"
                onClick={() => onEdit(agent)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 hover:bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer"
              >
                <Edit3 className="w-3.5 h-3.5" />
                编辑
              </button>
              {!agent.revoked && (
                <>
                  <button
                    type="button"
                    disabled={busyKey === `toggle:${agent.agent_id}`}
                    onClick={() => void onToggleEnabled(agent)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 hover:bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 cursor-pointer disabled:opacity-50"
                  >
                    {agent.enabled ? "停用" : "启用"}
                  </button>
                  <button
                    type="button"
                    disabled={busyKey === `mint:${agent.agent_id}`}
                    onClick={() => void onMintToken(agent.agent_id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 px-2.5 py-1.5 text-xs text-sky-200 cursor-pointer disabled:opacity-50"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    签发 Token
                  </button>
                  <button
                    type="button"
                    disabled={busyKey === `rotate:${agent.agent_id}`}
                    onClick={() => void onRotateToken(agent.agent_id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 px-2.5 py-1.5 text-xs text-amber-200 cursor-pointer disabled:opacity-50"
                  >
                    <RotateCw className="w-3.5 h-3.5" />
                    轮换 Token
                  </button>
                  <button
                    type="button"
                    disabled={busyKey === `revoke:${agent.agent_id}`}
                    onClick={() => void onRevoke(agent.agent_id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-500/50 bg-rose-500/15 hover:bg-rose-500/25 px-2.5 py-1.5 text-xs text-rose-200 cursor-pointer disabled:opacity-50"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    一键吊销
                  </button>
                </>
              )}
              <button
                type="button"
                disabled={busyKey === `delete:${agent.agent_id}`}
                onClick={() => void onDelete(agent.agent_id)}
                title="删除外部节点"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 hover:border-rose-500/40 hover:text-rose-300 px-2.5 py-1.5 text-xs text-slate-400 cursor-pointer disabled:opacity-50"
              >
                <Trash2 className="w-3.5 h-3.5" />
                删除
              </button>
            </>
          )}
        </div>
      </div>

      {!isAdmin && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200 flex items-center gap-2">
          <Lock className="w-3.5 h-3.5 shrink-0" />
          <span>当前为只读角色（readonly），外部节点编辑、启停与 Token 签发已锁定。</span>
        </div>
      )}

      {/* Peer-Equal Capability Switches */}
      <div className="space-y-2.5">
        <div className="text-xs font-semibold text-slate-300">
          协作能力（认证通过的联邦节点默认与本机 Bot 同权）
        </div>
        <div className="flex flex-wrap gap-2">
          {(
            [
              { key: "can_dispatch", label: "允许派单" },
              { key: "can_receive", label: "允许接单" },
            ] as const
          ).map((item) => {
            const active = Boolean(caps[item.key]);
            const disabled =
              !isAdmin || agent.revoked || busyKey === `cap:${agent.agent_id}:${item.key}`;
            return (
              <button
                key={item.key}
                type="button"
                disabled={disabled}
                onClick={() => void onToggleCapability(agent, item.key)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs border transition-colors ${
                  active
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                    : "border-slate-800 bg-slate-950/60 text-slate-400"
                } ${!disabled ? "cursor-pointer hover:border-violet-500/40" : "opacity-70 cursor-default"}`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    active ? "bg-emerald-400" : "bg-slate-600"
                  }`}
                />
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs pt-2 border-t border-slate-800/80">
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-[11px] text-slate-500">权限模式</div>
          <div className="text-slate-200 font-medium mt-1">
            {isReadonlyGuest ? "只读访客（受限）" : "同权协作 Bot"}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-[11px] text-slate-500">创建时间</div>
          <div className="text-slate-300 font-mono text-[11px] mt-1">
            {formatTs(agent.created_at)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-[11px] text-slate-500">最近更新</div>
          <div className="text-slate-300 font-mono text-[11px] mt-1">
            {formatTs(agent.updated_at)}
          </div>
        </div>
      </div>
    </section>
  );
}

interface FederationAgentModalProps {
  open: boolean;
  editingAgent: FederationAgentItem | null;
  busy: boolean;
  onClose: () => void;
  onCreate: (payload: FederationAgentCreatePayload) => Promise<void>;
  onUpdate: (agentId: string, payload: FederationAgentPatchPayload) => Promise<void>;
}

export function FederationAgentModal({
  open,
  editingAgent,
  busy,
  onClose,
  onCreate,
  onUpdate,
}: FederationAgentModalProps) {
  const [agentIdInput, setAgentIdInput] = useState("");
  const [displayNameInput, setDisplayNameInput] = useState("");
  const [kindInput, setKindInput] = useState<FederationAgentKind>("hermes_local");
  const [profileInput, setProfileInput] = useState("default");
  const [endpointInput, setEndpointInput] = useState("");
  const [secretRefInput, setSecretRefInput] = useState("");
  const [allowedTeamsInput, setAllowedTeamsInput] = useState("");
  const [enabledInput, setEnabledInput] = useState(true);
  const [canDispatchInput, setCanDispatchInput] = useState(true);
  const [canReceiveInput, setCanReceiveInput] = useState(true);
  const [readonlyGuestInput, setReadonlyGuestInput] = useState(false);
  const [autoMint, setAutoMint] = useState(true);
  const [advancedOpen, setAdvancedOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    if (editingAgent) {
      const derivedKind: FederationAgentKind =
        editingAgent.transport === "pull_worker" || editingAgent.driver === "pull_worker"
          ? "pull_worker"
          : ((editingAgent.kind as FederationAgentKind) || "http_a2a");
      const isGuest = editingAgent.trust_level === "readonly_guest";
      setAgentIdInput(editingAgent.agent_id);
      setDisplayNameInput(editingAgent.display_name || editingAgent.agent_id);
      setKindInput(derivedKind);
      setProfileInput(editingAgent.profile || "");
      setEndpointInput(editingAgent.endpoint_url || "");
      setSecretRefInput(editingAgent.secret_ref || "");
      setAllowedTeamsInput((editingAgent.capabilities?.allowed_teams || []).join(", "));
      setEnabledInput(Boolean(editingAgent.enabled));
      setCanDispatchInput(Boolean(editingAgent.capabilities?.can_dispatch));
      setCanReceiveInput(Boolean(editingAgent.capabilities?.can_receive ?? true));
      setReadonlyGuestInput(isGuest);
      setAutoMint(false);
      setAdvancedOpen(
        isGuest ||
          Boolean(editingAgent.secret_ref) ||
          (editingAgent.capabilities?.allowed_teams || []).length > 0,
      );
    } else {
      setAgentIdInput("");
      setDisplayNameInput("");
      setKindInput("hermes_local");
      setProfileInput("default");
      setEndpointInput("");
      setSecretRefInput("");
      setAllowedTeamsInput("");
      setEnabledInput(true);
      setCanDispatchInput(true);
      setCanReceiveInput(true);
      setReadonlyGuestInput(false);
      setAutoMint(true);
      setAdvancedOpen(false);
    }
  }, [open, editingAgent]);

  if (!open) return null;

  const selectedKindMeta = AGENT_KIND_OPTIONS.find((o) => o.value === kindInput);

  const handleSubmit = async () => {
    const isGuest = readonlyGuestInput;
    const effectiveTrustLevel = isGuest
      ? "readonly_guest"
      : editingAgent &&
          editingAgent.trust_level &&
          editingAgent.trust_level !== "readonly_guest"
        ? editingAgent.trust_level
        : "remote_trusted";
    const capabilities = {
      coordinator_peer: !isGuest,
      host_server_invoke: !isGuest,
      can_dispatch: isGuest ? false : canDispatchInput,
      can_receive: canReceiveInput,
      allowed_teams: parseTeamAgentCsv(allowedTeamsInput),
    };

    if (editingAgent) {
      await onUpdate(editingAgent.agent_id, {
        display_name: displayNameInput.trim() || editingAgent.agent_id,
        kind: kindInput,
        profile: profileInput.trim(),
        endpoint_url: endpointInput.trim(),
        secret_ref: secretRefInput.trim(),
        trust_level: effectiveTrustLevel,
        enabled: enabledInput,
        capabilities,
      });
    } else {
      await onCreate({
        agent_id: agentIdInput.trim().toLowerCase(),
        display_name: displayNameInput.trim() || undefined,
        kind: kindInput,
        profile: profileInput.trim() || undefined,
        endpoint_url: endpointInput.trim() || undefined,
        secret_ref: secretRefInput.trim() || undefined,
        trust_level: effectiveTrustLevel,
        enabled: enabledInput,
        capabilities,
        mint_token: autoMint,
        token_label: "studio-initial",
      });
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-xs flex items-center justify-center p-4">
      <div
        data-testid="federation-agent-modal"
        className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4 max-h-[90vh] overflow-y-auto shadow-2xl"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">
            {editingAgent ? `编辑外部联邦节点 (${editingAgent.agent_id})` : "注册外部联邦节点"}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-[11px] text-slate-400">
          新注册的外部节点默认以同权协作 Bot 接入，仅需持有效入站 Token 即可参与对话与团队编排。
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-slate-400">节点 ID（小写字母 / 数字 / _ / -）</span>
            <input
              type="text"
              disabled={Boolean(editingAgent)}
              value={agentIdInput}
              onChange={(e) => setAgentIdInput(e.target.value)}
              placeholder="例如 hermes_ops_1"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100 disabled:opacity-60"
            />
          </label>

          <label className="space-y-1">
            <span className="text-slate-400">显示名称</span>
            <input
              type="text"
              value={displayNameInput}
              onChange={(e) => setDisplayNameInput(e.target.value)}
              placeholder="例如 运维 Hermes 节点"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            />
          </label>

          <label className="space-y-1 md:col-span-2">
            <span className="text-slate-400">接入方式</span>
            <select
              value={kindInput}
              onChange={(e) => setKindInput(e.target.value as FederationAgentKind)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
            >
              {AGENT_KIND_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label} — {opt.desc}
                </option>
              ))}
            </select>
          </label>

          {(selectedKindMeta?.needsProfile || kindInput === "hermes_remote") && (
            <label className="space-y-1 md:col-span-2">
              <span className="text-slate-400">
                Hermes Profile {kindInput === "hermes_local" ? "（必填）" : "（远程多实例可选）"}
              </span>
              <input
                type="text"
                value={profileInput}
                onChange={(e) => setProfileInput(e.target.value)}
                placeholder="default / ops_1"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </label>
          )}

          {selectedKindMeta?.needsEndpoint && (
            <label className="space-y-1 md:col-span-2">
              <span className="text-slate-400">远端地址 Endpoint URL（http/https，勿内嵌凭据）</span>
              <input
                type="text"
                value={endpointInput}
                onChange={(e) => setEndpointInput(e.target.value)}
                placeholder="https://hermes-node-a.example.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
              />
            </label>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs pt-2 border-t border-slate-800">
          <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              disabled={readonlyGuestInput}
              checked={!readonlyGuestInput && canDispatchInput}
              onChange={(e) => setCanDispatchInput(e.target.checked)}
            />
            允许派单
          </label>
          <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={canReceiveInput}
              onChange={(e) => setCanReceiveInput(e.target.checked)}
            />
            允许接单
          </label>
          <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={enabledInput}
              onChange={(e) => setEnabledInput(e.target.checked)}
            />
            启用节点
          </label>
          {!editingAgent && (
            <label className="flex items-center gap-2 text-sky-300 cursor-pointer">
              <input
                type="checkbox"
                checked={autoMint}
                onChange={(e) => setAutoMint(e.target.checked)}
              />
              注册后立即签发一次性 Token
            </label>
          )}
        </div>

        {/* Advanced Settings Collapse (readonly_guest, secret_ref, allowed_teams) */}
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden">
          <button
            type="button"
            onClick={() => setAdvancedOpen((v) => !v)}
            className="w-full px-3 py-2 flex items-center justify-between text-xs text-slate-300 hover:bg-slate-800/40 cursor-pointer"
          >
            <span className="font-medium">高级设置（只读降权 / OpenBao 引用 / 团队范围）</span>
            {advancedOpen ? (
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
            )}
          </button>
          {advancedOpen && (
            <div className="px-3 pb-3 pt-1 space-y-3 text-xs border-t border-slate-800/80">
              <label className="flex items-start gap-2 text-amber-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={readonlyGuestInput}
                  onChange={(e) => setReadonlyGuestInput(e.target.checked)}
                  className="mt-0.5"
                />
                <span>
                  限制为只读访客（readonly_guest）
                  <span className="block text-[11px] text-slate-400 font-normal">
                    勾选后该节点仅具备只读观测权限，自动禁用派单与宿主写能力。
                  </span>
                </span>
              </label>

              {!selectedKindMeta?.needsEndpoint && (
                <label className="block space-y-1">
                  <span className="text-slate-400">远端地址 Endpoint URL（可选）</span>
                  <input
                    type="text"
                    value={endpointInput}
                    onChange={(e) => setEndpointInput(e.target.value)}
                    placeholder="https://node.example.com"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                  />
                </label>
              )}

              <label className="block space-y-1">
                <span className="text-slate-400">OpenBao 引用路径 secret_ref（仅路径引用，严禁明文密钥）</span>
                <input
                  type="text"
                  value={secretRefInput}
                  onChange={(e) => setSecretRefInput(e.target.value)}
                  placeholder="例如 <mount>/<namespace>/<item>#<field>"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-400">限定团队（逗号分隔，留空表示不限制）</span>
                <input
                  type="text"
                  value={allowedTeamsInput}
                  onChange={(e) => setAllowedTeamsInput(e.target.value)}
                  placeholder="team-alpha, team-ops"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                />
              </label>
            </div>
          )}
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 cursor-pointer"
          >
            取消
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleSubmit()}
            className="rounded-lg bg-violet-600 hover:bg-violet-500 px-4 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-50"
          >
            {editingAgent ? "保存修改" : "确认注册"}
          </button>
        </div>
      </div>
    </div>
  );
}

interface OneTimeTokenModalProps {
  modalState: OneTimeTokenModalState | null;
  overview: FederationOverviewResponse | null;
  copiedField: string | null;
  onCopy: (key: string, text: string) => Promise<void>;
  onClose: () => void;
}

export function OneTimeTokenModal({
  modalState,
  overview,
  copiedField,
  onCopy,
  onClose,
}: OneTimeTokenModalProps) {
  if (!modalState) return null;

  const hubLoopbackMcpUrl =
    overview?.hub_config?.loopback_mcp_url ||
    (overview?.hub_config?.loopback_valid
      ? `http://${overview.hub_config.host}:${overview.hub_config.port}/hub/mcp`
      : "http://127.0.0.1:18799/hub/mcp");
  const hubPublicUrl = overview?.hub_config?.public_url || "";
  const hubMcpUrl = overview?.hub_config?.mcp_url || hubLoopbackMcpUrl;
  const hubBaseUrl = hubPublicUrl || hubMcpUrl.replace(/\/hub\/mcp$/, "");

  const hermesStdioSnippet = JSON.stringify(
    {
      mcpServers: {
        "agy-federation": {
          command: "python3",
          args: [
            "bridge/federation_mcp_stdio.py",
            "--hub-url",
            hubBaseUrl,
            "--agent-id",
            modalState.agentId,
          ],
          env: {
            AGY_FEDERATION_TOKEN: modalState.tokenValue,
          },
        },
      },
    },
    null,
    2,
  );

  const hermesStreamHttpSnippet = JSON.stringify(
    {
      mcpServers: {
        "agy-federation-http": {
          url: hubMcpUrl,
          headers: {
            Authorization: `Bearer ${modalState.tokenValue}`,
          },
        },
      },
    },
    null,
    2,
  );

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-2xl rounded-2xl border border-amber-500/40 bg-slate-900 p-5 space-y-4 max-h-[90vh] overflow-y-auto shadow-2xl">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-amber-200 flex items-center gap-2">
            <Shield className="w-4 h-4 text-amber-400" />
            一次性入站凭据（仅本次展示，关闭后永不可再查）
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="text-xs text-slate-300 space-y-1">
          <div>
            节点: <code className="text-violet-300">{modalState.agentId}</code> · 操作：
            {modalState.actionLabel}
            {typeof modalState.revokedPrevious === "number"
              ? `（已立即作废 ${modalState.revokedPrevious} 个旧凭据）`
              : ""}
          </div>
          <div className="text-amber-300/90 text-[11px]">
            此凭据仅暂存于当前弹窗内存，关闭弹窗、切换筛选/页签或离开页面后立即清零，服务端仅保留加盐 HMAC-SHA256 哈希。
          </div>
          <div className="text-[11px] text-slate-400">
            接入地址：<code className="text-slate-200">{hubMcpUrl}</code>{" "}
            {hubPublicUrl ? (
              <span className="text-emerald-300">（公网 URL）</span>
            ) : (
              <span className="text-amber-300">（本地回环回退）</span>
            )}
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Bearer Token ({modalState.tokenId})</span>
            <button
              type="button"
              onClick={() => void onCopy("raw", modalState.tokenValue)}
              className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200 cursor-pointer"
            >
              {copiedField === "raw" ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
              {copiedField === "raw" ? "已复制" : "一键复制 Token"}
            </button>
          </div>
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-emerald-300 break-all whitespace-pre-wrap">
            {modalState.tokenValue}
          </pre>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Hermes MCP Stdio 配置片段</span>
            <button
              type="button"
              onClick={() => void onCopy("stdio", hermesStdioSnippet)}
              className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200 cursor-pointer"
            >
              {copiedField === "stdio" ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
              {copiedField === "stdio" ? "已复制" : "复制 Stdio 配置"}
            </button>
          </div>
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-slate-200 overflow-x-auto">
            {hermesStdioSnippet}
          </pre>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Hermes MCP Streamable HTTP 配置片段</span>
            <button
              type="button"
              onClick={() => void onCopy("http", hermesStreamHttpSnippet)}
              className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200 cursor-pointer"
            >
              {copiedField === "http" ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
              {copiedField === "http" ? "已复制" : "复制 HTTP 配置"}
            </button>
          </div>
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-slate-200 overflow-x-auto">
            {hermesStreamHttpSnippet}
          </pre>
        </div>

        <div className="flex justify-end pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg bg-amber-600 hover:bg-amber-500 px-4 py-1.5 text-xs font-medium text-white cursor-pointer"
          >
            我已妥善保存，立即关闭并清空内存
          </button>
        </div>
      </div>
    </div>
  );
}

interface FederationAuditCollapseProps {
  isAdmin: boolean;
  open: boolean;
  entries: FederationAuditEntry[];
  total: number;
  offset: number;
  limit: number;
  actorFilter: string;
  loading: boolean;
  onToggle: () => void;
  onActorFilterChange: (val: string) => void;
  onOffsetChange: (nextOffset: number) => void;
  onRefresh: () => void;
}

export function FederationAuditCollapse({
  isAdmin,
  open,
  entries,
  total,
  offset,
  limit,
  actorFilter,
  loading,
  onToggle,
  onActorFilterChange,
  onOffsetChange,
  onRefresh,
}: FederationAuditCollapseProps) {
  if (!isAdmin) return null;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden">
      <button
        type="button"
        onClick={onToggle}
        className="w-full px-4 py-2.5 flex items-center justify-between text-xs text-slate-300 hover:bg-slate-800/40 cursor-pointer"
      >
        <span className="inline-flex items-center gap-2 font-medium">
          <FileText className="w-3.5 h-3.5 text-slate-400" />
          联邦接入审计日志（管理员按需展开）
        </span>
        {open ? (
          <ChevronDown className="w-4 h-4 text-slate-400" />
        ) : (
          <ChevronRight className="w-4 h-4 text-slate-400" />
        )}
      </button>

      {open && (
        <div className="p-4 pt-2 space-y-3 border-t border-slate-800/80">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={actorFilter}
              onChange={(e) => onActorFilterChange(e.target.value)}
              placeholder="按 actor_id 筛选..."
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 w-56"
            />
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              刷新日志
            </button>
            <span className="ml-auto text-[11px] text-slate-400">
              共 {total} 条（已脱敏，防符号链接只读）
            </span>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] text-slate-400">
                <tr>
                  <th className="px-3 py-2">时间</th>
                  <th className="px-3 py-2">事件</th>
                  <th className="px-3 py-2">调用方</th>
                  <th className="px-3 py-2">动作</th>
                  <th className="px-3 py-2">结果</th>
                  <th className="px-3 py-2">说明</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {entries.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-5 text-center text-slate-500">
                      暂无联邦审计记录
                    </td>
                  </tr>
                ) : (
                  entries.map((entry, idx) => (
                    <tr key={`${entry.ts || 0}-${idx}`} className="hover:bg-slate-800/30">
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {formatTs(entry.ts)}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-sky-300">
                        {entry.event || "-"}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-200">
                        {entry.actor_id || "-"}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-300">
                        {entry.action || "-"}
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                            entry.outcome === "ok" || entry.outcome === "allowed"
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          {entry.outcome || "-"}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-[11px] text-slate-400 max-w-xs truncate">
                        {entry.reason || "-"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => onOffsetChange(Math.max(0, offset - limit))}
              className="rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              上一页
            </button>
            <button
              type="button"
              disabled={offset + limit >= total}
              onClick={() => onOffsetChange(offset + limit)}
              className="rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              下一页
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
