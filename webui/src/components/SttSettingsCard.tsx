import { useEffect, useRef, useState } from "react";
import { fetchGateways, fetchSttConfig, isDemoMode, updateSttConfig } from "../api";
import type { GatewayItem, SttConfig, SttConfigPatch } from "../types";

export function SttSettingsCard({ canEdit, eventVersion = 0 }: { canEdit: boolean; eventVersion?: number }) {
  const [config, setConfig] = useState<SttConfig | null>(null);
  const [gateways, setGateways] = useState<GatewayItem[]>([]);
  const [key, setKey] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const write = useRef<AbortController | null>(null);
  const allowed = useRef(canEdit);
  allowed.current = canEdit;
  useEffect(() => {
    const gen = ++generation.current;
    setBusy(false);
    const abort = new AbortController();
    void fetchSttConfig(abort.signal).then(c => { if (gen === generation.current) setConfig(c); }).catch(e => {
      if (!abort.signal.aborted) setMessage(e instanceof Error ? e.message : "无法加载语音配置");
    });
    if (canEdit) void fetchGateways().then(r => { if (gen === generation.current) setGateways(r.gateways); }).catch(() => {});
    return () => { ++generation.current; abort.abort(); write.current?.abort(); };
  }, [canEdit, eventVersion]);
  useEffect(() => { if (!canEdit) { setKey(""); write.current?.abort(); } }, [canEdit]);
  function change(patch: SttConfigPatch) {
    if (!allowed.current || busy) return;
    setConfig(c => c ? { ...c, ...patch } : c);
  }
  async function save() {
    if (!allowed.current || busy || !config) return;
    const gen = generation.current;
    const abort = new AbortController();
    write.current = abort;
    setBusy(true); setMessage("");
    const { mode, language, provider_type, gateway_id, base_url, model } = config;
    const patch: SttConfigPatch = { mode, language, provider_type, gateway_id, base_url, model };
    if (key.trim()) patch.api_key = key.trim();
    setKey("");
    try {
      const next = await updateSttConfig(patch, abort.signal);
      if (gen === generation.current && allowed.current && !abort.signal.aborted) { setConfig(next); setMessage("语音配置已保存"); }
    } catch (e) {
      if (gen === generation.current && !abort.signal.aborted) setMessage(e instanceof Error ? e.message : "保存失败");
    } finally { if (gen === generation.current) setBusy(false); }
  }
  const input = "w-full min-w-0 rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-100 disabled:opacity-60";
  return <section aria-labelledby="stt-settings-title" className="min-w-0 space-y-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5">
    <h2 id="stt-settings-title" className="text-sm font-semibold text-slate-100">语音输入 (STT)</h2>
    <p className="text-xs text-slate-400">仅填入草稿，绝不自动发送。录音上限 60 秒 / 10 MiB。{isDemoMode ? "演示模式：仅本地模拟，不调用麦克风或外部识别。" : "浏览器原生识别可能使用浏览器厂商的云服务。"}</p>
    {!canEdit && <p className="text-xs text-amber-400">只读账号：仅查看脱敏配置，不可修改或录音。</p>}
    {config && <>
      <p className="text-xs text-slate-400">OpenBao：{config.secret_backend_ready ? "后端已就绪" : "后端未就绪（新密钥保存不可用）"} · API Key：{config.has_api_key ? "••••••••（已配置）" : "未配置"}</p>
      {canEdit ? <fieldset disabled={busy} className="grid min-w-0 gap-3 sm:grid-cols-2">
        <label className="text-xs text-slate-300">识别模式<select className={input} value={config.mode} onChange={e => change({ mode: e.target.value as SttConfig["mode"] })}><option value="auto">自动选择</option><option value="browser">浏览器原生</option><option value="server">服务端转写</option></select></label>
        <label className="text-xs text-slate-300">语言<select className={input} value={config.language} onChange={e => change({ language: e.target.value })}><option value="auto">自动</option><option value="zh">中文 ZH</option><option value="en">English EN</option></select></label>
        <label className="text-xs text-slate-300">服务来源<select className={input} value={config.provider_type} onChange={e => change({ provider_type: e.target.value as SttConfig["provider_type"] })}><option value="gateway">现有 Gateway</option><option value="custom">自定义 OpenAI 兼容服务</option></select></label>
        {config.provider_type === "gateway" ? <label className="text-xs text-slate-300">Gateway<select className={input} value={config.gateway_id} onChange={e => change({ gateway_id: e.target.value })}><option value="">请选择</option>{gateways.filter(g => !g.read_only_cmd).map(g => <option key={g.id} value={g.id}>{g.name}</option>)}</select></label> : <>
          <label className="text-xs text-slate-300">Base URL<input type="url" className={input} value={config.base_url} placeholder="https://api.example.com/v1" onChange={e => change({ base_url: e.target.value })} /></label>
          <label className="text-xs text-slate-300">新 API Key（留空保留）<input type="password" autoComplete="new-password" className={input} value={key} onChange={e => { if (allowed.current) setKey(e.target.value); }} /></label>
        </>}
        <label className="text-xs text-slate-300">模型<input className={input} value={config.model} onChange={e => change({ model: e.target.value })} /></label>
        <button type="button" onClick={() => void save()} className="rounded-lg bg-sky-600 p-2 text-sm text-white disabled:opacity-50">{busy ? "保存中…" : "保存语音配置"}</button>
      </fieldset> : <dl className="grid min-w-0 grid-cols-2 gap-2 break-all text-xs text-slate-300"><dt>模式 / 语言</dt><dd>{config.mode} / {config.language}</dd><dt>来源 / 模型</dt><dd>{config.provider_type} / {config.model}</dd><dt>Gateway / URL</dt><dd>{config.gateway_id || config.base_url || "未配置"}</dd></dl>}
    </>}
    {message && <p role="status" className="break-words text-xs text-sky-400">{message}</p>}
  </section>;
}
