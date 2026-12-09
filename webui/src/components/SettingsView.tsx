import { SttSettingsCard } from "./SttSettingsCard";
import { KeyRound, LogOut, Palette, UserRound } from "lucide-react";
import type { StudioSession } from "../types";
import { ThemeSwitcher } from "./ThemeSwitcher";

interface SettingsViewProps {
  session: StudioSession;
  gatewaysEventVer?: number;
  accountLabel: string;
  isPasswordTrack: boolean;
  onOpenPasswordModal: () => void;
  onLogout: () => void;
}

export function SettingsView({
  session,
  gatewaysEventVer,
  accountLabel,
  isPasswordTrack,
  onOpenPasswordModal,
  onLogout,
}: SettingsViewProps) {
  const loginMethod = session.auth_track === "password"
    ? "账号密码"
    : session.auth_track === "telegram" ? "Telegram" : "一次性链接";

  return (
    <div className="mx-auto w-full max-w-3xl space-y-5 p-4 sm:p-6">
      <h1 className="text-lg font-semibold tracking-tight text-slate-100">设置</h1>

      <section aria-labelledby="account-settings-title" className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5">
        <h2 id="account-settings-title" className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-100">
          <UserRound className="h-4 w-4 text-sky-400" aria-hidden="true" />
          账号设置
        </h2>
        <dl className="space-y-3 text-xs">
          <div className="flex items-start justify-between gap-4">
            <dt className="shrink-0 text-slate-400">用户名称</dt>
            <dd className="min-w-0 break-all text-right font-mono text-slate-200">{accountLabel}</dd>
          </div>
          <div className="flex items-center justify-between gap-4">
            <dt className="text-slate-400">角色</dt>
            <dd className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
              session.role === "admin"
                ? "bg-emerald-500/15 text-emerald-300"
                : "bg-amber-500/15 text-amber-300"
            }`}>{session.role}</dd>
          </div>
          <div className="flex items-center justify-between gap-4">
            <dt className="text-slate-400">登录方式</dt>
            <dd className="text-slate-200">{loginMethod}</dd>
          </div>
        </dl>
        <div className="mt-5 flex flex-wrap gap-2 border-t border-slate-800 pt-4">
          {isPasswordTrack && (
            <button
              type="button"
              onClick={onOpenPasswordModal}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              修改密码
            </button>
          )}
          <button
            type="button"
            onClick={onLogout}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300 hover:bg-rose-500/20 cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            退出登录
          </button>
        </div>
      </section>

      <SttSettingsCard canEdit={session.role === "admin"} eventVersion={gatewaysEventVer} />

      <section aria-labelledby="appearance-settings-title" className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5">
        <h2 id="appearance-settings-title" className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Palette className="h-4 w-4 text-sky-400" aria-hidden="true" />
          外观颜色
        </h2>
        <div className="max-w-xs">
          <ThemeSwitcher />
        </div>
      </section>
    </div>
  );
}
