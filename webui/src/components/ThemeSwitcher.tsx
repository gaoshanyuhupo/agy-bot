import { useId, useState } from "react";
import { ChevronDown, Clock, Moon, RotateCcw, Sun } from "lucide-react";
import { DEFAULT_THEME_PREFERENCES, type ThemeMode, useTheme } from "../theme";

const MODES = [
  { value: "light", label: "浅色", icon: Sun },
  { value: "dark", label: "暗色", icon: Moon },
  { value: "auto", label: "自动", icon: Clock },
] satisfies { value: ThemeMode; label: string; icon: typeof Sun }[];

/** Both entrances share the page-level store, never auth, navigation or form state. */
export function ThemeSwitcher({ compact = false }: { compact?: boolean }) {
  const { preferences, setMode, setSchedule, resetSchedule } = useTheme();
  const [expanded, setExpanded] = useState(false);
  const [draft, setDraft] = useState({ start: preferences.lightStart, end: preferences.lightEnd });
  const [error, setError] = useState("");
  const id = useId();
  const panelId = `${id}-schedule`;

  const openEditor = () => {
    setDraft({ start: preferences.lightStart, end: preferences.lightEnd });
    setError("");
    setExpanded(!expanded);
  };

  return (
    <section className={`theme-switcher ${compact ? "theme-switcher-compact" : ""}`} aria-label="外观主题">
      <div className="theme-segments grid grid-cols-3 gap-1 rounded-xl border border-slate-800 bg-slate-950/60 p-1" role="group" aria-label="主题模式">
        {MODES.map(({ value, label, icon: Icon }) => (
          <button
            key={value}
            type="button"
            aria-pressed={preferences.mode === value}
            onClick={() => { setMode(value); setExpanded(false); }}
            className={`theme-segment inline-flex flex-nowrap whitespace-nowrap items-center justify-center gap-1 rounded-lg px-1.5 py-1.5 text-[11px] font-medium transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-500 ${
              preferences.mode === value
                ? "border border-sky-500/30 bg-sky-500/15 text-sky-300"
                : "border border-transparent text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            }`}
          >
            <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            {label}
          </button>
        ))}
      </div>
      {preferences.mode === "auto" && (
        <>
          <button
            type="button"
            aria-expanded={expanded}
            aria-controls={panelId}
            onClick={openEditor}
            className="mt-1 inline-flex items-center justify-center gap-1 rounded-md px-1 py-0.5 text-[10px] text-slate-400 hover:text-slate-100 cursor-pointer focus-visible:outline-2 focus-visible:outline-sky-500"
          >
            <span className="font-mono tabular-nums whitespace-nowrap">{preferences.lightStart}–{preferences.lightEnd}</span>
            <ChevronDown className={`h-3 w-3 shrink-0 transition-transform ${expanded ? "rotate-180" : ""}`} aria-hidden="true" />
          </button>
          {expanded && (
            <div id={panelId} className="theme-schedule mt-2 space-y-2 rounded-xl border border-slate-800 bg-slate-950/60 p-2">
              <div className="grid grid-cols-2 gap-2">
                {(["start", "end"] as const).map((field) => (
                  <label key={field} className="min-w-0 text-[10px] text-slate-400">
                    {field === "start" ? "开始" : "结束"}
                    <input
                      type="time"
                      step={60}
                      value={draft[field]}
                      aria-label={`浅色${field === "start" ? "开始" : "结束"}时间`}
                      aria-invalid={Boolean(error)}
                      aria-describedby={error ? `${id}-error` : undefined}
                      onChange={(event) => {
                        setDraft({ ...draft, [field]: event.target.value });
                        setError("");
                      }}
                      className="mt-1 block w-full min-w-0 rounded-lg border border-slate-700 bg-slate-900 px-1.5 py-1.5 text-[11px] text-slate-100 focus:outline-none focus:border-sky-500"
                    />
                  </label>
                ))}
              </div>
              {error && <p id={`${id}-error`} role="alert" className="text-[10px] leading-relaxed text-rose-300">{error}</p>}
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => {
                    resetSchedule();
                    setDraft({ start: DEFAULT_THEME_PREFERENCES.lightStart, end: DEFAULT_THEME_PREFERENCES.lightEnd });
                    setError("");
                  }}
                  className="inline-flex items-center gap-1 text-[10px] text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  重置
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (setSchedule(draft.start, draft.end)) {
                      setExpanded(false);
                      setError("");
                    } else {
                      setError("请输入有效且不同的起止时间（00:00–23:59）。");
                    }
                  }}
                  className="rounded-lg bg-sky-600 px-2.5 py-1.5 text-[10px] font-medium text-white hover:bg-sky-500 cursor-pointer"
                >
                  应用
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
