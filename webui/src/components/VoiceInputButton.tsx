import { useEffect, useRef, useState } from "react";
import { Mic, Square } from "lucide-react";
import { fetchSttConfig, isDemoMode, simulateDemoTranscription, transcribeAudio, updateSttConfig } from "../api";
import { SttController, type SttControllerState } from "../sttController";

export function VoiceInputButton({ draft, onDraftChange, disabled = false, sessionKey = "" }: { draft: string; onDraftChange: (value: string) => void; disabled?: boolean; sessionKey?: string }) {
  const [state, setState] = useState<SttControllerState>({ recording: false, busy: false, error: null, mode: null });
  const [language, setLanguage] = useState("zh-CN");
  const [demoRecording, setDemoRecording] = useState(false);
  const demoTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const enabledRef = useRef(!disabled); enabledRef.current = !disabled;
  const demoEnabledRef = useRef(isDemoMode && !disabled); demoEnabledRef.current = isDemoMode && !disabled;
  const activeSession = useRef({ sessionKey, disabled, mounted: false, generation: 0 });
  if (activeSession.current.sessionKey !== sessionKey || activeSession.current.disabled !== disabled) {
    activeSession.current = { sessionKey, disabled, mounted: false, generation: 0 };
  }
  const session = activeSession.current;
  const isCurrent = () => enabledRef.current && session.mounted &&
    activeSession.current === session;
  const isCurrentDemo = () => demoEnabledRef.current && isCurrent();
  const controller = useRef<SttController | null>(null);
  const latestDraft = useRef(draft); latestDraft.current = draft;
  const latestChange = useRef(onDraftChange); latestChange.current = onDraftChange;
  useEffect(() => {
    session.mounted = true;
    if (demoTimer.current !== null) { clearTimeout(demoTimer.current); demoTimer.current = null; }
    setDemoRecording(false);
    if (disabled || isDemoMode) return () => {
      session.mounted = false; session.generation++;
      if (demoTimer.current !== null) { clearTimeout(demoTimer.current); demoTimer.current = null; }
      setDemoRecording(false);
    };
    const recognitionCtor = (globalThis as any).SpeechRecognition || (globalThis as any).webkitSpeechRecognition;
    const ctrl = new SttController({
      fetchConfig: fetchSttConfig,
      updateConfig: (patch, signal) => updateSttConfig(patch, signal),
      transcribe: transcribeAudio,
      getUserMedia: () => navigator.mediaDevices.getUserMedia({ audio: true }),
      createRecorder: (stream) => new MediaRecorder(stream),
      createRecognition: recognitionCtor ? () => new recognitionCtor() : undefined,
      getDraft: () => latestDraft.current,
      onState: setState,
      onText: (text) => latestChange.current(text),
    });
    controller.current = ctrl;
    return () => { ctrl.dispose(); controller.current = null; session.mounted = false; session.generation++; if (demoTimer.current !== null) { clearTimeout(demoTimer.current); demoTimer.current = null; } setDemoRecording(false); };
  }, [disabled, sessionKey]);
  if (disabled) return null;
  const busy = state.recording || state.busy;
  return <span className="inline-flex items-center gap-1">
    <select aria-label="语音识别语言" disabled={busy} value={language} onChange={(e) => setLanguage(e.target.value)} className="rounded border border-slate-600 bg-slate-900 px-1 py-1 text-xs text-slate-200">
      <option value="zh-CN">中文</option><option value="en-US">English</option>
    </select>
    <button type="button" disabled={state.busy} title={state.recording || demoRecording ? "停止录音" : "语音输入"} aria-label={state.recording || demoRecording ? "停止录音" : "语音输入"} onClick={() => {
      if (!isCurrent()) return;
      if (isDemoMode) {
        if (!isCurrentDemo()) return;
        const runGen = session.generation;
        const transcribeDemo = () => {
          if (!isCurrentDemo() || session.generation !== runGen) return;
          setDemoRecording(false);
          void simulateDemoTranscription().then(({ text }) => {
            if (!isCurrentDemo() || session.generation !== runGen) return;
            latestChange.current(latestDraft.current + (latestDraft.current && !/\s$/.test(latestDraft.current) ? " " : "") + text);
          }).catch(() => {});
        };
        if (demoRecording) {
          if (demoTimer.current !== null) clearTimeout(demoTimer.current);
          demoTimer.current = null;
          transcribeDemo();
        } else {
          setDemoRecording(true);
          demoTimer.current = setTimeout(() => {
            if (!isCurrentDemo() || session.generation !== runGen) return;
            demoTimer.current = null;
            transcribeDemo();
          }, 800);
        }
        return;
      }
      state.recording ? controller.current?.stop() : void controller.current?.start({ draft: latestDraft.current, language, readonly: disabled });
    }} className="rounded border border-slate-600 p-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-50">
      {(state.recording || demoRecording) ? <Square size={16} /> : <Mic size={16} />}
    </button>
    {state.error && <span role="alert" className="text-xs text-rose-400">{state.error}</span>}
  </span>;
}
