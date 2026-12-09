import type { SttConfig } from "./types";
export const STT_MAX_DURATION_MS = 60_000;
export const STT_MAX_AUDIO_BYTES = 10 * 1024 * 1024;
export type SttMode = "browser" | "server";
export interface SttControllerDeps {
  fetchConfig: (signal?: AbortSignal) => Promise<SttConfig>;
  updateConfig: (patch: { language: string }, signal?: AbortSignal) => Promise<SttConfig>;
  transcribe: (blob: Blob, signal?: AbortSignal) => Promise<{ text: string }>;
  getUserMedia: () => Promise<MediaStream>;
  createRecorder: (stream: MediaStream) => MediaRecorder;
  createRecognition?: () => any;
  getDraft?: () => string;
  now?: () => number;
  setTimeout?: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimeout?: (id: ReturnType<typeof setTimeout>) => void;
  onState: (state: SttControllerState) => void;
  onText: (text: string, final: boolean) => void;
}
export interface SttControllerState { recording: boolean; busy: boolean; error: string | null; mode: SttMode | null; }
const emptyState: SttControllerState = { recording: false, busy: false, error: null, mode: null };
export class SttController {
  private state = emptyState;
  private generation = 0;
  private active = false;
  private stream: MediaStream | null = null;
  private recorder: MediaRecorder | null = null;
  private recognition: any = null;
  private abort: AbortController | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private handlers: Array<() => void> = [];
  private chunks: Blob[] = [];
  private bytes = 0;
  private startedAt = 0;
  private draft = "";
  private language = "zh-CN";
  private finalByIndex = new Map<number, string>();
  private lastInterim = "";
  private renderedText = "";
  constructor(private deps: SttControllerDeps) {}
  getSnapshot = () => this.state;
  private emit(patch: Partial<SttControllerState>) { this.state = { ...this.state, ...patch }; this.deps.onState(this.state); }
  private isCurrent(gen: number) { return this.active && this.generation === gen; }
  private stopTracks(stream: MediaStream | null) { for (const track of stream?.getTracks() ?? []) { try { track.stop(); } catch {} } }
  private cleanup() {
    if (this.timer !== null) (this.deps.clearTimeout ?? clearTimeout)(this.timer);
    this.timer = null;
    for (const off of this.handlers.splice(0)) { try { off(); } catch {} }
    const rec = this.recorder; this.recorder = null;
    if (rec && rec.state !== "inactive") { try { rec.stop(); } catch {} }
    try { this.recognition?.stop?.(); } catch {}
    this.recognition = null;
    this.stopTracks(this.stream); this.stream = null;
  }
  cancel() { if (!this.active && !this.state.busy) return; this.active = false; this.generation++; this.abort?.abort(); this.abort = null; this.cleanup(); this.chunks = []; this.emit({ recording:false,busy:false,mode:null }); }
  stop() { if (!this.active) return; if (this.recorder?.state === "recording") { try { this.recorder.stop(); } catch { this.fail("无法停止录音"); } } else this.cancel(); }
  dispose() { this.cancel(); }
  private fail(message: string, gen?: number) { if (gen !== undefined && !this.isCurrent(gen)) return; this.active = false; this.generation++; this.abort?.abort(); this.abort = null; this.cleanup(); this.chunks=[]; this.emit({recording:false,busy:false,mode:null,error:message}); }
  async start(options: { draft:string; language?:string; readonly?:boolean; demo?:boolean }) {
    if (this.active || this.state.busy || options.readonly || options.demo) return;
    this.active = true; const gen=++this.generation; this.draft=options.draft; this.language=options.language||"zh-CN"; this.finalByIndex.clear(); this.lastInterim="";this.renderedText=this.draft; this.abort=new AbortController();
    this.emit({recording:true,busy:false,error:null,mode:null});
    try {
      const cfg=await this.deps.fetchConfig(this.abort.signal); if(!this.isCurrent(gen)) return;
      const native=Boolean(this.deps.createRecognition);
      const serverConfigured=Boolean(cfg.gateway_id || cfg.base_url);
      if(cfg.mode==="auto"&&!serverConfigured&& !native)throw new Error("请在语音设置中配置服务端转写，或使用支持语音识别的浏览器");
      const mode:SttMode=cfg.mode==="browser"?"browser":cfg.mode==="server"?"server":serverConfigured?"server":"browser";
      this.emit({mode});
      if(mode==="browser") this.beginRecognition(gen);
      else await this.beginRecording(gen,cfg);
    } catch(e) { if(this.isCurrent(gen)) this.fail(e instanceof Error?e.message:"语音输入失败",gen); }
  }
  private beginRecognition(gen:number) {
    const r=this.deps.createRecognition?.(); if(!r) throw new Error("浏览器不支持语音识别");
    this.recognition=r;r.lang=this.language;r.interimResults=true;r.continuous=true;
    const result=(event:any)=>{if(!this.isCurrent(gen))return;let final="",interim="";for(let i=0;i<event.results.length;i++){const item=event.results[i],text=item[0]?.transcript||"";if(item.isFinal){if(this.finalByIndex.get(i)!==text){this.finalByIndex.set(i,text);final+=text;}}else interim+=text;}let base=this.currentDraft();if(this.lastInterim&&base.endsWith(this.lastInterim))base=base.slice(0,-this.lastInterim.length).trimEnd();if(final){this.draft=append(base,final);this.lastInterim="";this.renderedText=this.draft;this.deps.onText(this.draft,true);}else if(interim){this.lastInterim=interim;this.renderedText=append(base,interim);this.deps.onText(this.renderedText,false);}};
    const ended=()=>{if(this.isCurrent(gen)){this.active=false;this.cleanup();this.emit({recording:false,mode:null});}};
    const error=()=>this.fail("浏览器语音识别失败",gen);
    this.listen(r,"result",result);this.listen(r,"end",ended);this.listen(r,"error",error);
    this.timer=(this.deps.setTimeout??setTimeout)(()=>this.fail("录音已达到 60 秒上限",gen),STT_MAX_DURATION_MS);
    try{r.start();}catch{this.fail("无法启动浏览器语音识别",gen);}
  }
  private listen(target:any,type:string,fn:(e:any)=>void){target.addEventListener(type,fn);this.handlers.push(()=>target.removeEventListener(type,fn));}
  private async beginRecording(gen:number,cfg:SttConfig) {
    if(!this.deps.getUserMedia)throw new Error("当前环境不支持麦克风录音");
    const stream=await this.deps.getUserMedia(); if(!this.isCurrent(gen)){this.stopTracks(stream);return;}
    this.stream=stream;const r=this.deps.createRecorder(stream);this.recorder=r;this.chunks=[];this.bytes=0;this.startedAt=(this.deps.now??Date.now)();
    this.listen(r,"dataavailable",(e:BlobEvent)=>{if(!this.isCurrent(gen)||!e.data?.size)return;this.bytes+=e.data.size;if(this.bytes>Math.min(STT_MAX_AUDIO_BYTES,cfg.limits.max_audio_bytes||STT_MAX_AUDIO_BYTES)){this.fail("录音超过 10 MiB 限制，未上传",gen);return;}this.chunks.push(e.data);});
    this.listen(r,"stop",()=>{if(this.isCurrent(gen))void this.finish(gen);});
    this.listen(r,"error",()=>this.fail("录音设备发生错误",gen));
    this.timer=(this.deps.setTimeout??setTimeout)(()=>{if(this.recorder?.state==="recording")this.recorder.stop();},STT_MAX_DURATION_MS);
    try{r.start(500);}catch{this.fail("无法启动录音",gen);}
  }
  private currentDraft(){return this.deps.getDraft?.()??this.draft;}
  private async finish(gen:number) {
    if(!this.isCurrent(gen))return;
    const elapsed=(this.deps.now??Date.now)()-this.startedAt;
    if(elapsed>STT_MAX_DURATION_MS||this.bytes>STT_MAX_AUDIO_BYTES){this.fail("录音已超过限制，未上传",gen);return;}
    const blob=new Blob(this.chunks,{type:this.chunks[0]?.type||"audio/webm"}); this.cleanup();this.chunks=[];
    if(!blob.size||blob.size>STT_MAX_AUDIO_BYTES){this.fail("录音超过 10 MiB 限制，未上传",gen);return;}
    this.emit({recording:false,busy:true});
    try{
      const signal=this.abort!.signal;const cfg=await this.deps.fetchConfig(signal);if(!this.isCurrent(gen))return;
      if(cfg.language!==this.language)await this.deps.updateConfig({language:this.language},signal);if(!this.isCurrent(gen))return;
      const res=await this.deps.transcribe(blob,signal);if(!this.isCurrent(gen))return;
      if(res.text.trim()){this.draft=append(this.currentDraft(),res.text.trim());this.deps.onText(this.draft,true);}this.active=false;this.abort=null;this.emit({busy:false,mode:null});
    }catch(e){if(this.isCurrent(gen))this.fail(e instanceof Error?e.message:"转写失败",gen);}
  }
}
function append(draft:string,text:string){const clean=text.trim();if(!clean)return draft;return draft+(draft&&!/\s$/.test(draft)?" ":"")+clean;}
