import assert from 'node:assert/strict';
import test from 'node:test';
import {readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),ts=require('typescript');
const source=await readFile(new URL('../src/components/VoiceInputButton.tsx',import.meta.url),'utf8');
const jsx=`export const Fragment='fragment';export function jsx(type,props){return {type,props}}export const jsxs=jsx;`;
const react=`const h=globalThis.__voiceHarness;export function useState(v){const i=h.cursor++;if(!(i in h.states))h.states[i]=v;return[h.states[i],v=>h.states[i]=typeof v==='function'?v(h.states[i]):v]}export function useRef(v){const i=h.cursor++;if(!(i in h.states))h.states[i]={current:v};return h.states[i]}export function useEffect(f){h.effects.push(f)};`;
let network=0,native=0,mic=0,transcriptions=0;
globalThis.__voiceHarness={cursor:0,states:[],timers:[],effects:[],draft:'seed'};
const api=`export const isDemoMode=true;export async function fetchSttConfig(){globalThis.__voiceCounts.network++;throw Error('unexpected')}export async function updateSttConfig(){globalThis.__voiceCounts.network++;throw Error('unexpected')}export async function transcribeAudio(){globalThis.__voiceCounts.network++;throw Error('unexpected')}export async function simulateDemoTranscription(){globalThis.__voiceCounts.transcriptions++;return globalThis.__simulateDemoTranscription()}`;
globalThis.__voiceCounts={get network(){return network},set network(v){network=v},get transcriptions(){return transcriptions},set transcriptions(v){transcriptions=v}};
const busSource=await readFile(new URL('../src/demo/mockEventBus.ts',import.meta.url),'utf8');
const busCode=ts.transpileModule(busSource,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const demoCode=ts.transpileModule(await readFile(new URL('../src/demo/mockApi.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText.replaceAll('"./mockEventBus"',JSON.stringify(`data:text/javascript;base64,${Buffer.from(busCode).toString('base64')}`));
globalThis.__simulateDemoTranscription=(await import(`data:text/javascript;base64,${Buffer.from(demoCode).toString('base64')}`)).simulateDemoTranscription;
const icons=`export const Mic='mic';export const Square='square';`;
const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022,jsx:ts.JsxEmit.ReactJSX}}).outputText.replaceAll('"react"',JSON.stringify(`data:text/javascript;base64,${Buffer.from(react).toString('base64')}`)).replaceAll('"react/jsx-runtime"',JSON.stringify(`data:text/javascript;base64,${Buffer.from(jsx).toString('base64')}`)).replaceAll('"lucide-react"',JSON.stringify(`data:text/javascript;base64,${Buffer.from(icons).toString('base64')}`)).replaceAll('"../api"',JSON.stringify(`data:text/javascript;base64,${Buffer.from(api).toString('base64')}`)).replaceAll('"../sttController"',JSON.stringify(`data:text/javascript;base64,${Buffer.from('export class SttController{}').toString('base64')}`));
const {VoiceInputButton}=await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const nodes=t=>!t||typeof t!=='object'?[]:[t,...[t.props?.children].flat(Infinity).flatMap(nodes)];
function render(props={}){const h=globalThis.__voiceHarness;h.cursor=0;return VoiceInputButton({draft:h.draft,onDraftChange:v=>h.draft=v,...props});}
test('W2-C7 Demo voice button locally appends transcript without sending or invoking browser speech/microphone APIs',async()=>{
 const oldTimeout=globalThis.setTimeout,oldClear=globalThis.clearTimeout,oldFetch=globalThis.fetch;
 globalThis.setTimeout=fn=>{globalThis.__voiceHarness.timers.push(fn);return globalThis.__voiceHarness.timers.length};globalThis.clearTimeout=id=>{globalThis.__voiceHarness.cleared=(globalThis.__voiceHarness.cleared||[]).concat(id)};globalThis.fetch=()=>{network++;throw Error('network forbidden')};
 globalThis.SpeechRecognition=class{constructor(){native++}};const oldNavigator=Object.getOwnPropertyDescriptor(globalThis,'navigator');Object.defineProperty(globalThis,'navigator',{configurable:true,value:{mediaDevices:{getUserMedia(){mic++;throw Error('mic forbidden')}}}});
 try {const button=()=>nodes(render()).find(n=>n.type==='button');const initial=button();globalThis.__voiceHarness.effects.splice(0).forEach(f=>f());initial.props.onClick();assert.equal(network,0);assert.equal(native,0);assert.equal(mic,0);button().props.onClick();globalThis.__voiceHarness.timers.at(-1)();for(let i=0;i<10;i++)await Promise.resolve();assert.equal(globalThis.__voiceHarness.draft,'seed 演示语音转写');assert.equal(network,0);assert.equal(transcriptions,1);assert.equal(native,0);assert.equal(mic,0);
 const before=globalThis.__voiceHarness.draft;const disabled=nodes(render({disabled:true}));assert.equal(disabled.some(n=>n.type==='button'),false);assert.equal(globalThis.__voiceHarness.draft,before);
 } finally {globalThis.setTimeout=oldTimeout;globalThis.clearTimeout=oldClear;globalThis.fetch=oldFetch;delete globalThis.SpeechRecognition;if(oldNavigator)Object.defineProperty(globalThis,'navigator',oldNavigator);else delete globalThis.navigator;}
});
test('W2-C7 Workspace and Room reuse the shared readonly-aware voice input',async()=>{for(const file of ['WorkspaceView.tsx','RoomPanel.tsx']){const text=await readFile(new URL(`../src/components/${file}`,import.meta.url),'utf8');assert.match(text,/VoiceInputButton/);assert.match(text,/disabled=\{isReadonly\s*\|\|/);}});

test('W2-C7 Demo teardown cancels timers and suppresses stale async transcription',async()=>{
 const oldTimeout=globalThis.setTimeout,oldClear=globalThis.clearTimeout;
 globalThis.setTimeout=fn=>{globalThis.__voiceHarness.timers.push(fn);return globalThis.__voiceHarness.timers.length};globalThis.clearTimeout=id=>{globalThis.__voiceHarness.cleared=(globalThis.__voiceHarness.cleared||[]).concat(id)};
 let resolvePending;globalThis.__simulateDemoTranscription=()=>new Promise(resolve=>{resolvePending=resolve});
 try {
  const h=globalThis.__voiceHarness;h.states=[];h.timers=[];h.draft='seed';h.effects=[];
  const mount=props=>{h.cursor=0;const tree=VoiceInputButton({draft:h.draft,onDraftChange:v=>h.draft=v,...props});const cleanup=h.effects.splice(0).map(f=>f()).filter(Boolean).at(-1);return {tree,cleanup};};
  let mounted=mount({sessionKey:'old'});const button=nodes(mounted.tree).find(n=>n.type==='button');button.props.onClick();
  mounted.cleanup();const changed=mount({sessionKey:'new'});assert.ok(h.cleared.includes(1));
  h.timers[0]();for(let i=0;i<4;i++)await Promise.resolve();assert.equal(resolvePending,undefined);assert.equal(h.draft,'seed');
  const stopped=nodes(changed.tree).find(n=>n.type==='button');stopped.props.onClick();stopped.props.onClick();
  const stopCleanup=changed.cleanup;void stopCleanup;for(let i=0;i<3;i++)await Promise.resolve();
  resolvePending?.({text:'遲到'});for(let i=0;i<4;i++)await Promise.resolve();assert.equal(h.draft,'seed');
 } finally {globalThis.setTimeout=oldTimeout;globalThis.clearTimeout=oldClear;}
});

// Exercise the same component with a controller spy as well as the Demo API.
const liveCode=code.replaceAll(
 JSON.stringify(`data:text/javascript;base64,${Buffer.from(api).toString('base64')}`),
 JSON.stringify(`data:text/javascript;base64,${Buffer.from(api.replace('isDemoMode=true','isDemoMode=false')).toString('base64')}`)
).replaceAll(
 JSON.stringify(`data:text/javascript;base64,${Buffer.from('export class SttController{}').toString('base64')}`),
 JSON.stringify(`data:text/javascript;base64,${Buffer.from('export class SttController{start(){globalThis.__voiceHarness.controllerCalls++}stop(){globalThis.__voiceHarness.controllerCalls++}dispose(){}}').toString('base64')}`)
);
const LiveVoiceInputButton=(await import(`data:text/javascript;base64,${Buffer.from(liveCode).toString('base64')}`)).VoiceInputButton;
function resetHarness(){Object.assign(globalThis.__voiceHarness,{cursor:0,states:[],timers:[],effects:[],cleared:[],draft:'seed',changes:0,controllerCalls:0});}
function mountButton(Component,props={}){
 const h=globalThis.__voiceHarness;h.cursor=0;
 const tree=Component({draft:h.draft,onDraftChange:v=>{h.changes++;h.draft=v},sessionKey:'old',...props});
 return {click:nodes(tree).find(n=>n.type==='button')?.props.onClick,
  commit:()=>h.effects.splice(0).map(f=>f()).filter(Boolean).at(-1)};
}
for(const [mode,Component] of [['Demo',VoiceInputButton],['non-Demo',LiveVoiceInputButton]]){
 for(const boundary of ['cleanup','sessionKey','disabled']){
  test(`W2-C7 ${mode} rejects captured old handler after ${boundary}`,()=>{
   const oldTimeout=globalThis.setTimeout,oldClear=globalThis.clearTimeout;
   resetHarness();const h=globalThis.__voiceHarness;
   globalThis.setTimeout=fn=>{h.timers.push(fn);return h.timers.length};globalThis.clearTimeout=()=>{};
   try {
    const mounted=mountButton(Component);const staleClick=mounted.click;const cleanup=mounted.commit();
    const beforeTranscriptions=transcriptions;
    if(boundary==='cleanup')cleanup();
    // Do not commit the next effect: render-time disable/session invalidation must suffice.
    else mountButton(Component,boundary==='sessionKey'?{sessionKey:'new'}:{disabled:true});
    const stateBefore=JSON.stringify(h.states);
    staleClick();
    assert.equal(h.timers.length,0);assert.equal(transcriptions,beforeTranscriptions);
    assert.equal(h.changes,0);assert.equal(h.draft,'seed');assert.equal(h.controllerCalls,0);
    assert.equal(JSON.stringify(h.states),stateBefore);
    // A real remount has new hook refs; replaying the same refs is StrictMode, tested below.
    // Returning to enabled/the old session must never resurrect this handler.
    if(boundary==='cleanup')resetHarness();
    const fresh=mountButton(Component);fresh.commit();staleClick();
    assert.equal(h.timers.length,0);assert.equal(h.controllerCalls,0);assert.equal(h.changes,0);
   } finally {globalThis.setTimeout=oldTimeout;globalThis.clearTimeout=oldClear;}
  });
 }
 test(`W2-C7 ${mode} permits normal click after StrictMode effect replay without rerender`,()=>{
  const oldTimeout=globalThis.setTimeout;resetHarness();const h=globalThis.__voiceHarness;
  globalThis.setTimeout=fn=>{h.timers.push(fn);return h.timers.length};
  try {
   const mounted=mountButton(Component);const setup=h.effects.splice(0).at(-1);
   const cleanup=setup();cleanup();const replayCleanup=setup();
   mounted.click();assert.equal(mode==='Demo'?h.timers.length:h.controllerCalls,1);
   replayCleanup();
  } finally {globalThis.setTimeout=oldTimeout;}
 });
 test(`W2-C7 ${mode} permits captured handler across ordinary same-session render`,()=>{
  const oldTimeout=globalThis.setTimeout;resetHarness();const h=globalThis.__voiceHarness;
  globalThis.setTimeout=fn=>{h.timers.push(fn);return h.timers.length};
  try {const mounted=mountButton(Component);mounted.commit();mountButton(Component,{draft:'updated'});
   mounted.click();assert.equal(mode==='Demo'?h.timers.length:h.controllerCalls,1);
  } finally {globalThis.setTimeout=oldTimeout;}
 });
}
for(const boundary of ['cleanup','sessionKey','disabled','effectReplay']){
 for(const phase of ['timer','promise']){
  test(`W2-C7 Demo rejects stale ${phase} after ${boundary}`,async()=>{
   const oldTimeout=globalThis.setTimeout,oldClear=globalThis.clearTimeout,oldSimulate=globalThis.__simulateDemoTranscription;
   resetHarness();const h=globalThis.__voiceHarness;let resolvePending;
   globalThis.setTimeout=fn=>{h.timers.push(fn);return h.timers.length};globalThis.clearTimeout=()=>{};
   globalThis.__simulateDemoTranscription=()=>new Promise(resolve=>{resolvePending=resolve});
   try {
    const mounted=mountButton(VoiceInputButton);const setup=h.effects.at(-1);const cleanup=mounted.commit();mounted.click();
    if(phase==='promise')h.timers[0]();
    const beforeTranscriptions=transcriptions;
    if(boundary==='effectReplay'){cleanup();setup();}
    else if(boundary==='cleanup')cleanup();
    else mountButton(VoiceInputButton,boundary==='sessionKey'?{sessionKey:'new'}:{disabled:true});
    const stateBefore=JSON.stringify(h.states);
    if(phase==='timer')h.timers[0]();else resolvePending({text:'stale'});
    for(let i=0;i<4;i++)await Promise.resolve();
    assert.equal(transcriptions,beforeTranscriptions);assert.equal(h.changes,0);assert.equal(h.draft,'seed');
    assert.equal(JSON.stringify(h.states),stateBefore);
   } finally {globalThis.setTimeout=oldTimeout;globalThis.clearTimeout=oldClear;globalThis.__simulateDemoTranscription=oldSimulate;}
  });
 }
}

test('W1-C6 VoiceInputButton sits after textarea and directly left of interrupt/send buttons in RoomPanel and WorkspaceView',async()=>{
 for(const [file,sendMarker] of [['RoomPanel.tsx','handleSend("interrupt")'],['WorkspaceView.tsx','handleSend("interrupt")']]){
  const text=await readFile(new URL(`../src/components/${file}`,import.meta.url),'utf8');
  const taIdx=text.indexOf('<textarea');
  const mlAutoIdx=text.indexOf('ml-auto',taIdx);
  const voiceIdx=text.indexOf('<VoiceInputButton',taIdx);
  const sendIdx=text.indexOf(sendMarker,mlAutoIdx);
  assert.ok(taIdx>=0&&voiceIdx>taIdx,`${file}: VoiceInputButton must appear after textarea`);
  assert.ok(mlAutoIdx>taIdx&&voiceIdx>mlAutoIdx,`${file}: VoiceInputButton must be inside ml-auto send bar`);
  assert.ok(sendIdx>voiceIdx,`${file}: VoiceInputButton must be left of ${sendMarker}`);
 }
 assert.match(source,/role="alert"[^>]*absolute/);
 assert.match(source,/<select[\s\S]*?\bh-8\b/);
 assert.match(source,/<button[\s\S]*?\bh-8\b/);
});
