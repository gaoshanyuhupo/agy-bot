import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const ts = require('typescript');
const encode = source => `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
async function load(path, replacements = {}) {
  let code = ts.transpileModule(await readFile(new URL(path, import.meta.url), 'utf8'), {compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022,jsx:ts.JsxEmit.ReactJSX}}).outputText;
  for (const [from,to] of Object.entries(replacements)) code = code.replaceAll(`"${from}"`, JSON.stringify(to));
  return import(encode(code));
}
const streamUrl = encode(ts.transpileModule(await readFile(new URL('../src/resumableStream.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText);
const api = await load('../src/api.ts', {'./resumableStream':streamUrl});
const busUrl = encode(ts.transpileModule(await readFile(new URL('../src/demo/mockEventBus.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText);
const demo = await load('../src/demo/mockApi.ts', {'./mockEventBus':busUrl});

test('W2-C6 API exact config fields, CSRF, multipart boundary, AbortSignal and 413', async () => {
  const original = globalThis.fetch;
  const calls = [];
  const config = await demo.fetchSttConfig();
  globalThis.fetch = async (path, init) => { calls.push({path,init}); return new Response(JSON.stringify(path.endsWith('transcribe') ? {text:'hello'} : config)); };
  try {
    api.setCsrfToken('unit-csrf');
    const abort = new AbortController();
    await api.fetchSttConfig(abort.signal);
    await api.updateSttConfig({mode:'server',language:'en'},abort.signal);
    assert.deepEqual(await api.transcribeAudio(new Blob(['audio'],{type:'audio/webm'}),abort.signal),{text:'hello'});
    for (const {init} of calls) { assert.equal(init.signal,abort.signal); assert.equal(init.headers.get('X-Studio-CSRF'),'unit-csrf'); }
    assert.equal(calls[1].init.method,'PUT');
    assert.deepEqual(JSON.parse(calls[1].init.body),{mode:'server',language:'en'});
    assert.equal(calls[2].init.headers.has('Content-Type'),false);
    assert.ok(calls[2].init.body.get('file') instanceof Blob);
    await assert.rejects(api.transcribeAudio(new Blob([new Uint8Array(10*1024*1024+1)])),/10 MiB/);
    assert.equal(calls.length,3);
    globalThis.fetch = async () => new Response(JSON.stringify({error:'audio too large'}),{status:413});
    await assert.rejects(api.transcribeAudio(new Blob(['a'])), e => e.status === 413);
  } finally {globalThis.fetch=original;}
});

test('W2-C7 real Demo configuration and transcription are in-memory, key masked and abortable',async()=>{
  const original=globalThis.fetch;
  let exits=0;
  globalThis.fetch=()=>{exits++;throw Error('forbidden network');};
  try {
    assert.equal(demo.isDemoMode,true);
    const syntheticSecret=['unit','only','synthetic','val'].join('-');
    const next=await demo.updateSttConfig({language:'en',api_key:syntheticSecret});
    assert.equal(next.has_api_key,true);
    assert.equal(JSON.stringify(next).includes(syntheticSecret),false);
    assert.deepEqual(await demo.transcribeAudio(new Blob()),{text:'Demo voice transcription'});
    const abort=new AbortController();abort.abort();
    await assert.rejects(demo.updateSttConfig({language:'zh'},abort.signal),{name:'AbortError'});
    await assert.rejects(demo.transcribeAudio(new Blob(),abort.signal),{name:'AbortError'});
    assert.equal(exits,0);
  } finally {globalThis.fetch=original;}
});

// Execute the actual Settings handlers using a minimal hook/JSX runtime, no DOM or browser.
const harness={states:[],cursor:0,effects:[],writes:[],config:await demo.fetchSttConfig()};
globalThis.__sttSettingsHarness=harness;
const react=encode(`const h=globalThis.__sttSettingsHarness;
export function useState(v){const i=h.cursor++;if(!(i in h.states))h.states[i]=v;return[h.states[i],v=>{h.states[i]=typeof v==='function'?v(h.states[i]):v}];}
export function useRef(v){const i=h.cursor++;if(!(i in h.states))h.states[i]={current:v};return h.states[i];}
export function useEffect(f){h.effects.push(f);}`);
const jsx=encode(`export const Fragment='fragment';export function jsx(type,props){return {type,props};}export const jsxs=jsx;`);
const mockApi=encode(`const h=globalThis.__sttSettingsHarness;export const isDemoMode=true;export async function fetchSttConfig(){return h.config;}export async function fetchGateways(){return {gateways:[]};}export async function updateSttConfig(p){h.writes.push(p);return {...h.config,...p};}`);
const {SttSettingsCard}=await load('../src/components/SttSettingsCard.tsx',{'react':react,'react/jsx-runtime':jsx,'../api':mockApi});
function nodes(tree){return !tree||typeof tree!=='object'?[]:[tree,...[tree.props?.children].flat(Infinity).flatMap(nodes)];}
function render(canEdit){harness.cursor=0;return SttSettingsCard({canEdit});}
test('W2-C7 Settings readonly hides writes and rejects previously captured admin handlers',async()=>{
  render(true); harness.effects.splice(0).forEach(f=>f()); await Promise.resolve();await Promise.resolve();
  const tree=render(true);
  const button=nodes(tree).find(n=>n.type==='button');
  assert.ok(button);
  const readonly=render(false);
  assert.equal(nodes(readonly).filter(n=>['input','select','button'].includes(n.type)).length,0);
  button.props.onClick(); await Promise.resolve();
  assert.equal(harness.writes.length,0);
});

test('W2-C7 Settings saves allowlisted fields only and never echoes stored API key',async()=>{
  const tree=render(true);
  const list=nodes(tree);
  const key=list.find(n=>n.type==='input' && n.props.type==='password');
  assert.equal(key.props.value,'');
  key.props.onChange({target:{value:'unit-ephemeral-new-value'}});
  const next=render(true);
  await nodes(next).find(n=>n.type==='button').props.onClick();
  await Promise.resolve();await Promise.resolve();
  assert.equal(harness.writes.length,1);
  assert.equal(harness.writes[0].api_key,'unit-ephemeral-new-value');
  assert.equal('has_api_key' in harness.writes[0],false);
  assert.equal(nodes(render(true)).find(n=>n.type==='input'&&n.props.type==='password').props.value,'');
});
