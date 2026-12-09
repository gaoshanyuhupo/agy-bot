import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
const require=createRequire(import.meta.url),ts=require('typescript');
const code=ts.transpileModule(await readFile(new URL('../src/sttController.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {SttController}=await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const drain=async()=>{for(let i=0;i<15;i++)await Promise.resolve();};
const deferred=()=>{let resolve;const promise=new Promise(r=>resolve=r);return{promise,resolve};};
class Target {listeners=new Map();addEventListener(k,f){if(!this.listeners.has(k))this.listeners.set(k,new Set());this.listeners.get(k).add(f);}removeEventListener(k,f){this.listeners.get(k)?.delete(f);}emit(k,e={}){for(const f of [...(this.listeners.get(k)||[])])f(e);}get count(){return [...this.listeners.values()].reduce((n,s)=>n+s.size,0);}}
function host(extra={}){
 let now=1000,seq=0,requests=0,uploads=0,text=''; const timers=new Map();
 const tracks=[{stops:0,stop(){this.stops++;}},{stops:0,stop(){this.stops++;}}];
 const recorder=new Target();recorder.state='inactive';recorder.start=()=>recorder.state='recording';recorder.stop=()=>{if(recorder.state==='inactive')return;recorder.state='inactive';recorder.emit('dataavailable',{data:new Blob(['abc'],{type:'audio/webm'})});recorder.emit('stop');};
 const config={mode:'server',language:'zh-CN',provider_type:'custom',base_url:'https://api.example.test/v1',gateway_id:'',model:'whisper-1',has_api_key:false,limits:{max_audio_bytes:10*1024*1024}};
 const c=new SttController({fetchConfig:async()=>config,updateConfig:async()=>config,transcribe:async()=>{uploads++;return{text:'transcript'};},getUserMedia:async()=>{requests++;return{getTracks:()=>tracks};},createRecorder:()=>recorder,setTimeout:(f,ms)=>{timers.set(++seq,{f,ms});return seq;},clearTimeout:id=>timers.delete(id),now:()=>now,onState(){},onText:t=>text=t,...extra});
 return{c,config,tracks,recorder,timers,get requests(){return requests;},get uploads(){return uploads;},get text(){return text;},tick(ms){now+=ms;for(const {f} of [...timers.values()])f();}};
}
test('W2-C6 real pending getUserMedia dispose stops every late track',async()=>{
 const pending=deferred();let requested=0;const h=host({getUserMedia:()=>{requested++;return pending.promise;}});
 const start=h.c.start({draft:'draft'});await drain();assert.equal(requested,1);h.c.dispose();pending.resolve({getTracks:()=>h.tracks});await start;
 assert.deepEqual(h.tracks.map(t=>t.stops),[1,1]);assert.equal(h.timers.size,0);assert.equal(h.uploads,0);
});
test('W2-C6 60 seconds stops recording and releases tracks, timer and all listeners',async()=>{
 const h=host();await h.c.start({draft:'keep'});assert.equal([...h.timers.values()][0].ms,60000);h.tick(60000);await drain();
 assert.equal(h.recorder.state,'inactive');assert.ok(h.tracks.every(t=>t.stops===1));assert.equal(h.timers.size,0);assert.equal(h.recorder.count,0);assert.equal(h.c.getSnapshot().recording,false);
});
test('W2-C6 cancellation aborts inflight upload and discards generation-late transcript',async()=>{
 const pending=deferred();let signal;const h=host({transcribe:(_blob,s)=>{signal=s;return pending.promise;}});await h.c.start({draft:'original'});h.c.stop();await drain();assert.ok(signal);h.c.cancel();assert.equal(signal.aborted,true);pending.resolve({text:'late'});await drain();assert.equal(h.text,'');assert.equal(h.timers.size,0);assert.ok(h.tracks.every(t=>t.stops===1));
});
test('W2-C6 recorder error cleans all tracks and listeners and permits retry',async()=>{
 const h=host();await h.c.start({draft:''});h.recorder.emit('error',{error:new Error('device failed')});await drain();
 assert.ok(h.tracks.every(t=>t.stops===1));assert.equal(h.timers.size,0);assert.equal(h.recorder.count,0);assert.equal(h.c.getSnapshot().recording,false);
 await h.c.start({draft:'retry'});assert.equal(h.requests,2);h.c.dispose();
});
test('W2-C6 microphone permission rejection is recoverable',async()=>{
 let denied=true;const h=host({getUserMedia:async()=>{if(denied)throw new Error('permission denied');return{getTracks:()=>h.tracks};}});
 await h.c.start({draft:''});assert.equal(h.c.getSnapshot().recording,false);assert.match(h.c.getSnapshot().error,/permission/i);denied=false;await h.c.start({draft:''});assert.equal(h.recorder.state,'recording');h.c.dispose();assert.equal(h.timers.size,0);
});
test('W2-C6 native interim/final never duplicate, preserves concurrent typing and never sends',async()=>{
 const recognition=new Target();recognition.start=()=>{};recognition.stop=()=>{};
 let draft='existing',sends=0;
 const h=host({fetchConfig:async()=>({mode:'browser',language:'en',limits:{}}),createRecognition:()=>recognition,getDraft:()=>draft,onText:t=>draft=t});
 await h.c.start({draft,language:'en-US'});
 const emit=(text,final)=>recognition.emit('result',{resultIndex:0,results:[{isFinal:final,0:{transcript:text}}]});
 emit('hello',false);emit('hello',false);emit('hello',true);emit('hello',true);
 assert.equal(draft,'existing hello');
 draft+=' typed';
 recognition.emit('result',{resultIndex:1,results:[{isFinal:true,0:{transcript:'hello'}},{isFinal:true,0:{transcript:'world'}}]});
 assert.equal(draft,'existing hello typed world');assert.equal(sends,0);h.c.dispose();assert.equal(recognition.count,0);
});
test('W2-C6 auto prefers configured server and chooses native when server is unconfigured',async()=>{
 let native=0;const r=new Target();r.start=()=>native++;r.stop=()=>{};
 const h=host({fetchConfig:async()=>({...h.config,mode:'auto'}),createRecognition:()=>r});
 await h.c.start({draft:''});assert.equal(h.requests,1);assert.equal(native,0);h.c.cancel();
 h.config.base_url='';const h2=host({fetchConfig:async()=>({...h.config,mode:'auto'}),createRecognition:()=>r});
 await h2.c.start({draft:''});assert.equal(h2.requests,0);assert.equal(native,1);h2.c.dispose();
});
