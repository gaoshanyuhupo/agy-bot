import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const ts = require("typescript");
const roomSource = await readFile(new URL("../src/components/RoomPanel.tsx", import.meta.url),"utf8");
const federationSource = await readFile(new URL("../src/components/FederationPane.tsx", import.meta.url),"utf8");
// Execute the real component's hooks/effects with dependency and cleanup semantics.
// Child components/DOM are intentionally not mounted; no browser or npm DOM dependency.
function mount(source, exportName, initialProps, api) {
  const slots=[],pending=[],timers=new Map(),listeners=new Map();
  let cursor=0,dirty=false,closed=false,id=0,now=0,props=initialProps,lateWrites=0;
  const previousWindow=globalThis.window;
  globalThis.window={
    setTimeout(fn,delay) {timers.set(++id,{fn,at:now+delay,interval:0});return id;},
    clearTimeout(id){timers.delete(id);},
    setInterval(fn,delay){timers.set(++id,{fn,at:now+delay,interval:delay});return id;},
    clearInterval(id){timers.delete(id);},
    addEventListener(type,fn){if(!listeners.has(type))listeners.set(type,new Set());listeners.get(type).add(fn);},
    removeEventListener(type,fn){listeners.get(type)?.delete(fn);},
  };
  const equal=(a,b)=>Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((v,i)=>Object.is(v,b[i]));
  const react={
    useState(initial){const i=cursor++;if(!slots[i])slots[i]={value:typeof initial==="function"?initial():initial};
      return [slots[i].value,(value)=>{if(closed){lateWrites++;return;}const next=typeof value==="function"?value(slots[i].value):value;if(!Object.is(next,slots[i].value)){slots[i].value=next;dirty=true;}}];},
    useRef(value){const i=cursor++;return slots[i]??={current:value};},
    useMemo(fn,deps){const i=cursor++;if(!slots[i]||!equal(slots[i].deps,deps))slots[i]={value:fn(),deps};return slots[i].value;},
    useCallback(fn,deps){return react.useMemo(()=>fn,deps);},
    useEffect(fn,deps){const i=cursor++;if(!slots[i]||!equal(slots[i].deps,deps)){const previous=slots[i];slots[i]={deps,cleanup:previous?.cleanup};pending.push(()=>{slots[i].cleanup?.();slots[i].cleanup=fn();});}},
  };
  const attachments={pendingAttachments:[],contextFiles:[],readyAttachmentIds:[],dragHandlers:{},clearAll(){}};
  const output=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,jsx:ts.JsxEmit.ReactJSX}}).outputText;
  const module={exports:{}};
  new Function("require","module","exports",output)((name)=>{
    if(name==="react")return react;
    if(name==="../api")return {StudioApiError:class extends Error{},...api};
    if(name==="./ComposerAttachments")return new Proxy({useAttachmentComposer:()=>attachments},{get:(o,k)=>o[k]||(()=>null)});
    if(name.startsWith("./")||name==="lucide-react")return new Proxy({},{get:()=>()=>null});
    return require(name);
  },module,module.exports);
  const Component=module.exports[exportName];
  const h={timers,listeners,
    render(next){if(next)props={...props,...next};cursor=0;dirty=false;Component(props);for(const fn of pending.splice(0))fn();},
    async settle(){for(let i=0;i<24;i++){await Promise.resolve();if(dirty)h.render();}assert.equal(dirty,false,"hooks must settle");},
    async tick(ms){const end=now+ms;for(;;){const next=[...timers].filter(([,t])=>t.at<=end).sort((a,b)=>a[1].at-b[1].at)[0];if(!next)break;now=next[1].at;timers.delete(next[0]);if(next[1].interval)timers.set(next[0],{...next[1],at:now+next[1].interval});next[1].fn();await h.settle();}now=end;await h.settle();},
    close(){if(closed)return;closed=true;for(const slot of slots)slot?.cleanup?.();globalThis.window=previousWindow;},
    get lateWrites(){return lateWrites;},
  };h.render();return h;
}
const count=(calls,name)=>calls.filter(c=>c===name).length;
const session={role:"readonly",username:"reader"};

test("C7 real RoomPanel effects consume one global resync, reload history once, ignore repeat batch",async()=>{
  const calls=[];const call=(name,result)=>async()=>{calls.push(name);return result;};
  const h=mount(roomSource,"RoomPanel",{session,lockedRoomId:"lobby",roomEvents:[],onSessionRevoked(){}},{
    fetchRooms:call("rooms",{rooms:[{room_id:"lobby",title:"Lobby"}]}),fetchBots:call("bots",{bots:[]}),
    fetchRoomMessages:call("messages",{messages:[]}),fetchRoomActivity:call("activity",{active_bots:[],recent_jobs:[]}),
  });
  try{
    await h.settle();await h.tick(30);calls.length=0;
    h.render({roomEvents:[{ver:1,type:"resync_required"}]});await h.settle();
    assert.deepEqual(calls.sort(),["activity","bots","messages","rooms"]);
    h.render({roomEvents:[{ver:1,type:"resync_required"}]});await h.settle();
    assert.equal(count(calls,"messages"),1);await h.tick(30000);assert.equal(count(calls,"messages"),1);
    assert.equal([...h.timers.values()].filter(t=>t.interval).length,0,"no extra history polling");
  }finally{h.close();}
  assert.equal(h.lateWrites,0);assert.equal(h.timers.size,0);
});

test("C7 real FederationPane effects coalesce chatroom resync burst and retain exactly one poll loop",async()=>{
  const calls=[];const call=(name,result)=>async()=>{calls.push(name);return result;};
  const h=mount(federationSource,"FederationPane",{session,mode:"chatroom",federationEventVer:0,jobsEventVer:0},{
    fetchFederationWorkbench:call("roster",{agents:[],can_edit:false}),
    fetchFederationWorkbenchState:call("state",{version:0,can_edit:false,state:{}}),
    fetchFederationChatroomMessages:call("chat",{messages:[],participants:[],last_seq:0}),
  });
  try{
    await h.settle();calls.length=0;
    h.render({federationEventVer:1,jobsEventVer:1});await h.settle();
    h.render({federationEventVer:2,jobsEventVer:2});await h.settle();
    assert.equal(count(calls,"chat"),0);assert.equal([...h.timers.values()].filter(t=>t.interval).length,1);
    await h.tick(299);assert.equal(count(calls,"chat"),0);await h.tick(1);assert.equal(count(calls,"chat"),1);
    h.render({federationEventVer:2,jobsEventVer:2});await h.settle();await h.tick(300);assert.equal(count(calls,"chat"),1);
    await h.tick(29400);assert.equal(count(calls,"chat"),2,"single idle poll at30s");
    h.render({federationEventVer:3});await h.settle();
    assert.equal([...h.timers.values()].filter(t=>!t.interval).length,1,"pending debounce");
  }finally{h.close();}
  assert.equal(h.timers.size,0);assert.equal([...h.listeners.values()].reduce((n,s)=>n+s.size,0),0);assert.equal(h.lateWrites,0);
});
