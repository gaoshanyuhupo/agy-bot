import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";
const require = createRequire(import.meta.url);
const ts = require("typescript");
async function load(path) {
  const compiled = ts.transpileModule(await readFile(new URL(path, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
}
const { ResumableStream } = await load("../src/resumableStream.ts");
const { replaceAssistantSnapshot } = await load("../src/chatSnapshot.ts");
class Target {
  hidden = false;
  listeners = new Map();
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn); }
  emit(type) { for (const fn of this.listeners.get(type) || []) fn(new Event(type)); }
  get count() { return [...this.listeners.values()].reduce((n, set) => n + set.size, 0); }
}
class Source extends Target {
  closed = false;
  onopen = null;
  onerror = null;
  constructor(url) { super(); this.url = url; }
  close() { this.closed = true; }
  data(type, seq, data) {
    const event = new MessageEvent(type, { data: JSON.stringify(data), lastEventId: String(seq ?? "") });
    for (const fn of this.listeners.get(type) || []) fn(event);
    if (type === "error") this.onerror?.(event);
  }
  fail() { this.onerror?.(new Event("error")); }
}
const deferred = () => { let resolve, reject; const promise = new Promise((a,b) => { resolve=a; reject=b; }); return {promise, resolve, reject}; };
const flush = async () => { for (let i=0;i<6;i++) await Promise.resolve(); };
function harness(extra = {}) {
  const doc = new Target(), win = new Target(), sources = [], timers = new Map(), auth = [], status = [];
  let id=0, now=0, online=true;
  const h = {
    doc, win, sources, timers, auth, status,
    setOnline: (value) => { online=value; win.emit(value ? "online" : "offline"); },
    tick(ms) {
      const end=now+ms;
      for (;;) {
        const next=[...timers.entries()].filter(([,t])=>t.at<=end).sort((a,b)=>a[1].at-b[1].at)[0];
        if (!next) break;
        now=next[1].at; timers.delete(next[0]); next[1].fn();
      }
      now=end;
    },
    options: {
      url: ({epoch,seq}) => `/api/chat/stream?${new URLSearchParams({turn_id:"turn A",bot:"@bot",...(epoch||seq ? {after_seq:String(seq)} : {}),...(epoch?{epoch}:{})})}`,
      events: ["connected", "text_delta", "thinking", "tool_use", "tool_result", "done", "aborted", "error"],
      probeSession: async () => ({}),
      onAuthError: (...args) => auth.push(args), onStatus: (value)=>status.push(value),
      environment: {
        createSource(url) { const source=new Source(url); sources.push(source); assert.equal(sources.filter(s=>!s.closed).length,1); return source; },
        setTimeout(fn, delay) { assert.ok(Number.isFinite(delay)); timers.set(++id,{fn,at:now+delay}); assert.equal(timers.size,1); return id; },
        clearTimeout(key) { timers.delete(key); }, document:doc, window:win, online:()=>online,
      }, ...extra,
    },
  };
  h.stream=new ResumableStream(h.options);
  h.stream.start();
  return h;
}

test("C5 epoch cursor dedup 10,10,9,11 skips all duplicate side effects and resumes correct turn/bot", async () => {
  const h=harness(); const text=[],tools=[],done=[];
  h.stream.addEventListener("text_delta", e=>text.push(JSON.parse(e.data).delta));
  h.stream.addEventListener("tool_use", e=>tools.push(e));
  h.stream.addEventListener("done", e=>done.push(e));
  const s=h.sources[0];
  s.data("text_delta",10,{epoch:"A",delta:"a"});
  s.data("tool_use",10,{epoch:"A"}); s.data("done",9,{epoch:"A"});
  s.data("text_delta",11,{epoch:"A",delta:"b"});
  assert.deepEqual(text,["a","b"]); assert.equal(tools.length,0); assert.equal(done.length,0);
  s.fail(); await flush(); assert.equal(done.length,0); h.tick(1500);
  const q=new URL(h.sources[1].url,"https://studio.example").searchParams;
  assert.equal(q.get("turn_id"),"turn A"); assert.equal(q.get("bot"),"@bot");
  assert.equal(q.get("epoch"),"A"); assert.equal(q.get("after_seq"),"11");
  s.data("done",12,{epoch:"A"}); assert.equal(done.length,0); h.stream.close();
});

test("C3 overflow snapshot replaces bubble atomically then resumes only above its watermark", async()=>{
  const pending=deferred(); let message={id:"assistant",role:"assistant",content:"old",thinking:"old",tool_calls:[{name:"old"}]};
  const h=harness({snapshot:()=>pending.promise,applySnapshot:s=>{message=replaceAssistantSnapshot(message,s);}});
  h.stream.addEventListener("text_delta",e=>{message={...message,content:message.content+JSON.parse(e.data).delta};});
  h.sources[0].data("text_delta",10,{epoch:"A",delta:"x"});
  h.sources[0].data("resync_required",10,{current_epoch:"A",current_seq:20});
  assert.equal(h.sources[0].closed,true);
  h.sources[0].data("text_delta",21,{epoch:"A",delta:"stale"});
  pending.resolve({epoch:"A",snapshot_seq:22,content:"snapshot",thinking:"fresh",tool_calls:[],status:"running",finished:false});
  await flush(); assert.equal(message.content,"snapshot"); assert.equal(message.thinking,"fresh"); assert.deepEqual(message.tool_calls,[]);
  h.tick(0); assert.match(h.sources[1].url,/after_seq=22/);
  h.sources[1].data("text_delta",22,{epoch:"A",delta:"duplicate"});
  h.sources[1].data("text_delta",23,{epoch:"A",delta:"new"}); assert.equal(message.content,"snapshotnew"); h.stream.close();
});

test("C3/C6 stale snapshot and delayed fetchMe cannot write after close/start or switch",async()=>{
  const pending=deferred(); const applied=[];
  const h=harness({snapshot:()=>pending.promise,applySnapshot:s=>applied.push(s)});
  h.sources[0].data("resync_required",1,{current_epoch:"A",current_seq:1});
  h.stream.close(); pending.resolve({epoch:"A",snapshot_seq:2}); await flush();
  assert.deepEqual(applied,[]); assert.equal(h.timers.size,0); assert.equal(h.doc.count+h.win.count,0);
  const probe=deferred(); const g=harness({probeSession:()=>probe.promise});
  g.sources[0].fail(); g.stream.close(); g.stream.start();
  probe.reject({status:403}); await flush(); assert.equal(g.auth.length,0); assert.equal(g.timers.size,0);
  assert.equal(g.sources.filter(s=>!s.closed).length,1); g.stream.close();
});

test("C6 visible/online/error burst coalesces, hidden never restores, cleanup removes everything",async()=>{
  const probe=deferred(); const h=harness({probeSession:()=>probe.promise});
  h.sources[0].fail(); h.doc.hidden=true; h.doc.emit("visibilitychange");
  h.win.emit("online"); h.tick(10000); assert.equal(h.sources.length,1);
  h.doc.hidden=false; h.doc.emit("visibilitychange"); h.win.emit("online"); h.win.emit("online");
  probe.resolve({must_change_password:true}); await flush(); assert.equal(h.auth.length,0);
  assert.equal(h.timers.size,1); h.tick(50); assert.equal(h.sources.length,2);
  h.stream.close(); assert.equal(h.timers.size,0); assert.equal(h.doc.count+h.win.count,0);
});

test("C8 retries 429 with bounded single timers; 401/403 stop and remove listeners",async()=>{
  for (const code of [401,403]) {
    const h=harness({probeSession:async()=>{throw {status:code,message:"revoked"};}});
    h.sources[0].fail(); await flush(); assert.equal(h.auth.length,1); assert.equal(h.timers.size,0); assert.equal(h.doc.count+h.win.count,0);
  }
  const h=harness({probeSession:async()=>{throw {status:429,retryAfter:1e9};}});
  for(let i=0;i<8;i++) { h.sources.at(-1).fail(); await flush(); assert.equal(h.timers.size,1); h.tick(30000); }
  assert.equal(h.auth.length,0); h.stream.close();
});

test("C3 epoch mismatch adopts new producer snapshot; finished snapshot stops without reconnect",async()=>{
  let applied=0;
  const h=harness({snapshot:async()=>({epoch:"B",snapshot_seq:3,content:"",thinking:"",tool_calls:[],finished:true,status:"done",terminal:{response:"final"}}),applySnapshot:s=>{
    applied++; assert.equal(replaceAssistantSnapshot({id:"a",role:"assistant",content:""},s).content,"final");
  }});
  h.sources[0].data("text_delta",100,{epoch:"A",delta:"old"});
  h.sources[0].data("text_delta",1,{epoch:"B",delta:"new"}); await flush(); h.tick(30000);
  assert.equal(applied,1); assert.equal(h.sources.length,1); assert.equal(h.doc.count+h.win.count,0);
});

test("C3 invalid/stale snapshot cannot rollback current cursor",async()=>{
  let calls=0,applied=0;
  const h=harness({snapshot:async()=>({epoch:"A",snapshot_seq:++calls===1 ? 9 : 12,finished:false}),applySnapshot:()=>applied++});
  h.sources[0].data("text_delta",10,{epoch:"A"}); h.sources[0].data("resync_required",10,{current_epoch:"A",current_seq:12});
  await flush(); assert.equal(applied,0); h.tick(1500); await flush(); h.tick(0); assert.equal(applied,1); assert.match(h.sources[1].url,/after_seq=12/); h.stream.close();
});

test("C7 global resync bypasses old dedup cursor, refreshes once and reopens with current epoch",()=>{
  const h=harness(); let refresh=0;
  h.stream.addEventListener("resync_required",()=>refresh++);
  h.sources[0].data("text_delta",100,{epoch:"A"});
  h.sources[0].data("resync_required",2,{current_epoch:"B",current_seq:2});
  assert.equal(refresh,1); h.tick(50);
  assert.match(h.sources[1].url,/epoch=B/); assert.match(h.sources[1].url,/after_seq=2/); h.stream.close();
});

test("C7 demo lifecycle opt-out preserves ongoing in-memory source on offline/wake",()=>{
  const h=harness({lifecycle:false,recovery:false,probeSession:()=>{throw new Error("Demo must not probe");},snapshot:()=>{throw new Error("Demo must not snapshot");}});
  h.sources[0].fail(); h.sources[0].data("resync_required",1,{current_epoch:"demo",current_seq:1});
  h.doc.hidden=true; h.doc.emit("visibilitychange"); h.setOnline(false); h.setOnline(true);
  h.tick(30000); assert.equal(h.sources.length,1); assert.equal(h.sources[0].closed,false); assert.equal(h.doc.count+h.win.count,0); h.stream.close();
});

test("C3 connected handshake at cursor zero preserves epoch without inventing business cursor",async()=>{
  const h=harness(); h.sources[0].data("connected",null,{epoch:"producer"});
  h.sources[0].fail(); await flush(); h.tick(1500);
  const qs=new URL(h.sources[1].url,"https://studio.example").searchParams;
  assert.equal(qs.get("epoch"),"producer"); assert.equal(qs.get("after_seq"),"0"); h.stream.close();
});

test("C3 expired 404/410 snapshot stops logical stream explicitly, never retries",async()=>{
  for(const status of [404,410]) {
    let expired=0; const h=harness({snapshot:async()=>{throw {status,message:"turn_evicted"};},onExpired:()=>expired++});
    h.sources[0].data("resync_required",null,{current_epoch:"A",current_seq:0,reason:"turn_evicted"});
    await flush(); h.tick(300000); assert.equal(expired,1); assert.equal(h.sources.length,1); assert.equal(h.timers.size,0); assert.equal(h.doc.count+h.win.count,0);
  }
});

test("C6 foreground wake replaces scheduled long backoff and coalesces online burst",async()=>{
  const h=harness({probeSession:async()=>{throw {status:429,retryAfter:30};}});
  h.sources[0].fail(); await flush(); h.win.emit("online"); h.win.emit("online");
  assert.equal(h.timers.size,1); h.tick(49); assert.equal(h.sources.length,1); h.tick(1); assert.equal(h.sources.length,2); h.stream.close();
});

test("C3 authoritative snapshot may roll producer epoch between overflow notice and GET",async()=>{
  let applied=0;
  const h=harness({snapshot:async()=>({epoch:"C",snapshot_seq:2,finished:false}),applySnapshot:()=>applied++});
  h.sources[0].data("text_delta",100,{epoch:"A"});
  h.sources[0].data("resync_required",100,{current_epoch:"B",current_seq:50});
  await flush(); h.tick(0); assert.equal(applied,1); assert.match(h.sources[1].url,/epoch=C/); assert.match(h.sources[1].url,/after_seq=2/); h.stream.close();
});

test("C5 transport terminal dedup; actual local/remote queue behavior lives in chatTurnRecovery tests",async()=>{
  for(const terminal of ["done","aborted"]){
    const h=harness();let finishes=0,drains=0,tools=0;
    h.stream.addEventListener("tool_use",()=>tools++);
    h.stream.addEventListener(terminal,()=>{finishes++;if(terminal==="done")drains++;h.stream.close();});
    // Transport-only dedup proof; real attachment/queue tests use the exported ChatPane controller.
    h.sources[0].data("tool_use",10,{epoch:"A",tool_name:"one"});
    h.sources[0].data("tool_use",10,{epoch:"A",tool_name:"one"});
    h.sources[0].fail();await flush();assert.equal(finishes,0);assert.equal(drains,0);
    h.tick(1500);const source=h.sources.at(-1);
    source.data(terminal,9,{epoch:"A"});assert.equal(finishes,0);
    source.data(terminal,11,{epoch:"A"});source.data(terminal,11,{epoch:"A"});
    source.data(terminal,12,{epoch:"A"});assert.equal(tools,1);assert.equal(finishes,1);
    assert.equal(drains,terminal==="done"?1:0);assert.equal(h.timers.size,0);assert.equal(h.doc.count+h.win.count,0);
  }
});

test("C3/C8 opaque chat HTTP 404/410/401/403 validates authorized turn despite valid /me",async()=>{
  for(const status of [404,410,401,403]) {
    let probes=0,snapshots=0,expired=0,applied=0,finishes=0;
    const h=harness({
      probeSession:async()=>{probes++;return {};},
      snapshot:async()=>{snapshots++;throw {status,message:status===403?"bot_owner_lost":"turn_evicted"};},
      applySnapshot:()=>applied++,onExpired:()=>expired++,
    });
    h.stream.addEventListener("done",()=>finishes++);
    h.sources[0].data("connected",null,{epoch:"before-restart"});
    h.sources[0].fail();await flush();h.tick(300000);
    assert.equal(snapshots,1,String(status));assert.equal(probes,0,String(status));
    assert.equal(expired,status===404||status===410?1:0,String(status));
    assert.equal(h.auth.length,status===401||status===403?1:0,String(status));
    assert.equal(applied,0);assert.equal(finishes,0);assert.equal(h.sources.length,1);
    assert.equal(h.timers.size,0);assert.equal(h.doc.count+h.win.count,0);
  }
});

test("C3/C5 opaque chat disconnect snapshots ongoing turn then resumes producer epoch/watermark without finish",async()=>{
  const pending=deferred();let probes=0,finishes=0,drains=0,applied=0;
  let message={id:"assistant",role:"assistant",content:"partial"};
  const h=harness({probeSession:async()=>{probes++;return {};},snapshot:()=>pending.promise,
    applySnapshot:s=>{applied++;message=replaceAssistantSnapshot(message,s);if(s.finished){finishes++;drains++;}},
  });
  h.stream.addEventListener("text_delta",e=>{message={...message,content:message.content+JSON.parse(e.data).delta};});
  h.sources[0].data("text_delta",100,{epoch:"old",delta:" before"});h.sources[0].fail();
  assert.equal(finishes,0);assert.equal(drains,0);assert.equal(h.sources[0].closed,true);
  pending.resolve({epoch:"new",snapshot_seq:2,content:"snapshot",thinking:"thinking",tool_calls:[],status:"running",finished:false});
  await flush();h.tick(1500);assert.equal(applied,1);assert.equal(probes,0);assert.equal(finishes,0);assert.equal(drains,0);
  assert.match(h.sources[1].url,/epoch=new/);assert.match(h.sources[1].url,/after_seq=2/);
  h.sources[1].data("text_delta",2,{epoch:"new",delta:"duplicate"});
  h.sources[1].data("text_delta",3,{epoch:"new",delta:" delta"});assert.equal(message.content,"snapshot delta");h.stream.close();
});

test("C6 opaque chat snapshot cannot revoke or mutate after close and restart generation",async()=>{
  const pending=deferred(), fresh=deferred();let applied=0,requests=0;
  const h=harness({snapshot:()=>++requests===1?pending.promise:fresh.promise,applySnapshot:()=>applied++});
  h.sources[0].fail();h.stream.close();h.stream.start();pending.reject({status:403});await flush();
  assert.equal(h.auth.length,0);assert.equal(applied,0);assert.equal(h.timers.size,0);h.stream.close();
});

test("C3/C5 compact done/aborted terminal recovers authoritative full text before one finish/drain",async()=>{
  for(const terminal of ["done","aborted"]){
    const pending=deferred();let emitted=0,finishes=0,drains=0;
    let message={id:"assistant",role:"assistant",content:"partial"};
    const h=harness({snapshot:()=>pending.promise,applySnapshot:s=>{
      message=replaceAssistantSnapshot(message,s);if(s.finished){finishes++;if(s.status==="done")drains++;}
    }});
    h.stream.addEventListener(terminal,()=>emitted++);
    h.sources[0].data("text_delta",10,{epoch:"A",delta:"partial"});
    h.sources[0].data(terminal,11,{epoch:"A",snapshot_required:true});
    assert.equal(h.sources[0].closed,true);assert.equal(emitted,0);assert.equal(finishes,0);assert.equal(drains,0);
    h.sources[0].data(terminal,11,{epoch:"A",snapshot_required:true});
    pending.resolve({epoch:"A",snapshot_seq:11,content:"authoritative full text",thinking:"",tool_calls:[],status:terminal,finished:true,terminal:{}});
    await flush();h.tick(30000);assert.equal(emitted,0);assert.equal(finishes,1);assert.equal(drains,terminal==="done"?1:0);
    assert.ok(message.content.startsWith("authoritative full text"));assert.equal(h.sources.length,1);assert.equal(h.timers.size,0);assert.equal(h.doc.count+h.win.count,0);
  }
});

test("Round2 F2 opaque SSE 429/5xx with snapshot 200/running advances bounded backoff, not zero-delay",async()=>{
  // EventSource exposes the same onerror for both HTTP failures: no status is available.
  for (const hiddenStatus of [429,500,503]) {
    let snapshots=0;
    const h=harness({snapshot:async()=>{snapshots++;return {epoch:"A",snapshot_seq:4,finished:false};}});
    const expected=[1500,2400,3840,6144,9830,15000,15000,15000];
    for(const delay of expected){
      const count=h.sources.length;
      h.sources.at(-1).fail();await flush();
      assert.equal(h.sources.at(-1).closed,true,String(hiddenStatus));
      assert.equal(h.timers.size,1);
      h.tick(delay-1);assert.equal(h.sources.length,count,`HTTP ${hiddenStatus} must wait ${delay}ms`);
      h.tick(1);assert.equal(h.sources.length,count+1);
    }
    assert.equal(snapshots,expected.length);
    // A successful HTTP open without a valid business/handshake event is not healthy.
    h.sources.at(-1).onopen?.(new Event("open"));
    h.sources.at(-1).fail();await flush();let count=h.sources.length;
    h.tick(14999);assert.equal(h.sources.length,count);h.tick(1);assert.equal(h.sources.length,count+1);
    // A valid producer event proves health and resets subsequent transport retry.
    h.sources.at(-1).data("connected",null,{epoch:"A"});
    h.sources.at(-1).fail();await flush();count=h.sources.length;
    h.tick(1499);assert.equal(h.sources.length,count);h.tick(1);assert.equal(h.sources.length,count+1);
    h.stream.close();assert.equal(h.timers.size,0);assert.equal(h.doc.count+h.win.count,0);
  }
});

test("Round2 F2 explicit resync reconnects immediately; foreground wake interrupts opaque backoff",async()=>{
  const h=harness({snapshot:async()=>({epoch:"A",snapshot_seq:4,finished:false})});
  h.sources[0].fail();await flush();h.tick(0);assert.equal(h.sources.length,1);
  h.win.emit("online");h.doc.emit("visibilitychange");h.tick(50);
  assert.equal(h.sources.length,2);assert.equal(h.timers.size,0);
  h.sources[1].data("resync_required",null,{current_epoch:"A",current_seq:4});
  await flush();h.tick(0);assert.equal(h.sources.length,3);h.stream.close();
});

test("Round2 C5 real lost text converges exactly through replay or authoritative resync; sparse seqs are legal",async()=>{
  for(const overflow of [false,true]){
    let snapshots=0,message={id:"assistant",role:"assistant",content:""};
    const h=harness({...(overflow?{
      snapshot:async()=>{snapshots++;return {epoch:"A",snapshot_seq:20,content:"one two ",status:"running",finished:false};},
      applySnapshot:s=>{message=replaceAssistantSnapshot(message,s);},
    }:{})});
    h.stream.addEventListener("text_delta",e=>{message={...message,content:message.content+JSON.parse(e.data).delta};});
    h.sources[0].data("text_delta",1,{epoch:"A",delta:"one "});
    // Producer seq 2 contains "two ", but the socket drops before delivering it.
    h.sources[0].fail();await flush();
    if(overflow){h.tick(1500);assert.equal(message.content,"one two ");}
    else h.tick(1500);
    const source=h.sources.at(-1),query=new URL(source.url,"https://studio.example").searchParams;
    assert.equal(query.get("after_seq"),overflow?"20":"1");
    if(!overflow)source.data("text_delta",2,{epoch:"A",delta:"two "});
    // The intervening IDs may belong to swallowed redaction frames or unsubscribed events.
    source.data("text_delta",overflow?24:8,{epoch:"A",delta:"three"});
    source.data("done",overflow?25:9,{epoch:"A"});
    assert.equal(message.content,"one two three");
    assert.equal(snapshots,overflow?1:0);assert.equal(h.sources.length,2);
    h.stream.close();
  }
});


test("Round2 C5 lost delta outside replay window converges via explicit resync to exact final text",async()=>{
  let message={id:"assistant",role:"assistant",content:""},snapshots=0;
  const h=harness({snapshot:async()=>{
    snapshots++;
    return snapshots===1
      ? {epoch:"A",snapshot_seq:1,content:"one ",status:"running",finished:false}
      : {epoch:"A",snapshot_seq:20,content:"one two ",status:"running",finished:false};
  },applySnapshot:s=>{message=replaceAssistantSnapshot(message,s);}});
  h.stream.addEventListener("text_delta",e=>{message={...message,content:message.content+JSON.parse(e.data).delta};});
  h.sources[0].data("text_delta",1,{epoch:"A",delta:"one "});
  h.sources[0].fail();await flush();h.tick(1500);
  assert.match(h.sources[1].url,/after_seq=1/);
  // The undelivered delta at seq 2 has now fallen out of the producer ring.
  h.sources[1].data("resync_required",null,{reason:"buffer_overflow",current_epoch:"A",current_seq:20});
  await flush();h.tick(0);assert.match(h.sources[2].url,/after_seq=20/);
  h.sources[2].data("text_delta",20,{epoch:"A",delta:"duplicate"});
  h.sources[2].data("text_delta",24,{epoch:"A",delta:"three"});
  h.sources[2].data("done",25,{epoch:"A"});
  assert.equal(message.content,"one two three");assert.equal(snapshots,2);h.stream.close();
});
