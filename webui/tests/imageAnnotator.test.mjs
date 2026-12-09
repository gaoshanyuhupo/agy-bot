import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";
const url=new URL("../src/imageAnnotator.ts",import.meta.url), require=createRequire(url),ts=require("typescript");
const source=await readFile(url,"utf8");
const compiled=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ES2022,target:ts.ScriptTarget.ES2022}}).outputText;
const a=await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
function png(w,h){const b=new Uint8Array(33);b.set([137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82]);const v=new DataView(b.buffer);v.setUint32(16,w);v.setUint32(20,h);return b;}
function pixels(w=4,h=4){return {width:w,height:h,data:Uint8ClampedArray.from({length:w*h*4},(_,i)=>i%4===3?255:(i*7)%256)};}
test("header rejects SVG, spoofed MIME, unbounded allocation and empty images before decoder",async()=>{
  assert.throws(()=>a.rasterHeader(new TextEncoder().encode('<svg width="1" height="1"/>')));
  for(const [w,h] of [[4097,1],[1,4097],[0,2],[0xffffffff,0xffffffff]])assert.throws(()=>a.rasterHeader(png(w,h)));
  assert.deepEqual(a.rasterHeader(png(4096,4096)),{width:4096,height:4096,mime:"image/png"});
  for(const type of ["image/svg+xml","image/jpeg","application/octet-stream",""])await assert.rejects(a.validatedRaster(new Blob([png(2,2)],{type})));
  assert.equal((await a.validatedRaster(new Blob([png(2,2)],{type:"image/png"}))).width,2);
  await assert.rejects(a.validatedRaster(new Blob([new Uint8Array(a.MAX_IMAGE_BYTES+1)],{type:"image/png"})));
});
test("JPEG and WebP dimensions parsed from bytes, not extension",()=>{
 const jpg=Uint8Array.from([255,216,255,192,0,8,8,0,3,0,4,1]);assert.equal(a.rasterHeader(jpg).height,3);
 const webp=new Uint8Array(30);for(const [offset,text] of [[0,"RIFF"],[8,"WEBP"],[12,"VP8X"]])webp.set(new TextEncoder().encode(text),offset);webp[24]=3;webp[27]=2;assert.deepEqual(a.rasterHeader(webp),{width:4,height:3,mime:"image/webp"});
});
test("mosaic bakes changed pixels, leaves outside region and source intact",()=>{
 const p=pixels(),before=new Uint8ClampedArray(p.data),out=a.mosaicPixels(p,{x:0,y:0},{x:2,y:2},2);
 assert.deepEqual(p.data,before);assert.notDeepEqual(out.data,before);
 assert.deepEqual(out.data.slice(0,4),out.data.slice(4,8));assert.deepEqual(out.data.slice(0,4),out.data.slice(16,20));
 assert.deepEqual(out.data.slice(8,16),before.slice(8,16));
});
test("crop is real pixels, undo redo reset restore exact buffers; new edit clears redo",()=>{
 const p=pixels(),h=new a.PixelHistory(p);const cropped=a.cropPixels(p,{x:1,y:1},{x:3,y:3});assert.equal(cropped.width,2);assert.deepEqual(cropped.data.slice(0,8),p.data.slice(20,28));
 h.commit(cropped);h.undo();assert.deepEqual(h.current,p);h.redo();assert.deepEqual(h.current,cropped);h.reset();assert.deepEqual(h.current,p);h.undo();assert.deepEqual(h.current,cropped);h.commit(a.copyPixels(p));assert.equal(h.canRedo,false);
});
test("pointer cancel/lost capture cannot commit, wrong pointer ignored, outside release finishes once",()=>{
 const g=new a.PointerGesture();assert.equal(g.start(1,{x:1,y:1}),true);assert.equal(g.start(2,{x:0,y:0}),false);g.move(2,{x:2,y:2});assert.equal(g.points.length,1);g.cancel();assert.equal(g.finish(1),null);
 g.start(3,{x:1,y:1});g.move(3,{x:10,y:10});assert.equal(g.finish(3,{x:100,y:100}).length,3);assert.equal(g.finish(3),null);assert.equal(g.id,null);
});
test("save commits once only after upload; cancel/stale/rejection retain original identity and URL",async()=>{
 const transaction=new a.AnnotationTransaction(),original={id:"original",url:"blob:original"};let current=original,resolve;
 const first=transaction.run(()=>new Promise(r=>resolve=r),()=>current===original,v=>current=v);assert.equal(current,original);transaction.cancel();resolve({id:"cancelled"});assert.equal(await first,false);assert.equal(current,original);
 let active=true;const second=transaction.run(()=>new Promise(r=>resolve=r),()=>active,v=>current=v);active=false;resolve({id:"stale"});assert.equal(await second,false);assert.equal(current,original);
 await assert.rejects(transaction.run(()=>Promise.reject(new Error("upload failed")),()=>true,v=>current=v));assert.equal(current,original);
 const uploaded={id:"new",url:"blob:new"};assert.equal(await transaction.run(()=>Promise.resolve(uploaded),()=>true,v=>current=v),true);assert.equal(current,uploaded);
});
test("export rejects huge or empty output, validates canvas before toBlob",async()=>{
 let called=false;await assert.rejects(a.exportRaster({width:4097,height:2,toBlob(){called=true;}}));assert.equal(called,false);
 await assert.rejects(a.exportRaster({width:1,height:1,toBlob(cb){cb(null);}}));
 await assert.rejects(a.exportRaster({width:1,height:1,toBlob(cb){cb(new Blob([new Uint8Array(a.MAX_IMAGE_BYTES+1)]));}}));
 const blob=await a.exportRaster({width:1,height:1,toBlob(cb,mime){cb(new Blob([png(1,1)],{type:mime}));}});assert.equal(blob.type,"image/png");
});
test("actual editor vector renderer changes deterministic pixels for rect arrow pen and numbered circles",()=>{
 const blank={width:100,height:100,data:new Uint8ClampedArray(40000)};
 for(const tool of ["rect","arrow","pen"]){const out=a.annotatePixels(blank,tool,[{x:10,y:10},{x:70,y:70}],"#ff0000",4);assert.notDeepEqual(out.data,blank.data);assert.deepEqual(out.data.slice((10*100+10)*4,(10*100+10)*4+4),new Uint8ClampedArray([255,0,0,255]));assert.deepEqual(out,a.annotatePixels(blank,tool,[{x:10,y:10},{x:70,y:70}],"#ff0000",4));}
 const circles=[1,2,3].map(n=>a.annotatePixels(blank,"number",[{x:50,y:50}],"#ff0000",4,n));assert.notDeepEqual(circles[0].data,circles[1].data);assert.notDeepEqual(circles[1].data,circles[2].data);assert.deepEqual(blank.data,new Uint8ClampedArray(40000));
});
test("newer upload beats out-of-order older promise",async()=>{
 const t=new a.AnnotationTransaction();let finishOld,current={id:"original"};const old=t.run(()=>new Promise(r=>finishOld=r),()=>true,v=>current=v);
 await t.run(()=>Promise.resolve({id:"new"}),()=>true,v=>current=v);finishOld({id:"old"});assert.equal(await old,false);assert.equal(current.id,"new");
});
// A lightweight hook host runs the actual shared composer hook (not a duplicate transaction model).
// Its effect flush is explicit so URL retirement can be checked before and after DOM commit.
async function hookHost({demo=false}={}) {
 const slots=[],effects=[],cleanups=[];let cursor=0,api,opts={sessionKey:"chat-a"},nextUpload;
 const react={useState(initial){const i=cursor++;if(!(i in slots))slots[i]=typeof initial==="function"?initial():initial;return [slots[i],v=>{slots[i]=typeof v==="function"?v(slots[i]):v;}];},useRef(initial){const i=cursor++;return slots[i]??(slots[i]={current:initial});},useCallback(fn){cursor++;return fn;},useMemo(fn){cursor++;return fn();},useEffect(fn,deps){const i=cursor++;const previous=slots[i];if(!previous||deps?.some((d,j)=>d!==previous[j])){slots[i]=deps;effects.push(()=>{cleanups[i]?.();cleanups[i]=fn();});}}};
 const uploads=[],revoked=[],created=[];
 const moduleSource=await readFile(new URL("../src/components/ComposerAttachments.tsx",import.meta.url),"utf8");
 let js=ts.transpileModule(moduleSource,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,jsx:ts.JsxEmit.ReactJSX}}).outputText;
 const exports={};
 const requireStub=name=>name==="react"?react:name==="react/jsx-runtime"?{jsx:(type,props)=>({type,props}),jsxs:(type,props)=>({type,props})}:name==="../imageAnnotator"?a:name==="../api"?{isDemoMode:demo,uploadChatAttachment:file=>{uploads.push(file);return nextUpload();}}:{};
 new Function("require","exports",js)(requireStub,exports);
 const originalCreate=URL.createObjectURL,originalRevoke=URL.revokeObjectURL;
 URL.createObjectURL=()=>{const u=`blob:created-${created.length}`;created.push(u);return u;};URL.revokeObjectURL=u=>revoked.push(u);
 const render=(extra={})=>{opts={...opts,...extra};cursor=0;api=exports.useAttachmentComposer(opts);return api;};
 const flush=()=>{while(effects.length)effects.shift()();};
 const settle=async()=>{await Promise.resolve();await Promise.resolve();render();flush();render();};
 const attach=async()=>{nextUpload=()=>Promise.resolve({attachment:{id:"original-id",name:"shot.png",kind:"image",size:33,preview_url:"/original"}});render().addFiles([new File([png(2,2)],"shot.png",{type:"image/png"})]);await settle();};
 render();flush();render();
 let unmounted=false;
 const unmount=()=>{if(unmounted)return;unmounted=true;for(const c of cleanups)c?.();};
 return {render,flush,settle,attach,uploads,created,revoked,unmount,setUpload(fn){nextUpload=fn;},restore(){try{unmount();assert.deepEqual([...revoked].sort(),[...created].sort(),"all created object URLs revoked exactly once on unmount");}finally{URL.createObjectURL=originalCreate;URL.revokeObjectURL=originalRevoke;}}};
}
test("actual hook keeps old ID/URL until successful swap and retires URL after committed render",async()=>{
 const h=await hookHost();try{await h.attach();let api=h.render(),original=api.pendingAttachments[0];api.beginAnnotation(original.localId);api=h.render();let resolve;h.setUpload(()=>new Promise(r=>resolve=r));const saving=api.annotationModal.props.onSave(new Blob([png(2,2)],{type:"image/png"}));assert.equal(h.render().pendingAttachments[0].attachment.id,"original-id");assert.equal(h.revoked.length,0);resolve({attachment:{id:"new-id",name:"new.png",kind:"image",preview_url:"/new"}});await saving;api=h.render();assert.equal(api.pendingAttachments[0].attachment.id,"new-id");assert.equal(h.revoked.length,0);h.flush();assert.deepEqual(h.revoked,[original.localPreviewUrl]);assert.notEqual(api.pendingAttachments[0].localPreviewUrl,original.localPreviewUrl);}finally{h.restore();}
});
test("actual hook failure, cancellation, readonly and session-switch discard late replacement",async()=>{
 for(const mode of ["failure","cancel","readonly","session"]){const h=await hookHost();try{await h.attach();let api=h.render(),original=api.pendingAttachments[0];api.beginAnnotation(original.localId);api=h.render();let resolve;h.setUpload(()=>mode==="failure"?Promise.reject(new Error("413")):new Promise(r=>resolve=r));const save=api.annotationModal.props.onSave(new Blob([png(2,2)],{type:"image/png"}));if(mode==="cancel")api.annotationModal.props.onClose();if(mode==="readonly")h.render({disabled:true});if(mode==="session")h.render({sessionKey:"chat-b"});if(mode==="failure")await assert.rejects(save);else {resolve({attachment:{id:"late",name:"late.png",kind:"image"}});await save;}api=h.render();assert.equal(api.pendingAttachments[0],original,mode);assert.equal(h.revoked.length,0,mode);if(mode==="readonly"){api.beginAnnotation(original.localId);assert.equal(h.render().annotationModal,null);}}finally{h.restore();}}
});
test("demo hook replacement is local and makes no second upload request",async()=>{
 const h=await hookHost({demo:true});try{await h.attach();const original=h.render().pendingAttachments[0];h.render().beginAnnotation(original.localId);const api=h.render(),before=h.uploads.length;h.setUpload(()=>{throw new Error("network forbidden");});await api.annotationModal.props.onSave(new Blob([png(2,2)],{type:"image/png"}));const saved=h.render().pendingAttachments[0];assert.equal(h.uploads.length,before);assert.match(saved.attachment.id,/^demo-annotated-/);assert.equal(saved.attachment.preview_url,saved.localPreviewUrl);}finally{h.restore();}
});
test("modal source guarantees narrow responsive width, wraps controls, and light/dark theme classes",async()=>{
 const modal=await readFile(new URL("../src/components/ImageAnnotatorModal.tsx",import.meta.url),"utf8");
 assert.match(modal,/w-full max-w-5xl min-w-0/);assert.match(modal,/flex flex-wrap items-center gap-2/);assert.match(modal,/bg-white/);assert.match(modal,/dark:bg-slate-900/);assert.match(modal,/width:"100%",height:"auto"/);assert.doesNotMatch(modal,/min-w-\[(?:[4-9]\d\d|\d{4,})px\]/);
});

test("actual hook unmount rejects late upload without allocating URL and balances cleanup exactly once",async()=>{
 const h=await hookHost();try{
  await h.attach();let api=h.render();const original=api.pendingAttachments[0];api.beginAnnotation(original.localId);api=h.render();
  let resolve;h.setUpload(()=>new Promise(r=>resolve=r));const save=api.annotationModal.props.onSave(new Blob([png(2,2)],{type:"image/png"}));
  const count=h.created.length;h.unmount();assert.deepEqual(h.revoked,h.created);
  resolve({attachment:{id:"late-after-unmount",name:"late.png",kind:"image",preview_url:"/late"}});await save;
  assert.equal(h.created.length,count,"late stale save allocates no new object URL");assert.equal(api.pendingAttachments[0],original);assert.deepEqual(h.revoked,h.created);
 }finally{h.restore();}
});
test("native ImageData prototype getters survive snapshot and PixelHistory copies",()=>{
 const data=pixels().data;
 const native=Object.create({get width(){return 4;},get height(){return 4;},get data(){return data;}});
 const snapshot=a.canvasPixels({width:4,height:4,getContext(){return {getImageData(){return native;}};}});
 const h=new a.PixelHistory(snapshot);h.commit(a.annotatePixels(h.current,"rect",[{x:0,y:0},{x:2,y:2}]));h.reset();
 assert.equal(h.current.width,4);assert.equal(h.current.height,4);assert.deepEqual(h.current.data,data);
});
