import { useEffect, useRef, useState } from "react";
import { annotatePixels, PixelHistory, PointerGesture, bounds, canvasPixels, cropPixels, exportRaster, mosaicPixels, putPixels, validatedRaster, type Point, type Tool } from "../imageAnnotator";

export interface ImageAnnotatorModalProps {
  source: string; name: string; busy?: boolean; error?: string | null;
  onSave: (blob: Blob) => Promise<void>; onClose: () => void;
}
const tools: [Tool,string][] = [["rect","矩形"],["arrow","箭头"],["pen","画笔"],["number","编号"],["mosaic","马赛克"],["crop","裁剪"]];
export function ImageAnnotatorModal({source,name,busy=false,error,onSave,onClose}:ImageAnnotatorModalProps) {
  const canvas=useRef<HTMLCanvasElement>(null),history=useRef<PixelHistory | null>(null),gesture=useRef(new PointerGesture()),number=useRef(1);
  const [tool,setTool]=useState<Tool>("rect"),[color,setColor]=useState("#ef4444"),[width,setWidth]=useState(4),[mime,setMime]=useState<"image/png"|"image/webp">("image/png"),[message,setMessage]=useState(""),[ready,setReady]=useState(false),[exporting,setExporting]=useState(false),[revision,refresh]=useState(0);
  const locked=busy||exporting;
  const redraw=()=>{if(canvas.current&&history.current)putPixels(canvas.current,history.current.current);refresh(x=>x+1);};
  useEffect(()=>{
    let live=true; const abort=new AbortController();setReady(false);setMessage("");history.current=null;gesture.current.cancel();number.current=1;
    void (async()=>{
      const response=await fetch(source,{credentials:"same-origin",signal:abort.signal});if(!response.ok)throw new Error("无法读取图片");
      const len=Number(response.headers.get("content-length"));if(len>15*1024*1024)throw new Error("图片超过 15 MiB");
      // Bound streaming input too; never buffer an unbounded response before validation.
      const reader=response.body?.getReader();let blob:Blob;
      if(reader){const chunks:ArrayBuffer[]=[];let size=0;try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>15*1024*1024)throw new Error("图片超过 15 MiB");chunks.push(new Uint8Array(value).buffer);}blob=new Blob(chunks,{type:response.headers.get("content-type")?.split(";")[0]||""});}finally{await reader.cancel();}}
      else {blob=await response.blob();}
      const header=await validatedRaster(blob);if(!live)return;
      const bitmap=await createImageBitmap(blob,{imageOrientation:"none"});
      try{if(!live)return;if(bitmap.width!==header.width||bitmap.height!==header.height)throw new Error("图片解码尺寸与文件头不符");const c=canvas.current!;c.width=header.width;c.height=header.height;const ctx=c.getContext("2d");if(!ctx)throw new Error("Canvas 不可用");ctx.drawImage(bitmap,0,0);history.current=new PixelHistory(canvasPixels(c));setReady(true);}finally{bitmap.close();}
    })().catch(err=>{if(live&&!abort.signal.aborted)setMessage(err instanceof Error?err.message:"图片载入失败");});
    return()=>{live=false;abort.abort();gesture.current.cancel();};
  },[source]);
  useEffect(()=>{const listener=(e:KeyboardEvent)=>{if(e.key==="Escape")onClose();};window.addEventListener("keydown",listener);return()=>window.removeEventListener("keydown",listener);},[onClose]);
  useEffect(()=>{const cancel=()=>{gesture.current.cancel();if(canvas.current&&history.current)putPixels(canvas.current,history.current.current);};window.addEventListener("blur",cancel);return()=>window.removeEventListener("blur",cancel);},[]);
  const point=(e:React.PointerEvent<HTMLCanvasElement>):Point=>{const c=e.currentTarget,r=c.getBoundingClientRect();return {x:Math.max(0,Math.min(c.width,(e.clientX-r.left)*c.width/r.width)),y:Math.max(0,Math.min(c.height,(e.clientY-r.top)*c.height/r.height))};};
  const draw=(points:Point[],commit:boolean)=>{
    const c=canvas.current,h=history.current;if(!c||!h||!points.length)return;
    const a=points[0],b=points[points.length-1];putPixels(c,h.current);
    if(tool==="crop"||tool==="mosaic") {
      if(commit)h.commit(tool==="crop"?cropPixels(h.current,a,b):mosaicPixels(h.current,a,b));
      else {const r=bounds(a,b,c.width,c.height),ctx=c.getContext("2d")!;ctx.strokeStyle=tool==="crop"?"#3b82f6":color;ctx.lineWidth=width;ctx.setLineDash([8,4]);ctx.strokeRect(r.x,r.y,r.width,r.height);ctx.setLineDash([]);}
    } else {
      const pixels=annotatePixels(h.current,tool,points,color,width,number.current);
      putPixels(c,pixels);
      if(commit){h.commit(pixels);if(tool==="number")number.current++;}
    }
    if(commit)redraw();
  };
  const cancel=()=>{gesture.current.cancel();redraw();};
  const finish=(e:React.PointerEvent<HTMLCanvasElement>)=>{const points=gesture.current.finish(e.pointerId,point(e));if(points)draw(points,true);if(e.currentTarget.hasPointerCapture(e.pointerId))e.currentTarget.releasePointerCapture(e.pointerId);};
  const save=async()=>{if(!ready||locked)return;gesture.current.cancel();redraw();setExporting(true);setMessage("");try{await onSave(await exportRaster(canvas.current!,mime));}catch(err){setMessage(err instanceof Error?err.message:"保存失败，原图未变");}finally{setExporting(false);}};
  void revision;
  return <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/60 p-2 sm:p-5" role="presentation">
    <section role="dialog" aria-modal="true" aria-label={`标注 ${name}`} className="flex max-h-[96dvh] w-full max-w-5xl min-w-0 flex-col gap-3 overflow-auto rounded-xl border border-slate-300 bg-white p-3 text-slate-900 shadow-xl dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
      <header className="flex min-w-0 items-center justify-between gap-2"><h2 className="truncate font-semibold">图片标注 · {name}</h2><button type="button" onClick={onClose} aria-label="取消标注" className="rounded border px-3 py-1">取消</button></header>
      <div className="flex flex-wrap items-center gap-2" aria-label="标注工具">
        {tools.map(([key,label])=><button type="button" key={key} disabled={!ready||locked} aria-pressed={tool===key} className={`rounded border px-2 py-1 text-sm disabled:opacity-40 ${tool===key?"bg-blue-600 text-white":""}`} onClick={()=>{cancel();setTool(key);}}>{label}</button>)}
        <label className="text-sm">颜色 <input aria-label="标注颜色" type="color" value={color} disabled={locked} onChange={e=>setColor(e.target.value)} className="h-7 w-9 align-middle"/></label>
        <label className="text-sm">粗细 <select aria-label="画笔粗细" value={width} disabled={locked} onChange={e=>setWidth(Number(e.target.value))} className="rounded border bg-transparent">{[2,4,8,12].map(n=><option key={n}>{n}</option>)}</select></label>
      </div>
      <div className="min-h-24 overflow-auto rounded border border-slate-300 bg-slate-100 dark:border-slate-700 dark:bg-slate-950">
        <canvas ref={canvas} aria-label="图片标注画布" style={{touchAction:"none",width:"100%",height:"auto",display:ready?"block":"none",}}
          onPointerDown={e=>{if(!ready||locked||e.button!==0)return;e.preventDefault();if(gesture.current.start(e.pointerId,point(e)))e.currentTarget.setPointerCapture(e.pointerId);}}
          onPointerMove={e=>{if(gesture.current.id!==e.pointerId)return;gesture.current.move(e.pointerId,point(e));draw(gesture.current.points,false);}}
          onPointerUp={finish} onPointerCancel={cancel} onLostPointerCapture={()=>{if(gesture.current.id!==null)cancel();}} />
        {!ready&&!message&&<p className="p-5">正在安全读取图片…</p>}
      </div>
      {(message||error)&&<p role="alert" className="text-sm text-red-600 dark:text-red-300">{message||error}</p>}
      <footer className="flex flex-wrap items-center gap-2">
        <button type="button" disabled={locked||!history.current?.canUndo} onClick={()=>{cancel();history.current?.undo();redraw();}} className="rounded border px-2 py-1 disabled:opacity-40">撤销</button>
        <button type="button" disabled={locked||!history.current?.canRedo} onClick={()=>{cancel();history.current?.redo();redraw();}} className="rounded border px-2 py-1 disabled:opacity-40">重做</button>
        <button type="button" disabled={locked||!ready} onClick={()=>{cancel();history.current?.reset();number.current=1;redraw();}} className="rounded border px-2 py-1 disabled:opacity-40">重置</button>
        <select aria-label="导出格式" value={mime} disabled={locked} onChange={e=>setMime(e.target.value as typeof mime)} className="rounded border bg-transparent px-1 py-1"><option value="image/png">PNG</option><option value="image/webp">WebP</option></select>
        <button type="button" disabled={!ready||locked} onClick={()=>void save()} className="ml-auto rounded bg-blue-600 px-3 py-1 text-white disabled:opacity-40">{locked?"保存中…":"保存替换"}</button>
      </footer>
      <p className="text-xs opacity-70">马赛克将烘焙到导出像素中；保存成功后才会替换附件。取消保留原图。</p>
    </section>
  </div>;
}
