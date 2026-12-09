/** Raster-only annotation primitives. Dimensions are checked before any decoder/canvas allocation. */
export const MAX_IMAGE_BYTES = 15 * 1024 * 1024;
const MAX_IMAGE_SIDE = 4096;
const MAX_IMAGE_PIXELS = MAX_IMAGE_SIDE * MAX_IMAGE_SIDE;
export function validateDimensions(width: number, height: number) {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1 || width > MAX_IMAGE_SIDE || height > MAX_IMAGE_SIDE || width * height > MAX_IMAGE_PIXELS) throw new Error(`图片尺寸必须在 ${MAX_IMAGE_SIDE}×${MAX_IMAGE_SIDE} / ${MAX_IMAGE_PIXELS} 像素以内`);
  return { width, height };
}
export function rasterHeader(bytes: Uint8Array): { width: number; height: number; mime: string } {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const text = (p: number, n: number) => String.fromCharCode(...bytes.subarray(p, p + n));
  let width = 0, height = 0, mime = "";
  if (bytes.length >= 33 && text(0, 8) === "\x89PNG\r\n\x1a\n" && v.getUint32(8) === 13 && text(12, 4) === "IHDR") {
    width = v.getUint32(16); height = v.getUint32(20); mime = "image/png";
  } else if (bytes.length >= 10 && ["GIF87a", "GIF89a"].includes(text(0, 6))) {
    width = v.getUint16(6, true); height = v.getUint16(8, true); mime = "image/gif";
  } else if (bytes.length >= 30 && text(0, 4) === "RIFF" && text(8, 4) === "WEBP") {
    const type = text(12, 4);
    if (type === "VP8X") { width = 1 + bytes[24] + bytes[25] * 256 + bytes[26] * 65536; height = 1 + bytes[27] + bytes[28] * 256 + bytes[29] * 65536; }
    else if (type === "VP8 " && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) { width = v.getUint16(26, true) & 0x3fff; height = v.getUint16(28, true) & 0x3fff; }
    else if (type === "VP8L" && bytes[20] === 0x2f) { const bits = v.getUint32(21, true); width = (bits & 0x3fff) + 1; height = ((bits >>> 14) & 0x3fff) + 1; }
    mime = "image/webp";
  } else if (bytes.length >= 4 && bytes[0] === 255 && bytes[1] === 216) {
    let p = 2;
    while (p + 3 < bytes.length) {
      if (bytes[p++] !== 255) break;
      while (bytes[p] === 255) p++;
      const marker = bytes[p++];
      if (marker === 0xda || marker === 0xd9) break;
      const size = v.getUint16(p); if (size < 2 || p + size > bytes.length) break;
      if ([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf].includes(marker) && size >= 8) { height = v.getUint16(p + 3); width = v.getUint16(p + 5); mime = "image/jpeg"; break; }
      p += size;
    }
  }
  if (!mime) throw new Error("仅支持真实 PNG/JPEG/WebP/GIF 图片，禁止 SVG 或伪装文件");
  return { ...validateDimensions(width, height), mime };
}
export async function validatedRaster(blob: Blob) {
  if (!blob.size || blob.size > MAX_IMAGE_BYTES) throw new Error("图片大小不得超过 15 MiB");
  const header = rasterHeader(new Uint8Array(await blob.arrayBuffer()));
  if (blob.type !== header.mime) throw new Error("图片 MIME 与文件头不符");
  return header;
}
export type Point = { x: number; y: number };
export type Tool = "rect" | "arrow" | "pen" | "number" | "mosaic" | "crop";
export interface Pixels { width: number; height: number; data: Uint8ClampedArray }
export function copyPixels(p: Pixels): Pixels { return { ...p, data: new Uint8ClampedArray(p.data) }; }
export function bounds(a: Point, b: Point, width: number, height: number) {
  const x = Math.max(0, Math.min(width - 1, Math.floor(Math.min(a.x, b.x))));
  const y = Math.max(0, Math.min(height - 1, Math.floor(Math.min(a.y, b.y))));
  return { x, y, width: Math.max(1, Math.min(width, Math.ceil(Math.max(a.x,b.x))) - x), height: Math.max(1, Math.min(height, Math.ceil(Math.max(a.y,b.y))) - y) };
}
export function cropPixels(p: Pixels, a: Point, b: Point): Pixels {
  const r = bounds(a,b,p.width,p.height); const data = new Uint8ClampedArray(r.width*r.height*4);
  for(let y=0;y<r.height;y++) data.set(p.data.subarray(((r.y+y)*p.width+r.x)*4,((r.y+y)*p.width+r.x+r.width)*4),y*r.width*4);
  return {width:r.width,height:r.height,data};
}
export function mosaicPixels(p: Pixels, a: Point, b: Point, block = 12): Pixels {
  const out = copyPixels(p), r = bounds(a,b,p.width,p.height); block = Math.max(2, Math.floor(block));
  for(let y=r.y;y<r.y+r.height;y+=block) for(let x=r.x;x<r.x+r.width;x+=block) {
    const right=Math.min(x+block,r.x+r.width),bottom=Math.min(y+block,r.y+r.height),sum=[0,0,0,0]; let n=0;
    for(let yy=y;yy<bottom;yy++) for(let xx=x;xx<right;xx++) { const i=(yy*p.width+xx)*4; for(let c=0;c<4;c++) sum[c]+=p.data[i+c]; n++; }
    for(let yy=y;yy<bottom;yy++) for(let xx=x;xx<right;xx++) { const i=(yy*p.width+xx)*4; for(let c=0;c<4;c++) out.data[i+c]=Math.round(sum[c]/n); }
  } return out;
}
/** Deterministic baked raster renderer, shared by the editor and pixel-buffer tests. */
export function annotatePixels(p: Pixels, tool: Tool, points: Point[], color = "#ef4444", width = 4, number = 1): Pixels {
  if (!points.length) return copyPixels(p);
  const a=points[0],b=points[points.length-1];
  if(tool==="crop")return cropPixels(p,a,b);
  if(tool==="mosaic")return mosaicPixels(p,a,b);
  const out=copyPixels(p),rgb=[1,3,5].map(i=>parseInt(color.slice(i,i+2),16));
  const dot=(x:number,y:number,r:number,fill=rgb)=>{for(let yy=Math.max(0,Math.floor(y-r));yy<=Math.min(p.height-1,Math.ceil(y+r));yy++)for(let xx=Math.max(0,Math.floor(x-r));xx<=Math.min(p.width-1,Math.ceil(x+r));xx++)if((xx-x)**2+(yy-y)**2<=r*r){const i=(yy*p.width+xx)*4;out.data.set([...fill,255],i);}};
  const line=(a:Point,b:Point)=>{const steps=Math.max(1,Math.ceil(Math.hypot(b.x-a.x,b.y-a.y)*2));for(let i=0;i<=steps;i++)dot(a.x+(b.x-a.x)*i/steps,a.y+(b.y-a.y)*i/steps,width/2);};
  if(tool==="pen"){if(points.length===1)dot(a.x,a.y,width/2);for(let i=1;i<points.length;i++)line(points[i-1],points[i]);}
  if(tool==="rect"){line(a,{x:b.x,y:a.y});line({x:b.x,y:a.y},b);line(b,{x:a.x,y:b.y});line({x:a.x,y:b.y},a);}
  if(tool==="arrow"){line(a,b);const angle=Math.atan2(b.y-a.y,b.x-a.x),len=Math.max(14,width*4);for(const d of [-.5,.5])line(b,{x:b.x-len*Math.cos(angle+d),y:b.y-len*Math.sin(angle+d)});}
  if(tool==="number"){
    const radius=Math.max(14,width*4);dot(a.x,a.y,radius);
    const digits=["####.##.##.####",".#.##..#..#.###","###..#####..###","###..####..####","#.##.####..#..#","####..###..####","####..####.####","###..#..#..#..#","####.#####.####","####.####..####"];
    const text=String(number),scale=Math.max(1,Math.floor(radius/5)),total=text.length*4*scale-scale;
    for(let d=0;d<text.length;d++){const glyph=digits[Number(text[d])];for(let y=0;y<5;y++)for(let x=0;x<3;x++)if(glyph[y*3+x]==="#")for(let yy=0;yy<scale;yy++)for(let xx=0;xx<scale;xx++){const px=Math.round(a.x-total/2+d*4*scale+x*scale+xx),py=Math.round(a.y-2.5*scale+y*scale+yy);if(px>=0&&py>=0&&px<p.width&&py<p.height)out.data.set([255,255,255,255],(py*p.width+px)*4);}}
  }return out;
}
export class PixelHistory {
  private undoStack: Pixels[] = []; private redoStack: Pixels[] = [];
  constructor(public current: Pixels, private original = copyPixels(current)) {}
  commit(p: Pixels) { this.undoStack.push(this.current); while(this.undoStack.length>1 && (this.undoStack.length>6 || this.undoStack.reduce((n,p)=>n+p.data.byteLength,0)>32*1024*1024)) this.undoStack.shift(); this.current=p; this.redoStack=[]; }
  undo() { const p=this.undoStack.pop(); if(p){this.redoStack.push(this.current);this.current=p;} }
  redo() {const p=this.redoStack.pop();if(p){this.undoStack.push(this.current);this.current=p;} }
  reset(){this.commit(copyPixels(this.original));}
  get canUndo(){return !!this.undoStack.length;} get canRedo(){return !!this.redoStack.length;}
}
export class PointerGesture {
  id: number | null = null; points: Point[] = [];
  start(id:number,p:Point) {if(this.id!==null)return false;this.id=id;this.points=[p];return true;}
  move(id:number,p:Point){if(this.id===id)this.points.push(p);}
  finish(id:number,p?:Point){if(this.id!==id)return null;if(p)this.points.push(p);const points=this.points;this.cancel();return points;}
  cancel(){this.id=null;this.points=[];}
}
/** A save may commit only while the same editor session and original attachment are live. */
export class AnnotationTransaction {
  private generation=0;
  cancel(){this.generation++;}
  async run<T>(upload:()=>Promise<T>, isCurrent:()=>boolean, commit:(value:T)=>void){const gen=++this.generation;const value=await upload();if(gen!==this.generation||!isCurrent())return false;commit(value);return true;}
}
export function canvasPixels(canvas: HTMLCanvasElement): Pixels {const ctx=canvas.getContext("2d");if(!ctx)throw new Error("Canvas 不可用");const image=ctx.getImageData(0,0,canvas.width,canvas.height);return {width:image.width,height:image.height,data:image.data};}
export function putPixels(canvas: HTMLCanvasElement,p: Pixels){validateDimensions(p.width,p.height);canvas.width=p.width;canvas.height=p.height;canvas.getContext("2d")!.putImageData(new ImageData(new Uint8ClampedArray(p.data),p.width,p.height),0,0);}
export async function exportRaster(canvas: HTMLCanvasElement, mime: "image/png" | "image/webp" = "image/png") {
  validateDimensions(canvas.width,canvas.height);
  const blob=await new Promise<Blob>((resolve,reject)=>canvas.toBlob(b=>b?resolve(b):reject(new Error("导出失败")),mime,0.92));
  if(blob.size>MAX_IMAGE_BYTES)throw new Error("导出图片超过 15 MiB，请裁剪或选择 WebP");
  await validatedRaster(blob);
  return blob;
}
