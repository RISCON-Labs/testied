import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
const OUT=process.argv[2];
const chrome=spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",["--headless=new","--hide-scrollbars","--no-first-run",`--user-data-dir=${mkdtempSync(join(tmpdir(),"cdp-"))}`,"--remote-debugging-port=9357","about:blank"],{stdio:"ignore"});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
let t; for(let i=0;i<50&&!t;i++){await sleep(200);try{t=(await(await fetch("http://127.0.0.1:9357/json/list")).json()).find(x=>x.type==="page");}catch{}}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise(r=>ws.addEventListener("open",r,{once:true}));
let id=0; const pend=new Map();
ws.addEventListener("message",(m)=>{const d=JSON.parse(m.data); if(d.id&&pend.has(d.id)){pend.get(d.id)(d);pend.delete(d.id);}});
const send=(method,params={})=>new Promise(r=>{const i=++id;pend.set(i,r);ws.send(JSON.stringify({id:i,method,params}));});
const ev=async(e)=>(await send("Runtime.evaluate",{expression:e,awaitPromise:true,returnByValue:true})).result.result.value;
await send("Page.enable"); await send("Runtime.enable");
for (const [W,H,mob,dpr,path,tag] of [[1440,900,false,1,"/ko/","ko-d"],[1440,900,false,1,"/","en-d"],[390,844,true,2,"/ko/","ko-m"]]) {
  await send("Emulation.setDeviceMetricsOverride",{width:W,height:H,deviceScaleFactor:dpr,mobile:mob});
  await send("Page.navigate",{url:"http://localhost:8790"+path}); await sleep(2500);
  const boxes=JSON.parse(await ev(`JSON.stringify([...document.querySelectorAll('figure.scene')].map(f=>{const r=f.closest('article,.room-card')?.getBoundingClientRect()||f.getBoundingClientRect();return {x:r.left,y:r.top+scrollY,w:r.width,h:Math.min(r.height,620)}}))`));
  const sw=await ev(`document.documentElement.scrollWidth`);
  for (const [i,b] of [[0,boxes[0]],[1,boxes[1]],[2,boxes[2]]]) { if(!b) continue; const clip = i===0 ? {...b, h:Math.min(b.h,330)} : b; const s=await send("Page.captureScreenshot",{format:"png",clip:{x:clip.x,y:clip.y,width:clip.w,height:clip.h,scale:1},captureBeyondViewport:true}); writeFileSync(join(OUT,`tile-${tag}-${i}.png`),Buffer.from(s.result.data,"base64")); }
  console.log(tag,"scrollWidth",sw,"tiles",boxes.length);
}
ws.close(); chrome.kill();
