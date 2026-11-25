import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os"; import { join } from "node:path";
const OUT = process.argv[2], ROOM = process.argv[3] || "or";
const chrome = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", ["--headless=new","--hide-scrollbars","--no-first-run",`--user-data-dir=${mkdtempSync(join(tmpdir(),"cdp-"))}`,"--remote-debugging-port=9351","about:blank"],{stdio:"ignore"});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
let t; for (let i=0;i<50&&!t;i++){await sleep(200);try{t=(await(await fetch("http://127.0.0.1:9351/json/list")).json()).find(x=>x.type==="page");}catch{}}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise(r=>ws.addEventListener("open",r,{once:true}));
let id=0; const pend=new Map(); const logs=[];
ws.addEventListener("message",(m)=>{const d=JSON.parse(m.data); if(d.id&&pend.has(d.id)){pend.get(d.id)(d);pend.delete(d.id);} else if(d.method==="Runtime.exceptionThrown") logs.push("EXC "+d.params.exceptionDetails.text); else if(d.method==="Runtime.consoleAPICalled"&&d.params.type==="error") logs.push(d.params.args.map(a=>a.value||a.description).join(" "));});
const send=(method,params={})=>new Promise(r=>{const i=++id;pend.set(i,r);ws.send(JSON.stringify({id:i,method,params}));});
const ev=async(e)=>(await send("Runtime.evaluate",{expression:e,awaitPromise:true,returnByValue:true})).result.result.value;
await send("Page.enable"); await send("Runtime.enable"); await send("Network.enable");
await send("Network.setCacheDisabled",{cacheDisabled:false});
await send("Emulation.setDeviceMetricsOverride",{width:1512,height:860,deviceScaleFactor:2,mobile:false,screenWidth:1512,screenHeight:982});
const shot=async(f)=>{const s=await send("Page.captureScreenshot",{format:"png"}); writeFileSync(join(OUT,f),Buffer.from(s.result.data,"base64"));};
for (const [tag,block] of [["100k",["*-500k.spz","*-full.*"]],["500k",["*-full.*"]],["full",[]]]) {
  await send("Network.setBlockedURLs",{urls:block});
  await send("Page.navigate",{url:`https://testied.risconlabs.com/room/?room=${ROOM}&lang=en`});
  const t0=Date.now(); let ok=false;
  for(let i=0;i<600;i++){await sleep(500); const d=await ev(`(document.getElementById('stage')?.dataset.detail||'')+'|'+(document.getElementById('controls')? !document.getElementById('controls').hidden : '')`); if(tag==="100k"? d.endsWith("|true"): d.startsWith(tag)){ok=true;break;}}
  await sleep(tag==="100k"?4000:3000); await shot(`${ROOM}-dpr2-${tag}.png`);
  console.log(tag, ok, (Date.now()-t0)+"ms", await ev(`JSON.stringify({dpr:devicePixelRatio, c:[document.querySelector('canvas')?.width,document.querySelector('canvas')?.height]})`));
}
console.log("errors", JSON.stringify(logs)); ws.close(); chrome.kill();
