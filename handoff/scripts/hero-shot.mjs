import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
const OUT=process.argv[2];
const chrome=spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",["--headless=new","--hide-scrollbars","--no-first-run",`--user-data-dir=${mkdtempSync(join(tmpdir(),"cdp-"))}`,"--remote-debugging-port=9355","about:blank"],{stdio:"ignore"});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
let t; for(let i=0;i<50&&!t;i++){await sleep(200);try{t=(await(await fetch("http://127.0.0.1:9355/json/list")).json()).find(x=>x.type==="page");}catch{}}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise(r=>ws.addEventListener("open",r,{once:true}));
let id=0; const pend=new Map(); const logs=[];
ws.addEventListener("message",(m)=>{const d=JSON.parse(m.data); if(d.id&&pend.has(d.id)){pend.get(d.id)(d);pend.delete(d.id);} else if(d.method==="Runtime.exceptionThrown") logs.push("EXC "+d.params.exceptionDetails.text); else if(d.method==="Log.entryAdded"&&d.params.entry.level==="error") logs.push(d.params.entry.text+" "+(d.params.entry.url||""));});
const send=(method,params={})=>new Promise(r=>{const i=++id;pend.set(i,r);ws.send(JSON.stringify({id:i,method,params}));});
const ev=async(e)=>(await send("Runtime.evaluate",{expression:e,awaitPromise:true,returnByValue:true})).result.result.value;
await send("Page.enable"); await send("Runtime.enable"); await send("Log.enable");
for (const [W,H,mob,dpr,path,tag] of [[1440,900,false,1,"/","en-d"],[1440,900,false,1,"/ko/","ko-d"],[1024,768,false,1,"/ko/","ko-t"],[390,844,true,2,"/ko/","ko-m"]]) {
  await send("Emulation.setDeviceMetricsOverride",{width:W,height:H,deviceScaleFactor:dpr,mobile:mob});
  await send("Page.navigate",{url:"http://localhost:8790"+path}); await sleep(2500);
  const info=JSON.parse(await ev(`JSON.stringify({img:document.querySelector('.hero-bg img').currentSrc.split('/').pop(), done:document.querySelector('.hero-bg img').complete, hero:Math.round(document.querySelector('.hero').getBoundingClientRect().height), sw:document.documentElement.scrollWidth, h1:document.querySelector('#hero-title').innerText})`));
  console.log(tag, JSON.stringify(info));
  const s=await send("Page.captureScreenshot",{format:"png",clip:{x:0,y:0,width:W,height:Math.min(info.hero+80, 1400),scale:1},captureBeyondViewport:true}); writeFileSync(join(OUT,`hero-${tag}.png`),Buffer.from(s.result.data,"base64"));
}
console.log("errors",JSON.stringify(logs)); ws.close(); chrome.kill();
