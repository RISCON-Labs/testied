import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
const OUT=process.argv[2], ROOM=process.argv[3]||"ward", W=+(process.argv[4]||2560), H=+(process.argv[5]||1440);
const chrome=spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",["--headless=new","--hide-scrollbars","--no-first-run",`--user-data-dir=${mkdtempSync(join(tmpdir(),"cdp-"))}`,"--remote-debugging-port=9354","about:blank"],{stdio:"ignore"});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
let t; for(let i=0;i<50&&!t;i++){await sleep(200);try{t=(await(await fetch("http://127.0.0.1:9354/json/list")).json()).find(x=>x.type==="page");}catch{}}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise(r=>ws.addEventListener("open",r,{once:true}));
let id=0; const pend=new Map(); const logs=[];
ws.addEventListener("message",(m)=>{const d=JSON.parse(m.data); if(d.id&&pend.has(d.id)){pend.get(d.id)(d);pend.delete(d.id);} else if(d.method==="Runtime.exceptionThrown") logs.push("EXC "+d.params.exceptionDetails.text+" "+(d.params.exceptionDetails.exception?.description||""));});
const send=(method,params={})=>new Promise(r=>{const i=++id;pend.set(i,r);ws.send(JSON.stringify({id:i,method,params}));});
const ev=async(e)=>(await send("Runtime.evaluate",{expression:e,awaitPromise:true,returnByValue:true})).result.result.value;
const shot=async(f,fmt="png")=>{const s=await send("Page.captureScreenshot",{format:fmt,...(fmt==="jpeg"?{quality:95}:{})}); writeFileSync(join(OUT,f),Buffer.from(s.result.data,"base64"));};
await send("Page.enable"); await send("Runtime.enable");
await send("Emulation.setDeviceMetricsOverride",{width:W,height:H,deviceScaleFactor:1,mobile:false,screenWidth:W,screenHeight:H});
await send("Page.navigate",{url:`http://localhost:8790/room/?room=${ROOM}&lang=ko`});
const T0=Date.now(); const wait=async(cond,max)=>{for(let i=0;i<max;i++){await sleep(250); if(await ev(cond)) return true;} return false;};
console.log("500k", await wait(`document.getElementById('stage').dataset.detail==='500k'`,400), Date.now()-T0);
console.log("button", await wait(`!document.getElementById('detail').hidden`,40), await ev(`document.getElementById('detail').innerText`));
await shot(`${ROOM}-ui-offer.png`);
await ev(`document.getElementById('detail-btn').click()`);
const seen=new Set(); for(let i=0;i<20;i++){await sleep(150); seen.add(await ev(`document.getElementById('detail-btn').textContent`));}
console.log("states", [...seen].join(" | "));
console.log("full", await wait(`document.getElementById('stage').dataset.detail==='full'`,800), Date.now()-T0, await ev(`document.getElementById('detail').innerText+' disabled='+document.getElementById('detail-btn').disabled`));
await sleep(1500); await shot(`${ROOM}-ui-done.png`);
await ev(`document.querySelectorAll('.pins,.controls,.badge,.detail,.overlay').forEach(e=>e.style.setProperty('display','none','important'))`);
await sleep(2500); await shot(`${ROOM}-bg.png`);
console.log("errors", JSON.stringify(logs)); ws.close(); chrome.kill();
