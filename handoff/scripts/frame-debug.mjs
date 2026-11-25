import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
const BASE=process.argv[2]||"https://testied.risconlabs.com", ROOM=process.argv[3]||"or";
const chrome=spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",["--headless=new","--hide-scrollbars","--no-first-run",`--user-data-dir=${mkdtempSync(join(tmpdir(),"cdp-"))}`,"--remote-debugging-port=9353","about:blank"],{stdio:"ignore"});
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
let t; for(let i=0;i<50&&!t;i++){await sleep(200);try{t=(await(await fetch("http://127.0.0.1:9353/json/list")).json()).find(x=>x.type==="page");}catch{}}
const ws=new WebSocket(t.webSocketDebuggerUrl); await new Promise(r=>ws.addEventListener("open",r,{once:true}));
let id=0; const pend=new Map(); const log=[]; const T0=Date.now(); const reqs=new Map(); let frameSession=null;
ws.addEventListener("message",(m)=>{const d=JSON.parse(m.data); if(d.id&&pend.has(d.id)){pend.get(d.id)(d);pend.delete(d.id);return;}
 const p=d.params||{}; const tag=d.sessionId?"[frame]":"[page]";
 if(d.method==="Target.attachedToTarget"){ if(p.targetInfo.type==="iframe"){frameSession=p.sessionId; log.push(`${Date.now()-T0} attached frame ${p.targetInfo.url}`); for(const mth of ["Runtime.enable","Network.enable","Log.enable"]) ws.send(JSON.stringify({id:++id,method:mth,sessionId:p.sessionId})); ws.send(JSON.stringify({id:++id,method:"Runtime.runIfWaitingForDebugger",sessionId:p.sessionId}));} }
 if(d.method==="Network.requestWillBeSent"&&/\.spz/.test(p.request.url)){reqs.set(p.requestId,p.request.url.split("/").pop()); log.push(`${Date.now()-T0} ${tag} start ${reqs.get(p.requestId)}`);}
 if(d.method==="Network.loadingFinished"&&reqs.has(p.requestId)) log.push(`${Date.now()-T0} ${tag} done ${reqs.get(p.requestId)} ${p.encodedDataLength}`);
 if(d.method==="Network.loadingFailed"&&reqs.has(p.requestId)) log.push(`${Date.now()-T0} ${tag} FAIL ${reqs.get(p.requestId)} ${p.errorText} ${p.blockedReason||""} ${p.corsErrorStatus?JSON.stringify(p.corsErrorStatus):""}`);
 if(d.method==="Runtime.exceptionThrown") log.push(`${tag} EXC ${p.exceptionDetails.text} ${p.exceptionDetails.exception?.description||""}`);
 if(d.method==="Runtime.consoleAPICalled") log.push(`${tag} console.${p.type} ${p.args.map(a=>a.value??a.description).join(" ")}`);
 if(d.method==="Log.entryAdded") log.push(`${tag} LOG ${p.entry.level} ${p.entry.text} ${p.entry.url||""}`);
});
const send=(method,params={},sessionId)=>new Promise(r=>{const i=++id;pend.set(i,r);ws.send(JSON.stringify({id:i,method,params,...(sessionId?{sessionId}:{})}));});
const ev=async(e,s)=>{const r=await send("Runtime.evaluate",{expression:e,awaitPromise:true,returnByValue:true},s); return r.result?.result?.value ?? JSON.stringify(r.result?.exceptionDetails||r.error);};
await send("Page.enable"); await send("Runtime.enable"); await send("Network.enable"); await send("Log.enable");
await send("Target.setAutoAttach",{autoAttach:true,waitForDebuggerOnStart:true,flatten:true});
await send("Emulation.setDeviceMetricsOverride",{width:1512,height:860,deviceScaleFactor:2,mobile:false,screenWidth:1512,screenHeight:982});
await send("Page.navigate",{url:BASE+"/"}); await sleep(3000);
await ev(`document.querySelector('[data-open-room="${ROOM}"]').click()`);
for(let i=0;i<5;i++){ await sleep(5000); if(frameSession) log.push(`${Date.now()-T0} detail=`+await ev(`JSON.stringify({d:document.getElementById('stage').dataset.detail, ct:navigator.connection&&[navigator.connection.effectiveType,navigator.connection.saveData], sw:screen.width, sh:screen.height, dm:navigator.deviceMemory, coarse:matchMedia('(pointer: coarse)').matches, vis:document.visibilityState})`,frameSession)); }
console.log(log.join("\n")); ws.close(); chrome.kill();
