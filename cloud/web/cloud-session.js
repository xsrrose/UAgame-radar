// Only this hosted copy is redirected to the authenticated, same-origin room stream.
(()=>{
 const Native=window.WebSocket;
 window.WebSocket=class extends Native{
  constructor(url,protocols){const u=new URL(url,location.href);if(u.port==='9191'||u.searchParams.has('key'))url=(location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+'/ws';super(url,protocols);
   this.addEventListener('message',e=>{try{const x=JSON.parse(e.data);if(x.status){const labels={WAITING_MATCH:'等待识别对局',WAITING_UDP:'对局已识别，等待数据',WAITING_DATA:'数据中断，等待恢复',WAITING_CAPTURE:'等待采集端',WAITING_NEXT_MATCH:'对局结束，等待下一局',MATCH_ENDED:'对局结束，等待下一局',LIVE:'对局进行中',OBSERVING:'对局进行中'};banner.textContent=labels[x.status]||x.status;}}catch{}})
  }
 };
 const banner=document.createElement('div');banner.style.cssText='position:fixed;left:10px;top:8px;z-index:15;background:#151820dd;color:#dfe8f4;font:13px system-ui;padding:6px 10px;border-radius:8px;pointer-events:none';banner.textContent='正在验证房间';document.addEventListener('DOMContentLoaded',()=>document.body.append(banner));
 async function check(){try{const r=await fetch('/api/session',{cache:'no-store'});if(r.status===401){location.replace('/');return}if(!r.ok){banner.textContent='验证服务暂不可用';return}const s=await r.json();globalThis.__radarCardHint=s.card_hint||'----';const el=document.getElementById('cloud-card-hint');if(el)el.textContent=globalThis.__radarCardHint}catch{banner.textContent='服务器连接中断'}}check();setInterval(check,10000);
})();
