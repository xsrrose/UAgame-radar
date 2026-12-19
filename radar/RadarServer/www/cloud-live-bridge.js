/* Same-origin room stream adapter for the hosted RadarWindows renderer. */
(() => {
  if (location.pathname !== '/radar') return;
  const NativeSocket = window.WebSocket;
  class LocalSocket extends EventTarget {
    static CONNECTING=0;static OPEN=1;static CLOSING=2;static CLOSED=3;
    constructor(url){super();this.url=url;this.readyState=0;setTimeout(()=>{this.readyState=1;this.onopen?.(new Event('open'));this.dispatchEvent(new Event('open'))},0)}
    send(){} close(){this.readyState=3;this.onclose?.(new CloseEvent('close'))}
  }
  window.WebSocket=class extends LocalSocket{
    constructor(url,protocols){const value=String(url);if(!value.includes(':27316')&&!value.includes('key='))return new NativeSocket(url,protocols);super(value)}
  };
  const banner=document.createElement('div');
  banner.style.cssText='position:fixed;left:10px;top:8px;z-index:9999;background:#151820dd;color:#dfe8f4;font:13px system-ui;padding:6px 10px;border-radius:8px;pointer-events:none';
  banner.textContent='正在连接专属房间';document.addEventListener('DOMContentLoaded',()=>document.body.append(banner));
  const containerLabels=new Set(['容器','容器列表','容器 / 尸体','容器显示','显示容器','容器分类设置','容器内容筛选','容器类型','尸体盒子','人机盒子','玩家盒子','AI盒','玩家盒','显示容器内物品']);
  function directText(element){return Array.from(element.childNodes).filter(node=>node.nodeType===Node.TEXT_NODE).map(node=>node.textContent).join(' ').replace(/\s+/g,' ').trim()}
  function hideContainerControls(root=document){
    const elements=root.nodeType===Node.ELEMENT_NODE?[root,...root.querySelectorAll('*')]:[...document.querySelectorAll('*')];
    for(const element of elements){
      const text=directText(element);
      if(!containerLabels.has(text))continue;
      const target=element.closest('.ivu-form-item,.el-form-item,.setting-row,.settings-row,.config-field,.field,.card,.settings-card,.ivu-collapse-item,.el-collapse-item,[role="menuitem"],li,label,button')||element.parentElement;
      if(target&&target!==document.body&&target.id!=='app')target.dataset.containerUiDisabled='true';
    }
  }
  function installContainerUiBlocker(){
    const style=document.createElement('style');
    style.textContent='[data-container-ui-disabled="true"]{display:none!important}';
    document.head.append(style);
    const start=()=>{hideContainerControls();new MutationObserver(records=>{for(const record of records)for(const node of record.addedNodes)if(node.nodeType===Node.ELEMENT_NODE)hideContainerControls(node)}).observe(document.body,{childList:true,subtree:true})};
    document.readyState==='loading'?document.addEventListener('DOMContentLoaded',start,{once:true}):start();
  }
  installContainerUiBlocker();
  function find(vm){if(!vm)return null;if(typeof vm.renderMap==='function')return vm;for(const child of vm.$children||[]){const result=find(child);if(result)return result}return null}
  const unknown=value=>value==null?'?':value;
  function player(row){const [x,y,z]=row.position;const name=row.name||`#${row.id}`;const weapon=row.weapon||(row.weapon_actor?`武器 #${row.weapon_actor}`:'武器 ?');return{x,y,z:z/100,e:row.yaw??0,id:row.id,n:name,t:row.team_index??'?',ai:row.ai===true,bs:row.boss===true,w:row.weapon_actor?`${weapon} · ${unknown(row.ammo)} 发`:'',st:row.down?2:0,h:row.hp_ratio??Number.NaN,d:row.distance??0,hl:row.helmet?.armor_level,bl:row.body_armor?.armor_level,c:row.ai==null?0xffaaaaaa:0xff6060ef,aim:row.aim,an:row.ammo,am:null,al:null,t7:row.thermal,tm:row.thermal===true}}
  function apply(frame){
    const vm=find(document.getElementById('app')?.__vue__);if(!vm)return false;
    const cfg=vm.$parent.formItem;
    if(!vm._cloudConfigured){cfg.radarMode='2d';cfg.style='Text';cfg.follow=false;cfg.Lineofsight=0;for(const key of ['player','AI'])Object.assign(cfg[key],{showhelth:false,showArmor:false,showAmmo:false,showName:false,showWeapon:true,showAimLine:false,showfloor:false});cfg.AI.showAI=true;cfg.AI.showBoss=true;Object.assign(cfg.item,{showAibox:true,showPlayerBox:true,showItem:true,Filterprices:0,Filterquality:1});cfg.Transparency=75;vm._cloudConfigured=true}
    cfg.item.showAibox=true;cfg.item.showPlayerBox=true;
    const containerLayer=vm.maplayer?.Container;containerLayer?.setVisible?.(true);
    const players=frame.players||[],local=players.find(row=>row.local),others=players.filter(row=>!row.local);
    const data={s:3,m:frame.map||'Farmland_715_Main',loc:local?player(local):undefined,fList:others.filter(row=>row.teammate===true).map(player),emList:others.filter(row=>row.teammate!==true).map(player),cList:(frame.corpses||[]).map(row=>({x:row.position[0],y:row.position[1],z:row.position[2]/100,id:row.id,t:row.type==='ai_corpse'?2:row.type==='player_corpse'?3:0,n:`${row.type==='ai_corpse'?'人机尸体盒':'玩家尸体盒'} #${row.id}`,ciList:[],d:row.distance??0})),iList:(frame.ground_items||[]).map(row=>({...row.item,z:row.item.z/100,actor_guid:row.actor_guid,catalog_id:row.catalog_id})),pList:[],eList:[]};
    vm._combatFrameCache={...(vm._combatFrameCache||{}),emList:data.emList,cList:data.cList,iList:data.iList};
    if(vm.mapName!==data.m)vm.renderMap({s:3,m:data.m});vm.renderMap(data);if(!data.emList.length)vm.AddEnemies([]);if(!data.cList.length)containerLayer?.getSource?.().clear(true);if(!data.iList.length)vm.maplayer.items.getSource().clear(true);vm.$Message.destroy();return true;
  }
  const labels={WAITING_MATCH:'等待 TGCP 对局分配',WAITING_UDP:'已识别对局，等待 UDP',WAITING_VALID_DATA:'等待完整协议状态',WAITING_DATA:'数据中断，等待恢复',WAITING_CAPTURE:'等待采集端',LIVE:'对局进行中'};
  const endpoint=(location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+'/ws';
  const socket=new NativeSocket(endpoint);
  socket.onopen=()=>banner.textContent='房间已连接，等待采集数据';
  socket.onclose=()=>banner.textContent='房间连接已断开';
  socket.onerror=()=>banner.textContent='房间连接失败';
  socket.onmessage=event=>{try{const frame=JSON.parse(event.data);banner.textContent=labels[frame.status]||frame.status||'正在接收';let attempts=0;const render=()=>{if(!apply(frame)&&attempts++<30)setTimeout(render,100)};render()}catch{banner.textContent='收到无法识别的房间数据'}};
})();
