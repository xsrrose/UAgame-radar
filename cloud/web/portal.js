const $=id=>document.getElementById(id);let noticeTimer;
const LOGIN_ERROR_MESSAGES=Object.freeze({
  device_mismatch:'卡密已绑定其他设备，请在卡密平台解绑',
  original_device_unbind_required:'请先在原绑定设备解绑卡密，再重新登录',
  card_invalid:'卡密无效，请检查后重试',
  card_expired:'卡密已到期，请续费后重试',
  card_disabled:'卡密已被禁用，请联系卡密平台',
  card_not_activated:'卡密尚未激活，请先在卡密平台激活',
  session_limit:'卡密登录数量已达上限，请退出其他会话后重试',
  version_rejected:'当前版本未通过验证，请联系管理员更新',
  validation_unavailable:'验证服务暂时不可用，请稍后重试',
});
const REMEMBERED_CARD_KEY='zero-radar.remembered-card-v1';let rememberedCard='';
function updateRememberedCardControl(){$('clearRememberedCard').hidden=!rememberedCard}
function saveRememberedCard(){try{localStorage.setItem(REMEMBERED_CARD_KEY,JSON.stringify({remember:$('rememberCard').checked,card:$('rememberCard').checked?rememberedCard:''}));return true}catch{return false}}
function restoreRememberedCard(){try{const saved=JSON.parse(localStorage.getItem(REMEMBERED_CARD_KEY));if(saved&&typeof saved.remember==='boolean'){$('rememberCard').checked=saved.remember;if(saved.remember&&typeof saved.card==='string')rememberedCard=saved.card}}catch{}if(rememberedCard)$('card').value=rememberedCard;updateRememberedCardControl()}
restoreRememberedCard();
let anonymousAccess=false;
const ANONYMOUS_ROOM_KEY='arena-radar.anonymous-room-v1';
async function configureLogin(){try{anonymousAccess=(await api('/api/config')).anonymous_access===true}catch{}
  if(!anonymousAccess){$('loginDescription').textContent='卡密只用于验证房间权限，登录后即可管理采集端与实时画面。';return}
  $('loginDescription').textContent='卡密验证临时关闭。此浏览器会生成独立房间码，软路由采集端请使用相同房间码。';
  $('cardLabel').textContent='本机房间码';$('rememberLabel').textContent='在此浏览器保存房间码';$('loginLabel').textContent='进入我的房间';$('loginNote').textContent='匿名房间隔离 · 每个房间码独立';
  $('card').placeholder='自动生成本机专属房间码';$('card').minLength=32;
  try{let code=localStorage.getItem(ANONYMOUS_ROOM_KEY);if(!/^[a-f0-9]{64}$/.test(code||'')){const b=crypto.getRandomValues(new Uint8Array(32));code=Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');localStorage.setItem(ANONYMOUS_ROOM_KEY,code)}$('card').value=code;$('rememberCard').checked=true}catch{notice('浏览器无法安全保存房间码，暂不能使用匿名登录',true)}
}
const loginReady=configureLogin();
$('rememberCard').onchange=()=>{if(!$('rememberCard').checked)rememberedCard='';const saved=saveRememberedCard();updateRememberedCardControl();if(!saved)notice('浏览器暂时无法保存此设置',true)};
$('clearRememberedCard').onclick=()=>{rememberedCard='';$('card').value='';$('rememberCard').checked=false;const saved=saveRememberedCard();updateRememberedCardControl();notice(saved?'已清除记住的卡密':'浏览器暂时无法清除卡密记录',!saved)};
async function api(path,method='GET',data){const r=await fetch(path,{method,headers:data?{'Content-Type':'application/json'}:{},body:data?JSON.stringify(data):undefined});if(!r.ok){let code='';try{const body=await r.json();if(typeof body?.code==='string'&&Object.hasOwn(LOGIN_ERROR_MESSAGES,body.code))code=body.code}catch{}const e=new Error(code?LOGIN_ERROR_MESSAGES[code]:'请求失败');e.status=r.status;e.code=code;throw e}return r.status===204?{}:r.json()}
function loginFailureMessage(e){if(Object.hasOwn(LOGIN_ERROR_MESSAGES,e.code)&&((e.status===401&&e.code!=='validation_unavailable')||(e.status===503&&e.code==='validation_unavailable')))return LOGIN_ERROR_MESSAGES[e.code];return e.status===401?'卡密无效或已到期，请检查后重试':'暂时无法登录，请稍后重试'}
function notice(message,error=false){clearTimeout(noticeTimer);$('status').textContent=message;$('status').hidden=false;$('status').classList.toggle('error',error);noticeTimer=setTimeout(()=>{$('status').hidden=true},5000)}
function showLogin(){$('loginView').hidden=false;$('room').hidden=true;document.body.dataset.view='login';if(!$('card').value&&$('rememberCard').checked)$('card').value=rememberedCard}
let distributionLoaded=false;
async function loadDistributionStatus(){
  if(distributionLoaded)return;
  const grid=$('architectureGrid'),summary=$('architectureSummary');
  try{
    const result=await api('/api/distribution-status');grid.replaceChildren();
    for(const profile of result.profiles){
      const item=document.createElement('div');item.className='architecture-item';item.classList.toggle('missing',!profile.available);
      const dot=document.createElement('i'),copy=document.createElement('span'),label=document.createElement('b'),target=document.createElement('small');
      label.textContent=profile.label;target.textContent=`${profile.profile} · ${profile.target}`;copy.append(label,target);item.append(dot,copy);grid.append(item);
    }
    summary.textContent=result.compiled===result.total?`${result.total} / ${result.total} 已就绪`:`${result.compiled} / ${result.total} 已构建`;
    summary.classList.toggle('warning',result.compiled!==result.total);distributionLoaded=true;
  }catch{summary.textContent='暂时无法读取构建状态';summary.classList.add('warning')}
}
async function session(){try{const s=await api('/api/session');if(anonymousAccess&&!s.anonymous&&!s.shared){await api('/api/logout','POST');showLogin();return false}if(s.shared){showLogin();return false}const expected=new URLSearchParams(location.search).get('room');if(expected&&expected!==s.room){showLogin();notice('此房间码不属于链接中的房间',true);return false}$('loginView').hidden=true;$('room').hidden=false;document.body.dataset.view='room';$('roomId').textContent=s.room;$('expiry').textContent=anonymousAccess?'匿名模式':new Date(s.expires_at).toLocaleString('zh-CN',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});$('shareControls').hidden=s.shared;$('captureControls').hidden=s.shared;$('shareUrl').value=s.share_url||'';$('share').textContent=s.share_url?'更新分享链接 ↗':'生成分享链接 ↗';$('connection').replaceChildren();const dot=document.createElement('i');$('connection').append(dot,document.createTextNode(s.capture_online?'设备已连接':'等待设备连接'));$('connection').parentElement.classList.toggle('online',s.capture_online);loadDistributionStatus();return true}catch(e){if(e.status===401)showLogin();else notice('服务暂时不可用，请稍后重试',true);return false}}
$('login').onsubmit=async e=>{e.preventDefault();const b=$('login').querySelector('button[type="submit"]');const card=$('card').value;b.disabled=true;try{await api('/api/login','POST',{card,role:'viewer'});rememberedCard=$('rememberCard').checked?card:'';const saved=saveRememberedCard();updateRememberedCardControl();$('card').value='';await session();if(!saved&&$('rememberCard').checked)notice('已登录，但当前浏览器无法记住卡密',true)}catch(e){notice(loginFailureMessage(e),true)}finally{b.disabled=false}};
$('share').onclick=async()=>{try{const s=await api('/api/share','POST');$('shareUrl').value=s.url;$('share').textContent='更新分享链接 ↗';notice('分享链接已生成，旧链接已失效')}catch(e){notice('分享链接生成失败',true)}};
$('revoke').onclick=async()=>{try{await api('/api/share','DELETE');$('shareUrl').value='';$('share').textContent='生成分享链接 ↗';notice('分享已关闭')}catch(e){notice('操作失败，请重试',true)}};
$('logout').onclick=async()=>{await api('/api/logout','POST');location.href='/'};
async function copy(text){if(!text)return;try{await navigator.clipboard.writeText(text);notice('已复制到剪贴板')}catch{notice('请选中内容手动复制')}}
$('install').onclick=async()=>{const b=$('install');b.disabled=true;try{const v=await api('/api/install-token','POST');$('installCommand').value=v.command;$('installResult').hidden=false;$('installExpiry').textContent=`有效至 ${new Date(v.expires_at).toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit'})}`;$('installCommand').focus();$('installCommand').select();notice('安装命令已生成，请在有效期内执行')}catch(e){notice('无法生成安装命令，请重新登录',true)}finally{b.disabled=false}};
$('copyInstall').onclick=()=>copy($('installCommand').value);
$('refreshRecordings').onclick=async()=>{
  const button=$('refreshRecordings'),list=$('recordingList');button.disabled=true;
  try{
    const result=await api('/api/recordings');list.replaceChildren();
    if(!result.enabled||!result.recordings.length){list.textContent=result.enabled?'暂无记录，开始采集后会自动保存。':'当前服务器未开启录制。';return}
    for(const row of result.recordings){
      const item=document.createElement('div');item.className='panel-foot';
      const text=document.createElement('span');
      const state=row.state==='complete'?'已保存':row.state==='incomplete'?'记录不完整':'正在录制';
      text.textContent=`${new Date(row.started_at).toLocaleString('zh-CN')} · ${state} · ${row.matches.length} 场对局 · ${(row.bytes/1048576).toFixed(1)} MB`;
      item.append(text);
      if(row.ended_at&&row.frames>0){const link=document.createElement('a');link.className='text-button';link.textContent='下载画面记录';link.href=`/api/recordings/${encodeURIComponent(row.id)}/frames`;link.download='';item.append(link)}
      list.append(item);
    }
  }catch{list.textContent='无法读取记录，请确认卡密仍然有效后重试。'}finally{button.disabled=false}
};
(async()=>{await loginReady;const token=new URLSearchParams(location.hash.slice(1)).get('share');if(token){history.replaceState(null,'',location.pathname);try{await api('/api/share/exchange','POST',{token});location.replace('/radar')}catch(e){showLogin();notice([401,403,404,410].includes(e.status)?'分享链接已失效':'暂时无法打开分享，请稍后重试',true)}return}await session();setInterval(session,10000)})();
