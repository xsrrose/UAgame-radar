(() => {
  const $ = id => document.getElementById(id);
  const unknown = v => v == null ? '?' : String(v);
  const clock = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;
  let info, current, seconds = 0, playing = false, busy = false, revision = 0, frame;
  let detailTime = 0;
  const radar = () => $('radar').contentWindow;
  function pair(dl, key, value) {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = key; dd.textContent = unknown(value); dl.append(dt, dd);
  }
  function armor(a) {
    if (!a) return '未观测到槽位引用';
    if (a.inventory_actor_guid === 0) return '无（显式空槽）';
    return `${a.catalog_name || '型号未映射 #' + a.inventory_actor_guid} · 等级 ${unknown(a.armor_level)}${a.armor_level_source === 'public_equipment_reference' ? '（型号参考）' : ''} · 原始耐久 ${unknown(a.raw_durability)}/${unknown(a.raw_durability_max)}`;
  }
  function details(f) {
    const fragment = document.createDocumentFragment();
    for (const a of f.players) {
      const article = document.createElement('article'); article.className = a.local ? 'local' : '';
      article.dataset.actor = a.id;
      const h = document.createElement('h2');
      h.textContent = `${a.local ? '本地 · ' : a.ai === true ? 'AI · ' : a.ai === false ? '真人 · ' : '类型 ? · '}${a.name || '#' + a.id}`;
      const sub = document.createElement('small'); sub.textContent = `#${a.id} · ${unknown(a.distance)} m · 位置观测 ${a.position_age}s 前`;
      const dl = document.createElement('dl');
      pair(dl, '队伍', a.ai === true ? 'AI · 不判队伍' : `${unknown(a.team_index)}${a.local ? ' · 本地队伍' : a.teammate === true ? ' · 同队' : a.teammate === false ? ' · 异队' : ' · 关系 ?'}`);
      pair(dl, '血量', a.hp == null ? '?' : `${a.hp}${a.hp_ratio == null ? ' / 上限 ?' : ' · ' + Math.round(a.hp_ratio * 100) + '%'}`);
      pair(dl, '武器', `${a.weapon || (a.weapon_actor ? '型号未映射 #' + a.weapon_actor : '?')}${a.weapon_scope === 'confirmed_switch_target' ? '（服务端确认切换目标）' : ''}`);
      pair(dl, '剩余弹', a.ammo); pair(dl, '头盔', armor(a.helmet)); pair(dl, '护甲', armor(a.body_armor));
      for (const item of a.carried_equipment || []) {
        pair(dl, '携行装备', `${item.equipment_type || '物品'} · ${item.name || '?'}` +
          ` · ID ${item.catalog_id}` + (item.slot ? ` · 槽 ${item.slot}` : ''));
      }
      for (const bullet of a.bullets || []) pair(dl, '弹种', `${bullet.name || '?'} · ID ${bullet.id}`);
      for (const item of a.carried_weapons || []) {
        pair(dl, '武器槽', `${item.slot} · ${item.name || '#' + item.actor} · 弹 ${unknown(item.ammo)}${item.catalog_id ? ' · ID ' + item.catalog_id : ''}`);
      }
      pair(dl, '热成像设备', (a.thermal_devices || []).length
        ? a.thermal_devices.map(d => `${d.thermal_device_name || '设备 ?'} · ID ${unknown(d.catalog_id)} · ${d.thermal_attachment ? d.thermal_attachment.direct_equipped ? '已佩戴' : '已挂载' : d.thermal_carried_observed ? '已携带，槽位未确认' : '状态未确认'}`).join('；')
        : a.thermal === true ? '已启用设备（型号未解析）' : a.thermal === false ? '未启用' : '未装（无热成像开启值）');
      pair(dl, '热成像状态', a.thermal == null
        ? (a.thermal_devices || []).length ? '未观测到启用值（按未装处理）' : '未启用（按未装处理）'
        : a.thermal ? '开启' : '关闭');
      pair(dl, '坐标 cm', a.position.map(v => v.toFixed(1)).join(', '));
      article.append(h, sub, dl); fragment.append(article);
    }
    for (const c of f.corpses) {
      const article = document.createElement('article'); article.className = 'corpse'; article.dataset.corpse = c.id;
      const h = document.createElement('h2'); h.textContent = `${c.type === 'ai_corpse' ? '人机死亡盒' : c.type === 'player_corpse' ? '真人死亡盒' : '死亡盒 · 类型 ?'} #${c.id}`;
      const small = document.createElement('small'); small.textContent = `死者 #${unknown(c.owner)} · 包 ${c.packet}`;
      article.append(h, small); fragment.append(article);
    }
    for (const row of f.ground_items || []) {
      const item = row.item, article = document.createElement('article');
      article.dataset.groundItem = row.actor_guid;
      const h = document.createElement('h2'); h.textContent = `地面 · ${item.n}`;
      const dl = document.createElement('dl');
      pair(dl, '物品 ID', row.catalog_id); pair(dl, '实例 ID', row.actor_guid);
      pair(dl, '品质', item.l); pair(dl, '目录价值', item.v);
      pair(dl, '距离', item.d == null ? '?' : `${item.d} m`);
      pair(dl, '坐标 cm', [item.x, item.y, item.z].map(v => v.toFixed(1)).join(', '));
      article.append(h, dl); fragment.append(article);
    }
    $('details').replaceChildren(fragment);
    $('counts').textContent = `${f.players.length} 人物 / ${f.corpses.length} 盒 / ${(f.ground_items || []).length} 物资`;
  }
  async function update(packet) {
    const request = ++revision, capture = $('capture').value;
    busy = true;
    try {
      const suffix = packet == null ? 'seconds=' + seconds : 'packet=' + packet;
      const response = await fetch(`/api/replay/frame?capture=${capture}&${suffix}`);
      if (!response.ok) throw Error(`读取失败 ${response.status}`);
      const f = await response.json();
      if (request !== revision) return;
      frame = f; if (packet != null) seconds = f.seconds;
      $('timeline').value = seconds;
      $('time').textContent = `${clock(seconds)} / ${clock(current.duration)}`;
      $('status').textContent = `${current.source} · 包 ${f.packet}`;
      if (!playing || performance.now() - detailTime >= 500) {
        const scroll = document.querySelector('aside').scrollTop;
        details(f); document.querySelector('aside').scrollTop = scroll;
        detailTime = performance.now();
      }
      radar().applyOfflineReplay?.(f);
      window.replayFrame = f;
      $('error').textContent = '';
    } catch (error) { $('error').textContent = error.message; playing = false; }
    finally { if (request === revision) busy = false; }
  }
  function setPlaying(value) {
    playing = value; $('play').textContent = value ? 'Ⅱ' : '▶';
    $('play').title = value ? '暂停' : '播放'; $('play').setAttribute('aria-label', $('play').title);
  }
  async function selectCapture() {
    setPlaying(false); current = info.captures[$('capture').value];
    $('policy').textContent = current.policy; $('timeline').max = current.duration;
    $('markers').replaceChildren();
    for (const marker of current.markers) {
      const button = document.createElement('button'); button.textContent = marker.label;
      button.onclick = () => { setPlaying(false); update(marker.packet); };
      $('markers').append(button);
    }
    radar().fitOfflineReplay?.();
    // Start at the first corpse observation so the existing renderer's actors and boxes are visible.
    const marker = current.markers.find(m => m.label === '死亡盒出现');
    seconds = 0; await update(marker?.packet || current.start);
  }
  $('play').onclick = () => { if (seconds >= current.duration) seconds = 0; setPlaying(!playing); };
  $('fit').onclick = () => { radar().fitOfflineReplay?.(); if (frame) radar().applyOfflineReplay?.(frame); };
  $('timeline').oninput = () => { setPlaying(false); seconds = Number($('timeline').value); update(); };
  $('capture').onchange = selectCapture;
  let last = performance.now();
  let nextFetch = 0;
  setInterval(() => {
    const now = performance.now(), delta = (now - last) / 1000; last = now;
    if (playing) {
      seconds = Math.min(current.duration, seconds + delta * Number($('speed').value));
      $('timeline').value = seconds;
      $('time').textContent = `${clock(seconds)} / ${clock(current.duration)}`;
      if (seconds >= current.duration) setPlaying(false);
      if (!busy && now >= nextFetch) { nextFetch = now + 50; update(); }
    }
    if (frame && !radar().offlineReplayState) radar().applyOfflineReplay?.(frame);
  }, 16);
  fetch('/api/replay/info').then(r => r.json()).then(async data => {
    info = data;
    $('capture').replaceChildren(...Object.entries(info.captures).map(([key, capture]) => {
      const option = document.createElement('option');
      option.value = key; option.textContent = `${key} · ${capture.source}`;
      return option;
    }));
    await selectCapture();
  })
    .catch(error => { $('error').textContent = error.message; });
})();
