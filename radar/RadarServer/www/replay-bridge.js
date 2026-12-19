/* Loaded only by the offline replay server; the ordinary application is unchanged. */
(() => {
  const NativeSocket = window.WebSocket;
  class OfflineSocket extends EventTarget {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    constructor(url) {
      super(); this.url = url; this.readyState = 0;
      setTimeout(() => { this.readyState = 1; this.onopen?.(new Event('open')); }, 0);
    }
    close() { this.readyState = 3; }
    send() {}
  }
  window.WebSocket = class extends OfflineSocket {
    constructor(url, protocols) {
      if (!String(url).startsWith('ws://127.0.0.1:27316/token?offline')) return new NativeSocket(url, protocols);
      super(url);
    }
  };
  function find(vm) {
    if (!vm) return null;
    if (typeof vm.renderMap === 'function') return vm;
    for (const child of vm.$children || []) { const found = find(child); if (found) return found; }
    return null;
  }
  const unknown = v => v == null ? '?' : v;
  const containerLabels = new Set(['容器', '容器列表', '容器 / 尸体', '容器显示', '显示容器',
    '容器分类设置', '容器内容筛选', '容器类型', '尸体盒子', '人机盒子', '玩家盒子',
    'AI盒', '玩家盒', '显示容器内物品']);
  function directText(element) {
    return Array.from(element.childNodes).filter(node => node.nodeType === Node.TEXT_NODE)
      .map(node => node.textContent).join(' ').replace(/\s+/g, ' ').trim();
  }
  function hideContainerControls(root = document) {
    const elements = root.nodeType === Node.ELEMENT_NODE ? [root, ...root.querySelectorAll('*')]
      : [...document.querySelectorAll('*')];
    for (const element of elements) {
      if (!containerLabels.has(directText(element))) continue;
      const target = element.closest('.ivu-form-item,.el-form-item,.setting-row,.settings-row,.config-field,.field,.card,.settings-card,.ivu-collapse-item,.el-collapse-item,[role="menuitem"],li,label,button') || element.parentElement;
      if (target && target !== document.body && target.id !== 'app') target.dataset.containerUiDisabled = 'true';
    }
  }
  function installContainerUiBlocker() {
    const style = document.createElement('style');
    style.textContent = '[data-container-ui-disabled="true"]{display:none!important}';
    document.head.append(style);
    const start = () => {
      hideContainerControls();
      new MutationObserver(records => {
        for (const record of records) for (const node of record.addedNodes) {
          if (node.nodeType === Node.ELEMENT_NODE) hideContainerControls(node);
        }
      }).observe(document.body, {childList: true, subtree: true});
    };
    document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', start, {once: true}) : start();
  }
  installContainerUiBlocker();
  function player(a) {
    const [x, y, z] = a.position;
    const name = a.name || `#${a.id}`;
    const weapon = a.weapon || (a.weapon_actor ? `武器 #${a.weapon_actor}` : '武器 ?');
    return {x, y, z: z / 100, e: a.yaw ?? 0, id: a.id, n: name,
      t: a.team_index ?? '?', ai: a.ai === true, bs: a.boss === true,
      w: a.weapon_actor ? `${weapon} · ${unknown(a.ammo)} 发` : '',
      st: a.down ? 2 : 0, h: a.hp_ratio ?? Number.NaN, d: a.distance ?? 0,
      hl: a.helmet?.armor_level, bl: a.body_armor?.armor_level,
      c: a.ai == null ? 0xffaaaaaa : 0xff6060ef,
      aim: a.aim, an: a.ammo, am: null, al: null,
      t7: a.thermal, tm: a.thermal === true};
  }
  window.applyOfflineReplay = frame => {
    const vm = find(document.getElementById('app')?.__vue__);
    if (!vm) return false;
    const cfg = vm.$parent.formItem;
    if (!vm._offlineHealthPatched) {
      const getHpStyle = vm.getHpStyle;
      vm.getHpStyle = value => Number.isFinite(Number(value)) ? getHpStyle(value) : undefined;
      const updateEnemy = vm._updateEnemyFeature;
      vm._updateEnemyFeature = (feature, data) => {
        // Vue's refresh path JSON-clones frames, converting NaN back to null.
        if (data.h == null) data.h = Number.NaN;
        return updateEnemy(feature, data);
      };
      vm._offlineHealthPatched = true;
    }
    if (!vm._offlineConfigured) {
      cfg.radarMode = '2d'; cfg.style = 'Text'; cfg.follow = false;
      cfg.Lineofsight = 0;
      for (const key of ['player', 'AI']) {
        Object.assign(cfg[key], {showhelth: false, showArmor: false, showAmmo: false,
          showName: false, showWeapon: true, showAimLine: false, showfloor: false});
      }
      cfg.AI.showAI = true; cfg.AI.showBoss = true;
      cfg.item.showAibox = true; cfg.item.showPlayerBox = true;
      Object.assign(cfg.item, {showItem: true, Filterprices: 0, Filterquality: 1});
      cfg.Transparency = 75;
      vm._offlineConfigured = true;
    }
    cfg.item.showAibox = true; cfg.item.showPlayerBox = true;
    const containerLayer = vm.maplayer?.Container;
    containerLayer?.setVisible?.(true);
    const local = frame.players.find(a => a.local);
    const all = frame.players.filter(a => !a.local);
    const data = {s: 3, m: frame.map, loc: local ? player(local) : undefined,
      fList: all.filter(a => a.teammate === true).map(player),
      emList: all.filter(a => a.teammate !== true).map(player),
      cList: (frame.corpses || []).map(c => ({x: c.position[0], y: c.position[1], z: c.position[2] / 100,
        id: c.id, t: c.type === 'ai_corpse' ? 2 : c.type === 'player_corpse' ? 3 : 0,
        n: `${c.type === 'ai_corpse' ? '人机尸体盒' : '玩家尸体盒'} #${c.id}`,
        ciList: [], d: c.distance ?? 0})),
      iList: (frame.ground_items || []).map(row => ({...row.item, z: row.item.z / 100,
        actor_guid: row.actor_guid, catalog_id: row.catalog_id})), pList: [], eList: []};
    if (vm.mapName !== frame.map) vm.renderMap({s: 3, m: frame.map});
    vm._combatFrameCache = {emList: data.emList, cList: data.cList, iList: data.iList};
    if (!local) { vm.followplayer = null; vm.maplayer.local.getSource().clear(true); }
    vm.renderMap(data);
    if (typeof vm.enemyLayer?.setDeclutter === 'function') vm.enemyLayer.setDeclutter(true);
    // The original renderer treats empty arrays as incremental updates.
    if (!data.emList.length) vm.AddEnemies([]);
    if (!data.cList.length) containerLayer?.getSource?.().clear(true);
    if (!data.iList.length) vm.maplayer.items.getSource().clear(true);
    vm.$Message.destroy();
    if (!vm._offlineFramed && frame.players.length) {
      const points = frame.players.map(a => vm.toxy(a.position[0], a.position[1]));
      const xs = points.map(p => p[0]), ys = points.map(p => p[1]);
      vm.view.fit([Math.min(...xs)-180, Math.min(...ys)-180, Math.max(...xs)+180, Math.max(...ys)+180],
        {padding: [100, 100, 100, 100], maxZoom: 4});
      vm._offlineFramed = true;
    }
    window.offlineReplayState = {packet: frame.packet, players: frame.players.length,
      corpses: data.cList.length, ground_items: data.iList.length, local: local?.id, map: vm.mapName};
    return true;
  };
  window.fitOfflineReplay = () => {
    const vm = find(document.getElementById('app')?.__vue__);
    if (vm) vm._offlineFramed = false;
  };
})();
