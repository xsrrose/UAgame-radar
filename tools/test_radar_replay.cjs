const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');

(async () => {
  const browser = await chromium.launch({channel: 'msedge', headless: true});
  const page = await browser.newPage({viewport: {width: 1440, height: 960}});
  const errors = [], failures = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('response', r => { if (r.status() >= 400) failures.push([r.status(), r.url()]); });
  await page.goto('http://127.0.0.1:27418/replay.html');
  await page.waitForFunction(() => document.getElementById('radar').contentWindow.offlineReplayState);
  await page.waitForTimeout(1800);
  const rendered = await page.evaluate(() => {
    const doc = document.getElementById('radar').contentDocument;
    function find(vm) { if (vm?.enemySource) return vm; for (const c of vm?.$children || []) { const result = find(c); if (result) return result; } }
    const vm = find(doc.getElementById('app').__vue__);
    let nonblank = 0;
    for (const canvas of doc.querySelectorAll('canvas')) {
      const ctx = canvas.getContext('2d');
      if (!ctx || !canvas.width || !canvas.height) continue;
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
      for (let i = 0; i < data.length; i += 400) if (data[i+3] && data[i]+data[i+1]+data[i+2] > 40) nonblank++;
    }
    return {enemies: vm.enemySource.getFeatures().length, corpses: vm.maplayer.Container.getSource().getFeatures().length, nonblank};
  });
  assert.equal(rendered.enemies, 30);
  assert.equal(rendered.corpses, 1);
  assert.ok(rendered.nonblank > 100);
  console.log('state', await page.evaluate(() => ({state: document.getElementById('radar').contentWindow.offlineReplayState, text: document.getElementById('details').innerText.slice(0,600)})));
  await page.screenshot({path: 'evidence/radar-replay-desktop.png'});
  assert.match(await page.locator('[data-actor="2056"]').innerText(), /M870/);
  assert.match(await page.locator('[data-actor="2056"]').innerText(), /F70/);
  assert.equal(await page.locator('[data-corpse="20564"]').count(), 1);
  assert.match(await page.locator('[data-actor="310"]').innerText(), /12x70/);
  assert.match(await page.locator('[data-actor="310"]').innerText(), /280\/280/);
  assert.match(await page.locator('[data-actor="2056"]').innerText(), /队伍\s+1 · 本地队伍/);
  assert.match(await page.locator('[data-actor="6694"]').innerText(), /队伍\s+AI · 不判队伍/);
  assert.match(await page.locator('[data-actor="2056"]').innerText(), /热成像状态\s+未启用（按未装处理）/);
  assert.equal(await page.evaluate(() => window.replayFrame.players.filter(a => a.ai).every(a => Number.isInteger(a.ammo))), true);
  const equipmentEvidence = await page.evaluate(async () => {
    const frame = await (await fetch('/api/replay/frame?capture=1233&packet=13881')).json();
    return Object.fromEntries([494, 11918].map(id => {
      const player = frame.players.find(a => a.id === id);
      return [id, {helmet: player.helmet ?? null, body_armor: player.body_armor ?? null,
        equipment: player.carried_equipment}];
    }));
  });
  assert.equal(equipmentEvidence[494].helmet, null);
  assert.equal(equipmentEvidence[494].body_armor, null);
  assert.ok(equipmentEvidence[494].equipment.some(item => item.catalog_id === 301010103 && item.name === 'BH步兵胸挂'));
  assert.equal(equipmentEvidence[11918].helmet, null);
  assert.equal(equipmentEvidence[11918].body_armor, null);
  assert.ok(equipmentEvidence[11918].equipment.some(item => item.catalog_id === 301010102 && item.name === 'ALS携行弹挂'));
  await page.waitForFunction(() => document.querySelector('[data-actor="494"]') && document.querySelector('[data-actor="11918"]'));
  for (const [id, name, itemId] of [[494, 'BH步兵胸挂', '301010103'], [11918, 'ALS携行弹挂', '301010102']]) {
    const text = await page.locator(`[data-actor="${id}"]`).innerText();
    assert.match(text, /头盔\s+未观测到槽位引用/);
    assert.match(text, /护甲\s+未观测到槽位引用/);
    assert.ok(text.includes(name) && text.includes(itemId), `Missing carried equipment for #${id}`);
  }
  await page.getByRole('button', {name: '地面物资出现', exact: true}).click();
  await page.waitForFunction(() => window.replayFrame?.packet === 13777);
  assert.match(await page.locator('[data-ground-item="6242"]').innerText(), /408050027/);
  assert.match(await page.locator('[data-ground-item="6242"]').innerText(), /13701/);
  const ground = await page.evaluate(() => {
    const win = document.getElementById('radar').contentWindow;
    function find(vm) { if (vm?.enemySource) return vm; for (const c of vm?.$children || []) { const result = find(c); if (result) return result; } }
    const vm = find(win.document.getElementById('app').__vue__);
    const features = vm.maplayer.items.getSource().getFeatures();
    const feature = features[0];
    vm.view.setCenter(feature.getGeometry().getCoordinates()); vm.view.setZoom(6);
    return {count: features.length, data: feature.get('data'),
      labels: feature.getStyle().map(s => s.getText()?.getText()).filter(Boolean)};
  });
  assert.equal(ground.count, 1);
  assert.equal(ground.data.id, 5);
  assert.equal(ground.data.actor_guid, 6242);
  assert.equal(ground.data.catalog_id, 408050027);
  assert.equal(ground.data.v, 13701);
  assert.equal(ground.data.l, 4);
  assert.ok(Math.abs(ground.data.z - 15.601199951171875) < 0.0001);
  assert.ok(ground.labels.some(label => label.includes('缓降器')));
  await page.waitForTimeout(400);
  await page.screenshot({path: 'evidence/radar-replay-ground.png'});
  await page.setViewportSize({width: 390, height: 844});
  await page.waitForTimeout(300);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await page.screenshot({path: 'evidence/radar-replay-ground-mobile.png'});
  await page.setViewportSize({width: 1440, height: 960});
  for (const packet of [13797, 14526, 14544, 13777, 13776]) {
    const expected = [14526, 13777].includes(packet) ? 1 : 0;
    const count = await page.evaluate(async packet => {
      const frame = await (await fetch(`/api/replay/frame?capture=1233&packet=${packet}`)).json();
      const win = document.getElementById('radar').contentWindow;
      win.applyOfflineReplay(frame);
      function find(vm) { if (vm?.enemySource) return vm; for (const c of vm?.$children || []) { const result = find(c); if (result) return result; } }
      return find(win.document.getElementById('app').__vue__).maplayer.items.getSource().getFeatures().length;
    }, packet);
    assert.equal(count, expected, `Ground visibility at packet ${packet}`);
  }
  await page.getByRole('button', {name: '弹药 7 发', exact: true}).click();
  await page.waitForFunction(() => window.replayFrame?.packet === 3662);
  assert.equal(await page.evaluate(() => window.replayFrame.players.find(a => a.local).ammo ?? null), null);
  assert.equal(await page.locator('[data-corpse]').count(), 0);
  assert.equal(await page.evaluate(() => window.replayFrame.players.find(a => a.local).carried_weapons[0].ammo), 7);
  await page.getByRole('button', {name: '弹药 6 发', exact: true}).click();
  await page.waitForFunction(() => window.replayFrame?.packet === 12910);
  assert.equal(await page.evaluate(() => window.replayFrame.players.find(a => a.local).ammo), 6);
  await page.getByRole('button', {name: '播放', exact: true}).click();
  const secondsBefore = await page.evaluate(() => window.replayFrame.seconds);
  await page.waitForTimeout(1100);
  await page.getByRole('button', {name: '暂停', exact: true}).click();
  assert.ok(await page.evaluate(() => window.replayFrame.packet > 12910));
  const secondsAfter = await page.evaluate(() => window.replayFrame.seconds);
  assert.ok(secondsAfter - secondsBefore > 0.8, `Playback stalled: ${secondsAfter - secondsBefore}`);
  await page.locator('#capture').selectOption('scar');
  await page.waitForFunction(() => window.replayFrame?.local_id === 2208);
  await page.waitForTimeout(500);
  await page.screenshot({path: 'evidence/radar-replay-scar.png'});
  await page.locator('#capture').selectOption('1233');
  await page.waitForFunction(() => window.replayFrame?.local_id === 2056);
  await page.setViewportSize({width: 390, height: 844});
  await page.waitForTimeout(600);
  await page.screenshot({path: 'evidence/radar-replay-mobile.png'});
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  console.log('errors', errors, 'failed assets', failures);
  fs.writeFileSync('evidence/radar-replay-browser-test.json', JSON.stringify({rendered, ground, errors, failures}, null, 2));
  await browser.close();
  assert.deepEqual(errors, []);
  assert.deepEqual(failures, []);
})().catch(e => { console.error(e); process.exitCode = 1; });
