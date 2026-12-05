const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('the operations page discovers a version before offering to install it', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const nodes = Object.fromEntries(['inspection-geo-update', 'geo-data-check', 'geo-data-install', 'geo-data-install-slot', 'ops-geo'].map(id => [id, {}]));
  const requests = [];
  const notices = [];
  const context = vm.createContext({
    $: selector => nodes[selector.slice(1)],
    currentAccount: {role: 'admin'},
    toast: message => notices.push(message),
    api: (url, opts) => new Promise(resolve => requests.push({url, opts, resolve})),
  });
  const run = code => vm.runInContext(code, context);
  run(source.slice(source.indexOf('let inspectionRunning ='), source.indexOf('async function saveSemantic()')));
  run("renderInspectionSnapshot({active_geo_bundle: '2026-11', geo_update: {}})");
  assert.equal(nodes['geo-data-install-slot'].hidden, true);

  const check = run('runGeoDataAction(false)');
  assert.equal(requests[0].url, '/api/geo-data/check');
  assert.equal(requests[0].opts.body, undefined);
  requests[0].resolve({active_geo_bundle: '2026-11', geo_update: {latest: '2026-12'}});
  await check;
  assert.equal(nodes['geo-data-install-slot'].hidden, false);
  assert.equal(nodes['geo-data-install'].textContent, '更新至 2026-12');

  const install = run('runGeoDataAction(true)');
  assert.equal(nodes['geo-data-install'].disabled, true);
  assert.equal(requests[1].url, '/api/geo-data/update');
  assert.equal(requests[1].opts.body.version, '2026-12');
  const stale = run('loadInspections()');
  requests[1].resolve({active_geo_bundle: '2026-12', geo_update: {latest: '2026-12'}});
  await install;
  requests[2].resolve({active_geo_bundle: '2026-11', geo_update: {latest: '2026-12'}});
  await stale;
  assert.equal(nodes['geo-data-install-slot'].hidden, true);
  assert.match(nodes['inspection-geo-update'].textContent, /生效版本：2026-12/);
  assert.equal(notices.at(-1), 'IP 离线库 2026-12 已生效');
  assert.equal(nodes['ops-geo'].textContent, '已加载');

  const xdb = 'a'.repeat(40);
  context.xdb = xdb;
  run("renderInspectionSnapshot({active_geo_bundle: '2026-12', geo_update: {latest: '2026-12', signed_updates: false, official_updates: true, xdb: {latest: xdb}}})");
  assert.equal(nodes['geo-data-install-slot'].hidden, false);
  assert.equal(nodes['geo-data-install'].disabled, false);
  const xdbInstall = run('runGeoDataAction(true)');
  assert.equal(requests[3].url, '/api/geo-data/update');
  assert.equal(requests[3].opts.body.xdb_version, xdb);
  assert.ok(!requests[3].opts.body.version);
  requests[3].resolve({active_geo_bundle: '2026-12', geo_update: {latest: '2026-12', xdb: {latest: xdb, active: xdb}}});
  await xdbInstall;
  assert.equal(nodes['geo-data-install-slot'].hidden, true);
  assert.match(nodes['inspection-geo-update'].textContent, /ip2region/);

  run("renderInspectionSnapshot({active_geo_bundle: '2026-12', geo_update: {signed_updates: false, xdb: {latest: xdb}}})");
  assert.equal(nodes['geo-data-install'].disabled, true);
  assert.match(nodes['inspection-geo-update'].textContent, /可信公钥/);
  await run('runGeoDataAction(true)');
  assert.equal(requests.length, 4);
});
