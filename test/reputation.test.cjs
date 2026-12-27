const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

test('related logs link uses the IP and the window before the ban', () => {
  const ctx = vm.createContext({URLSearchParams});
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../internal/web/reputation.js'), 'utf8'), ctx);
  const href = ctx.reputationLogsHref({ip: '2001:db8::12', ban_started: '2026-12-11 03:00:00', ban_window_start: '2026-12-10 21:00:00'}, 24);
  const query = new URLSearchParams(href.split('?')[1]);
  assert.equal(query.get('ip'), '2001:db8::12');
  assert.equal(query.get('from'), '2026-12-10 21:00:00');
  assert.equal(query.get('to'), '2026-12-11 03:00:00');
  assert.equal(ctx.reputationLogsHref({ip: '192.0.2.1'}, 6), '#/logs?ip=192.0.2.1');
});

test('leaving reputation before settings resolve cannot restart polling', async () => {
  let resolveSettings;
  const settings = new Promise(resolve => { resolveSettings = resolve; });
  let timers = 0;
  const ctx = vm.createContext({
    $: () => ({}), pageHead: () => '', ico: () => '', secretField: () => '',
    api: () => settings, setInterval: () => ++timers, toast: () => {},
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../internal/web/reputation.js'), 'utf8'), ctx);
  const pending = ctx.reputation();
  ctx.stopReputation();
  resolveSettings({});
  await pending;
  assert.equal(timers, 0);
});
