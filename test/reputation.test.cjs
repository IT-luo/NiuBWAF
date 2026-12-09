const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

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
