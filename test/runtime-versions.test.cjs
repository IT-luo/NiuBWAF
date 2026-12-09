const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

test('version picker confirms the selected version and refreshes after rollback', async () => {
  const calls = [];
  let confirmed = false, refreshed = false, children;
  const labels = [];
  const host = {isConnected:true, querySelector:() => ({}), replaceChildren:(...nodes) => { children = nodes; }};
  const context = vm.createContext({
    api:async (url, opts) => {
      calls.push([url, opts?.method]);
      return opts ? {version:3} : [{version:2,published_at:0,program_version:"v1.5.1"},{version:1,published_at:0}];
    },
    Option:class { constructor(label,value) { this.value = value; labels.push(label); } },
    document:{createElement:() => ({add() {},setAttribute() {}})},
    confirm:() => confirmed, toast() {}, operations:() => { refreshed = true; },
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname,'../internal/web/runtime-versions.js'),'utf8'), context);
  await context.showRuntimeVersions(host,2);
  const [select,button] = children;
  assert.equal(button.disabled, true);
  assert.match(labels[0], /^v1\.5\.1（当前）/);
  assert.match(labels[1], /^来源版本未记录/);
  select.value = '1';
  select.onchange();
  assert.equal(button.disabled, false);
  await button.onclick();
  assert.equal(calls.length,1);
  confirmed = true;
  await button.onclick();
  assert.deepEqual(calls,[['/api/runtime-versions',undefined],['/api/runtime-versions/1/rollback','POST']]);
  assert.equal(refreshed,true);
});