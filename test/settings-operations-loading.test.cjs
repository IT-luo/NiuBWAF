const test = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
function page() {
  const nodes = new Map(), requests = [], history = [];
  let backups = 0;
  const main = {set innerHTML(html) {
    for (const match of html.matchAll(/<[^<>]*\bid="([^"]+)"[^<>]*>/g)) {
      nodes.set('#' + match[1], {isConnected:true, disabled:/\sdisabled\b/.test(match[0]), value:'',
        querySelector() { return this.button ??= {}; }, replaceChildren(...items) { this.children = items; }});
    }
  }};
  const $ = id => id === '#main' ? main : nodes.get(id);
  const ctx = vm.createContext({$, pageHead:() => '', secretField:() => '', ico:() => '', toast() {},
    document:{createElement:() => ({})}, inspectionFieldsHTML:() => '', initProgramUpdate() {},
    restoreConfigImportUI() {}, loadInspections() {}, INSPECT_FIELDS:[], setSecretField() {},
    showRuntimeVersions:(_, version) => history.push(version), backupPanel:{html:'', refresh() { backups++; }},
    api:(url, options) => new Promise((resolve,reject) => requests.push({url,options,resolve,reject}))});
  for (const [start,end] of [['settings','saveBotPolicy'],['operations','configureAuditFeed'],
    ['saveBlockPage','certificates'],['previewBlock','saveRetention']]) {
    vm.runInContext(source.slice(source.indexOf(`async function ${start}(`),source.indexOf(`async function ${end}(`)),ctx);
  }
  return {$,ctx,requests,history,backups:() => backups};
}

test('block page stays locked through failed and malformed reads, then permits an intentional reset', async () => {
  const {$,ctx,requests} = page();
  const loading = ctx.settings();
  async function assertLocked() {
    const count = requests.length;
    for (const id of ['#block-page','#block-save','#block-preview']) assert.equal($(id).disabled,true);
    await ctx.saveBlockPage();
    await ctx.previewBlock();
    assert.equal(requests.length,count);
  }
  await assertLocked();
  requests[0].reject(new Error('offline'));
  await loading;
  await assertLocked();
  assert.equal($('#block-retry').hidden,false);
  const malformed = $('#block-retry').onclick();
  requests[1].resolve({});
  await malformed;
  await assertLocked();
  const retry = $('#block-retry').onclick();
  requests[2].resolve({block_page:'existing template'});
  await retry;
  assert.equal($('#block-page').value,'existing template');
  assert.equal($('#block-preview').disabled,false);
  $('#block-page').value = '';
  const saving = ctx.saveBlockPage();
  await ctx.saveBlockPage();
  assert.equal(requests.length,4);
  assert.equal(requests[3].url,'/api/settings');
  assert.equal(requests[3].options.method,'PUT');
  assert.equal(requests[3].options.body.block_page,'');
  requests[3].resolve({});
  await saving;
});

test('operations binds history immediately and retries each failed section independently', async () => {
  const {$,ctx,requests,history,backups} = page();
  const loading = ctx.operations();
  const view = $('#ops-history').querySelector('button');
  view.onclick();
  assert.deepEqual(history,[undefined]);
  assert.equal(backups(),1);
  for (const request of requests) request.reject(new Error('offline'));
  await loading;
  assert.equal($('#audit-feed-disable').disabled,true);
  assert.equal($('#inspection-save').disabled,true);
  view.onclick();
  for (const [id,url,data] of [
    ['#ops-version','/api/stats',{version:'dev',runtime_config:{version:7}}],
    ['#audit-feed-state','/api/audit/feed',{enabled:true}],
    ['#inspection-settings-status','/api/settings',{}],
  ]) {
    const count = requests.length;
    const retry = $(id).children[1].onclick();
    assert.deepEqual(requests.slice(count).map(req => req.url),[url]);
    requests[count].resolve(data);
    await retry;
    if (url === '/api/stats') assert.equal($('#ops-config').textContent,'来源版本未记录');
  }
  view.onclick();
  assert.deepEqual(history,[undefined,undefined,7]);
  assert.equal($('#audit-feed-disable').disabled,false);
  assert.equal($('#inspection-save').disabled,false);
  assert.equal(backups(),1);
});