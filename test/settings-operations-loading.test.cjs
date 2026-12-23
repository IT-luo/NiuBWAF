const test = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');

test('idle update audit keeps its failure time without reporting an active failure', () => {
  const box = {setAttribute() {}};
  const ctx = vm.createContext({$: id => id === '#inspection-results' ? box : null,
    updateInspectionStatus() {}, renderGeoDataUpdate() {}, inspectionLabel: value => value,
    inspectionTime: (value, fallback) => value || fallback, esc: value => value});
  vm.runInContext(source.slice(source.indexOf('const inspectionTaskTiming'), source.indexOf('async function loadInspections(')), ctx);
  const lastError = '2026-12-11T06:56:16Z';
  const task = {name:'program.update-audit', active:true, waiting_for_work:true, last_error:lastError};
  ctx.renderInspectionSnapshot({tasks:[task]});
  assert.match(box.innerHTML, /程序更新审计<\/th>\s*<td>[^<]*<span[^>]*>等待升级任务/);
  assert.match(box.innerHTML, new RegExp(lastError));
  assert.doesNotMatch(box.innerHTML, /class="inspection-task-errors"/);
  ctx.renderInspectionSnapshot({tasks:[{...task, waiting_for_work:false}]});
  assert.match(box.innerHTML, /异常任务<\/strong> 程序更新审计/);
});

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
  vm.runInContext(source.slice(source.indexOf('async function saveRetention('), source.indexOf('function profile(')), ctx);
  return {$,ctx,requests,history,backups:() => backups};
}

test('late settings response preserves a newly saved retention period', async () => {
  const {$,ctx,requests} = page();
  const loading = ctx.settings();
  const input = $('#retention');
  input.value = '90';
  input.oninput?.();
  const save = ctx.saveRetention();
  assert.equal(requests[1].options.body.log_retention_days, '90');
  requests[1].resolve({});
  await save;
  requests[0].resolve({block_page:'', log_retention_days:'30'});
  await loading;
  assert.equal(input.value, '90');
  const next = ctx.settings();
  requests[2].resolve({block_page:'', log_retention_days:'60'});
  await next;
  assert.equal($('#retention').value, '60');
});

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

test('operations keeps the running version reported by the update endpoint over a late stats response', async () => {
  const {$,ctx,requests} = page();
  ctx.initProgramUpdate = (_, showVersion) => showVersion('v1.5.4');
  const loading = ctx.operations();
  assert.equal($('#ops-version').textContent, 'v1.5.4');
  for (const request of requests) request.resolve(request.url === '/api/stats' ? {version: 'v1.5.1'} : {});
  await loading;
  assert.equal($('#ops-version').textContent, 'v1.5.4');
});
