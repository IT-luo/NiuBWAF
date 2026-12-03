const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const source = readFileSync(path.join(__dirname, '../internal/web/incident-operations.js'), 'utf8');

test('log draft scopes an upload rule to the same site and excludes credentials and IP by default', () => {
  const context = vm.createContext({});
  vm.runInContext(source, context);
  const build = vm.runInContext('incidentRuleDraft', context);
  const event = {site_id:5, client_ip:'203.0.113.25', method:'POST', url:'/api/%75pload?token=hidden', action:'auto_shield'};
  const draft = build(event);
  assert.equal(draft.site_id, 5);
  assert.equal(draft.shadow, true);
  assert.equal(draft.action, 'rate_limit');
  assert.deepEqual(JSON.parse(draft.conditions), [{field:'path', op:'eq', value:'/api/upload'}, {field:'method', op:'eq', value:'POST'}]);
  assert.doesNotMatch(JSON.stringify(draft), /hidden|203\.0\.113\.25/);
  assert.equal(JSON.parse(build(event, true).conditions).at(-1).value, event.client_ip);
  assert.equal(build({...event, site_id:0}), null);
});

test('group details show the logged rejection reason on each event row', async () => {
  const content = {isConnected:true};
  const events = [
    {ts:'2026-12-03 10:00:00', method:'POST', url:'/upload', status:400, description:'请求体解析失败'},
    {ts:'2026-12-03 10:00:01', method:'POST', url:'/upload', status:400, description:'请求体无法送检'},
  ];
  const context = vm.createContext({
    URLSearchParams,
    $: () => ({querySelector: () => content}),
    api: async () => ({list:events, size:20, total:2}),
    attackDescriptionCell: event => event.description,
    canOpen: () => false,
    esc: value => String(value),
    fmtN: value => String(value),
  });
  vm.runInContext(source, context);
  await vm.runInContext(`incidentGroupRows = [{key:'fixture', snapshot:'snapshot', filters:''}]; loadIncidentDetail(0, 1)`, context);
  assert.match(content.innerHTML, /<li>[^]*?请求体解析失败[^]*?<\/li>/);
  assert.match(content.innerHTML, /<li>[^]*?请求体无法送检[^]*?<\/li>/);
});
