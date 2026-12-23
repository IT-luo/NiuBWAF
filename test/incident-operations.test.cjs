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

test('site CC bans can be released from the matching log by an operator', async () => {
  const calls = [];
  const context = vm.createContext({
    canOpen: () => false,
    currentAccount: {role:'operator'},
    confirm: () => true,
    toast: () => {},
    api: async (...args) => { calls.push(args); },
  });
  vm.runInContext(source, context);
  const event = {site_id:7, domain:'app.test', client_ip:'192.0.2.10', req_id:'012345abcdef', action:'cc_ban', status:429};
  const tools = vm.runInContext('incidentLogTools', context);
  assert.match(tools(event, 'entry'), /unbanSiteCC\(entry,this\)/);
  assert.doesNotMatch(tools({...event, status:200}, 'entry'), /unbanSiteCC/);
  context.currentAccount.role = 'viewer';
  assert.doesNotMatch(tools(event, 'entry'), /unbanSiteCC/);
  context.currentAccount.role = 'operator';
  const button = {};
  await vm.runInContext('unbanSiteCC', context)(event, button);
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [['/api/logs/cc-ban', {
    method:'DELETE', body:{site_id:7, ip:'192.0.2.10', req_id:'012345abcdef'},
  }]]);
  assert.equal(button.textContent, '已解封');
});

test('active CC ban dialog reads durable records and refreshes after release', async () => {
  const calls = [];
  let released = false;
  const ban = {site_id:7, domain:'app.test', client_ip:'192.0.2.10', req_id:'012345abcdef', expires_at:'2026-12-18T20:00:00Z'};
  const release = {dataset:{ccRelease:'0'}};
  const form = {elements:{ip:{value:''}}};
  const body = {querySelectorAll: () => [release]};
  const status = {};
  const pager = {};
  const elements = {form, tbody:body, '[role="status"]':status, '.pager':pager};
  const panel = {isConnected:true, querySelector: selector => elements[selector]};
  const modal = {querySelector: () => panel};
  const context = vm.createContext({
    $: () => modal,
    URLSearchParams,
    currentAccount: {role:'operator'},
    confirm: () => true,
    toast: () => {},
    esc: value => String(value),
    inspectionTime: value => value,
    api: async (url, options) => {
      calls.push({url, options});
      if (options?.method === 'DELETE') released = true;
      return {list:released ? [] : [ban], has_next:false};
    },
  });
  vm.runInContext(source, context);
  await vm.runInContext('openActiveCCBans()', context);
  assert.match(body.innerHTML, /app\.test.*192\.0\.2\.10/s);
  assert.match(body.innerHTML, /立即解封/);
  await release.onclick();
  assert.equal(calls[0].url, '/api/logs/cc-ban?page=1&ip=');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1])), {url:'/api/logs/cc-ban', options:{
    method:'DELETE', body:{site_id:7, ip:'192.0.2.10', req_id:'012345abcdef'},
  }});
  assert.equal(calls[2].url, calls[0].url);
  assert.match(status.textContent, /暂无符合条件/);
});
