const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('site form submits the opened revision and preserves the draft on conflict', async () => {
  const src = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const nodes = new Map(), calls = [], messages = [];
  const $ = id => {
    if (!nodes.has(id)) nodes.set(id, {value: '', addEventListener(event, fn) { this[event] = fn; }});
    return nodes.get(id);
  };
  const ctx = vm.createContext({$, esc: String, toast: msg => messages.push(msg),
    async api(url, opts) { calls.push({url, ...opts}); throw Error('请刷新站点列表'); }});
  vm.runInContext(src.slice(src.indexOf('function siteForm('), src.indexOf('async function delSite(')), ctx);
  const site = {id: 7, revision: 2};
  ctx.siteForm(site);
  site.revision = 3;
  $('#f-name').value = 'draft';
  await $('#site-save').click();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].body.revision, 2);
  assert.equal(calls[0].body.name, 'draft');
  assert.ok($('#modal-root').innerHTML);
  assert.match(messages.pop(), /刷新/);
  ctx.siteForm({id: 7});
  await $('#site-save').click();
  assert.equal(calls.length, 1);
  ctx.siteForm();
  await $('#site-save').click();
  assert.equal(calls[1].method, 'POST');
  assert.equal(Object.hasOwn(calls[1].body, 'revision'), false);
});