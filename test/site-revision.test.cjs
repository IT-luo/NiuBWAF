const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('site form submits the opened revision and preserves the draft on conflict', async () => {
  const src = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');
  const nodes = new Map(), calls = [], messages = [];
  const $ = id => {
    if (!nodes.has(id)) nodes.set(id, {value: '', style: {}, addEventListener(event, fn) { this[event] = fn; }});
    return nodes.get(id);
  };
  const ctx = vm.createContext({$, esc: String, toast: msg => messages.push(msg),
    async api(url, opts) { calls.push({url, ...opts}); throw Error('请刷新站点列表'); }});
  vm.runInContext(src.slice(src.indexOf('function siteForm('), src.indexOf('/* ---------------- 攻击日志 ---------------- */')), ctx);
  const site = {id: 7, revision: 2, preserve_host: true};
  ctx.siteForm(site);
  assert.match($('#modal-root').innerHTML, /value="visitor" selected/);
  $('#f-origin-host').value = 'visitor';
  site.revision = 3;
  $('#f-name').value = 'draft';
  await $('#site-save').click();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].body.revision, 2);
  assert.equal(calls[0].body.name, 'draft');
  assert.equal(calls[0].body.preserve_host, true);
  assert.ok($('#modal-root').innerHTML);
  assert.match(messages.pop(), /刷新/);
  ctx.siteForm({id: 7});
  await $('#site-save').click();
  assert.equal(calls.length, 1);
  ctx.siteForm();
  assert.match($('#modal-root').innerHTML, /value="upstream" selected/);
  ctx.siteOriginTypeChange('static');
  assert.equal($('#f-origin-host-row').style.display, 'none');
  $('#f-origin-type').value = 'static';
  $('#f-static-folder').value = 'docs';
  await $('#site-save').click();
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[1].body.preserve_host, false);
  ctx.siteOriginTypeChange('proxy');
  assert.equal($('#f-origin-host-row').style.display, '');
  assert.equal(Object.hasOwn(calls[1].body, 'revision'), false);
});
