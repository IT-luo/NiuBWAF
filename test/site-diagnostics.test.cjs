const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const app = readFileSync(path.join(__dirname, '../internal/web/app.js'), 'utf8');

function openDiagnostics(payload, role) {
  const modal = {};
  const result = {isConnected: true};
  const refresh = {};
  const run = {};
  const verify = {};
  const calls = [];
  const nodes = {'#modal-root': modal, '#site-diagnostics-result': result, '#site-diagnostics-refresh': refresh,
    '#site-diagnostics-origins': run, '#site-diagnostics-verification': verify};
  const ctx = vm.createContext({
    $: id => nodes[id], currentAccount: {role}, inspectionTime: String, closeModal() {}, openIngressVerification() {},
    async api(url, opts) { calls.push({url, opts}); return payload; },
  });
  vm.runInContext(app.split(/\r?\n/).find(line => line.startsWith('const esc =')), ctx);
  vm.runInContext(readFileSync(path.join(__dirname, '../internal/web/site-diagnostics.js'), 'utf8'), ctx);
  const ready = vm.runInContext("openSiteDiagnostics({id: 7, domain: '<bad>', enabled: true})", ctx);
  return {ready, modal, result, run, calls};
}

test('a successful local run leaves the public ingress stage unverified', async () => {
  const {ready, modal, result} = openDiagnostics({site_match: 'loaded', origin_count: 0, origins: [], ingress: {
    source: 'local', verified: true, entry_url: 'https://site.test/',
    pass: {status: 200, matched: true, request_id: '<img>', observed_at: 'today'},
    block: {status: 403, matched: true, observed_at: 'today'},
  }}, 'viewer');
  await ready;
  assert.match(result.innerHTML, /公网观测[\s\S]*待观测[\s\S]*本地验收[\s\S]*已通过/);
  assert.match(result.innerHTML, /&lt;img&gt;/);
  assert.doesNotMatch(result.innerHTML, /<img>/);
  assert.doesNotMatch(modal.innerHTML, /id="site-diagnostics-origins"/);
});

test('admin origin check posts the site ID without a destination payload', async () => {
  const {ready, run, calls} = openDiagnostics({site_match: 'loaded', origin_count: 0, origins: []}, 'admin');
  await ready;
  await run.onclick();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].url, '/api/sites/7/diagnostics');
  assert.equal(calls[1].opts.method, 'POST');
  assert.equal(calls[1].opts.body, undefined);
});

test('a matched inbound request does not imply successful forwarding', async () => {
  const {ready, result} = openDiagnostics({site_match: 'loaded', origin_count: 0, origins: [],
    traffic_observed_at: '2026-12-03T10:00:00Z'}, 'viewer');
  await ready;
  assert.match(result.innerHTML, /最近一次收到该站点的请求/);
  assert.doesNotMatch(result.innerHTML, /最近一次匹配正常流量/);
});
