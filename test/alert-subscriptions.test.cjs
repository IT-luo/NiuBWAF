const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('alert timeline renders categorical results and escapes site labels', () => {
  const read = name => readFileSync(path.join(__dirname, '../internal/web', name), 'utf8');
  const context = vm.createContext({});
  vm.runInContext(read('app.js').split(/\r?\n/).find(line => line.startsWith('const esc =')), context);
  vm.runInContext(read('alert-subscriptions.js'), context);
  const html = vm.runInContext(`alertDeliveryTimeline([
    {site_id: 7, event: 'certificate_expiry', channel: 'wecom', result: 'failed', reason: 'rejected', time: '2026-12-01T12:12:00Z'},
    {site_ids: [7, 8], event: 'certificate_expiry', channel: 'webhook', result: 'delivered', time: '2026-12-01T12:13:00Z'},
    {site_id: 0, event: 'test', channel: 'webhook', result: 'delivered', reason: '<script>secret</script>', time: '2026-12-01T12:14:00Z'}
  ], new Map([[7, '<img src=x>']]))`, context);
  assert.match(html, /证书到期/);
  assert.match(html, /企业微信/);
  assert.match(html, /机器人拒绝接收/);
  assert.match(html, /&lt;img src=x&gt;/);
  assert.match(html, /&lt;img src=x&gt;、站点 #8/);
  assert.match(html, /已送达/);
  assert.doesNotMatch(html, /<img|<script|secret/);
});
