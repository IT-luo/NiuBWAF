const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

test('live intelligence refreshes the feed without events and ignores older updates', async () => {
  const nodes = new Map();
  const stream = {};
  let refresh;
  let updated = '2026-12-09T10:00:00Z';
  const context = vm.createContext({
    $: key => {
      if (!nodes.has(key)) nodes.set(key, {value: '', textContent: '', replaceChildren() {}});
      return nodes.get(key);
    },
    EventSource: function () { return stream; },
    liveES: null, dashTimer: null, pageHead: () => '', emptyHTML: () => '', esc: String,
    Option: function () {},
    api: async () => ({available: true, updated}),
    setInterval: callback => { refresh = callback; return 1; },
  });
  const source = fs.readFileSync(path.join(__dirname, '../internal/web/intel-live.js'), 'utf8');
  vm.runInContext(source + '\nintelLive()', context);
  await new Promise(setImmediate);
  const feed = nodes.get('#intel-live-feed');
  assert.match(feed.textContent, /名单获取于/);
  const original = feed.textContent;
  updated = '2026-12-09T12:00:00Z';
  await refresh();
  assert.notEqual(feed.textContent, original);
  const newest = feed.textContent;
  stream.onmessage({data: 'null'});
  stream.onmessage({data: JSON.stringify({type: 'external_intel', ip: '203.0.113.2', domain: 'example.test',
    external_intel: {source: 'Spamhaus DROP', updated: '2026-12-09T10:00:00Z'}})});
  assert.equal(feed.textContent, newest);
});
