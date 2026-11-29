const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

test('parallel browser writes use distinct tokens and accept renewal out of order', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../internal/proxy/dynamic.go'), 'utf8');
  const script = source.match(/const dynCoreJS = `([^\x60]+)`/)[1].replace('%s', 'first,second');
  const pending = [];
  const window = {fetch(url, options) {
    return new Promise(resolve => pending.push({url, options, resolve}));
  }};
  vm.runInNewContext(script, {
    window, Headers, URL, location: {href: 'https://site.test/', origin: 'https://site.test'},
    document: {addEventListener() {}}, HTMLFormElement: function () {}, XMLHttpRequest: function () {},
  });
  const first = window.fetch('/one', {method: 'POST'});
  const second = window.fetch('/two', {method: 'POST'});
  const token = item => item.options.headers.get('X-NiuB-Dyn-Token');
  assert.deepEqual(pending.map(token), ['first', 'second']);
  const finish = (item, renewal) => item.resolve({
    url: 'https://site.test' + item.url, headers: new Headers({'X-NiuB-Dyn-Token': renewal}),
  });
  finish(pending[1], 'renewal-two');
  await second;
  finish(pending[0], 'renewal-one');
  await first;
  const third = window.fetch('/three', {method: 'PATCH'});
  const fourth = window.fetch('/four', {method: 'DELETE'});
  assert.deepEqual(pending.slice(2).map(token), ['renewal-two', 'renewal-one']);
  finish(pending[2], 'next-three');
  finish(pending[3], 'next-four');
  await Promise.all([third, fourth]);
});
