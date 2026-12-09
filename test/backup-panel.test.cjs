const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('restore steps preserve the database and its sidecars before installing a verified snapshot', () => {
  const source = readFileSync(path.join(__dirname, '../internal/web/backup-panel.js'), 'utf8');
  const html = vm.runInNewContext(source + '\nbackupPanel.html');
  const steps = [...html.matchAll(/<li>(.*?)<\/li>/gs)].map(match => match[1]);
  assert.match(steps[0], /兼容.*测试实例/);
  assert.match(steps[1], /停止服务.*数据目录.*副本/);
  assert.match(steps[2], /data\/niubwaf\.db .*存在的 data\/niubwaf\.db-wal、data\/niubwaf\.db-shm.*一起移到.*回滚目录/);
  assert.match(steps[3], /已验证的快照复制为 data\/niubwaf\.db/);
  assert.match(steps[4], /权限.*启动服务.*验证入口/);
});

test('backup controls refresh an empty list and show the newly created snapshot', async () => {
  const list = {};
  const requests = [];
  const notices = [];
  const snapshots = [];
  const ctx = vm.createContext({
    $: selector => selector === '#backup-list' ? list : null,
    esc: text => text.replaceAll('<', '&lt;'),
    toast: message => notices.push(message),
    api: async (url, options) => {
      requests.push([url, options?.method || 'GET']);
      if (url === '/api/backups') return snapshots;
      const snapshot = {name: '<snapshot', size: 1536, mtime: '2026-12-08'};
      snapshots.push(snapshot);
      return snapshot;
    },
  });
  const source = readFileSync(path.join(__dirname, '../internal/web/backup-panel.js'), 'utf8');
  vm.runInContext(source, ctx);
  const html = vm.runInContext('backupPanel.html', ctx);
  const controls = [...html.matchAll(/onclick="([^"]+)"/g)].map(match => match[1]);
  await vm.runInContext(controls[1], ctx);
  assert.equal(list.textContent, '暂无备份');
  await vm.runInContext(controls[0], ctx);
  assert.deepEqual(requests, [['/api/backups', 'GET'], ['/api/backup', 'POST'], ['/api/backups', 'GET']]);
  assert.deepEqual(notices, ['备份已生成：<snapshot']);
  assert.equal(list.innerHTML, '<div>&lt;snapshot · 1.5 KB · 2026-12-08</div>');
});