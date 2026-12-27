const backupPanel = (() => {
  const html = `<div class="panel"><h3>数据备份（SQLite 热备份）</h3>
    <div class="toolbar">
      <button class="btn" id="backup-create" onclick="backupPanel.create()">立即备份</button>
      <button class="btn ghost" onclick="backupPanel.refresh()">刷新列表</button>
      <span id="backup-status" class="hint"></span>
    </div>
    <div id="backup-list" class="hint" style="margin-top:10px"></div>
    <p class="hint">服务每 6 小时生成一次 SQLite 热备份，最近 7 份保存在 data/backups/。</p>
    <h4>恢复 SQLite 快照</h4>
    <ol class="hint">
      <li>选择与目标程序版本兼容的快照，在独立目录或测试实例中核对站点、证书和规则。</li>
      <li>停止服务，保留当前数据目录的完整副本。以下路径以默认数据目录 data/ 为例。</li>
      <li>将 data/niubwaf.db 和存在的 data/niubwaf.db-wal、data/niubwaf.db-shm 一起移到单独的回滚目录。</li>
      <li>将已验证的快照复制为 data/niubwaf.db。恢复整套数据时，同时恢复配套密钥和日志目录。</li>
      <li>确认运行账号具备数据目录读写权限，启动服务并按部署文档第 7 节验证入口。</li>
    </ol>
  </div>`;

  let creating = null;
  let refreshSequence = 0;

  function showProgress() {
    const button = $('#backup-create');
    if (button) button.disabled = !!creating;
    const status = $('#backup-status');
    if (status) status.textContent = creating ? '正在备份…' : '';
  }

  function create() {
    if (!creating) {
      creating = createSnapshot().finally(() => {
        creating = null;
        showProgress();
      });
      showProgress();
    }
    return creating;
  }

  async function createSnapshot() {
    try {
      const d = await api('/api/backup', {method: 'POST'});
      toast('备份已生成：' + d.name);
      await refresh();
    } catch (e) { toast(e.message, true); }
  }

  async function refresh() {
    const el = $('#backup-list');
    if (!el) return;
    showProgress();
    const sequence = ++refreshSequence;
    try {
      const list = await api('/api/backups');
      if (sequence !== refreshSequence) return;
      if (!list.length) { el.textContent = '暂无备份'; return; }
      el.innerHTML = list.map(b => `<div>${esc(b.name)} · ${(b.size / 1024).toFixed(1)} KB · ${esc(b.mtime)}</div>`).join('');
    } catch (e) {
      if (sequence === refreshSequence) el.textContent = '加载备份列表失败：' + e.message;
    }
  }

  return {html, create, refresh};
})();
