function intelLive() {
  const main = $('#main');
  main.innerHTML = pageHead('实时 IP 情报', '展示访问本站点且命中 Spamhaus DROP 的来源 IP，情报仅供参考') + `
    <section class="panel">
      <div class="toolbar intel-live-toolbar">
        <label class="intel-live-field"><span class="hint">站点</span><select id="intel-live-site"><option value="">全部</option></select></label>
        <label class="intel-live-field"><span class="hint">来源 IP</span><input id="intel-live-ip" type="search" placeholder="搜索 IP"></label>
        <div class="intel-live-status"><span id="intel-live-state" class="tag" role="status">连接中</span><span id="intel-live-feed" class="hint"></span></div>
      </div>
      <div class="table-scroll"><table><thead><tr><th>时间</th><th>来源 IP</th><th>站点</th><th>WAF 动作</th><th>外部情报</th></tr></thead><tbody id="intel-live-rows"></tbody></table></div>
    </section>
    <section class="panel" id="intel-live-detail" hidden aria-live="polite"></section>`;
  const rows = $('#intel-live-rows'), detail = $('#intel-live-detail');
  const site = $('#intel-live-site'), ip = $('#intel-live-ip'), state = $('#intel-live-state');
  const events = [];
  const action = event => ({allowed: '放行', observed: '观察后放行', origin_error: '已转发，上游报错', blocked: '拦截', rejected: '拒绝', redirected: '重定向', challenge: '验证'}[event.action] || '未知');
  function render() {
    const visible = events.filter(event => (!site.value || event.domain === site.value) &&
      event.ip.toLowerCase().includes(ip.value.trim().toLowerCase()));
    rows.innerHTML = visible.map((event, i) => `<tr><td>${esc(new Date(event.ts).toLocaleString())}</td>
      <td><button type="button" class="ops-link mono" data-row="${i}">${esc(event.ip)}</button></td>
      <td>${esc(event.domain)}</td><td>${action(event)}</td>
      <td><span class="tag orange">${esc(event.external_intel.source)}</span></td></tr>`).join('') ||
      emptyHTML(5, '暂无匹配事件');
    rows.onclick = e => {
      const button = e.target.closest('button[data-row]');
      const event = button && visible[Number(button.dataset.row)];
      if (!event) return;
      const hit = event.external_intel;
      detail.hidden = false;
      detail.innerHTML = `<h3>IP 情报详情</h3><dl class="runtime-info">
        <div><dt>来源 IP</dt><dd>${esc(event.ip)}</dd></div>
        <div><dt>情报来源</dt><dd>${esc(hit.source)}</dd></div>
        <div><dt>命中网段</dt><dd>${esc(hit.prefix)}</dd></div>
        <div><dt>名单成功获取时间</dt><dd>${esc(new Date(hit.updated).toLocaleString())}</dd></div>
        <div><dt>WAF 动作</dt><dd>${action(event)} · HTTP ${esc(String(event.status || '—'))}</dd></div>
      </dl>`;
    };
  }
  site.onchange = render;
  ip.oninput = render;
  render();
  const feed = $('#intel-live-feed');
  let lastUpdated = 0;
  function showUpdated(updated) {
    const timestamp = Date.parse(updated);
    if (!Number.isFinite(timestamp) || timestamp < lastUpdated) return;
    lastUpdated = timestamp;
    feed.textContent = '名单获取于 ' + new Date(timestamp).toLocaleString();
  }
  const stream = liveES = new EventSource('/api/events');
  let checking = false;
  async function refreshFeedStatus() {
    if (checking || liveES !== stream) return;
    checking = true;
    try {
      const status = await api('/api/intel/drop/status');
      if (liveES !== stream) return;
      if (status.available) showUpdated(status.updated);
      else if (!lastUpdated) feed.textContent = '情报名单尚未就绪';
    } catch {
      if (liveES === stream && !lastUpdated) feed.textContent = '无法读取名单状态';
    } finally {
      checking = false;
    }
  }
  void refreshFeedStatus();
  dashTimer = setInterval(refreshFeedStatus, 30000);
  stream.onopen = () => { if (liveES === stream) { state.textContent = '实时接收'; state.classList.add('green'); } };
  stream.onerror = () => { if (liveES === stream) { state.textContent = '正在重新连接'; state.classList.remove('green'); } };
  stream.onmessage = message => {
    if (liveES !== stream) return;
    let event;
    try { event = JSON.parse(message.data); } catch { return; }
    if (event?.type !== 'external_intel' || !event.external_intel ||
        typeof event.ip !== 'string' || typeof event.domain !== 'string') return;
    showUpdated(event.external_intel.updated);
    events.unshift(event);
    if (events.length > 200) events.pop();
    const selected = site.value;
    const domains = new Set(events.map(item => item.domain));
    if (selected) domains.add(selected);
    site.replaceChildren(new Option('全部', ''), ...Array.from(domains).sort().map(domain => new Option(domain, domain)));
    site.value = selected;
    render();
  };
}
