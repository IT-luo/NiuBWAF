'use strict';
let repTimer = null;
let repGeneration = 0;
function stopReputation() {
  repGeneration++;
  if (repTimer !== null) clearInterval(repTimer);
  repTimer = null;
}
const pad2 = n => String(n).padStart(2, '0');
const fmtNow = () => { const d = new Date(); return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`; };
async function reputation() {
  stopReputation();
  const generation = repGeneration;
  const m = $('#main');
  m.innerHTML = pageHead('IP 信誉', '本地攻击历史加权评分 · 超阈值自动封禁 · 白名单优先 · 封禁时长逐次递增',
    `<button class="btn ghost" onclick="loadRep()">${ico('refresh')}刷新</button>`) + `
  <div class="panel"><h3>信誉评分配置</h3>
    <p class="hint">如需给正在封禁的 IP 加白，请先点击「解封」，再点击「加白」。解封后进入临时赦免期，加白后可在「黑白名单」查看。</p>
    <div class="toolbar">
      <label class="toolbar-field"><span class="hint">状态</span><select id="rep-enabled"><option value="on">启用</option><option value="off">关闭</option></select></label>
      <label class="toolbar-field"><span class="hint">统计窗口（小时）</span><input id="rep-window" type="number" min="1" max="168"></label>
      <label class="toolbar-field"><span class="hint">封禁阈值（分）</span><input id="rep-threshold" type="number" min="1"></label>
      <label class="toolbar-field"><span class="hint">首次封禁（分钟）</span><input id="rep-ttl" type="number" min="1"></label>
      <label class="toolbar-field"><span class="hint">封禁上限（分钟）</span><input id="rep-maxttl" type="number" min="1"></label>
      <button class="btn" onclick="saveRepConfig()">保存</button>
    </div>
    <p class="hint">评分权重：CRITICAL×3 / WARNING×2 / 其它×1，仅统计真实攻击检测（WAF/响应/语义），不含处置动作。达到阈值自动封禁，重复封禁时长按 2 倍递增直至上限；白名单 IP 永不自动封禁；人工解封后赦免一个窗口期。修改即时生效。</p>
  </div>
  <details class="panel"><summary>IP 情报源 <span id="intel-threat" class="hint"></span></summary>
    <div class="toolbar">
      <span id="intel-geo" class="hint"></span>
      <span id="intel-idc" class="hint"></span>
      <span id="intel-tor" class="hint"></span>
      <button class="btn ghost" onclick="intelRefresh()">${ico('refresh')}刷新情报</button>
    </div>
    <p class="hint">国内省市和运营商优先使用 ip2region。国家、海外城市坐标和可选 ASN 使用 DB-IP Lite。更换离线库后需重启 WAF。</p>
    <div class="toolbar" style="margin-top:10px">
      <label class="hint">付费情报</label>
      <select id="intel-provider"><option value="off">关闭</option><option value="generic">通用 JSON 接口</option></select>
      <button class="btn" onclick="saveIntel()">保存</button>
      <button class="btn ghost" onclick="testIntel()">测试连通</button>
    </div>
    <div class="form-grid">
      ${secretField('intel_api_key', 'API Key（Bearer）')}
      ${secretField('intel_api_url', '接口地址（含 {ip}）')}
    </div>
    <p class="hint">可选接入第三方威胁情报（代理/VPN/Tor/僵尸网络/扫描器等标签）。通用接口需返回 JSON，URL 用 <code>{ip}</code> 占位待查 IP，密钥以 Bearer 头发送；识别 proxy/vpn/tor/botnet/malicious/scanner/hosting 等布尔字段与 tags 数组、threat_score/risk_score 评分。默认关闭，零密钥可运行；结果按 IP 缓存 24 小时。仅作展示标签，不参与自动封禁。</p>
    <div id="intel-test-result"></div>
  </details>
  <div class="panel"><h3>IP 裁决查询</h3>
    <div class="toolbar">
      <input id="rep-lookup-ip" placeholder="输入 IP，如 1.2.3.4" style="min-width:min(100%,220px)">
      <button class="btn" onclick="repLookup()">${ico('search')}查询</button>
    </div>
    <div id="rep-lookup-result"></div>
  </div>
  <div class="panel table-panel"><table>
  <thead><tr><th>IP</th><th>评分</th><th>封禁次数</th><th>状态</th><th>封禁到期</th><th>原因</th><th>操作</th></tr></thead>
  <tbody id="rep-body"></tbody></table></div>`;
  try {
    const s = await api('/api/settings');
    if (generation !== repGeneration) return;
    $('#rep-enabled').value = s.reputation_enabled || 'on';
    $('#rep-window').value = s.rep_window || 24;
    $('#rep-threshold').value = s.rep_threshold || 30;
    $('#rep-ttl').value = s.rep_ban_ttl || 60;
    $('#rep-maxttl').value = s.rep_max_ttl || 1440;
    $('#intel-provider').value = s.intel_provider || 'off';
    for (const key of INTEL_SECRET_KEYS) setSecretField(key, s[key + '_configured'] === 'true');
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
  if (generation !== repGeneration) return;
  loadRep();
  loadIntel();
  repTimer = setInterval(loadRep, 10000);
}
async function loadIntel() {
  const g = $('#intel-geo'), idc = $('#intel-idc'), tor = $('#intel-tor');
  if (!g) return;
  try {
    const s = await api('/api/intel/status');
    if (!g.isConnected) return;
    const dot = ok => ok ? '<span class="tag green">已加载</span>' : '<span class="tag">未加载</span>';
    g.innerHTML = `地理 ${dot(s.geo_country)} 城市 ${dot(s.geo_city)} ASN ${dot(s.geo_asn)} ip2region ${dot(s.geo_xdb)}`;
    idc.innerHTML = `IDC CIDR <b>${s.idc.count}</b> 条 · ${esc(s.idc.source)} · ${esc(s.idc.updated)}`;
    const snapshot = s.tor.snapshot_at ? new Date(s.tor.snapshot_at).toLocaleString() : '未知';
    tor.innerHTML = `Tor 出口 <b>${s.tor.count}</b> 个 · 来源 ${esc(s.tor.source)} · 最近拉取 ${esc(s.tor.updated)} · 快照时间 ${esc(snapshot)}`;
    const th = $('#intel-threat');
    if (th && s.threat) th.innerHTML = s.threat.enabled
      ? `<span class="tag green">付费情报已启用</span> 缓存 ${s.threat.cache_size} 条`
      : '<span class="tag">付费情报未启用</span>';
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}
async function saveIntel() {
  const secrets = readSecretFields(INTEL_SECRET_KEYS);
  try {
    await api('/api/settings', {method: 'PUT', body: {
      intel_provider: $('#intel-provider').value,
      ...secrets,
    }});
    for (const [key, value] of Object.entries(secrets)) setSecretField(key, !!value);
    toast('付费情报配置已保存，即时生效'); loadIntel();
  } catch (e) { toast(e.message, true); }
}
async function testIntel() {
  const box = $('#intel-test-result');
  const ip = ($('#rep-lookup-ip').value.trim()) || '8.8.8.8';
  box.innerHTML = '<div class="hint" style="margin-top:8px">测试中…</div>';
  try {
    const d = await api('/api/intel/test?ip=' + encodeURIComponent(ip), {method: 'POST'});
    if (!d.enabled) { box.innerHTML = `<div class="hint" style="margin-top:8px">${esc(d.message || '付费情报未启用，请先选择接口并填写密钥与 URL')}</div>`; return; }
    const tags = (d.tags && d.tags.length) ? d.tags.map(t => `<span class="tag orange">${esc(t)}</span>`).join(' ') : '<span class="tag blue">无威胁标签</span>';
    box.innerHTML = `<div class="toolbar" style="margin-top:8px"><span class="mono"><b>${esc(d.ip)}</b></span><span class="tag green">${esc(d.provider)}</span>${tags}<span class="hint">评分 ${d.score}</span></div>`;
  } catch (e) { box.textContent = '测试失败，' + e.message; toast(e.message, true); }
}
async function intelRefresh() {
  try {
    await api('/api/intel/refresh', {method: 'POST'});
    toast('情报刷新已触发，后台拉取中…');
    setTimeout(loadIntel, 4000);
  } catch (e) { toast(e.message, true); }
}
function reputationLogsHref(record, windowHours) {
  const query = new URLSearchParams({ip: record.ip});
  const stamp = record.ban_started || '';
  const end = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(stamp)
    ? Date.parse(stamp.replace(' ', 'T') + 'Z') : NaN;
  const hours = Math.max(1, Math.min(168, Number(windowHours) || 24));
  if (Number.isFinite(end)) {
    query.set('from', new Date(end - hours * 3600000).toISOString().slice(0, 19).replace('T', ' '));
    query.set('to', stamp);
  }
  return '#/logs?' + query.toString();
}
async function loadRep() {
  const tb = $('#rep-body');
  if (!tb) return;
  try {
    const list = await api('/api/reputation');
    const now = fmtNow();
    tb.innerHTML = list.length ? list.map(r => {
      const banned = r.banned_until && r.banned_until > now;
      const pardoned = r.pardoned_until && r.pardoned_until > now;
      const st = banned ? '<span class="tag red">封禁中</span>' : pardoned ? '<span class="tag green">已赦免</span>' : '<span class="tag blue">观察</span>';
      return `<tr>
        <td class="mono">${esc(r.ip)}</td>
        <td class="mono"><b>${r.score}</b></td>
        <td class="mono">${r.ban_count} 次</td>
        <td>${st}</td>
        <td class="mono">${esc(r.banned_until || '-')}</td>
        <td class="url-cell" title="${esc(r.reason)}">${esc(r.reason || '-')}</td>
        <td style="white-space:nowrap">
          ${canOpen('logs') ? `<a class="btn ghost sm" href="${esc(reputationLogsHref(r, $('#rep-window')?.value))}">查看相关日志</a>` : ''}
          ${banned ? `<button class="btn ghost sm" onclick="repUnban('${esc(r.ip)}')">解封</button>` : ''}
          <button class="btn ghost sm" title="${banned ? '请先解封，再加入白名单' : '加入 IP 白名单'}" ${banned ? 'disabled' : ''} onclick="repWhitelist('${esc(r.ip)}')">加白</button>
        </td></tr>`;
    }).join('') : emptyHTML(7, '暂无评分记录');
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}
async function saveRepConfig() {
  try {
    await api('/api/settings', {method: 'PUT', body: {
      reputation_enabled: $('#rep-enabled').value,
      rep_window: $('#rep-window').value,
      rep_threshold: $('#rep-threshold').value,
      rep_ban_ttl: $('#rep-ttl').value,
      rep_max_ttl: $('#rep-maxttl').value,
    }});
    toast('信誉配置已保存，即时生效'); loadRep();
  } catch (e) { toast(e.message, true); }
}
async function repLookup() {
  const ip = $('#rep-lookup-ip').value.trim();
  if (!ip) return toast('请输入 IP', true);
  const box = $('#rep-lookup-result');
  try {
    const d = await api('/api/reputation/lookup?ip=' + encodeURIComponent(ip));
    const r = d.reputation;
    const flags = [
      d.whitelisted ? '<span class="tag green">白名单</span>' : '',
      d.blacklisted ? '<span class="tag red">黑名单</span>' : '',
      d.banned ? '<span class="tag red">自动封禁中</span>' : '',
      d.idc ? `<span class="tag orange">IDC · ${esc(d.idc)}</span>` : '',
      d.tor ? '<span class="tag red">Tor 出口</span>' : '',
      ...(d.threat_tags || []).map(t => `<span class="tag orange">${esc(t)}</span>`),
    ].filter(Boolean).join(' ') || '<span class="tag blue">无特殊标记</span>';
    const geo = [...new Set([displayCountry(d.country_name, d.geo_country || d.country), d.region_name || d.region, d.city].filter(Boolean))].map(esc).join(' / ') || '未知';
    const asn = d.asn ? `AS${d.asn} ${esc(d.asn_org || '')}` : '未知';
    const isp = d.isp ? ` · ${esc(d.isp)}` : '';
    const threat = d.threat_unavailable ? '<div class="hint">付费情报暂时不可用</div>' : d.threat_provider ? `<div class="hint">付费情报 ${esc(d.threat_provider)} · 威胁评分 ${d.threat_score} · 标签 ${(d.threat_tags || []).map(esc).join(', ') || '无'}</div>` : '';
    box.innerHTML = `<div style="margin-top:12px;display:flex;flex-direction:column;gap:8px">
      <div class="toolbar"><span class="mono"><b>${esc(d.ip)}</b></span>${flags}</div>
      <div class="hint">地理 ${geo}${isp} · ASN ${asn} · 累计攻击 ${d.attack_count} 次</div>
      ${threat}
      ${r ? `<div class="hint">评分 ${r.score} · 封禁 ${r.ban_count} 次 · 到期 ${esc(r.banned_until || '-')} · 赦免至 ${esc(r.pardoned_until || '-')}</div>` : '<div class="hint">暂无信誉记录</div>'}
    </div>`;
  } catch (e) { box.innerHTML = ''; toast(e.message, true); }
}
async function repUnban(ip) {
  try { await api('/api/reputation/' + encodeURIComponent(ip), {method: 'DELETE'}); toast('已解封 ' + ip); loadRep(); }
  catch (e) { toast(e.message, true); }
}
async function repWhitelist(ip) {
  try { await api('/api/ips', {method: 'POST', body: {kind: 'white', ip, note: '信誉赦免加白'}}); toast('已加入白名单 ' + ip); loadRep(); }
  catch (e) { toast(e.message, true); }
}
