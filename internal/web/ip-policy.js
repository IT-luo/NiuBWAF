'use strict';

async function openIPPolicyLookup(ip = '', siteID = '') {
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <section class="modal modal-wide" role="dialog" aria-modal="true" aria-labelledby="ip-policy-title">
      <h3 id="ip-policy-title">IP 策略查询</h3>
      <form id="ip-policy-form" class="toolbar">
        <label>客户端 IP <input class="mono" name="ip" value="${esc(ip)}" placeholder="IPv4 或 IPv6" required maxlength="45" autocomplete="off" spellcheck="false"></label>
        <label>防护站点 <select name="site" required disabled><option value="">加载中…</option></select></label>
        <button class="btn" id="ip-policy-submit" type="submit" disabled>查询</button>
      </form>
      <div id="ip-policy-result" role="status" aria-live="polite"></div>
      <div class="modal-actions"><button class="btn ghost" type="button" onclick="closeModal()">关闭</button></div>
    </section>
  </div>`;

  const form = $('#ip-policy-form');
  const input = form.elements.ip;
  const site = form.elements.site;
  const submit = $('#ip-policy-submit');
  const result = $('#ip-policy-result');
  let latestRequest = 0;
  const showNotice = message => {
    result.innerHTML = '<p class="ops-notice"></p>';
    result.firstElementChild.textContent = message;
  };

  async function lookup() {
    const address = input.value.trim();
    if (!address || !site.value) return;
    const request = ++latestRequest;
    result.textContent = '正在查询策略…';
    try {
      const query = new URLSearchParams({site_id: site.value, ip: address});
      const data = await api('/api/ip-policy?' + query);
      if (result.isConnected && latestRequest === request) result.innerHTML = ipPolicyResult(data);
    } catch (e) {
      if (result.isConnected && latestRequest === request && e.message !== '未登录') result.textContent = e.message;
    }
  }

  form.addEventListener('submit', event => {
    event.preventDefault();
    return lookup();
  });
  input.focus();
  try {
    const sites = await api('/api/sites');
    if (!result.isConnected) return;
    if (!sites.length) {
      site.innerHTML = '<option value="">暂无站点</option>';
      showNotice('当前没有可查询的防护站点。');
      return;
    }
    site.innerHTML = '<option value="">请选择站点</option>' + sites.map(item =>
      `<option value="${esc(item.id)}">${esc(item.domain)}${item.enabled ? '' : '（防护已关闭）'}</option>`).join('');
    const selection = String(siteID ?? '').trim().toLowerCase();
    const selected = sites.find(item => String(item.id) === selection || item.domain.toLowerCase() === selection);
    if (selected) site.value = String(selected.id);
    else if (sites.length === 1) site.value = String(sites[0].id);
    site.disabled = submit.disabled = false;
    if (selection && !selected) showNotice('原站点已不存在或域名不完整，请确认查询站点。');
    else if (input.value.trim() && site.value) await lookup();
  } catch (e) {
    if (result.isConnected && e.message !== '未登录') {
      site.innerHTML = '<option value="">站点列表不可用</option>';
      showNotice('加载站点失败。' + e.message);
    }
  }
}

function ipPolicyResult(data) {
  const decisions = {
    site_disabled: ['站点防护已关闭', 'warn'],
    allowlist: ['命中全局白名单', 'ok'],
    blacklist: ['全局黑名单拦截', 'danger'],
    reputation: ['IP 信誉封禁', 'danger'],
    geo: ['地区访问限制', 'danger'],
    request_rules: ['继续执行请求规则', 'neutral'],
  };
  const [label, tone] = Object.prototype.hasOwnProperty.call(decisions, data.decision) ? decisions[data.decision] : ['策略状态未知', 'neutral'];
  const expiry = data.reputation.banned_until ? new Date(data.reputation.banned_until).toLocaleString() : '';
  const reputation = data.reputation.active ? `封禁记录未到期${expiry ? '，到期 ' + expiry : ''}` : '无未到期的封禁记录';
  const geoModes = {block: '限制指定地区', allow: '仅允许指定地区'};
  const geoMode = Object.prototype.hasOwnProperty.call(geoModes, data.geo.mode) ? geoModes[data.geo.mode] : '已关闭';
  const geo = geoMode === '已关闭' ? geoMode : `${geoMode} · ${data.geo.country_name || data.geo.country || '地区未知'}${data.geo.blocked ? ' · 命中限制' : ''}`;
  const evidence = [
    ['白名单', data.allowlist ? '命中' : '未命中'],
    ['黑名单', data.blacklist ? '命中' : '未命中'],
    ['信誉封禁', data.reputation.enabled ? reputation : '已关闭' + (data.reputation.active ? ' · ' + reputation : '')],
    ['地区访问控制', geo],
  ];
  return `<div class="ops-banner"><strong>${esc(data.site.domain)}</strong> <span class="mono">${esc(data.ip)}</span>
    <span class="ops-status ${esc(tone)}" data-tone="${esc(tone)}">${esc(label)}</span></div>
    <section class="ops-panel" aria-label="全局策略依据">
      <h4>全局策略依据</h4>
      <dl class="ip-policy-evidence">${evidence.map(([name, detail]) => `<div><dt>${esc(name)}</dt><dd>${esc(detail)}</dd></div>`).join('')}</dl>
    </section>
    <p class="ops-notice">结果反映当前 IP 策略。实际请求还取决于路由、请求规则与源站响应，可通过请求诊断查看已记录的处置。</p>`;
}
