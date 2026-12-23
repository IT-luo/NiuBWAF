async function openSiteDiagnostics(site) {
  const endpoint = '/api/sites/' + encodeURIComponent(site.id) + '/diagnostics';
  const canCheckOrigins = currentAccount?.role === 'admin' && site.enabled;
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <section class="modal modal-wide site-diagnostics" role="dialog" aria-modal="true" aria-labelledby="site-diagnostics-title">
      <header class="ops-banner"><h3 id="site-diagnostics-title">站点诊断</h3><p class="mono">${esc(site.domain)}</p></header>
      <div id="site-diagnostics-result" class="site-diagnostics-stages" aria-live="polite"></div>
      <div class="modal-actions">
        <button id="site-diagnostics-refresh" type="button" class="btn ghost">刷新观测</button>
        <button id="site-diagnostics-verification" type="button" class="btn ghost">接入验收</button>
        ${canCheckOrigins ? '<button id="site-diagnostics-origins" type="button" class="btn">检查源站</button>' : ''}
        <button type="button" class="btn ghost" onclick="closeModal()">关闭</button>
      </div>
    </section></div>`;
  const result = $('#site-diagnostics-result');
  const refresh = $('#site-diagnostics-refresh');
  const verify = $('#site-diagnostics-verification');
  const run = canCheckOrigins ? $('#site-diagnostics-origins') : null;
  let lastOriginCheck;
  let lastContent = '';
  let siteLoaded = false;

  const labels = {
    pending: ['待观测', 'muted'], partial: ['部分观测', 'warning'], verified: ['已通过', 'ok'], failed: ['未通过', 'danger'],
    expired: ['命令已过期', 'warning'], loaded: ['已匹配', 'ok'], disabled: ['站点已停用', 'muted'],
    not_loaded: ['当前节点未加载', 'warning'], not_run: ['待检查', 'muted'], passed: ['通过', 'ok'],
    not_applicable: ['不适用', 'muted'], responded: ['已响应', 'ok'],
  };
  const reasons = {
    origin_reached: '源站已响应', origin_error_status: '源站返回错误状态', response_status_changed: 'WAF 返回的状态与源站不同',
    request_interrupted: '请求处理未完成', no_origin_response: '没有收到源站响应', verification_blocked: 'WAF 返回预期拦截',
    connection_failed: '无法建立连接', origin_dns_failed: '源站域名解析失败', tls_handshake_failed: 'TLS 握手失败',
    certificate_untrusted: '源站证书不受信任', certificate_name_mismatch: '源站证书与主机名不匹配',
    certificate_outside_validity: '源站证书不在有效期内', certificate_invalid: '源站证书校验失败',
    timeout: '检查超时', no_http_response: '未收到有效的 HTTP 响应', invalid_configuration: '源站配置无效',
    check_budget: '本次检查已达到时间上限',
  };
  const badge = status => {
    const [label, tone] = Object.prototype.hasOwnProperty.call(labels, status) ? labels[status] : labels.pending;
    return `<span class="ops-status ${tone}">${label}</span>`;
  };
  const title = (label, status) => `<div class="site-diagnostics-heading"><h4>${label}</h4>${badge(status)}</div>`;
  const check = (label, item) => {
    if (!item) return `<dt>${label}</dt><dd>未观测到请求</dd>`;
    return `<dt>${label}</dt><dd>${badge(item.matched ? 'verified' : 'failed')}
      ${item.status > 0 ? `HTTP ${esc(item.status)}` : ''}${item.origin_status > 0 ? ` · 源站 HTTP ${esc(item.origin_status)}` : ''}
      <div class="hint">${esc(inspectionTime(item.observed_at))}${item.request_id ? ` · ${esc(item.request_id)}` : ''}</div>
      ${Object.prototype.hasOwnProperty.call(reasons, item.reason) ? `<div class="hint">${reasons[item.reason]}</div>` : ''}</dd>`;
  };
  const ingressStage = (label, ingress, note) => {
    let status = 'pending';
    if (ingress?.verified) status = 'verified';
    else if (ingress?.pass?.matched === false || ingress?.block?.matched === false) status = 'failed';
    else if (ingress?.expires_at && Date.parse(ingress.expires_at) <= Date.now()) status = 'expired';
    else if (ingress?.pass || ingress?.block) status = 'partial';
    return `<section class="ops-panel site-diagnostics-stage">${title(label, status)}
      <p class="hint">${note}</p>${ingress?.entry_url ? `<dl class="verify-details">
      <dt>请求入口</dt><dd class="mono">${esc(ingress.entry_url)}</dd>
      ${check('正常回源', ingress.pass)}${check('WAF 验证拦截', ingress.block)}</dl>` : ''}</section>`;
  };
  const originStatus = origin => origin.http === 'responded' && Number(origin.http_status) >= 400
    ? `<span class="ops-status warning">HTTP ${esc(origin.http_status)}</span>`
    : origin.http === 'responded' ? `<span class="ops-status ok">HTTP ${esc(origin.http_status)}</span>` : badge(origin.http);
  const originStage = (origins, count) => {
    const rows = origins.map(origin => `<tr><td><span class="mono">${esc(origin.url || '无有效地址')}</span>
      ${origin.checked_at ? `<div class="hint">${esc(inspectionTime(origin.checked_at))} · ${esc(origin.duration_ms)} ms</div>` : ''}
      ${Object.prototype.hasOwnProperty.call(reasons, origin.reason) ? `<div class="hint">${reasons[origin.reason]}</div>` : ''}</td>
      <td>${badge(origin.tcp)}</td><td>${badge(origin.tls)}</td><td>${originStatus(origin)}</td></tr>`).join('');
    return `<section class="ops-panel site-diagnostics-stage"><h4>源站连通性</h4>
      <p class="hint">由当前 WAF 节点向配置中的源站请求根路径，记录 TCP、TLS 和 HTTP 响应。</p>
      ${rows ? `<div class="table-scroll"><table><thead><tr><th>源站</th><th>TCP</th><th>TLS</th><th>HTTP</th></tr></thead>
        <tbody>${rows}</tbody></table></div>` : '<p class="hint">当前节点没有可检查的源站。</p>'}
      ${count > origins.length ? `<p class="ops-notice">显示 ${esc(origins.length)} 个源站，共 ${esc(count)} 个。</p>` : ''}</section>`;
  };

  const render = (data, method) => {
    const ingress = data.ingress;
    const origins = data.origins || [];
    const originKey = JSON.stringify([data.site_match, data.origin_count, origins.map(origin => origin.url)]);
    if (lastOriginCheck?.key !== originKey) lastOriginCheck = undefined;
    if (method === 'POST') lastOriginCheck = {key: originKey, origins};
    const traffic = data.traffic_observed_at
      ? `本节点最近一次收到该站点的请求 ${esc(inspectionTime(data.traffic_observed_at))}` : '本节点暂未观测到发往该站点的请求。';
    lastContent = `${ingressStage('公网观测', ingress?.source === 'external' ? ingress : null,
      '从站点所在局域网之外发出验收请求。执行位置由操作者选择，结果以当前节点收到的请求为准。')}
      <section class="ops-panel site-diagnostics-stage">${title('站点匹配', data.site_match)}
        <p class="hint">${data.site_match === 'loaded' ? traffic : '启用站点并加载配置后可检查流量匹配和源站连接。'}</p></section>
      ${originStage(lastOriginCheck?.origins || origins, data.origin_count)}
      ${ingressStage('本地验收', ingress?.source === 'local' ? ingress : null,
      '在内网或本机执行同一验收流程，验证本地访问路径。')}`;
    result.innerHTML = lastContent;
    siteLoaded = data.site_match === 'loaded';
    if (run) run.disabled = !siteLoaded;
  };

  async function load(method = 'GET') {
    refresh.disabled = true;
    if (run) run.disabled = true;
    result.innerHTML = `<p class="ops-notice">${method === 'POST' ? '正在检查配置中的源站…' : '正在读取当前节点的观测…'}</p>${lastContent}`;
    try {
      const data = await api(endpoint, {method});
      if (result.isConnected) render(data, method);
    } catch (err) {
      if (result.isConnected) {
        result.innerHTML = `<p class="ops-notice" role="alert">${esc(err.message)}</p>${lastContent}`;
        if (run) run.disabled = !siteLoaded;
      }
    } finally {
      if (result.isConnected) refresh.disabled = false;
    }
  }

  refresh.onclick = () => load();
  verify.onclick = () => openIngressVerification(site);
  if (run) run.onclick = () => load('POST');
  await load();
}
