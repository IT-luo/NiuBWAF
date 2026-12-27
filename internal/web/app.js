'use strict';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* 线性图标（stroke 风格，与侧边栏一致） */
const ICONS = {
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  zap: '<path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/>',
  layers: '<path d="m12 2 10 5-10 5L2 7l10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  globe: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
  pin: '<path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0z"/><circle cx="12" cy="10" r="3"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  refresh: '<path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
  search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
  report: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M16 13H8M16 17H8M10 9H8"/>',
  inbox: '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
};
const ico = n => `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICONS[n] || ''}</svg>`;
const pageHead = (title, sub, actions) => `<div class="page-head"><div><h1>${title}</h1><p>${sub}</p></div>${actions ? `<div class="page-actions">${actions}</div>` : ''}</div>`;
const emptyHTML = (cols, msg) => `<tr><td colspan="${cols}" class="empty">${ico('inbox')}${msg}</td></tr>`;

let csrfToken = '';
let csrfRequest = null;
let currentAccount = null;
let idleTimer = null;
let activityTimer = null;
let nextActivityAt = 0;
const roleNames = {admin: '管理员', operator: '操作员', viewer: '只读'};
function canOpen(view) {
  if (currentAccount?.role === 'admin') return true;
  if (['dashboard', 'traffic', 'posture', 'sites', 'logs', 'profile'].includes(view)) return true;
  return currentAccount?.role === 'operator' && ['ips', 'rules', 'tuning'].includes(view);
}
async function getCSRFToken() {
  if (csrfToken) return csrfToken;
  if (!csrfRequest) {
    const account = currentAccount;
    const request = api('/api/csrf').then(d => {
      if (currentAccount !== account) throw new Error('未登录');
      csrfToken = d.token;
      return csrfToken;
    }).finally(() => { if (csrfRequest === request) csrfRequest = null; });
    csrfRequest = request;
  }
  return csrfRequest;
}
async function api(path, opts = {}) {
  const account = currentAccount;
  const method = (opts.method || 'GET').toUpperCase();
  const headers = {'Content-Type': 'application/json', ...opts.headers};
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && path !== '/api/login') {
    headers['X-NiuB-CSRF'] = await getCSRFToken();
  }
  const res = await fetch(path, {
    ...opts,
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401 && path !== '/api/login') {
    if (currentAccount === account) showLogin(account ? '会话已结束，请重新登录。' : '');
    throw new Error('未登录');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || ('请求失败 ' + res.status));
    err.status = res.status;
    err.saved = data.saved === true && data.applied === false;
    throw err;
  }
  return data;
}

function watchConsoleExpiry(data) {
  if (!Number.isFinite(data.idle_remaining_ms)) return;
  clearTimeout(idleTimer);
  const account = currentAccount;
  idleTimer = setTimeout(async () => {
    try {
      const session = await api('/api/me', {signal: globalThis.AbortSignal?.timeout?.(5000)});
      if (currentAccount === account) watchConsoleExpiry(session);
    } catch {
      if (currentAccount === account) showLogin('会话已结束，请重新登录。');
    }
  }, Math.max(25, data.idle_remaining_ms));
}

function recordConsoleActivity(event) {
  if (!currentAccount || !event.isTrusted || event.repeat || document.visibilityState !== 'visible' || activityTimer !== null) return;
  const account = currentAccount;
  activityTimer = setTimeout(async () => {
    activityTimer = null;
    if (currentAccount !== account) return;
    nextActivityAt = Date.now() + 1000;
    try {
      const session = await api('/api/session/activity', {method: 'POST', signal: globalThis.AbortSignal?.timeout?.(5000)});
      if (currentAccount === account) watchConsoleExpiry(session);
    } catch { /* The server expiry remains in force when the activity request fails. */ }
  }, Math.max(0, nextActivityAt - Date.now()));
}
for (const event of ['pointerdown', 'keydown', 'wheel']) {
  document.addEventListener(event, recordConsoleActivity, {capture: true, passive: true});
}

function toast(msg, isErr) {
  const el = document.createElement('div');
  el.className = 'toast-item' + (isErr ? ' error' : '');
  el.textContent = msg;
  $('#toast').appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

function showLogin(message = '') {
  clearTimeout(idleTimer);
  clearTimeout(activityTimer);
  idleTimer = activityTimer = null;
  nextActivityAt = 0;
  stopReputation();
  if (dashTimer) { clearInterval(dashTimer); dashTimer = null; }
  lastLoginPass = '';
  csrfToken = '';
  csrfRequest = null;
  currentAccount = null;
  closeLive();
  closeModal();
  disposeCharts();
  $('#main').replaceChildren();
  $('#login-err').textContent = message;
  $('#fc-new').value = '';
  $('#fc-confirm').value = '';
  $('#login').classList.remove('hidden');
  $('#app').classList.add('hidden');
  $('#force-change').classList.add('hidden');
  $('#login-pass').focus({preventScroll: true});
}
let programUpdateNoticeTimer;
let programUpdateNoticeSource;

function startProgramUpdateNotice() {
  clearTimeout(programUpdateNoticeTimer);
  const account = currentAccount;
  const notice = $('#program-update-notice');
  if (!notice) return;
  notice.hidden = true;
  notice.textContent = '';
  programUpdateNoticeSource = undefined;
  if (account?.role !== 'admin') return;

  const refresh = async () => {
    if (currentAccount !== account) return;
    try {
      if (!document.hidden && $('#program-update')) {
        const check = $('#program-update [data-update-check]');
        if (check && !check.disabled) check.click();
      } else if (!document.hidden) {
        const capabilities = await api('/api/program-update');
        if (currentAccount !== account || !capabilities.can_check) return;
        let source = preferredUpdateSource() || programUpdateNoticeSource || 'gitee';
        const read = () => api('/api/program-update', {method: 'POST', body: {source}});
        let release;
        try {
          release = await read();
        } catch {
          if (currentAccount !== account) return;
          source = source === 'gitee' ? 'github' : 'gitee';
          release = await read();
        }
        if (currentAccount !== account) return;
        programUpdateNoticeSource = source;
        notice.textContent = release.version ? ' · 新版 ' + release.version : '';
        notice.hidden = !release.version;
      }
    } catch {
      // A temporary failure is retried on the next scheduled check.
    } finally {
      if (currentAccount === account) programUpdateNoticeTimer = setTimeout(refresh, 30 * 60 * 1000);
    }
  };
  void refresh();
}

function showApp() { $('#login').classList.add('hidden'); $('#force-change').classList.add('hidden'); $('#app').classList.remove('hidden'); route(); startProgramUpdateNotice(); }
function showForceChange() { $('#login').classList.add('hidden'); $('#app').classList.add('hidden'); $('#force-change').classList.remove('hidden'); $('#fc-err').textContent = ''; setTimeout(() => $('#fc-new').focus(), 50); }

let lastLoginPass = '';
async function doLogin() {
  try {
    const pass = $('#login-pass').value;
    const d = await api('/api/login', {method: 'POST', body: {username: $('#login-user').value.trim(), password: pass}});
    currentAccount = d;
    watchConsoleExpiry(d);
    $('#login-pass').value = '';
    $('#login-err').textContent = '';
    if (d.must_change) { lastLoginPass = pass; showForceChange(); }
    else showApp();
  } catch (e) { $('#login-err').textContent = e.message; }
}
async function doForceChange() {
  const nw = $('#fc-new').value, cf = $('#fc-confirm').value;
  const err = m => { $('#fc-err').textContent = m; };
  if (nw.length < 8) return err('新密码至少 8 位');
  if (!/[0-9]/.test(nw) || !/[a-zA-Z]/.test(nw)) return err('新密码需同时包含字母和数字');
  if (nw !== cf) return err('两次输入的新密码不一致');
  try {
    const session = await api('/api/password', {method: 'PUT', body: {old: lastLoginPass, new: nw}});
    csrfToken = '';
    currentAccount.must_change = false;
    watchConsoleExpiry(session);
    lastLoginPass = ''; $('#fc-new').value = ''; $('#fc-confirm').value = '';
    toast('密码已修改');
    showApp();
  } catch (e) { err(e.message); }
}
async function doLogout() { await api('/api/logout', {method: 'POST'}); showLogin(); }
$('#login-pass').addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
$('#login-user').addEventListener('keydown', e => { if (e.key === 'Enter') $('#login-pass').focus(); });
$('#fc-confirm').addEventListener('keydown', e => { if (e.key === 'Enter') doForceChange(); });
$('#fc-new').addEventListener('keydown', e => { if (e.key === 'Enter') $('#fc-confirm').focus(); });

const charts = [];
const chartSizes = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(entries => {
  for (const {target} of entries) {
    if (!target.isConnected || !target.clientWidth || !target.clientHeight) continue;
    if (target.dataset.qpsId) qpsDraw(target.dataset.qpsId);
    else {
      const chart = echarts.getInstanceByDom(target);
      if (chart && (chart.getWidth() !== target.clientWidth || chart.getHeight() !== target.clientHeight)) chart.resize();
    }
  }
});
function disposeCharts() {
  chartSizes?.disconnect();
  charts.forEach(c => c.dispose());
  charts.length = 0;
}
const compactCount = new Intl.NumberFormat('zh-CN', {notation: 'compact', maximumSignificantDigits: 3});
const countTick = value => value >= 10000 ? compactCount.format(value) : String(value);
function setChartOption(chart, option, notMerge) {
  const styles = getComputedStyle(document.documentElement);
  const color = name => styles.getPropertyValue(name).trim();
  const text = color('--text'), faint = color('--faint'), panel = color('--panel');
  const axis = value => ({
    ...value,
    axisLine: {...value.axisLine, lineStyle: {...value.axisLine?.lineStyle, color: color('--chart-axis')}},
    axisLabel: {...(value.type === 'value' ? {formatter: countTick, hideOverlap: true} : {}), ...value.axisLabel, color: faint},
    splitLine: {...value.splitLine, lineStyle: {...value.splitLine?.lineStyle, color: color('--chart-grid')}},
  });
  const themed = {...option};
  const stylePart = (key, apply) => {
    if (option[key]) themed[key] = Array.isArray(option[key]) ? option[key].map(apply) : apply(option[key]);
  };
  stylePart('xAxis', axis);
  stylePart('yAxis', axis);
  stylePart('legend', value => ({...value, textStyle: {...value.textStyle, color: faint}}));
  stylePart('title', value => ({
    ...value,
    textStyle: {...value.textStyle, color: value.subtext ? text : faint},
    subtextStyle: {...value.subtextStyle, color: faint},
  }));
  stylePart('tooltip', value => ({
    ...value, backgroundColor: panel, borderColor: color('--border-strong'),
    textStyle: {...value.textStyle, color: text},
  }));
  stylePart('series', value => value.type !== 'pie' ? value : ({
    ...value, label: {...value.label, color: faint}, itemStyle: {...value.itemStyle, borderColor: panel},
  }));
  chart.setOption(themed, notMerge);
}
function mkChart(el, opt) {
  const chart = echarts.init(el);
  setChartOption(chart, opt);
  charts.push(chart);
  chartSizes?.observe(el);
  return chart;
}
const axisStyle = {
  axisLine: {lineStyle: {color: '#d7e3f0'}}, axisTick: {show: false},
  axisLabel: {color: '#5d718d', fontSize: 11}, splitLine: {lineStyle: {color: '#e8eff7'}},
};
const tipStyle = {
  backgroundColor: '#fff', borderColor: 'rgba(148,163,184,.2)',
  textStyle: {color: '#172a46', fontSize: 12},
  extraCssText: 'box-shadow:0 8px 24px rgba(40,70,110,.14);border-radius:10px;',
};
const areaGrad = (rgb) => new echarts.graphic.LinearGradient(0, 0, 0, 1, [
  {offset: 0, color: `rgba(${rgb},.3)`}, {offset: 1, color: `rgba(${rgb},0)`}]);

let liveES = null;
let dashTimer = null;
function closeLive() {
  if (liveES) { liveES.close(); liveES = null; }
}

const consoleNav = $('#console-nav');
const consoleNavToggle = $('#console-nav-toggle');
const compactConsole = matchMedia('(max-width: 650px)');

$('#skip-to-main').addEventListener('click', event => {
  event.preventDefault();
  $('#main').focus();
});
consoleNavToggle.addEventListener('click', () => {
  const expanded = consoleNavToggle.getAttribute('aria-expanded') === 'true';
  consoleNavToggle.setAttribute('aria-expanded', String(!expanded));
});
$('.sidebar').addEventListener('keydown', event => {
  if (event.key !== 'Escape' || !compactConsole.matches || consoleNavToggle.getAttribute('aria-expanded') !== 'true') return;
  event.preventDefault();
  consoleNavToggle.setAttribute('aria-expanded', 'false');
  consoleNavToggle.focus();
});
consoleNav.addEventListener('click', event => {
  const link = event.target.closest('a[data-view]');
  if (!compactConsole.matches || !link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  consoleNavToggle.setAttribute('aria-expanded', 'false');
  $('#main').focus();
});

function route() {
  if (!currentAccount || $('#app').classList.contains('hidden')) return;
  disposeCharts(); closeLive();
  stopReputation();
  if (dashTimer) { clearInterval(dashTimer); dashTimer = null; }
  const requested = location.hash.replace('#/', '').split('?')[0];
  const views = {dashboard, traffic, posture, sites, logs, intelLive, tuning, rules, ips, reputation, settings, certificates, operations, audit, accounts, profile, alerts:alertSubscriptions};
  const view = Object.prototype.hasOwnProperty.call(views, requested) && canOpen(requested) ? requested : 'dashboard';
  consoleNav.querySelectorAll('a[data-view]').forEach(a => {
    a.classList.toggle('hidden', !canOpen(a.dataset.view));
    if (a.classList.toggle('active', a.dataset.view === view)) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  views[view]();
}
window.addEventListener('hashchange', route);

/* ---------------- 仪表盘 ---------------- */
async function dashboard() {
  const m = $('#main');
  const date = new Intl.DateTimeFormat('zh-CN', {month: 'long', day: 'numeric', weekday: 'long'}).format(new Date());
  m.innerHTML = `<section class="dashboard-hero">
    <div class="hero-rings" aria-hidden="true"></div>
    <div>
      <div class="dashboard-date">${esc(date)}</div>
      <h1>仪表盘</h1>
      <p>流量趋势与防护事件 · 每 10 秒更新</p>
    </div>
    <div class="page-actions">
      <a href="#/sites" class="btn">${ico('globe')}防护站点</a>
      <a href="#/logs" class="btn ghost">${ico('report')}攻击日志</a>
    </div>
  </section>
  <div class="cards" id="stat-cards"></div>
  <div class="dashboard-overview">
    <div class="panel"><h3>流量趋势<span class="section-caption">近 24 小时</span></h3><div id="trend" class="chart"></div></div>
    ${qpsPanel('q')}
  </div>
  <div class="panel"><h3><span class="live-dot"></span>实时攻击事件</h3>
    <div class="table-scroll"><table><thead><tr><th>时间</th><th>站点</th><th>IP</th><th>动作</th><th>描述</th></tr></thead>
    <tbody id="live-body">${emptyHTML(5, '等待事件…')}</tbody></table></div>
  </div>`;
  const trendEl = m.querySelector('#trend');
  let trendChart = null;
  const paint = async first => {
    const [stats, trend] = await Promise.all([api('/api/stats'), api('/api/trend?hours=24')]);
    if (!trendEl.isConnected || $('#app').classList.contains('hidden')) return;
    $('#stat-cards').innerHTML = `
      ${stats.incomplete ? '<div role="alert">历史统计读取失败，以下流量数据不完整</div>' : ''}
      ${card('今日请求', stats.today_reqs, '', 'activity', '')}
      ${card('今日拦截', stats.today_blocks, 'red', 'zap', 'red')}
      ${card('累计拦截', stats.total_blocks, 'red', 'shield', 'red')}
      ${card('防护站点', stats.site_counts_incomplete ? '读取失败' : stats.sites_enabled + ' / ' + stats.sites, 'green', 'globe', 'green')}`;
    if (first) countUp(); else fmtCards();
    const trendOpt = {
      tooltip: {trigger: 'axis', ...tipStyle},
      title: chartEmptyTitle(trend),
      legend: {show: !!trend.length, top: 4, data: ['请求', '拦截'], textStyle: {color: '#5d718d'}, icon: 'roundRect', itemWidth: 12, itemHeight: 4},
      grid: {left: 50, right: 20, top: 40, bottom: 30},
      xAxis: {type: 'category', boundaryGap: false, data: trend.map(p => p.minute.slice(11)), ...axisStyle, show: !!trend.length},
      yAxis: {type: 'value', ...axisStyle, show: !!trend.length},
      series: [
        {name: '请求', type: 'line', smooth: true, showSymbol: false, data: trend.map(p => p.reqs), lineStyle: {width: 2, color: '#3b71df'}, itemStyle: {color: '#3b71df'}, areaStyle: {color: areaGrad('59,113,223')}},
        {name: '拦截', type: 'line', smooth: true, showSymbol: false, data: trend.map(p => p.blocks), lineStyle: {width: 2, color: '#d14c6b'}, itemStyle: {color: '#d14c6b'}, areaStyle: {color: areaGrad('209,76,107')}}]
    };
    if (first) trendChart = mkChart(trendEl, trendOpt); else setChartOption(trendChart, trendOpt);
  };
  try {
    await paint(true);
    if (!trendEl.isConnected || $('#app').classList.contains('hidden')) return;
    qpsInit('q');
    const recent = await api('/api/logs?size=8&attack_only=1');
    if (!trendEl.isConnected || $('#app').classList.contains('hidden')) return;
    renderLiveRows(recent.list || []);
    const connectLive = () => {
      const stream = liveES = new EventSource('/api/events');
      stream.onmessage = ev => {
        if (liveES !== stream) return;
        const d = JSON.parse(ev.data);
        if (d.type === 'qps') { qpsTick('q', d); return; }
        if (d.type !== 'attack' || d.status === 200) return;
        const tb = $('#live-body');
        if (tb.querySelector('.empty')) tb.innerHTML = '';
        tb.insertAdjacentHTML('afterbegin', liveRow(d));
        while (tb.children.length > 12) tb.lastChild.remove();
      };
    };
    connectLive();
    dashTimer = setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      paint(false).catch(() => {});
      if (liveES?.readyState === EventSource.CLOSED && trendEl.isConnected) connectLive();
    }, 10000);
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}
function fmtCards() {
  document.querySelectorAll('#stat-cards .num').forEach(el => {
    const raw = el.textContent.trim();
    if (/^\d+$/.test(raw)) el.textContent = (+raw).toLocaleString();
  });
}
function card(label, num, cls, iconName, iconCls) {
  return `<div class="card tone-${iconCls}"><div class="card-top"><div class="label">${esc(label)}</div><div class="card-icon">${ico(iconName)}</div></div><div class="num ${cls || ''}">${esc(num)}</div></div>`;
}
function countUp() {
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  document.querySelectorAll('#stat-cards .num').forEach(el => {
    const raw = el.textContent.trim();
    if (!/^\d+$/.test(raw)) return;
    const target = +raw;
    el.textContent = target.toLocaleString();
    if (reduce || document.visibilityState !== 'visible') return;
    const t0 = performance.now(), dur = 700;
    const step = t => {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(target * e).toLocaleString();
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  });
}
function chartEmptyTitle(data) {
  return {show: !data.length, text: '暂无数据', left: 'center', top: 'center', textStyle: {color: '#5d718d', fontSize: 13, fontWeight: 400}};
}
function barOpt(kvs, color) {
  return {
    tooltip: tipStyle, grid: {left: 8, right: 12, top: 10, bottom: 8, outerBoundsMode: 'same'},
    media: [{query: {maxWidth: 340}, option: {yAxis: {axisLabel: {width: 88}}}},
      {option: {yAxis: {axisLabel: {width: 150}}}}],
    title: chartEmptyTitle(kvs),
    xAxis: {type: 'value', splitNumber: 3, ...axisStyle, show: !!kvs.length},
    yAxis: {type: 'category', inverse: true, show: !!kvs.length, data: kvs.map(k => k.key), ...axisStyle, axisLabel: {color: '#5d718d', fontSize: 11, width: 150, overflow: 'truncate'}},
    series: [{type: 'bar', data: kvs.map(k => k.count), barMaxWidth: 14,
      itemStyle: {borderRadius: [0, 6, 6, 0], color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [{offset: 0, color: color + '40'}, {offset: 1, color}])}}]
  };
}
const actionTag = (action, ruleID) => {
  if (action === 'cc' && Number.isInteger(ruleID)) {
    return ruleID === 0
      ? '<span class="tag orange" title="开启或观察时计入本站 CC 自动封禁">站点 CC 限频</span>'
      : '<span class="tag orange" title="不计入本站 CC 自动封禁">接口限流</span>';
  }
  return ({waf: '<span class="tag red">WAF拦截</span>', resp: '<span class="tag red">响应拦截</span>', cc: '<span class="tag orange">CC限频</span>', cc_ban: '<span class="tag orange">CC 临时封禁</span>', auto_shield: '<span class="tag orange">自动加盾</span>', blacklist: '<span class="tag red">黑名单</span>', geo: '<span class="tag blue">地区限制</span>', semantic: '<span class="tag blue">语义检测</span>', reputation: '<span class="tag orange">信誉封禁</span>', custom: '<span class="tag violet">自定义</span>', dynamic: '<span class="tag cyan">动态防护</span>', bot: '<span class="tag violet">Bot防护</span>', api_schema: '<span class="tag cyan">API 契约</span>'}[action] || esc(action));
};
function attackDescriptionCell(event) {
  const summary = event.description || event.msg || '—';
  const original = event.msg && event.msg !== summary ? event.msg : '';
  const ruleID = event.rule_id > 0 ? event.rule_id : '';
  const requestID = event.req_id || '';
  const header = [920450, 920451].includes(ruleID)
    ? /^HTTP header is restricted by policy \(\/?([a-z0-9!#$%&'*+.^_`|~-]+)\/?\)$/i.exec(event.msg || '')?.[1]
    : '';
  if (!original && !ruleID && !requestID) return esc(summary);
  return `<details class="attack-description"><summary>${esc(summary)}</summary>
    ${header ? `<div class="hint">命中的请求头 ${esc(header)}</div>` : ''}
    ${ruleID ? `<div class="hint">规则 ID ${esc(ruleID)}</div>` : ''}
    ${requestID ? `<div class="hint">请求 ID ${esc(requestID)}</div>` : ''}
    ${original ? `<div class="hint">原始说明 ${esc(original)}</div>` : ''}
    </details>`;
}
const countryDisplayNames = typeof Intl.DisplayNames === 'function'
  ? new Intl.DisplayNames(['zh-CN'], {type:'region', fallback:'none'}) : null;

function displayCountry(name, code) {
  if (name) return name;
  const region = String(code || '').toUpperCase();
  if (region === 'HK') return '中国香港';
  if (region === 'MO') return '中国澳门';
  if (region === 'TW') return '中国台湾';
  return /^[A-Z]{2}$/.test(region) ? countryDisplayNames?.of(region) || code : code;
}

function displayCountryWithCode(name, code) {
  const country = displayCountry(name, code);
  const region = String(code || '').trim().toUpperCase();
  if (!country || !/^[A-Z]{2}$/.test(region) || country.toUpperCase() === region) return country;
  return `${country} (${region})`;
}

function liveRow(d) {
  const ip = d.ip || d.client_ip;
  const geo = [...new Set([d.city, displayCountryWithCode(d.country_name, d.country)].filter(Boolean))].map(esc).join(' / ');
  return `<tr><td class="mono">${esc(d.ts)}</td><td>${esc(d.domain)}</td><td class="mono">${esc(ip)}${geo ? `<div class="hint">${geo}</div>` : ''}</td><td>${actionTag(d.action, d.rule_id)}</td><td class="attack-description-cell">${attackDescriptionCell(d)}</td></tr>`;
}
function renderLiveRows(list) {
  const tb = $('#live-body');
  tb.innerHTML = list.length ? list.map(liveRow).join('') : emptyHTML(5, '暂无攻击事件');
}

/* ---------------- 实时 QPS 组件（SSE 每秒一帧驱动） ---------------- */
const qpsState = {};
function qpsPanel(id) {
  return `<div class="panel qps-panel"><h3><span class="live-dot"></span>实时 QPS<span class="qps-hint">5s 滚动均值 · 近 60 秒曲线</span></h3>
  <div class="qps-row">
    <div class="qps-item"><div class="qps-v" id="${id}-cur">0</div><div class="qps-l">当前 QPS</div></div>
    <div class="qps-item"><div class="qps-v amber" id="${id}-peak">0</div><div class="qps-l">60s 峰值</div></div>
    <div class="qps-item"><div class="qps-v red" id="${id}-blk">0</div><div class="qps-l">拦截 QPS</div></div>
    <canvas class="qps-spark" id="${id}-spark"></canvas>
  </div></div>`;
}
function qpsSet(id, d) {
  const cur = $('#' + id + '-cur');
  if (!cur) return;
  cur.textContent = d.qps;
  $('#' + id + '-peak').textContent = d.peak;
  $('#' + id + '-blk').textContent = d.blocked_qps;
}
function qpsDraw(id) {
  const st = qpsState[id], cv = $('#' + id + '-spark');
  if (!st || !cv) return;
  const dpr = window.devicePixelRatio || 1, W = cv.clientWidth, H = cv.clientHeight;
  if (!W) return;
  const width = Math.round(W * dpr), height = Math.round(H * dpr);
  if (cv.width !== width || cv.height !== height) { cv.width = width; cv.height = height; }
  const ctx = cv.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);
  const max = Math.max(1, ...st.series.map(p => p.req));
  const n = st.series.length;
  const line = (key, color, fill) => {
    ctx.beginPath();
    st.series.forEach((p, i) => {
      const x = n > 1 ? i * W / (n - 1) : 0, y = H - 2 - (p[key] / max) * (H - 6);
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.stroke();
    if (fill && n > 1) {
      ctx.lineTo(W, H); ctx.lineTo(0, H); ctx.closePath();
      ctx.fillStyle = fill; ctx.fill();
    }
  };
  line('req', '#3b71df', 'rgba(59,113,223,.10)');
  line('blocked', '#d14c6b');
}
async function qpsInit(id) {
  const state = {series: []};
  qpsState[id] = state;
  const canvas = $('#' + id + '-spark');
  if (canvas) {
    canvas.dataset.qpsId = id;
    chartSizes?.observe(canvas);
  }
  try {
    const d = await api('/api/qps');
    if (qpsState[id] !== state || canvas !== $('#' + id + '-spark')) return;
    // The live stream may have advanced while the initial snapshot was in flight.
    const newer = state.series.filter(point => point.ts > d.ts);
    const latest = newer[newer.length - 1]?.ts ?? d.ts;
    state.series = (d.series || []).concat(newer).filter(point => point.ts > latest - 60);
    if (!newer.length) qpsSet(id, d);
    qpsDraw(id);
  } catch (e) { /* 播种失败不影响 SSE 后续驱动 */ }
}
function qpsTick(id, d) {
  const st = qpsState[id];
  if (!st || st.series[st.series.length - 1]?.ts >= d.ts) return;
  st.series.push({ts: d.ts, req: d.req, blocked: d.blocked});
  while (st.series[0].ts <= d.ts - 60) st.series.shift();
  qpsSet(id, d);
  qpsDraw(id);
}

/* ---------------- 分析公共组件 ---------------- */
const fmtN = n => (+n || 0).toLocaleString();
const DONUT_COLORS = ['#3b71df', '#805cca', '#168a70', '#bc771e', '#d14c6b', '#16899e', '#bb5a9b', '#ad8543', '#548eb1', '#5d718d'];
const STATUS_NAME = {200: 'OK', 201: 'Created', 204: 'No Content', 301: 'Moved', 302: 'Found', 304: 'Not Modified', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Not Allowed', 429: 'Too Many Requests', 500: 'Server Error', 502: 'Bad Gateway', 503: 'Unavailable', 504: 'Timeout'};
function donutOpt(kvs, center) {
  return {
    color: DONUT_COLORS,
    tooltip: {...tipStyle, formatter: p => `${esc(p.name)}<br/><b>${fmtN(p.value)}</b>（${p.percent}%）`},
    title: center ? {text: center.num >= 10000000 ? compactCount.format(center.num) : fmtN(center.num), subtext: center.label, left: 'center', top: '40%', textStyle: {color: '#172a46', fontSize: 20, fontWeight: 700}, subtextStyle: {color: '#5d718d', fontSize: 11}} : undefined,
    series: [{type: 'pie', radius: ['54%', '74%'], center: ['50%', '50%'],
      data: kvs.map(k => ({name: k.name || k.key, value: k.count})),
      label: {color: '#5d718d', fontSize: 11, formatter: '{b} {d}%'},
      labelLine: {length: 8, length2: 8, lineStyle: {color: 'rgba(148,163,184,.3)'}},
      itemStyle: {borderColor: '#fff', borderWidth: 2}}]
  };
}
function rankList(kvs, blocked, urls) {
  const arr = (kvs || []).map(k => ({name: k.name || k.key, count: blocked ? (+k.blocked || 0) : (+k.count || 0)}))
    .filter(k => !blocked || k.count > 0);
  if (!arr.length) return '<div class="rank-empty">暂无数据</div>';
  const max = Math.max(...arr.map(k => k.count)) || 1;
  return `<div class="rank-list${urls ? ' rank-urls' : ''}">${arr.map((k, i) =>
    `<div class="rank-row${blocked ? ' blocked' : ''}"><span class="rank-i${i < 3 ? ' hot' : ''}">${i + 1}</span><span class="rank-k" title="${esc(k.name)}">${esc(k.name)}</span><span class="rank-bar"><i style="width:${(k.count / max * 100).toFixed(1)}%"></i></span><span class="rank-v">${fmtN(k.count)}</span></div>`).join('')}</div>`;
}
function rankPanel(title, id, key) {
  return `<div class="panel"><div class="panel-head"><h3>${title}</h3><button class="btn ghost sm rank-more" data-rank="${key}" data-title="${title}" disabled>查看更多</button></div><div id="${id}"></div></div>`;
}
function showRankModal(title, kvs, urls) {
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()"><div class="modal modal-wide" role="dialog" aria-modal="true" aria-label="${esc(title)}">
  <div class="panel-head"><h3>${esc(title)}</h3><button class="btn ghost sm rank-more" onclick="closeModal()">关闭</button></div>
  <div class="hint" style="margin-bottom:14px">按请求量排序，最多展示 Top 50</div>${rankList(kvs, false, urls)}
  </div></div>`;
}
const SPANS = [[6, '6小时'], [24, '24小时'], [72, '3天'], [168, '7天']];
const spanSeg = (id, cur) => `<div class="seg" id="${id}">${SPANS.map(([v, t]) => `<button class="btn${v === cur ? ' on' : ''}" data-h="${v}">${t}</button>`).join('')}</div>`;
const hourLbl = (ts, span) => {
  const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0');
  return span > 48 ? `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}时` : `${p(d.getHours())}:00`;
};

/* ---------------- 流量分析 ---------------- */
async function traffic() {
  const m = $('#main');
  let span = 24, geoMode = 'world', geoMetric = 'visit', geoData = null, trafficData = null;
  m.innerHTML = pageHead('流量分析', '请求构成 · 客户端画像 · 地域与来源洞察 · 每 30 秒自动刷新', spanSeg('t-span', span)) + `
  <div class="cards" id="t-cards"></div>
  <div class="panel"><h3>请求 / 拦截趋势（按小时）</h3><div id="t-trend" class="chart"></div></div>
  <div class="grid2">
    <div class="panel"><h3>状态码分布</h3><div id="t-status" class="chart"></div></div>
    <div class="panel"><div class="panel-head"><h3>地域分布</h3><div class="seg" id="t-geo-mode"><button class="btn on" data-v="world">世界</button><button class="btn" data-v="cn">中国</button></div><div class="seg" id="t-geo-metric"><button class="btn on" data-v="visit">访问</button><button class="btn" data-v="block">仅拦截</button></div></div><div id="t-geo"></div></div>
  </div>
  <div class="panel"><h3>客户端画像</h3><div class="profile-grid">
    <div><div class="sub-h">操作系统</div><div id="t-os"></div></div>
    <div><div class="sub-h">浏览器</div><div id="t-br"></div></div>
    <div><div class="sub-h">自动化工具 / 爬虫</div><div id="t-tool"></div></div>
  </div></div>
  <div class="grid2">
    ${rankPanel('外部来源域名', 't-ref', 'referer')}
    ${rankPanel('外部来源页面', 't-ref-page', 'referer_page')}
  </div>
  <div class="grid2">
    ${rankPanel('受访域名', 't-host', 'host')}
    ${rankPanel('受访页面', 't-page', 'page')}
  </div>`;
  const cards = $('#t-cards');
  const rankButtons = m.querySelectorAll('button[data-rank]');
  let trendC = null, statusC = null;
  let paintRequest = 0;
  const paintGeo = () => {
    const el = $('#t-geo');
    if (!el || !geoData) return;
    const regions = geoMode === 'world'
      ? (geoData.countries || []).map(country => ({...country, name: displayCountryWithCode(country.name, country.key)}))
      : (geoData.provinces || []);
    const blocked = geoMetric === 'block';
    const ranked = blocked ? regions.slice().sort((a, b) => b.blocked - a.blocked) : regions;
    el.innerHTML = rankList(ranked.slice(0, 10), blocked);
  };
  const paint = async () => {
    const request = ++paintRequest;
    const hours = span;
    const s = await api('/api/analytics?hours=' + hours).catch(error => {
      if (cards.isConnected && request === paintRequest) throw error;
    });
    if (!cards.isConnected || request !== paintRequest) return;
    geoData = s;
    trafficData = s;
    rankButtons.forEach(button => { button.disabled = false; });
    const t = s.totals || {};
    cards.innerHTML = `
      ${card('请求量', fmtN(t.req), '', 'activity', '')}
      ${card('拦截量', fmtN(t.blocked), 'red', 'zap', 'red')}
      ${card('拦截率', (t.block_rate || 0) + '%', 'red', 'shield', 'red')}
      ${card(t.uv_hourly_sum ? '各小时独立 IP 之和（估算）' : '独立 IP（估算）', fmtN(t.uv), 'green', 'globe', 'green')}
      ${card('4xx 占比', (t.rate_4xx || 0) + '%', '', 'report', 'violet')}
      ${card('5xx 占比', (t.rate_5xx || 0) + '%', '', 'layers', 'violet')}`;
    const hrs = s.hours || [];
    const hourly = key => hrs.map(p => p.unobserved ? null : p[key]);
    const trendOpt = {
      tooltip: {trigger: 'axis', ...tipStyle},
      legend: {type: 'scroll', top: 4, data: ['请求', '拦截', '独立IP'], textStyle: {color: '#5d718d'}, icon: 'roundRect', itemWidth: 12, itemHeight: 4},
      grid: {left: 50, right: 20, top: 40, bottom: 30},
      xAxis: {type: 'category', boundaryGap: false, data: hrs.map(p => hourLbl(p.ts, hours)), ...axisStyle},
      yAxis: {type: 'value', ...axisStyle},
      series: [
        {name: '请求', type: 'line', smooth: true, showSymbol: false, data: hourly('req'), lineStyle: {width: 2, color: '#3b71df'}, itemStyle: {color: '#3b71df'}, areaStyle: {color: areaGrad('59,113,223')}},
        {name: '拦截', type: 'line', smooth: true, showSymbol: false, data: hourly('blocked'), lineStyle: {width: 2, color: '#d14c6b'}, itemStyle: {color: '#d14c6b'}, areaStyle: {color: areaGrad('209,76,107')}},
        {name: '独立IP', type: 'line', smooth: true, showSymbol: false, data: hourly('uv'), lineStyle: {width: 1.5, color: '#168a70', type: 'dashed'}, itemStyle: {color: '#168a70'}}]
    };
    if (trendC) setChartOption(trendC, trendOpt, true); else trendC = mkChart($('#t-trend'), trendOpt);
    const statuses = (s.status || []).slice(0, 9).map(k => ({
      key: k.key + ' ' + (STATUS_NAME[k.key] || ''), count: k.count
    }));
    const other = t.req - statuses.reduce((sum, row) => sum + row.count, 0);
    if (other > 0) statuses.push({key: '其他', count: other});
    const stOpt = donutOpt(statuses, {num: t.req, label: '总请求'});
    if (statusC) setChartOption(statusC, stOpt, true); else statusC = mkChart($('#t-status'), stOpt);
    paintGeo();
    $('#t-os').innerHTML = rankList((s.os || []).slice(0, 5));
    $('#t-br').innerHTML = rankList((s.browser || []).slice(0, 5));
    $('#t-tool').innerHTML = rankList((s.tool || []).slice(0, 5));
    $('#t-ref').innerHTML = rankList((s.referer || []).slice(0, 10));
    $('#t-ref-page').innerHTML = rankList((s.referer_page || []).slice(0, 10), false, true);
    $('#t-host').innerHTML = rankList((s.host || []).slice(0, 10));
    $('#t-page').innerHTML = rankList((s.page || []).slice(0, 10), false, true);
  };
  rankButtons.forEach(button => {
    button.addEventListener('click', () => {
      if (!trafficData) return;
      const key = button.dataset.rank;
      showRankModal(button.dataset.title, trafficData[key] || [], key === 'referer_page' || key === 'page');
    });
  });
  $('#t-span').addEventListener('click', e => {
    const b = e.target.closest('button[data-h]'); if (!b) return;
    span = +b.dataset.h;
    trafficData = null;
    rankButtons.forEach(button => { button.disabled = true; });
    $('#t-span').querySelectorAll('.btn').forEach(x => x.classList.toggle('on', x === b));
    paint().catch(err => { if (cards.isConnected && err.message !== '未登录') toast(err.message, true); });
  });
  $('#t-geo-mode').addEventListener('click', e => {
    const b = e.target.closest('button[data-v]'); if (!b) return;
    geoMode = b.dataset.v;
    $('#t-geo-mode').querySelectorAll('.btn').forEach(x => x.classList.toggle('on', x === b));
    paintGeo();
  });
  $('#t-geo-metric').addEventListener('click', e => {
    const b = e.target.closest('button[data-v]'); if (!b) return;
    geoMetric = b.dataset.v;
    $('#t-geo-metric').querySelectorAll('.btn').forEach(x => x.classList.toggle('on', x === b));
    paintGeo();
  });
  try {
    await paint();
    if (!cards.isConnected) return;
    dashTimer = setInterval(() => {
      if (document.visibilityState === 'visible') paint().catch(() => {});
    }, 30000);
  } catch (e) { if (cards.isConnected && e.message !== '未登录') toast(e.message, true); }
}

/* ---------------- 安全态势 ---------------- */
const MOD_ICON = {'攻击防护': 'shield', 'IP 黑名单': 'zap', '信誉封禁': 'report', 'CC 限流': 'activity', 'Bot 防护': 'search', '动态防护': 'layers', '自定义规则': 'report', '地域管控': 'globe', '人机验证': 'pin'};
async function posture() {
  const m = $('#main');
  let span = 24, curMod = '';
  m.innerHTML = pageHead('安全态势', '防护模块命中 · 攻击类型与来源 · 每 30 秒自动刷新', spanSeg('p-span', span)) + `
  <div class="cards" id="p-cards"></div>
  <div class="grid2">
    <div class="panel"><h3>防护模块命中趋势（堆叠）</h3><div id="p-modtrend" class="chart"></div></div>
    <div class="panel"><h3>攻击类型分布</h3><div id="p-cat" class="chart"></div></div>
  </div>
  <div class="grid2">
    <div class="panel"><h3>攻击源 IP Top10</h3><div id="p-ips" class="chart"></div></div>
    <div class="panel"><div class="panel-head"><h3>模块 × 攻击源</h3><select id="p-modsel"></select></div><div id="p-modip" class="chart"></div></div>
  </div>
  <div class="grid2">
    <div class="panel"><h3>Top 被攻击页面</h3><div id="p-path"></div></div>
    <div class="panel"><h3>Top 被攻击站点</h3><div id="p-host"></div></div>
  </div>`;
  const cards = $('#p-cards');
  let mtC = null, catC = null, ipsC = null, mipC = null, modIPs = {};
  let paintRequest = 0;
  const paint = async () => {
    const request = ++paintRequest;
    const hours = span;
    const s = await api('/api/analytics?hours=' + hours).catch(error => {
      if (cards.isConnected && request === paintRequest) throw error;
    });
    if (!cards.isConnected || request !== paintRequest) return;
    const mods = s.modules || [];
    cards.innerHTML = mods.length
      ? mods.slice(0, 6).map(mo => card(mo.key === '信誉封禁' ? '信誉封禁拦截' : mo.key, fmtN(mo.count) + (mo.key === '信誉封禁' ? ' 次请求' : ''), 'red', MOD_ICON[mo.key] || 'zap', 'red')).join('')
      : card('安全事件', '0', 'green', 'shield', 'green');
    const top5 = mods.slice(0, 5).map(mo => mo.key);
    const hrs = s.hours || [];
    const mtOpt = {
      color: DONUT_COLORS,
      tooltip: {trigger: 'axis', ...tipStyle},
      legend: {type: 'scroll', top: 4, data: top5, textStyle: {color: '#5d718d'}, icon: 'roundRect', itemWidth: 12, itemHeight: 4},
      grid: {left: 50, right: 20, top: 40, bottom: 30},
      xAxis: {type: 'category', boundaryGap: false, data: hrs.map(p => hourLbl(p.ts, hours)), ...axisStyle},
      yAxis: {type: 'value', ...axisStyle},
      series: top5.map(name => ({name, type: 'line', smooth: true, showSymbol: false, stack: 'mod',
        lineStyle: {width: 1.5}, areaStyle: {opacity: .22},
        data: hrs.map(p => p.unobserved ? null : p.modules?.[name] || 0)}))
    };
    if (mtC) setChartOption(mtC, mtOpt, true); else mtC = mkChart($('#p-modtrend'), mtOpt);
    const cats = s.categories || [];
    const catOpt = donutOpt(cats, {num: cats.reduce((a, c) => a + c.count, 0), label: '安全事件'});
    if (catC) setChartOption(catC, catOpt, true); else catC = mkChart($('#p-cat'), catOpt);
    const ipsOpt = barOpt((s.attack_ips || []).slice(0, 10), '#d14c6b');
    if (ipsC) setChartOption(ipsC, ipsOpt, true); else ipsC = mkChart($('#p-ips'), ipsOpt);
    modIPs = s.module_ips || {};
    const names = Object.keys(modIPs);
    if (!curMod || !names.includes(curMod)) curMod = names[0] || '';
    const sel = $('#p-modsel');
    sel.innerHTML = names.length ? names.map(k => `<option value="${esc(k)}"${k === curMod ? ' selected' : ''}>${esc(k)}</option>`).join('') : '<option value="">暂无数据</option>';
    const mipOpt = curMod ? barOpt(modIPs[curMod] || [], '#bc771e') : {title: {text: '暂无数据', left: 'center', top: 'center', textStyle: {color: '#5a6b8c', fontSize: 13, fontWeight: 400}}};
    if (mipC) setChartOption(mipC, mipOpt, true); else mipC = mkChart($('#p-modip'), mipOpt);
    $('#p-path').innerHTML = rankList((s.attack_paths || []).slice(0, 10));
    $('#p-host').innerHTML = rankList((s.attack_hosts || []).slice(0, 10));
  };
  $('#p-modsel').addEventListener('change', () => {
    curMod = $('#p-modsel').value;
    if (mipC) setChartOption(mipC, barOpt(modIPs[curMod] || [], '#bc771e'), true);
  });
  $('#p-span').addEventListener('click', e => {
    const b = e.target.closest('button[data-h]'); if (!b) return;
    span = +b.dataset.h;
    $('#p-span').querySelectorAll('.btn').forEach(x => x.classList.toggle('on', x === b));
    paint().catch(err => { if (cards.isConnected && err.message !== '未登录') toast(err.message, true); });
  });
  try {
    await paint();
    if (!cards.isConnected) return;
    dashTimer = setInterval(() => {
      if (document.visibilityState === 'visible') paint().catch(() => {});
    }, 30000);
  } catch (e) { if (cards.isConnected && e.message !== '未登录') toast(e.message, true); }
}

/* ---------------- 防护站点 ---------------- */
async function sites() {
  const m = $('#main');
  const admin = currentAccount.role === 'admin';
  const canEditAPI = currentAccount.role !== 'viewer';
  m.innerHTML = pageHead('防护站点', '配置站点后，从用户访问的入口验证流量、拦截和回源',
    `${admin ? `<button class="btn" onclick="siteForm()">${ico('plus')}添加站点</button>` : ''}
     <button class="btn ghost" onclick="sites()">${ico('refresh')}刷新状态</button>`) + `
  <div class="panel table-panel"><table>
  <thead><tr><th>名称</th><th>域名</th><th>上游地址</th><th>模式</th><th>CC防护</th><th>身份认证</th><th>状态</th><th>操作</th></tr></thead>
  <tbody id="site-body"></tbody></table></div>`;
  const siteBody = $('#site-body');
  try {
    const [list, health] = await Promise.all([api('/api/sites'), api('/api/upstreams')]);
    if (!siteBody.isConnected) return;
    const hmap = {};
    health.forEach(h => { hmap[h.domain] = h.targets; });
    const upCell = s => (hmap[s.domain] || []).map(t =>
      `<div><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${t.up ? '#168a70' : '#d14c6b'};margin-right:6px;box-shadow:0 0 6px ${t.up ? 'rgba(22,138,112,.6)' : 'rgba(209,76,107,.6)'}"></span>${esc(t.url)}</div>`).join('') || esc(s.upstream);
    siteBody.innerHTML = list.length ? list.map(s => `<tr>
      <td>${esc(s.name)}</td><td class="mono">${esc(s.domain)}${s.domain_aliases ? '<br>' + esc(s.domain_aliases.split(',').join(', ')) : ''}</td><td class="mono">${upCell(s)}</td>
      <td>${s.waf_mode === 'strict' ? '<span class="tag orange">严格</span>' : '<span class="tag blue">平衡</span>'}${s.dynamic_mode === 'block' ? ' <span class="tag cyan">动态拦截</span>' : s.dynamic_mode === 'observe' ? ' <span class="tag cyan">动态观察</span>' : ''}${s.bot_mode && s.bot_mode !== 'off' ? ' <span class="tag violet">反爬' + ({block: '拦截', captcha: '验证', log: '观察'}[s.bot_mode] || '') + '</span>' : ''}</td>
      <td>${s.cc_rate > 0 ? s.cc_rate + ' req/s' + (s.captcha ? ' +人机验证' : '') : '<span class="hint">关闭</span>'}</td>
      <td>${s.auth_user ? '<span class="tag on">开启</span>' : '<span class="hint">关闭</span>'}</td>
      <td data-ingress-site="${esc(s.id)}">${ingressBadge(s, s.ingress)}</td>
      <td>
        <button class="btn ghost sm" data-site-action="ingress" data-id="${esc(s.id)}">接入验收</button>
        <button class="btn ghost ops-action sm" data-site-action="diagnostics" data-id="${esc(s.id)}">站点诊断</button>
        ${canEditAPI ? `<button class="btn ghost sm" data-site-action="api" data-id="${esc(s.id)}">API 契约</button>` : ''}
        ${admin ? `<button class="btn ghost sm" data-site-action="upload" data-id="${esc(s.id)}">上传策略</button>` : ''}
        ${admin ? `<button class="btn ghost sm" data-site-action="edit" data-id="${esc(s.id)}">编辑</button>
          <button class="btn danger sm" data-site-action="delete" data-id="${esc(s.id)}">删除</button>` : ''}
      </td>
    </tr>`).join('') : emptyHTML(8, '还没有防护站点，点击右上角添加');
    siteBody.addEventListener('click', e => {
      const btn = e.target.closest('button[data-site-action]');
      if (!btn) return;
      const s = list.find(item => String(item.id) === btn.dataset.id);
      if (!s) return;
      if (btn.dataset.siteAction === 'edit') siteForm(s);
      else if (btn.dataset.siteAction === 'delete') delSite(s.id, s.domain);
      else if (btn.dataset.siteAction === 'api') openAPIPolicy(s);
      else if (btn.dataset.siteAction === 'upload') openUploadPolicy(s);
      else if (btn.dataset.siteAction === 'ingress') openIngressVerification(s);
      else if (btn.dataset.siteAction === 'diagnostics') openSiteDiagnostics(s);
    });
  } catch (e) { if (siteBody.isConnected && e.message !== '未登录') toast(e.message, true); }
}

function ingressBadge(site, status) {
  if (!site.enabled) return '<span class="tag off">已停用</span>';
  if (status?.verified) {
    const label = status.source === 'external' ? '外部入口已验收' : '本地入口已验收';
    const verifiedAt = [status.pass?.observed_at, status.block?.observed_at]
      .filter(Boolean).sort().pop();
    return `<span class="tag on">${label}</span><div class="hint">${esc(status.entry_url)}</div>
      ${verifiedAt ? `<div class="hint">${esc(inspectionTime(verifiedAt))}</div>` : ''}`;
  }
  if (status?.pass?.request_id || status?.block?.request_id || site.traffic_observed_at) {
    const observedAt = (status?.pass?.request_id && status.pass.observed_at) || (status?.block?.request_id && status.block.observed_at) || site.traffic_observed_at;
    return `<span class="tag blue">已收到流量</span><div class="hint">${esc(inspectionTime(observedAt))}</div>`;
  }
  return '<span class="tag orange">已配置</span><div class="hint">待验收</div>';
}

async function openIngressVerification(site) {
  const endpoint = '/api/sites/' + encodeURIComponent(site.id) + '/ingress-verification';
  const canStart = currentAccount.role === 'admin' && site.enabled;
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <section class="modal" role="dialog" aria-modal="true" aria-labelledby="ingress-title">
      <h3 id="ingress-title">接入验收 · ${esc(site.domain)}</h3>
      ${canStart ? `<form id="ingress-form">
        <div class="form-grid">
          <label class="form-row"><span>协议</span><select name="scheme"><option value="https">HTTPS</option><option value="http">HTTP</option></select></label>
          <label class="form-row"><span>用户访问的端口</span><input name="port" type="number" required min="1" max="65535" value="443"></label>
          <label class="form-row"><span>GET 路径</span><input name="path" required maxlength="256" value="/" autocomplete="off" spellcheck="false"></label>
          <label class="form-row"><span>执行位置</span><select name="source"><option value="external">外部网络</option><option value="local">内网验证（由 WAF 发起）</option></select></label>
        </div>
        <p class="hint">选一个可正常访问的只读路径。外部网络验收请在站点所在局域网之外执行。</p>
        <div class="verify-actions"><button class="btn" type="submit">生成验收命令</button></div>
      </form>` : `<p class="hint">${site.enabled ? '管理员可以生成验收命令。' : '启用站点后可生成验收命令。'}</p>`}
      <div id="ingress-commands" hidden></div>
      <div id="ingress-result" class="verify-result" role="status" aria-live="polite"></div>
      <div class="modal-actions"><button id="ingress-refresh" class="btn ghost" type="button">刷新结果</button><button class="btn ghost" onclick="closeModal()">关闭</button></div>
    </section></div>`;
  const result = $('#ingress-result');
  const commands = $('#ingress-commands');
  const refresh = $('#ingress-refresh');
  const form = $('#ingress-form');
  let resultRevision = 0;
  let commandCreatedAt;
  function render(status) {
    if (!result.isConnected) return;
    const expired = status?.expires_at && Date.parse(status.expires_at) <= Date.now();
    if (status?.created_at !== commandCreatedAt || expired) commands.hidden = true;
    const cell = document.querySelector(`[data-ingress-site="${Number(site.id)}"]`);
    if (cell) cell.innerHTML = ingressBadge(site, status);
    if (!status?.entry_url) {
      result.textContent = '还没有接入验收记录。';
      return;
    }
    const verificationRow = (label, item) => {
      if (!item?.observed_at) return `<dt>${label}</dt><dd>${expired ? '验收命令已过期' : '等待请求到达'}</dd>`;
      const detail = item.origin_status ? ` · 上游 HTTP ${item.origin_status}` : '';
      const reasons = {origin_reached: '源站已响应', origin_error_status: '源站返回非成功状态', response_status_changed: 'WAF 返回的状态与源站不同',
        request_interrupted: '请求处理未完成', no_origin_response: '没有收到源站响应', verification_blocked: 'WAF 返回预期的验证拦截',
        https_redirect: 'WAF 已按站点配置跳转到 HTTPS', local_request_failed: 'WAF 无法完成对本机入口的请求', local_probe_not_observed: '请求已返回，但当前节点未观察到站点验收标记'};
      return `<dt>${label}</dt><dd><span class="tag ${item.matched ? 'on' : 'orange'}">${item.matched ? '通过' : '未通过'}</span>
        ${item.status ? `HTTP ${esc(item.status)}` : ''}${esc(detail)}<div class="hint">${esc(inspectionTime(item.observed_at))} · ${esc(item.request_id || '—')}</div>
        ${reasons[item.reason] ? `<div class="hint">${reasons[item.reason]}</div>` : ''}
        ${item.error ? `<div class="hint">${esc(item.error)}</div>` : ''}</dd>`;
    };
    result.innerHTML = `<dl class="verify-details">
      <dt>验证入口</dt><dd class="mono">${esc(status.entry_url)}</dd>
      <dt>执行位置</dt><dd>${status.source === 'external' ? '外部网络（由操作者选择）' : '由 WAF 服务端发起'}</dd>
      ${status.source === 'local' ? `<dt>站点路由</dt><dd>${status.pass?.request_id || status.block?.request_id ? '已命中当前站点' : '未确认命中当前站点'}</dd>` : ''}
      ${status.http_redirect ? `<dt>HTTP 跳转</dt><dd>HTTP ${esc(status.http_redirect.status)} · 已切换到 HTTPS 继续验收</dd>` : ''}
      ${verificationRow('正常回源', status.pass)}${verificationRow('WAF 验证拦截', status.block)}
      ${status.source === 'external' && status.expires_at ? `<dt>命令有效期</dt><dd>${esc(inspectionTime(status.expires_at))}</dd>` : ''}
    </dl><p class="hint">${status.source === 'local' ? '内网验收使用 WAF 自己的监听端口，验证本节点的站点路由、防护和回源。客户端 DNS 和网络连通性需从客户端验证。' : '验收结果反映本 WAF 节点观测到的请求。'}</p>`;
  }
  async function loadResult() {
    const revision = ++resultRevision;
    refresh.disabled = true;
    try {
      const status = await api(endpoint);
      if (revision === resultRevision) render(status);
    } catch (e) {
      if (result.isConnected && revision === resultRevision) result.textContent = e.message;
    } finally {
      if (revision === resultRevision) refresh.disabled = false;
    }
  }
  refresh.onclick = loadResult;
  if (form) {
    const {scheme, port, path, source} = form.elements;
    const submit = form.querySelector('button[type="submit"]');
    source.onchange = () => {
      port.disabled = source.value === 'local';
      submit.textContent = port.disabled ? '开始内网验收' : '生成验收命令';
    };
    scheme.onchange = () => { port.value = scheme.value === 'https' ? '443' : '80'; };
    form.onsubmit = async event => {
      event.preventDefault();
      const probePath = path.value.trim();
      if (!/^\/[a-zA-Z0-9._~/-]*$/.test(probePath) || probePath.startsWith('//')) {
        toast('请输入简单的站内路径，例如 / 或 /health，省略查询参数。', true);
        return;
      }
      ++resultRevision;
      submit.disabled = refresh.disabled = true;
      commands.hidden = true;
      const local = source.value === 'local';
      if (local) result.textContent = 'WAF 正在验证本机入口…';
      try {
        const data = await api(endpoint, {method: 'POST', body: {scheme: scheme.value, port: local ? 0 : Number(port.value), path: probePath, source: source.value}});
        if (!form.isConnected) return;
        if (local) {
          render(data.status);
          return;
        }
        const target = data.status.entry_url;
        if (!/^https?:\/\/[a-zA-Z0-9.-]+(?::[0-9]+)?\/[a-zA-Z0-9._~/-]*$/.test(target) ||
            !/^[a-zA-Z0-9-]+$/.test(data.header) || !/^[a-zA-Z0-9_-]+$/.test(data.pass_token) || !/^[a-zA-Z0-9_-]+$/.test(data.block_token)) {
          throw new Error('验收命令包含无效字符，请检查站点域名和路径。');
        }
        const cmd = token => `curl -i --max-time 20 -H "${data.header}: ${token}" "${target}"`;
        commands.innerHTML = `<p class="hint">在所选网络执行两条命令，然后刷新结果。Windows PowerShell 中请使用 curl.exe。</p>
          <label class="form-row"><span>验证正常回源</span><input class="mono" readonly value="${esc(cmd(data.pass_token))}" onclick="this.select()"></label>
          <label class="form-row"><span>验证 WAF 拦截</span><input class="mono" readonly value="${esc(cmd(data.block_token))}" onclick="this.select()"></label>`;
        commandCreatedAt = data.status.created_at;
        commands.hidden = false;
        render(data.status);
      } catch (e) {
        if (form.isConnected) {
          if (local) result.textContent = e.message;
          toast(e.message, true);
        }
      }
      finally { submit.disabled = refresh.disabled = false; }
    };
  }
  await loadResult();
}

async function openAPIPolicy(site) {
  try {
    const endpoint = '/api/sites/' + encodeURIComponent(site.id) + '/api-policy';
    const config = await api(endpoint);
    $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal modal-wide" role="dialog" aria-modal="true" aria-label="API 契约">
      <h3>API 契约 · ${esc(site.domain)}</h3>
      <div class="form-grid">
        <div class="form-row"><label for="api-mode">校验模式</label><select id="api-mode">
          <option value="off">关闭</option><option value="observe">仅记录</option><option value="block">拒绝不符合契约的请求</option>
        </select></div>
        <div class="form-row"><label for="api-prefix">校验路径范围</label><input id="api-prefix" placeholder="/api"></div>
      </div>
      <div class="form-row"><label for="api-file">选取 OpenAPI 文档（JSON 或 YAML，最大 512 KiB）</label><input id="api-file" type="file" accept=".json,.yaml,.yml"></div>
      <div class="form-row"><label for="api-document">OpenAPI 3.0 / 3.1</label><textarea id="api-document" spellcheck="false"></textarea></div>
      <p class="hint">文档中的路径应与 WAF 收到的路径一致。仅记录模式会在攻击日志中显示校验失败。</p>
      <details><summary>接口清单（${config.endpoints.length}）</summary>
        <div class="table-scroll"><table><thead><tr><th>方法</th><th>路径</th><th>操作标识</th></tr></thead>
        <tbody>${config.endpoints.map(e => `<tr><td>${esc(e.method)}</td><td class="mono">${esc(e.path)}</td><td>${esc(e.name || '—')}</td></tr>`).join('') || emptyHTML(3, '保存契约后显示接口')}</tbody></table></div>
      </details>
      <div class="modal-actions"><button class="btn ghost" onclick="closeModal()">关闭</button><button class="btn" id="api-policy-save">保存</button></div>
    </div></div>`;
    $('#api-mode').value = config.mode;
    $('#api-prefix').value = config.prefix;
    const documentField = $('#api-document');
    documentField.value = config.document;
    $('#api-file').addEventListener('change', async e => {
      const file = e.target.files[0];
      if (!file) return;
      if (file.size > 512 * 1024) { toast('文档不能超过 512 KiB', true); return; }
      documentField.value = await file.text();
    });
    const save = $('#api-policy-save');
    save.addEventListener('click', async () => {
      save.disabled = true;
      try {
        await api(endpoint, {method: 'PUT', body: {mode: $('#api-mode').value, prefix: $('#api-prefix').value, document: documentField.value}});
        toast('API 契约已保存');
        await openAPIPolicy(site);
      } catch (e) { toast(e.message, true); }
      finally { save.disabled = false; }
    });
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}

async function openUploadPolicy(site) {
  try {
    const endpoint = '/api/sites/' + encodeURIComponent(site.id) + '/upload-policy';
    const config = await api(endpoint);
    $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <section class="modal modal-wide" role="dialog" aria-modal="true" aria-labelledby="upload-title">
      <h3 id="upload-title">上传策略 · ${esc(site.domain)}</h3>
      <p class="hint">按方法和精确路径匹配，命中后仍执行 WAF 检测。上限为 1–${esc(config.max_body_mib)} MiB，包含文件、表单字段和边界。超过 64 MiB 请使用 multipart/form-data，普通字段合计最多 1 MiB。</p>
      <form id="upload-policy-form">
        <div id="upload-policy-rows"></div>
        <div class="modal-actions">
          <button id="upload-policy-add" type="button" class="btn ghost">添加接口</button>
          <button type="button" class="btn ghost" onclick="closeModal()">关闭</button>
          <button id="upload-policy-save" type="submit" class="btn">保存策略</button>
        </div>
      </form>
    </section></div>`;
    const form = $('#upload-policy-form');
    const rows = $('#upload-policy-rows');
    const add = $('#upload-policy-add');
    const save = $('#upload-policy-save');
    function appendPolicy(policy) {
      rows.insertAdjacentHTML('beforeend', `<div class="upload-policy-row">
        <label class="form-row"><span>方法</span><select data-field="method">
          ${['POST', 'PUT', 'PATCH'].map(m => `<option ${policy.method === m ? 'selected' : ''}>${m}</option>`).join('')}
        </select></label>
        <label class="form-row"><span>路径</span><input data-field="path" required maxlength="512" placeholder="/api/upload" value="${esc(policy.path)}"></label>
        <label class="form-row"><span>请求体上限（MiB）</span><input data-field="max_body_mib" required type="number" min="1" max="${esc(config.max_body_mib)}" value="${esc(policy.max_body_mib)}"></label>
        <label class="form-row"><span>大上传并发数</span><input data-field="max_concurrent" required type="number" min="1" max="${esc(config.max_concurrent)}" value="${esc(policy.max_concurrent)}"></label>
        <button type="button" class="btn danger sm" data-remove>移除</button>
      </div>`);
      add.disabled = rows.children.length >= config.max_policies;
    }
    config.policies.forEach(appendPolicy);
    add.onclick = () => {
      appendPolicy({method: 'POST', path: '', max_body_mib: Math.min(256, config.max_body_mib), max_concurrent: 1});
      rows.lastElementChild.querySelector('[data-field="path"]').focus();
    };
    rows.addEventListener('click', event => {
      const remove = event.target.closest('[data-remove]');
      if (remove) {
        remove.closest('.upload-policy-row').remove();
        add.disabled = false;
      }
    });
    form.addEventListener('submit', async event => {
      event.preventDefault();
      save.disabled = true;
      const policies = Array.from(rows.children, row => {
        const value = field => row.querySelector(`[data-field="${field}"]`).value;
        return {method: value('method'), path: value('path').trim(),
          max_body_mib: Number(value('max_body_mib')), max_concurrent: Number(value('max_concurrent'))};
      });
      try {
        await api(endpoint, {method: 'PUT', body: {policies}});
        if (form.isConnected) closeModal();
        toast('上传策略已生效');
      } catch (e) { toast(e.message, true); }
      finally { save.disabled = false; }
    });
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}

function siteForm(s) {
  s = s || {name: '', domain: '', upstream: 'http://', enabled: true, waf_mode: 'balanced', cc_rate: 0, cc_burst: 0, captcha: false, auth_user: '', resp_detect: false, dynamic_mode: 'off', bot_mode: 'off', bot_strict: false, http_redirect: false};
  const isStatic = s.upstream?.startsWith('static://');
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()"><div class="modal">
  <h3>${s.id ? '编辑站点' : '添加防护站点'}</h3>
  <div class="form-grid">
    <div class="form-row"><label>站点名称</label><input id="f-name" value="${esc(s.name)}"></div>
    <div class="form-row"><label>防护域名</label><input id="f-domain" placeholder="www.example.com" value="${esc(s.domain)}"></div>
    <div class="form-row"><label for="f-domain-aliases">额外防护域名</label><input id="f-domain-aliases" placeholder="多个域名用逗号分隔" value="${esc(s.domain_aliases || '')}"></div>
  </div>
  <div class="form-row"><label for="f-origin-type">站点类型</label><select id="f-origin-type" onchange="siteOriginTypeChange(this.value)">
    <option value="proxy" ${isStatic ? '' : 'selected'}>反向代理</option>
    <option value="static" ${isStatic ? 'selected' : ''}>静态网站</option>
  </select></div>
  <div class="form-row" id="f-proxy-row" style="${isStatic ? 'display:none' : ''}"><label for="f-upstream">上游地址（多个用逗号分隔）</label><input id="f-upstream" placeholder="http://192.168.1.10:80" value="${esc(isStatic ? '' : s.upstream)}"></div>
  <div class="form-row" id="f-origin-host-row" style="${isStatic ? 'display:none' : ''}"><label for="f-origin-host">回源 Host</label><select id="f-origin-host">
    <option value="upstream" ${s.preserve_host ? '' : 'selected'}>使用上游地址（默认）</option>
    <option value="visitor" ${s.preserve_host ? 'selected' : ''}>保留访客 Host</option>
  </select></div>
  <div class="form-row" id="f-static-row" style="${isStatic ? '' : 'display:none'}"><label for="f-static-folder">静态目录名</label>
    <input id="f-static-folder" placeholder="例如 docs" value="${esc(isStatic ? s.upstream.slice(9) : '')}">
    <p class="hint">将文件放到 WAF 数据目录下的 static/目录名 中，首页使用 index.html。</p>
  </div>
  ${s.upstream_redacted ? '<label class="check"><input id="f-replace-upstream" type="checkbox"> 用当前输入值替换上游（旧地址的凭据或查询参数已隐藏，地址不变时默认保留旧配置）</label>' : ''}
  <div class="form-grid">
    <div class="form-row"><label>防护模式</label><select id="f-mode">
      <option value="balanced" ${s.waf_mode === 'balanced' ? 'selected' : ''}>平衡（推荐，低误报）</option>
      <option value="strict" ${s.waf_mode === 'strict' ? 'selected' : ''}>严格（更高检出）</option></select></div>
    <div class="form-row"><label>CC 限频（req/s，0=关闭）</label><input id="f-cc" type="number" min="0" value="${s.cc_rate}"></div>
  </div>
  <div class="form-grid">
    <div class="form-row"><label>CC 突发容量</label><input id="f-burst" type="number" min="0" value="${s.cc_burst}"></div>
    <div class="form-row"><label>认证用户名（留空关闭）</label><input id="f-authu" value="${esc(s.auth_user)}"></div>
  </div>
  <div class="form-row"><label for="f-cc-ban-mode">CC 自动封禁</label>
    <select id="f-cc-ban-mode" onchange="$('#cc-ban-settings').classList.toggle('hidden', this.value === 'off')">
      <option value="off">关闭</option>
      <option value="observe" ${s.cc_auto_ban?.mode === 'observe' ? 'selected' : ''}>观察</option>
      <option value="block" ${s.cc_auto_ban?.mode === 'block' ? 'selected' : ''}>启用</option>
    </select>
  </div>
  <div id="cc-ban-settings" class="${s.cc_auto_ban?.mode === 'observe' || s.cc_auto_ban?.mode === 'block' ? '' : 'hidden'}">
    <div class="form-grid">
      <div class="form-row"><label for="f-cc-ban-window">统计窗口（秒）</label><input id="f-cc-ban-window" type="number" min="1" max="300" value="${s.cc_auto_ban?.window_seconds || 60}"></div>
      <div class="form-row"><label for="f-cc-ban-count">CC 拒绝次数</label><input id="f-cc-ban-count" type="number" min="1" max="1000" value="${s.cc_auto_ban?.rejections || 100}"></div>
      <div class="form-row"><label for="f-cc-ban-duration">封禁时长（秒）</label><input id="f-cc-ban-duration" type="number" min="1" max="86400" value="${s.cc_auto_ban?.ban_seconds || 600}"></div>
    </div>
    <p class="hint">只累计同一 IP 被「站点 CC 限频」拒绝的请求，包括触发 CC 人机验证的拒绝。自定义接口限流和接口自动加盾不计入。观察模式只记录触发事件。已有封禁按原到期时间生效。</p>
  </div>
  <div class="form-row"><label>认证密码（哈希存储，不回显）</label><input id="f-authp" type="password" value="" autocomplete="new-password" placeholder="${s.auth_user ? '留空保持原密码不变' : '设置认证密码'}"></div>
  <label class="check"><input id="f-enabled" type="checkbox" ${s.enabled ? 'checked' : ''}> 启用防护</label>
  <label class="check"><input id="f-resp" type="checkbox" ${s.resp_detect ? 'checked' : ''}> 响应内容检测</label>
  <p class="hint">检查响应头及支持类型的正文。部分响应只检查响应头，覆盖结果见「运行维护」。</p>
  <div class="form-row"><label>动态防护（向页面植入混淆令牌，拦截无令牌的自动化写操作 / 重放 / CSRF）</label><select id="f-dyn">
    <option value="off" ${s.dynamic_mode !== 'observe' && s.dynamic_mode !== 'block' ? 'selected' : ''}>关闭</option>
    <option value="observe" ${s.dynamic_mode === 'observe' ? 'selected' : ''}>观察（仅记录，不拦截）</option>
    <option value="block" ${s.dynamic_mode === 'block' ? 'selected' : ''}>拦截（缺失令牌即 403）</option></select></div>
  <div class="form-row"><label for="f-bot">反爬防护</label><select id="f-bot" aria-describedby="f-bot-help">
    <option value="off" ${s.bot_mode !== 'block' && s.bot_mode !== 'captcha' && s.bot_mode !== 'log' ? 'selected' : ''}>关闭</option>
    <option value="log" ${s.bot_mode === 'log' ? 'selected' : ''}>观察（首次接入推荐）</option>
    <option value="block" ${s.bot_mode === 'block' ? 'selected' : ''}>拦截（阻止命中反爬规则的请求）</option>
    <optgroup label="高级选项"><option value="captcha" ${s.bot_mode === 'captcha' ? 'selected' : ''}>人机验证（需先配置 Turnstile）</option></optgroup></select>
    <p class="hint" id="f-bot-help">先观察，在「攻击日志」确认常用客户端没有误报，再切换到「拦截」。观察和拦截可直接使用。</p>
  </div>
  <details class="https-box" ${s.captcha || s.bot_strict ? 'open' : ''}>
    <summary>反爬与限流高级设置</summary>
    <label class="check"><input id="f-captcha" type="checkbox" ${s.captcha ? 'checked' : ''}> CC 超限时显示人机验证（需先配置 Turnstile，验证后仍限流）</label>
    <label class="check"><input id="f-botstrict" type="checkbox" ${s.bot_strict ? 'checked' : ''}> 严格模式（搜索引擎爬虫也参与反爬判断）</label>
  </details>
  <details class="https-box" ${s.tls_configured ? 'open' : ''}>
    <summary>HTTPS 证书配置（按域名 SNI 匹配）</summary>
    <p class="hint">使用 DNS-01 自动签发和续期时，可在 <a href="#/certificates" onclick="closeModal()">证书管理</a> 中绑定此站点。</p>
    <p class="hint">${s.tls_configured ? '已配置手动证书。留空保留，替换时请同时提供证书和私钥。' : '配置手动证书时，请同时提供证书和私钥。'} 可选择 PEM 文件或粘贴内容，点击保存后才会提交。</p>
    <div class="form-row">
      <label for="f-cert">证书内容</label>
      <textarea id="f-cert" rows="4" placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false"></textarea>
      <label for="f-cert-file">选择证书文件（PEM，含证书链）</label>
      <input id="f-cert-file" type="file" accept=".pem,.crt,.cer">
    </div>
    <div class="form-row">
      <label for="f-key">私钥内容</label>
      <textarea id="f-key" rows="4" placeholder="-----BEGIN PRIVATE KEY-----" spellcheck="false" autocomplete="off"></textarea>
      <label for="f-key-file">选择私钥文件（.key 或 .pem，未加密）</label>
      <input id="f-key-file" type="file" accept=".key,.pem">
    </div>
    ${s.tls_configured ? '<label class="check"><input id="f-clear-tls" type="checkbox"> 移除站点手动证书</label>' : ''}
    <label class="check"><input id="f-redirect" type="checkbox" ${s.http_redirect ? 'checked' : ''}> HTTP 自动跳转 HTTPS（301）</label>
  </details>
  <div class="modal-actions"><button class="btn ghost" onclick="closeModal()">取消</button>
  <button class="btn" id="site-save">保存</button></div>
  </div></div>`;
  const save = $('#site-save');
  const certFile = $('#f-cert-file');
  const keyFile = $('#f-key-file');
  for (const [input, field, header, label] of [
    [certFile, $('#f-cert'), /^-----BEGIN CERTIFICATE-----/, '证书'],
    [keyFile, $('#f-key'), /^-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/, '私钥'],
  ]) {
    input.addEventListener('change', async () => {
      const file = input.files[0];
      input.value = '';
      if (!file || save.disabled) return;
      if (file.size > 512 * 1024) {
        toast(label + '文件超过 512 KiB', true);
        return;
      }
      save.disabled = certFile.disabled = keyFile.disabled = true;
      field.readOnly = true;
      try {
        const pem = (await file.text()).trim();
        if (!header.test(pem)) throw new Error(label + '文件格式不正确，请选择 PEM 文件');
        if (!field.isConnected) return;
        field.value = pem;
        toast(label + '已载入，保存后生效');
      } catch (e) {
        if (field.isConnected) toast(e.message, true);
      } finally {
        field.readOnly = false;
        save.disabled = certFile.disabled = keyFile.disabled = false;
      }
    });
  }
  const {id, revision} = s;
  save.addEventListener('click', () => saveSite(id || 0, revision));
}
function closeModal() { $('#modal-root').innerHTML = ''; }
async function saveSite(id, revision) {
  const save = $('#site-save');
  const certFile = $('#f-cert-file');
  const keyFile = $('#f-key-file');
  if (save.disabled) return;
  if (id && (!Number.isSafeInteger(revision) || revision < 1)) {
    toast('缺少有效的站点版本，请刷新列表后重新编辑', true);
    return;
  }
  const isStatic = $('#f-origin-type').value === 'static';
  const body = {
    ...(id ? {revision} : {}),
    name: $('#f-name').value.trim(), domain: $('#f-domain').value.trim(),
    domain_aliases: $('#f-domain-aliases').value.trim(),
    upstream: isStatic ? 'static://' + $('#f-static-folder').value.trim() : $('#f-upstream').value.trim(),
    preserve_host: !isStatic && $('#f-origin-host').value === 'visitor',
    replace_upstream: $('#f-replace-upstream')?.checked || false, waf_mode: $('#f-mode').value,
    cc_rate: +$('#f-cc').value || 0, cc_burst: +$('#f-burst').value || 0,
    cc_auto_ban: {
      mode: $('#f-cc-ban-mode').value,
      window_seconds: +$('#f-cc-ban-window').value,
      rejections: +$('#f-cc-ban-count').value,
      ban_seconds: +$('#f-cc-ban-duration').value,
    },
    auth_user: $('#f-authu').value.trim(), auth_pass: $('#f-authp').value,
    enabled: $('#f-enabled').checked, captcha: $('#f-captcha').checked, resp_detect: $('#f-resp').checked,
    dynamic_mode: $('#f-dyn').value,
    bot_mode: $('#f-bot').value, bot_strict: $('#f-botstrict').checked,
    cert_pem: $('#f-cert').value.trim(), key_pem: $('#f-key').value.trim(),
    clear_tls: $('#f-clear-tls')?.checked || false, http_redirect: $('#f-redirect').checked,
  };
  save.disabled = certFile.disabled = keyFile.disabled = true;
  try {
    await api('/api/sites' + (id ? '/' + id : ''), {method: id ? 'PUT' : 'POST', body});
    if (save.isConnected) closeModal();
    toast('站点已保存'); sites();
  } catch (e) { toast(e.message, true); }
  finally { save.disabled = certFile.disabled = keyFile.disabled = false; }
}
async function delSite(id, domain) {
  if (!confirm(`确认删除站点 ${domain}？`)) return;
  try { await api('/api/sites/' + id, {method: 'DELETE'}); toast('已删除'); sites(); }
  catch (e) { toast(e.message, true); }
}
function siteOriginTypeChange(type) {
  $('#f-proxy-row').style.display = type === 'proxy' ? '' : 'none';
  $('#f-origin-host-row').style.display = type === 'proxy' ? '' : 'none';
  $('#f-static-row').style.display = type === 'static' ? '' : 'none';
}

/* ---------------- 攻击日志 ---------------- */
let logPage = 1;
let logSnapshot = '';
let appliedLogQuery = '';
let logRows = [];
let logGrouped = false;
let logGroupHours = 24;
let logRequest = 0;
let logLoading = false;
async function logs() {
  const filters = new URLSearchParams(location.hash.split('?')[1] || '');
  const from = filters.get('from') || '';
  const to = filters.get('to') || '';
  const hasRange = !!(from || to);
  if (hasRange) logGrouped = false;
  const m = $('#main');
  m.innerHTML = pageHead('攻击日志', '检索防护事件，按请求 ID 定位拦截与回源结果',
    `<button class="btn ghost ops-action" onclick="openIPPolicyLookup($('#q-ip').value,$('#q-domain').value)">IP 策略查询</button>
     <button class="btn ghost" onclick="openActiveCCBans()">生效中的 CC 封禁</button>
     <button class="btn ghost" onclick="openRequestDiagnostic()">${ico('search')}请求诊断</button>`) + `
  <div class="toolbar">
    <input id="q-ip" placeholder="客户端 IP" value="${esc(filters.get('ip') || '')}">
    <input id="q-from" type="hidden" value="${esc(from)}">
    <input id="q-to" type="hidden" value="${esc(to)}">
    <input id="q-domain" placeholder="站点域名">
    <select id="q-action"><option value="">全部动作</option><option value="waf">WAF拦截</option><option value="semantic">语义检测</option><option value="reputation">信誉封禁</option><option value="cc">CC限频</option><option value="cc_ban">CC 临时封禁及观察</option><option value="auto_shield">自动加盾</option><option value="blacklist">黑名单</option><option value="geo">地区限制</option><option value="resp">响应拦截</option><option value="custom">自定义规则</option><option value="dynamic">动态防护</option><option value="bot">Bot防护</option><option value="api_schema">API 契约</option></select>
    <button class="btn" onclick="searchAttackLogs()">${ico('search')}查询</button>
    <button class="btn ghost" onclick="exportCSV()">${ico('download')}导出 CSV</button>
    ${currentAccount.role === 'admin' ? `<details class="toolbar-more">
      <summary class="btn ghost">更多操作</summary>
      <div class="panel menu-items">
        <a class="btn ghost sm" href="/api/report" target="_blank" rel="noopener">${ico('report')}导出防护报告</a>
        <button class="btn danger sm" onclick="clearAttackLogs()">清空日志</button>
      </div>
    </details>` : ''}
  </div>
  ${hasRange ? `<div class="toolbar"><span class="hint">信誉评分时间范围 · ${esc(from)} 至 ${esc(to)}（服务器时间）</span> <a class="btn ghost sm" href="#/logs?ip=${encodeURIComponent(filters.get('ip') || '')}">查看此 IP 的全部日志</a></div>` : ''}
  <div class="ops-view-controls"><label class="ops-switch"><input id="log-group-mode" type="checkbox" ${hasRange ? 'disabled' : ''} ${logGrouped ? 'checked' : ''} onchange="changeAttackLogMode(this.checked)">按事件归组</label>
    <select id="log-group-hours" aria-label="归组时间范围" ${logGrouped ? '' : 'hidden'} onchange="changeAttackLogHours(Number(this.value))">
      <option value="1" ${logGroupHours === 1 ? 'selected' : ''}>最近 1 小时</option>
      <option value="24" ${logGroupHours === 24 ? 'selected' : ''}>最近 24 小时</option>
      <option value="168" ${logGroupHours === 168 ? 'selected' : ''}>最近 7 天</option>
    </select>
    <div id="log-group-summary" class="ops-summary" role="status" hidden></div></div>
  <div class="panel table-panel"><table>
  <thead id="log-head"><tr><th>时间</th><th>站点</th><th>IP</th><th>国家</th><th>城市</th><th>方法</th><th>URL</th><th>动作</th><th>描述</th><th>状态</th><th>操作</th></tr></thead>
  <tbody id="log-body"></tbody></table></div>
  <div class="pager" id="log-pager"></div>`;
  searchAttackLogs();
}
function searchAttackLogs() {
  logPage = 1;
  logSnapshot = '';
  $('#log-pager').textContent = '';
  appliedLogQuery = logQuery();
  if (logGrouped) resetIncidentGroups();
  loadLogs();
}
function changeAttackLogMode(grouped) {
  logGrouped = grouped;
  $('#log-group-hours').hidden = !grouped;
  $('#log-group-summary').hidden = true;
  $('#log-body').innerHTML = emptyHTML(11, '正在读取攻击日志…');
  $('#log-pager').textContent = '';
  searchAttackLogs();
}
function changeAttackLogHours(hours) {
  logGroupHours = hours;
  logPage = 1;
  resetIncidentGroups();
  $('#log-group-summary').hidden = true;
  $('#log-body').innerHTML = emptyHTML(11, '正在读取事件分组…');
  $('#log-pager').textContent = '';
  loadLogs();
}
function logQuery() {
  const query = new URLSearchParams({ip: $('#q-ip').value, domain: $('#q-domain').value, action: $('#q-action').value});
  if ($('#q-from')?.value) query.set('from', $('#q-from').value);
  if ($('#q-to')?.value) query.set('to', $('#q-to').value);
  return query.toString();
}
function changeAttackLogPage(page) {
  if (!logLoading && page >= 1 && page !== logPage) return loadLogs(page);
}

async function loadLogs(page = logPage) {
  const body = $('#log-body');
  if (!body) return;
  const pager = $('#log-pager');
  const request = ++logRequest;
  logLoading = true;
  const enabledButtons = pager.querySelectorAll('button:not(:disabled)');
  enabledButtons.forEach(button => { button.disabled = true; });
  try {
    if (logGrouped) {
      const d = await loadIncidentGroups(page, appliedLogQuery + "&hours=" + logGroupHours);
      if (!body.isConnected || request !== logRequest) return;
      incidentGroupSnapshot = d.snapshot;
      $('#log-head').innerHTML = '<tr><th colspan="3">最近发生 / 站点</th><th colspan="4">来源 IP</th><th>动作</th><th>命中规则</th><th>次数</th><th>操作</th></tr>';
      body.innerHTML = incidentGroupTable(d);
      renderAttackLogPager(pager, page, d.total_groups, d.size, '组');
      logPage = page;
      return;
    }
    const snapshot = logSnapshot ? '&snapshot=' + encodeURIComponent(logSnapshot) : '';
    const d = await api(`/api/logs?page=${page}&size=20&${appliedLogQuery}&lookahead=1${snapshot}`);
    if (!body.isConnected || request !== logRequest) return;
    logSnapshot = d.snapshot || '';
    $('#log-group-summary').hidden = true;
    $('#log-head').innerHTML = '<tr><th>时间</th><th>站点</th><th>IP</th><th>国家</th><th>城市</th><th>方法</th><th>URL</th><th>动作</th><th>描述</th><th>状态</th><th>操作</th></tr>';
    logRows = d.list;
    body.innerHTML = d.list.length ? d.list.map((l, i) => `<tr>
      <td class="mono">${esc(l.ts)}</td><td>${esc(l.domain)}</td><td><button class="ops-link mono" onclick="openIPPolicyLookup(logRows[${i}].client_ip,logRows[${i}].site_id)">${esc(l.client_ip)}</button>${l.external_intel ? ` <span class="tag orange" title="按当前名单匹配">${esc(l.external_intel.source)}</span>` : ''}</td>
      <td>${esc(displayCountryWithCode(l.country_name, l.country) || '-')}</td><td>${esc(l.city || '-')}</td><td>${esc(l.method)}</td>
      <td class="mono url-cell" title="${esc(l.url)}">${esc(l.url)}</td>
      <td>${actionTag(l.action, l.rule_id)}</td><td class="attack-description-cell">${attackDescriptionCell(l)}</td>
      <td class="mono">${l.status}</td>
      <td>${incidentLogTools(l, 'logRows[' + i + ']')}
        ${l.rule_id > 0 && (l.action === 'waf' || l.action === 'resp' || l.action === 'semantic') ? `<button class="btn ghost sm" onclick="exclFromLog(${i})">豁免</button>` : ''}</td></tr>`).join('')
      : emptyHTML(11, '暂无记录');
    if (typeof d.has_more === 'boolean') {
      pager.innerHTML = `第 ${page} 页
        <button class="btn ghost sm" ${page <= 1 ? 'disabled' : ''} onclick="changeAttackLogPage(${page - 1})">上一页</button>
        <button class="btn ghost sm" ${d.has_more ? '' : 'disabled'} onclick="changeAttackLogPage(${page + 1})">下一页</button>`;
    } else {
      renderAttackLogPager(pager, page, d.total, d.size, '条');
    }
    logPage = page;
  } catch (e) {
    if (!body.isConnected || request !== logRequest || e.message === '未登录') return;
    if (logGrouped && page === logPage) {
      body.innerHTML = emptyHTML(11, esc(e.message));
      pager.textContent = '';
    } else {
      toast(e.message, true);
    }
  } finally {
    if (request === logRequest) {
      logLoading = false;
      enabledButtons.forEach(button => { button.disabled = false; });
    }
  }
}
function renderAttackLogPager(pager, page, total, size, unit) {
  const pages = Math.max(1, Math.ceil(total / size));
  pager.innerHTML = `共 ${total} ${unit} · ${page}/${pages} 页
    <button class="btn ghost sm" ${page <= 1 ? 'disabled' : ''} onclick="changeAttackLogPage(${page - 1})">上一页</button>
    <button class="btn ghost sm" ${page >= pages ? 'disabled' : ''} onclick="changeAttackLogPage(${page + 1})">下一页</button>`;
}

function openRequestDiagnostic(reqID = '') {
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <section class="modal" role="dialog" aria-modal="true" aria-labelledby="diag-title">
      <h3 id="diag-title">请求诊断</h3>
      <form id="diagnostic-form" class="toolbar">
        <input class="mono" name="requestID" aria-label="请求 ID" placeholder="输入请求 ID" value="${esc(reqID)}" required pattern="[a-fA-F0-9]{12}" maxlength="12" autocomplete="off" spellcheck="false">
        <button class="btn" type="submit">查询</button>
      </form>
      <p class="hint">请求 ID 可在拦截页或响应头 X-NiuB-WAF-Req-ID 中找到。</p>
      <div id="diagnostic-result" class="verify-result" role="status" aria-live="polite"></div>
      <div class="modal-actions"><button class="btn ghost" onclick="closeModal()">关闭</button></div>
    </section></div>`;
  const form = $('#diagnostic-form');
  const input = form.elements.requestID;
  const result = $('#diagnostic-result');
  const button = form.querySelector('button');
  async function lookup() {
    const id = input.value.trim();
    if (!/^[a-fA-F0-9]{12}$/.test(id)) return;
    button.disabled = true;
    result.textContent = '正在查询…';
    try {
      const item = await api('/api/request-diagnostics?id=' + encodeURIComponent(id));
      if (!result.isConnected) return;
      const sources = {waf: 'WAF', origin: '源站', upstream: 'WAF 回源过程', unknown: '未记录'};
      const outcomes = {allowed: '放行', observed: '观察', blocked: '拦截', challenged: '人机验证', redirected: '重定向',
        rejected: '拒绝', origin_error: '源站错误', upstream_error: '回源失败', unknown: '未记录'};
      const sizes = {declared: '客户端声明', read: '实际读取', at_least: '至少已读取'};
      const limits = {upload_policy: '站点上传策略', inspection: '通用完整检测设置', declared_upload: '上传声明长度',
        non_multipart: '非 multipart/form-data 上传上限', multipart_fields: '大文件表单字段、头部或分段数量限制'};
      const dynamicSkips = {size: 'HTML 超过 5 MiB', encoding: '源站返回了未解码的压缩响应',
        no_body: '响应无正文', range: '源站返回了分段响应', stream: '流式或协议升级响应',
        read_error: '读取源站正文失败', unavailable: '当前无法生成或插入动态令牌'};
      const detail = (label, value) => value == null || value === '' ? '' : `<dt>${label}</dt><dd>${esc(value)}</dd>`;
      const bytes = value => `${fmtN(value)} 字节`;
      result.innerHTML = `<dl class="verify-details">
        ${detail('请求 ID', item.req_id)}${detail('时间', inspectionTime(item.ts))}${detail('站点', item.domain)}
        ${detail('请求方法', item.method)}${detail('请求路径', item.path)}${detail('处置结果', outcomes[item.outcome] || '未记录')}
        ${detail('响应来源', sources[item.source] || '未记录')}${detail('客户端状态码', item.status || '')}
        ${detail('已发起回源', item.upstream_attempted === true ? '是' : item.historical ? '未记录' : '否')}
        ${detail('上游状态码', item.upstream_status || '')}${detail('模块', item.module)}${detail('规则 ID', item.rule_id || '')}
        ${detail('原因', item.description || item.reason)}
        ${detail('动态防护未注入', dynamicSkips[item.dynamic_skip_reason])}
        ${detail('请求体大小', item.body_bytes == null ? '' : `${bytes(item.body_bytes)}（${sizes[item.body_bytes_kind] || '已记录'}）`)}
        ${detail('生效的请求体上限', item.body_limit_bytes ? bytes(item.body_limit_bytes) : '')}
        ${detail('上限来源', limits[item.body_limit_kind])}
      </dl>${item.observations?.length ? `<p class="hint">观察命中 ${item.observations.map(o => esc(o.module) + (o.rule_id ? ' #' + esc(o.rule_id) : '')).join(' · ')}</p>` : ''}
      ${item.historical ? '<p class="hint">结果来自留存的防护日志，部分过程字段可能未记录。</p>' : ''}`;
    } catch (e) { if (result.isConnected) result.textContent = e.message; }
    finally { button.disabled = false; }
  }
  form.onsubmit = event => { event.preventDefault(); lookup(); };
  if (reqID) lookup(); else input.focus();
}

function exportCSV() { window.open('/api/logs/export?' + appliedLogQuery); }
async function clearAttackLogs() {
  if (!confirm('确认清空全部攻击日志？此操作不可撤销（审计日志与生效中的信誉封禁不受影响）。')) return;
  try {
    const d = await api('/api/logs', {method: 'DELETE'});
    toast(`已清空 ${d.deleted} 条攻击日志`);
    logPage = 1;
    logSnapshot = '';
    $('#log-pager').textContent = '';
    if (logGrouped) resetIncidentGroups();
    loadLogs();
  } catch (e) { toast(e.message, true); }
}

/* ---------------- 规则调优（误报豁免） ---------------- */
let pendingExcl = null;
let exclSites = [];
async function tuning() {
  const m = $('#main');
  m.innerHTML = pageHead('规则调优', '对误报规则按站点 / URL 前缀 / 参数精细豁免，修改即时生效',
    `<button class="btn" onclick="exclForm()">${ico('plus')}添加豁免</button>`) + `
  <div class="panel table-panel"><table>
  <thead><tr><th>作用站点</th><th>规则 ID</th><th>URL 前缀</th><th>参数</th><th>备注</th><th>添加时间</th><th>操作</th></tr></thead>
  <tbody id="excl-body"></tbody></table></div>
  <p class="hint" style="margin-top:10px">URL 前缀与参数均为空 = 整站（或全局）豁免该规则；填写参数则仅豁免该参数上的命中。可在攻击日志中点击「豁免」快速创建。</p>`;
  const body = $('#excl-body');
  try {
    const [list, sites] = await Promise.all([api('/api/exclusions'), api('/api/sites')]);
    if (!body.isConnected) return;
    exclSites = sites;
    const nameOf = id => id === 0 ? '<span class="tag orange">全局</span>' : esc((sites.find(s => s.id === id) || {}).domain || ('站点#' + id));
    body.innerHTML = list.length ? list.map(e => `<tr>
      <td>${nameOf(e.site_id)}</td><td class="mono">${e.rule_id}</td>
      <td class="mono">${esc(e.url_prefix || '全部路径')}</td><td class="mono">${esc(e.param || '全部参数')}</td>
      <td>${esc(e.note || '-')}</td><td class="mono">${esc(e.created_at)}</td>
      <td><button class="btn danger sm" onclick="delExcl(${e.id})">删除</button></td></tr>`).join('')
      : emptyHTML(7, '暂无豁免规则');
    if (pendingExcl) { const p = pendingExcl; pendingExcl = null; exclForm(p); }
  } catch (e) { if (body.isConnected && e.message !== '未登录') toast(e.message, true); }
}
function exclFromLog(i) {
  const l = logRows[i];
  if (!l) return;
  pendingExcl = {site_id: l.site_id, rule_id: l.rule_id, url_prefix: (l.url || '').split('?')[0], param: '', note: l.msg || ''};
  if ((location.hash.replace('#/', '') || 'dashboard').split('?')[0] === 'tuning') {
    const p = pendingExcl; pendingExcl = null; exclForm(p);
  } else location.hash = '#/tuning';
}
function exclForm(e) {
  e = e || {site_id: 0, rule_id: '', url_prefix: '', param: '', note: ''};
  const opts = ['<option value="0">全局（所有站点）</option>'].concat(
    exclSites.map(s => `<option value="${s.id}" ${e.site_id === s.id ? 'selected' : ''}>${esc(s.domain)}</option>`)).join('');
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()"><div class="modal">
  <h3>添加规则豁免</h3>
  <div class="form-grid">
    <div class="form-row"><label>作用站点</label><select id="x-site">${opts}</select></div>
    <div class="form-row"><label>规则 ID（攻击日志中的规则编号）</label><input id="x-rule" type="number" min="1" value="${e.rule_id || ''}" placeholder="如 942100"></div>
  </div>
  <div class="form-row"><label>URL 前缀（留空 = 全部路径）</label><input id="x-prefix" value="${esc(e.url_prefix || '')}" placeholder="/api/upload"></div>
  <div class="form-row"><label>参数名（留空 = 全部参数；仅作用于 URL 参数）</label><input id="x-param" value="${esc(e.param || '')}" placeholder="content"></div>
  <div class="form-row"><label>备注</label><input id="x-note" value="${esc(e.note || '')}" placeholder="误报原因说明"></div>
  <div class="modal-actions"><button class="btn ghost" onclick="closeModal()">取消</button>
  <button class="btn" onclick="saveExcl()">保存</button></div>
  </div></div>`;
}
async function saveExcl() {
  const body = {
    site_id: +$('#x-site').value || 0, rule_id: +$('#x-rule').value || 0,
    url_prefix: $('#x-prefix').value.trim(), param: $('#x-param').value.trim(), note: $('#x-note').value.trim(),
  };
  if (!body.rule_id) return toast('请填写规则 ID', true);
  try {
    await api('/api/exclusions', {method: 'POST', body});
    closeModal(); toast('豁免已生效'); tuning();
  } catch (e) { toast(e.message, true); }
}
async function delExcl(id) {
  if (!confirm('确认删除该豁免？删除后对应规则将恢复拦截。')) return;
  try { await api('/api/exclusions/' + id, {method: 'DELETE'}); toast('已删除'); tuning(); }
  catch (e) { toast(e.message, true); }
}

/* ---------------- 黑白名单 ---------------- */
let ipKind = 'black';
async function ips() {
  const m = $('#main');
  m.innerHTML = pageHead('黑白名单', '白名单优先于黑名单 · 白名单 IP 跳过全部检测 · 修改即时生效') + `
  <div class="toolbar">
    <div class="seg">
      <button class="btn ${ipKind === 'black' ? 'on' : ''}" onclick="ipKind='black';ips()">黑名单</button>
      <button class="btn ${ipKind === 'white' ? 'on' : ''}" onclick="ipKind='white';ips()">白名单</button>
    </div>
    <span style="flex:1"></span>
    <input id="ip-val" placeholder="IP 或 CIDR，如 1.2.3.4 或 10.0.0.0/8">
    <input id="ip-note" placeholder="备注">
    <input id="ip-exp" placeholder="过期时间 2026-12-31 00:00:00（可空）" style="min-width:min(100%,230px)">
    <button class="btn" onclick="addIP()">${ico('plus')}添加</button>
  </div>
  <div class="panel table-panel"><table>
  <thead><tr><th>IP / 网段</th><th>备注</th><th>过期时间</th><th>添加时间</th><th>操作</th></tr></thead>
  <tbody id="ip-body"></tbody></table></div>`;
  const body = $('#ip-body');
  try {
    const list = await api('/api/ips?kind=' + ipKind);
    if (!body.isConnected) return;
    body.innerHTML = list.length ? list.map(e => `<tr>
      <td class="mono">${esc(e.ip)}</td><td>${esc(e.note || '-')}</td>
      <td class="mono">${esc(e.expires_at || '永久')}</td><td class="mono">${esc(e.created_at)}</td>
      <td><button class="btn danger sm" onclick="delIP(${e.id})">删除</button></td></tr>`).join('')
      : emptyHTML(5, '暂无条目');
  } catch (e) { if (body.isConnected && e.message !== '未登录') toast(e.message, true); }
}
async function addIP() {
  const ip = $('#ip-val').value.trim();
  if (!ip) return toast('请输入 IP', true);
  try {
    await api('/api/ips', {method: 'POST', body: {kind: ipKind, ip, note: $('#ip-note').value, expires_at: $('#ip-exp').value.trim()}});
    toast('已添加'); ips();
  } catch (e) { toast(e.message, true); }
}
async function delIP(id) {
  try { await api('/api/ips/' + id, {method: 'DELETE'}); toast('已删除'); ips(); }
  catch (e) { toast(e.message, true); }
}

/* ---------------- 自定义规则（条件匹配 + 动作编排） ---------------- */
let ruleSites = [];
let ruleCache = [];
let shadowCache = [];
const FIELD_LABEL = {ip: 'IP', path: '路径', url: 'URL', method: '方法', header: '请求头', param: '参数', country: '地域', city: '来源城市'};
const OP_LABEL = {eq: '等于', ne: '不等于', contains: '包含', prefix: '前缀', suffix: '后缀', regex: '正则', cidr: '网段', in: '属于'};
const ruleActionTag = a => ({allow: '<span class="tag green">放行</span>', block: '<span class="tag red">拦截</span>', captcha: '<span class="tag orange">人机验证</span>', log: '<span class="tag blue">观察</span>', redirect: '<span class="tag violet">重定向</span>', rate_limit: '<span class="tag orange">接口限流</span>'}[a] || esc(a));
function condSummary(r) {
  let cs = []; try { cs = JSON.parse(r.conditions || '[]'); } catch {}
  const joiner = r.logic === 'or' ? ' 或 ' : ' 且 ';
  return cs.map(c => `${FIELD_LABEL[c.field] || c.field}${c.name ? '[' + c.name + ']' : ''} ${OP_LABEL[c.op] || c.op} ${c.value}`).join(joiner) || '无条件';
}
async function rules() {
  const m = $('#main');
  m.innerHTML = pageHead('自定义规则', '按 IP/路径/URL/方法/请求头/参数/地域精细匹配 · 支持影子评估与历史回放',
    `<button class="btn ghost" onclick="openRuleReplay()">历史回放</button>
     <button class="btn ghost" id="shadow-refresh" onclick="refreshShadowStats()">${ico('refresh')}刷新影子统计</button>
     <button class="btn" onclick="ruleForm()">${ico('plus')}添加规则</button>`) + `
  <div class="panel table-panel"><table>
  <thead><tr><th>名称</th><th>作用站点</th><th>优先级</th><th>匹配条件</th><th>动作</th><th>状态</th><th>影子统计（命中 / 评估 / 最近命中）</th><th>操作</th></tr></thead>
  <tbody id="rule-body"></tbody></table></div>
  <p class="hint" style="margin-top:10px">优先级数值越小越先匹配。接口限流在访问规则之后评估，命中时使用独立的客户端额度，其他请求使用站点 CC 设置。影子模式和历史回放统计条件命中。放行规则仍需通过已启用的站点认证。</p>`;
  try {
    const [list, sites, shadows] = await Promise.all([api('/api/rules'), api('/api/sites'), api('/api/rules/shadow')]);
    if (!$('#rule-body')) return;
    ruleSites = sites; ruleCache = list; shadowCache = shadows || [];
    renderRuleRows();
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}
function renderRuleRows() {
  const body = $('#rule-body');
  if (!body) return;
  const nameOf = id => id === 0 ? '<span class="tag orange">全局</span>' : esc((ruleSites.find(s => s.id === id) || {}).domain || ('站点#' + id));
  body.innerHTML = ruleCache.length ? ruleCache.map(r => {
    const stats = shadowCache.filter(s => s.rule_id === r.id);
    const matched = stats.reduce((n, s) => n + (+s.matched || 0), 0);
    const evaluated = stats.reduce((n, s) => n + (+s.evaluated || 0), 0);
    const lastHit = stats.reduce((last, s) => s.last_hit && s.last_hit > last ? s.last_hit : last, '');
    const state = !r.enabled ? '<span class="tag off">停用</span>' : r.shadow ? '<span class="tag orange">影子</span>' : '<span class="tag on">生效</span>';
    const shadowText = r.shadow ? `<span class="mono">${fmtN(matched)} / ${fmtN(evaluated)}</span><div class="hint">最近命中：${esc(lastHit || '-')}</div>` : '<span class="hint">—</span>';
    return `<tr>
      <td>${esc(r.name)}</td><td>${nameOf(r.site_id)}</td><td class="mono">${r.priority}</td>
      <td class="url-cell" title="${esc(condSummary(r))}">${esc(condSummary(r))}</td>
      <td>${ruleActionTag(r.action)}${r.action === 'rate_limit' ? `<div class="hint">${esc(rateRuleSummary(r.action_param))}</div>` : ''}</td><td>${state}</td><td>${shadowText}</td>
      <td><button class="btn ghost sm" onclick="editRule(${r.id})">编辑</button>
          <button class="btn ghost sm" onclick="openRuleReplay(${r.id})">回放</button>
          <button class="btn danger sm" onclick="delRule(${r.id})">删除</button></td></tr>`;
  }).join('') : emptyHTML(8, '暂无自定义规则');
}
async function refreshShadowStats() {
  const btn = $('#shadow-refresh');
  if (btn) btn.disabled = true;
  try {
    const stats = await api('/api/rules/shadow');
    shadowCache = stats || [];
    renderRuleRows();
    toast('影子统计已刷新');
  } catch (e) { toast(e.message, true); }
  finally { if (btn) btn.disabled = false; }
}
function editRule(id) { const r = ruleCache.find(x => x.id === id); if (r) ruleForm(r); }
function ruleOperatorOptions(field, selected) {
  const operators = field === 'city' ? ['eq', 'ne'] : Object.keys(OP_LABEL);
  return operators.map(op => `<option value="${op}" ${selected === op ? 'selected' : ''}>${OP_LABEL[op]}</option>`).join('');
}
function condRowHTML(c) {
  c = c || {field: 'path', op: 'prefix', value: '', name: ''};
  const fopts = Object.keys(FIELD_LABEL).map(f => `<option value="${f}" ${c.field === f ? 'selected' : ''}>${FIELD_LABEL[f]}</option>`).join('');
  const oopts = ruleOperatorOptions(c.field, c.op);
  const showName = c.field === 'header' || c.field === 'param';
  return `<div class="cond-row">
    <select class="c-field" onchange="condFieldChange(this)">${fopts}</select>
    <select class="c-op">${oopts}</select>
    <input class="c-name" placeholder="名称" value="${esc(c.name || '')}" style="${showName ? '' : 'display:none'}">
    <input class="c-value" placeholder="值" value="${esc(c.value || '')}">
    <button class="btn danger sm" type="button" onclick="this.closest('.cond-row').remove()">×</button>
  </div>`;
}
function addCondRow() { $('#r-conds').insertAdjacentHTML('beforeend', condRowHTML()); }
function condFieldChange(sel) {
  const show = sel.value === 'header' || sel.value === 'param';
  const row = sel.closest('.cond-row');
  row.querySelector('.c-name').style.display = show ? '' : 'none';
  const op = row.querySelector('.c-op');
  op.innerHTML = ruleOperatorOptions(sel.value, op.value);
}
function autoShieldParams(param) {
  if (!param?.trimStart().startsWith('{')) return null;
  try {
    const config = JSON.parse(param);
    return config.mode === 'auto' ? config : null;
  } catch { return null; }
}
function rateRuleSummary(param) {
  const auto = autoShieldParams(param);
  if (auto) return `自动加盾 · ${auto.trigger} 请求 / 10 秒`;
  return `${(param || '').split(',')[0].trim()} 请求/秒`;
}
function toggleActionParam() {
  const a = $('#r-action').value, row = $('#r-param-row'), label = $('#r-param-label');
  $('#r-rate-row').classList.toggle('hidden', a !== 'rate_limit');
  $('#r-rate-mode-row').classList.toggle('hidden', a !== 'rate_limit');
  $('#r-auto-shield').classList.toggle('hidden', a !== 'rate_limit' || $('#r-rate-mode').value !== 'auto');
  if (a === 'redirect') { row.style.display = ''; label.textContent = '重定向目标（/ 站内路径或 http(s) 地址）'; }
  else if (a === 'block') { row.style.display = ''; label.textContent = '拦截原因（可选）'; }
  else { row.style.display = 'none'; }
}
function changeRateMode() {
  if ($('#r-rate-mode').value === 'auto') {
    const rows = $('#r-conds').querySelectorAll('.cond-row');
    if (rows.length === 1 && rows[0].querySelector('.c-field').value === 'path' &&
        rows[0].querySelector('.c-op').value === 'prefix' && !rows[0].querySelector('.c-value').value) {
      rows[0].querySelector('.c-op').value = 'eq';
      rows[0].querySelector('.c-value').placeholder = '/api/login';
      $('#r-conds').insertAdjacentHTML('beforeend', condRowHTML({field: 'method', op: 'eq', value: 'POST'}));
    }
  }
  toggleActionParam();
}
function ruleForm(r, incident = null) {
  r = r || {name: '', site_id: 0, priority: 100, logic: 'and', conditions: '[]', action: 'block', action_param: '', enabled: true, shadow: true, note: ''};
  const auto = r.action === 'rate_limit' ? autoShieldParams(r.action_param) : null;
  const [rate, burst] = auto ? [auto.rate, auto.burst || ''] :
    (r.action === 'rate_limit' ? (r.action_param || '').split(',').map(s => s.trim()) : []);
  let cs = []; try { cs = JSON.parse(r.conditions || '[]'); } catch {}
  if (!cs.length) cs = [{field: 'path', op: 'prefix', value: '', name: ''}];
  const opts = ['<option value="0">全局（所有站点）</option>'].concat(
    ruleSites.map(s => `<option value="${s.id}" ${r.site_id === s.id ? 'selected' : ''}>${esc(s.domain)}</option>`)).join('');
  $('#modal-root').innerHTML = `<div class="modal-mask ${incident ? 'ops-drawer-mask' : ''}" onclick="if(event.target===this)closeModal()"><section class="modal ${incident ? 'ops-drawer' : ''}" role="dialog" aria-modal="true" aria-labelledby="rule-editor-title">
  ${incident ? `<header class="ops-banner"><div><h3 id="rule-editor-title">从日志创建规则</h3><code>${esc(incident.method)} ${esc(incident.uri)}</code></div>
    <button class="btn ghost sm" type="button" onclick="closeModal()">关闭</button></header>` : `<h3 id="rule-editor-title">${r.id ? '编辑自定义规则' : '添加自定义规则'}</h3>`}
  <div class="form-grid">
    <div class="form-row"><label>规则名称</label><input id="r-name" value="${esc(r.name)}"></div>
    <div class="form-row"><label>作用站点</label><select id="r-site">${opts}</select></div>
  </div>
  <div class="form-grid">
    <div class="form-row"><label>优先级（越小越先）</label><input id="r-priority" type="number" min="0" max="100000" value="${r.priority}"></div>
    <div class="form-row"><label>条件逻辑</label><select id="r-logic">
      <option value="and" ${r.logic !== 'or' ? 'selected' : ''}>全部满足（AND）</option>
      <option value="or" ${r.logic === 'or' ? 'selected' : ''}>任一满足（OR）</option></select></div>
  </div>
  <div class="form-row"><label>匹配条件</label><div id="r-conds">${cs.map(condRowHTML).join('')}</div>
    <button id="ops-add-condition" class="btn ghost sm" type="button" onclick="addCondRow()" style="margin-top:8px">${ico('plus')}添加条件</button></div>
  <div class="form-grid">
    <div class="form-row"><label>动作</label><select id="r-action" onchange="toggleActionParam()">
      <option value="block" ${r.action === 'block' ? 'selected' : ''}>拦截（403）</option>
      <option value="allow" ${r.action === 'allow' ? 'selected' : ''}>放行（跳过检测）</option>
      <option value="captcha" ${r.action === 'captcha' ? 'selected' : ''}>人机验证</option>
      <option value="log" ${r.action === 'log' ? 'selected' : ''}>观察（仅记录）</option>
      <option value="rate_limit" ${r.action === 'rate_limit' ? 'selected' : ''}>接口限流（429）</option>
      <option value="redirect" ${r.action === 'redirect' ? 'selected' : ''}>重定向（302）</option></select></div>
    <div class="form-row" id="r-param-row"><label id="r-param-label">拦截原因（可选）</label><input id="r-param" value="${esc(r.action === 'rate_limit' ? '' : r.action_param || '')}"></div>
  </div>
  <div class="form-row hidden" id="r-rate-mode-row"><label for="r-rate-mode">限流模式</label><select id="r-rate-mode" onchange="changeRateMode()">
    <option value="fixed">固定限流</option><option value="auto" ${auto ? 'selected' : ''}>自动加盾</option>
  </select></div>
  <div class="form-grid hidden" id="r-rate-row">
    <div class="form-row"><label for="r-rate">每个客户端每秒请求数</label><input id="r-rate" type="number" min="1" max="1000000" step="1" value="${esc(rate ?? 10)}"></div>
    <div class="form-row"><label for="r-burst">突发容量（留空时同速率）</label><input id="r-burst" type="number" min="0" max="1000000" step="1" value="${esc(burst ?? '')}"></div>
  </div>
  <div class="hidden" id="r-auto-shield">
    <div class="hint">请选择一个站点，并设置「路径等于」和「请求方法等于」两个条件（AND）。按客户端 IP 分别统计，连续 3 个 10 秒窗口达到触发阈值时开启限流。关闭影子模式后执行。</div>
    <div class="form-grid">
      <div class="form-row"><label for="r-shield-trigger">触发阈值（每 10 秒请求数）</label><input id="r-shield-trigger" type="number" min="1" max="10000000" required value="${esc(auto?.trigger ?? 100)}"></div>
      <div class="form-row"><label for="r-shield-recover">恢复阈值（每 10 秒最多请求数）</label><input id="r-shield-recover" type="number" min="0" max="9999999" required value="${esc(auto?.recover ?? 30)}"></div>
      <div class="form-row"><label for="r-shield-hold">最短加盾时间（秒）</label><input id="r-shield-hold" type="number" min="10" max="3600" required value="${esc(auto?.hold_seconds ?? 120)}"></div>
      <div class="form-row"><label for="r-shield-quiet">持续低于或等于恢复阈值的时间（秒）</label><input id="r-shield-quiet" type="number" min="10" max="3600" step="10" required value="${esc(auto?.quiet_seconds ?? 60)}"></div>
    </div>
  </div>
  <label class="check"><input id="r-enabled" type="checkbox" ${r.enabled ? 'checked' : ''}> 启用规则</label>
  <label class="check"><input id="r-shadow" type="checkbox" ${r.shadow ? 'checked' : ''} ${incident ? 'disabled' : ''}> 影子模式（仅匹配统计，不执行动作；新建规则默认启用）</label>
  <div class="form-row"><label>备注</label><input id="r-note" value="${esc(r.note || '')}"></div>
  ${incident ? incidentSimulationPanel(incident) : ''}
  <div class="modal-actions">${incident ? '<output id="ops-sim-result" class="ops-status ops-sim-result" aria-live="polite">待试跑</output>' : ''}
  <button class="btn ghost" onclick="closeModal()">取消</button>
  ${incident ? '<button class="btn ghost ops-action" id="ops-sim-run" type="button">试跑规则</button>' : `<button class="btn ghost" onclick="replayDraftFromForm(${r.id || 0})">用当前草稿回放</button>`}
  <button class="btn ${incident ? 'ops-primary' : ''}" onclick="saveRule(${r.id || 0},this)">${incident ? '保存为影子规则' : '保存'}</button></div>
  </section></div>`;
  toggleActionParam();
  if (incident) wireIncidentSimulation($('.ops-drawer'), incident);
}
function readRuleForm(id = 0) {
  const conds = [...document.querySelectorAll('#r-conds .cond-row')].map(row => ({
    field: row.querySelector('.c-field').value, op: row.querySelector('.c-op').value,
    name: row.querySelector('.c-name').value.trim(), value: row.querySelector('.c-value').value,
  })).filter(c => c.value !== '' || c.op === 'eq' || c.op === 'ne');
  if (!conds.length) { toast('请至少填写一个有效匹配条件', true); return null; }
  const action = $('#r-action').value;
  let actionParam = $('#r-param').value.trim();
  if (action === 'rate_limit') {
    const rate = $('#r-rate'), burst = $('#r-burst');
    if (!rate.value || !rate.checkValidity() || !burst.checkValidity()) {
      toast('请输入有效的每秒速率和突发容量', true);
      return null;
    }
    actionParam = burst.value ? rate.valueAsNumber + ',' + burst.valueAsNumber : String(rate.valueAsNumber);
    if ($('#r-rate-mode').value === 'auto') {
      if (!+$('#r-site').value || $('#r-logic').value !== 'and' || conds.length !== 2 ||
          !conds.some(c => c.field === 'path' && c.op === 'eq' && c.value.startsWith('/') && !/[?#]/.test(c.value)) ||
          !conds.some(c => c.field === 'method' && c.op === 'eq' && /^[A-Z][A-Z0-9_-]*$/i.test(c.value.trim()))) {
        toast('请选择一个站点，并设置精确路径和请求方法（AND）', true);
        return null;
      }
      const trigger = $('#r-shield-trigger'), recover = $('#r-shield-recover');
      const hold = $('#r-shield-hold'), quiet = $('#r-shield-quiet');
      if (![trigger, recover, hold, quiet].every(input => input.checkValidity()) || recover.valueAsNumber >= trigger.valueAsNumber) {
        toast('请检查加盾参数，恢复阈值须低于触发阈值，恢复时间须为 10 秒的倍数', true);
        return null;
      }
      actionParam = JSON.stringify({
        mode: 'auto', rate: rate.valueAsNumber, burst: burst.value ? burst.valueAsNumber : 0,
        trigger: trigger.valueAsNumber, recover: recover.valueAsNumber,
        hold_seconds: hold.valueAsNumber, quiet_seconds: quiet.valueAsNumber,
      });
    }
  }
  const body = {
    id, name: $('#r-name').value.trim(), site_id: +$('#r-site').value || 0,
    priority: +$('#r-priority').value || 0, logic: $('#r-logic').value,
    conditions: JSON.stringify(conds), action,
    action_param: actionParam, enabled: $('#r-enabled').checked,
    shadow: $('#r-shadow').checked, note: $('#r-note').value.trim(),
  };
  if (!body.name) { toast('请填写规则名称', true); return null; }
  return body;
}
async function saveRule(id, button) {
  const body = readRuleForm(id);
  if (!body) return;
  const incident = button?.closest('.ops-drawer');
  if (incident) body.shadow = true;
  const previous = ruleCache.find(r => r.id === id);
  if (previous && previous.shadow && !body.shadow && !confirm('确认将影子规则切换为真实执行？启用后，匹配请求将执行该规则动作。')) return;
  if (button) button.disabled = true;
  try {
    await api('/api/rules' + (id ? '/' + id : ''), {method: id ? 'PUT' : 'POST', body});
    if (!incident || incident.isConnected) closeModal();
    toast(body.shadow ? '影子规则已保存，仅进行评估统计' : '规则已保存，即时生效');
    if (!incident) rules();
  } catch (e) { toast(e.message, true); }
  finally { if (button?.isConnected) button.disabled = false; }
}
async function delRule(id) {
  if (!confirm('确认删除该自定义规则？')) return;
  try { await api('/api/rules/' + id, {method: 'DELETE'}); toast('已删除'); rules(); }
  catch (e) { toast(e.message, true); }
}

let replayChoices = [];
let replayReturnRule = null;
const replayLocalTime = d => {
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
};
function openRuleReplay(id) {
  if (!ruleCache.length) return toast('请先创建自定义规则，或在规则编辑表单中使用当前草稿回放', true);
  replayReturnRule = null;
  showRuleReplay(false, id);
}
function replayDraftFromForm(id) {
  const draft = readRuleForm(id);
  if (!draft) return;
  replayReturnRule = {...draft};
  showRuleReplay(true, id);
}
function showRuleReplay(isDraft, selectedID) {
  replayChoices = isDraft ? [replayReturnRule] : ruleCache;
  let selected = Math.max(0, replayChoices.findIndex(r => r.id === selectedID));
  if (isDraft) selected = 0;
  const now = new Date(), from = new Date(now.getTime() - 24 * 3600 * 1000);
  const chooser = isDraft
    ? `<input value="${esc(replayChoices[0].name)}（未保存草稿）" readonly>`
    : `<select id="replay-rule" onchange="clearReplayResult()">${replayChoices.map((r, i) => `<option value="${i}" ${i === selected ? 'selected' : ''}>${esc(r.name)} · ${r.site_id === 0 ? '全局' : '站点#' + r.site_id}</option>`).join('')}</select>`;
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeRuleReplay()"><div class="modal modal-wide" role="dialog" aria-modal="true" aria-label="历史回放">
  <h3>历史回放${isDraft ? ' · 当前规则草稿' : ''}</h3>
  <p class="hint">仅回放攻击日志中已记录的安全事件，不含请求 header/body，也不是全量正常流量；回放不会保存草稿或执行规则动作。</p>
  <div class="form-row"><label>回放规则</label>${chooser}</div>
  <div class="form-grid">
    <div class="form-row"><label>开始时间</label><input id="replay-from" type="datetime-local" value="${replayLocalTime(from)}"></div>
    <div class="form-row"><label>结束时间</label><input id="replay-to" type="datetime-local" value="${replayLocalTime(now)}"></div>
  </div>
  <div class="form-grid">
    <div class="form-row"><label>扫描上限 limit（1–10000）</label><input id="replay-limit" type="number" min="1" max="10000" value="1000"></div>
    <div class="form-row"><label>样本上限 sample_limit（1–100）</label><input id="replay-sample-limit" type="number" min="1" max="100" value="20"></div>
  </div>
  <div class="form-grid">
    <div class="form-row"><label>域名（可选）</label><input id="replay-domain" placeholder="example.com"></div>
    <div class="form-row"><label>客户端 IP（可选）</label><input id="replay-ip" placeholder="192.0.2.1"></div>
  </div>
  <div class="form-row"><label>原攻击动作（可选）</label><input id="replay-action" placeholder="如 waf、cc、custom"></div>
  <div class="modal-actions"><button class="btn ghost" onclick="closeRuleReplay()">${isDraft ? '返回规则草稿' : '关闭'}</button>
  <button class="btn" id="replay-run" onclick="runRuleReplay()">开始回放</button></div>
  <div id="replay-result" style="margin-top:14px"></div>
  </div></div>`;
}
function clearReplayResult() { const el = $('#replay-result'); if (el) el.textContent = ''; }
function closeRuleReplay() {
  if (replayReturnRule) {
    const draft = replayReturnRule;
    replayReturnRule = null;
    ruleForm(draft);
  } else closeModal();
}
async function runRuleReplay() {
  const select = $('#replay-rule');
  const rule = replayChoices[select ? +select.value : 0];
  if (!rule) return toast('请选择回放规则', true);
  const timeValue = id => {
    const raw = $(id).value;
    return raw && raw.length === 16 ? raw + ':00' : raw;
  };
  const body = {
    rule, from: timeValue('#replay-from'), to: timeValue('#replay-to'),
    limit: +$('#replay-limit').value || 1000, sample_limit: +$('#replay-sample-limit').value || 20,
    domain: $('#replay-domain').value.trim(), ip: $('#replay-ip').value.trim(), action: $('#replay-action').value.trim(),
  };
  const btn = $('#replay-run'), result = $('#replay-result');
  if (btn) { btn.disabled = true; btn.textContent = '回放中…'; }
  if (result) result.textContent = '正在扫描攻击日志…';
  try {
    const d = await api('/api/rules/replay', {method: 'POST', body});
    renderReplayResult(d);
  } catch (e) {
    if (result) result.textContent = '回放失败：' + e.message;
    toast(e.message, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '开始回放'; }
  }
}
function renderReplayResult(d) {
  const box = $('#replay-result');
  if (!box) return;
  const resultTag = value => {
    const item = {
      matched: ['red', '命中'], not_matched: ['green', '未命中'],
      indeterminate: ['orange', '无法确定'], invalid: ['off', '无效'],
    }[value];
    return item ? `<span class="tag ${item[0]}">${item[1]}</span>` : `<span class="tag">${esc(value)}</span>`;
  };
  const samples = Array.isArray(d.samples) ? d.samples : [];
  box.innerHTML = `<div class="panel" style="padding:12px">
    <div class="toolbar" style="margin-bottom:10px">
      <span class="tag red">命中 ${fmtN(d.matched)}</span><span class="tag green">未命中 ${fmtN(d.not_matched)}</span>
      <span class="tag orange">无法确定 ${fmtN(d.indeterminate)}</span><span class="tag off">无效 ${fmtN(d.invalid)}</span>
      ${d.truncated ? '<span class="tag orange">已达到扫描上限</span>' : ''}
      <span class="hint">扫描 ${fmtN(d.scanned)} 条</span></div>
    <p class="hint">时间 ${esc(d.from || '-')} 至 ${esc(d.to || '-')} · 域名 ${esc(d.domain || '全部')} · IP ${esc(d.ip || '全部')} · 动作 ${esc(d.action || '全部')}</p>
    <p class="hint">回放使用已留存的攻击日志，请求头和请求体不可用。${d.truncated ? '可缩小范围后重试。' : ''}</p>
    <table><thead><tr><th>回放结果</th><th>时间</th><th>站点 / IP</th><th>方法 / URI</th><th>原动作 / 描述</th></tr></thead><tbody>
    ${samples.length ? samples.map(s => {
      const l = s.log || {};
      return `<tr><td>${resultTag(s.result)}</td><td class="mono">${esc(l.ts)}</td>
        <td>${esc(l.domain)}<div class="hint mono">${esc(l.client_ip)}</div></td>
        <td>${esc(l.method)}<div class="url-cell mono" title="${esc(l.url)}">${esc(l.url)}</div></td>
        <td class="attack-description-cell">${actionTag(l.action, l.rule_id)}${attackDescriptionCell(l)}</td></tr>`;
    }).join('') : emptyHTML(5, '暂无回放样本')}
    </tbody></table></div>`;
}

/* ---------------- IP 信誉（本地攻击历史自动封禁） ---------------- */
const INTEL_SECRET_KEYS = ['intel_api_key', 'intel_api_url'];
const ALERT_SECRET_KEYS = ['alert_webhook', 'alert_dingtalk', 'alert_wecom'];

function secretField(key, label) {
  return `<div class="form-row">
    <label for="secret-${key}">${label}</label>
    <input id="secret-${key}" type="password" autocomplete="new-password" spellcheck="false" placeholder="输入新值">
    <label class="check"><input id="clear-${key}" type="checkbox" disabled> 清除已保存的值</label>
  </div>`;
}

function setSecretField(key, configured) {
  const field = $('#secret-' + key);
  const clear = $('#clear-' + key);
  field.value = '';
  field.dataset.configured = String(configured);
  field.placeholder = configured ? '已配置，留空保留' : '未配置';
  clear.checked = false;
  clear.disabled = !configured;
}

function readSecretFields(keys) {
  const values = {};
  for (const key of keys) {
    const value = $('#secret-' + key).value.trim();
    if ($('#clear-' + key).checked) values[key] = '';
    else if (value) values[key] = value;
  }
  return values;
}

/* ---------------- 安全设置 ---------------- */
async function settings() {
  const m = $('#main');
  m.innerHTML = pageHead('安全设置', '语义检测引擎 · IP 地域 地域策略 · 拦截页定制 · 日志保留与账户安全') + `
  <div class="panel"><h3>语义检测引擎（抗混淆绕过）</h3>
    <div class="toolbar">
      <select id="sem-mode"><option value="observe">观察模式（仅记录，不拦截）</option><option value="block">拦截模式</option><option value="off">关闭</option></select>
      <button class="btn" onclick="saveSemantic()">保存</button>
    </div>
    <p class="hint">对请求做递归解码 / 全角还原 / JS 转义还原 / 注释折叠 / Base64 还原后，进行 SQL 语法级、XSS 上下文级、文件包含/SSRF 与代码注入评分，可识别双重编码、全角字符、注释分隔等 CRS 易漏报的混淆载荷。建议先以观察模式运行，在攻击日志中确认无误报后再切换拦截模式；命中规则 100200-100203 支持规则调优豁免。</p>
  </div>
  <div class="panel"><h3>地理位置访问控制（IP 地域）</h3>
    <div class="toolbar">
      <select id="geo-mode"><option value="off">关闭</option><option value="block">禁止指定国家/地区访问</option><option value="allow">仅允许指定国家/地区访问</option></select>
      <input id="geo-countries" placeholder="ISO 地区代码，逗号分隔，如 CN,HK,MO,TW,US" style="min-width:min(100%,280px)">
      <button class="btn" onclick="saveGeo()">保存</button>
      <span id="geo-status" class="hint"></span>
    </div>
    <p class="hint">启用地域限制前，将 dbip-country-lite.mmdb 放到数据目录并重启 WAF。策略按离线库返回的 ISO 3166-1 alpha-2 代码精确匹配。CN 表示中国大陆，香港 HK、澳门 MO、台湾 TW 需分别填写，例如 CN,HK,MO,TW。</p>
  </div>
  <div class="panel"><h3>可信代理（真实客户端 IP 解析）</h3>
    <div class="toolbar">
      <input id="trusted-proxies" placeholder="可信代理 IP/CIDR，逗号分隔，如 10.0.0.0/8,192.168.1.5" style="min-width:min(100%,320px)">
      <button class="btn" onclick="saveTrusted()">保存</button>
    </div>
    <p class="hint">仅填写实际前置代理的 IP 或 CIDR。公网入口须清理客户端自带的 X-Forwarded-For 和 X-Real-IP，并用连接来源重建转发头。WAF 从右向左检查完整的 X-Forwarded-For 链，无法识别客户端时使用直连 IP。没有 X-Forwarded-For 时才接受可信代理提供的单个 X-Real-IP。留空则始终使用直连 IP。</p>
  </div>
  <div class="panel"><h3>告警通知（攻击激增推送）</h3>
    <a class="ops-link" href="#/alerts">配置告警订阅与查看投递</a>
    <div class="toolbar">
      <select id="alert-enabled"><option value="off">关闭</option><option value="on">启用</option></select>
      <label class="toolbar-field"><span class="hint">阈值（次）</span><input id="alert-threshold" type="number" min="1"></label>
      <label class="toolbar-field"><span class="hint">窗口（秒）</span><input id="alert-window" type="number" min="10"></label>
      <label class="toolbar-field"><span class="hint">冷却（秒）</span><input id="alert-cooldown" type="number" min="10"></label>
    </div>
    <div class="form-grid">
      ${secretField('alert_webhook', '通用 Webhook（POST JSON）')}
      ${secretField('alert_dingtalk', '钉钉机器人 Webhook')}
      ${secretField('alert_wecom', '企业微信机器人 Webhook')}
    </div>
    <div style="margin-top:12px;display:flex;gap:10px"><button class="btn" onclick="saveAlert()">保存</button>
    <button class="btn ghost" onclick="testAlert()">发送测试</button></div>
    <p class="hint">启用后，窗口内攻击事件数达到阈值即向已配置通道推送告警，冷却期内不重复发送。钉钉/企业微信填群机器人 Webhook；通用 Webhook 接收 {event,message,count,window,threshold,ts} JSON。修改即时生效。</p>
  </div>
  <div class="panel"><h3>自定义拦截页面</h3>
    <p class="hint" style="margin-bottom:10px">支持占位符：{{REQ_ID}} {{REASON}} {{CLIENT_IP}} {{DOMAIN}} {{TIME}} {{RULE_ID}}，留空使用默认页面。</p>
    <textarea id="block-page" disabled style="width:100%;min-height:180px;font-family:var(--mono);font-size:12px"></textarea>
    <div style="margin-top:12px;display:flex;gap:10px"><button class="btn" id="block-save" disabled onclick="saveBlockPage()">保存</button>
    <button class="btn ghost" id="block-preview" disabled onclick="previewBlock()">预览</button>
    <button class="btn ghost" id="block-retry" hidden>重新读取拦截页</button></div>
    <p id="block-status" role="status" class="hint">正在读取拦截页…</p>
  </div>
  <div class="panel"><h3>Bot 来源和行为</h3>
    <label class="check"><input id="bot-verify-crawlers" type="checkbox">使用官方网段验证 Googlebot 和 Bingbot</label>
    <div class="toolbar">
      <label class="hint" for="bot-path-limit">每个客户端 10 秒内的新路径数</label>
      <input id="bot-path-limit" type="number" min="0" max="128" step="1">
      <button class="btn" id="bot-policy-save">保存</button>
    </div>
    <p class="hint">适用于启用了 Bot 防护的站点。路径数设为 0 时关闭行为判定。已验证的爬虫免于新路径限额。</p>
    <p class="hint" id="bot-crawler-sources"></p>
  </div>
  <div class="grid2">
    <div class="panel"><h3>日志保留</h3>
      <div class="toolbar"><input id="retention" type="number" min="1" style="width:100px"> 天
      <button class="btn" onclick="saveRetention()">保存</button></div>
    </div>
    <div class="panel"><h3>修改管理密码</h3>
      <div class="form-row"><input id="pw-old" type="password" placeholder="原密码" style="width:100%"></div>
      <div class="form-row"><input id="pw-new" type="password" placeholder="新密码（至少 8 位，含字母和数字）" style="width:100%"></div>
      <button class="btn" onclick="changePass()">修改密码</button>
    </div>
  </div>
  <div class="panel"><h3>请求体缓冲上限</h3>
    <div class="toolbar">
      <label class="toolbar-field"><span class="hint">上限（KB）</span><input id="body-inspect-kb" type="number" min="64" max="102400"></label>
      <button class="btn" onclick="saveBodyInspect()">保存</button>
    </div>
    <p class="hint">默认 2048 KB，范围 64–102400 KB。通用请求体大小还受完整送检上限约束。</p>
  </div>
  <div class="panel"><h3>请求体完整送检上限</h3>
    <div class="toolbar">
      <label class="toolbar-field"><span class="hint">送检（KB）</span><input id="body-scan-kb" type="number" min="16" max="1024"></label>
      <button class="btn" onclick="saveBodyScan()">保存</button>
    </div>
    <p class="hint">默认 16 KB，范围 16–1024 KB。通用上限取两项上限的较小值。大文件接口可在「防护站点 → 上传策略」配置。超限返回 413，压缩请求体返回 415。</p>
  </div>
  <div class="panel"><h3>允许的请求体 Content-Type</h3>
    <div class="toolbar">
      <input id="allowed-ct" type="text" placeholder="例如 text/plain,application/octet-stream" style="flex:1">
      <button class="btn" onclick="saveAllowedCT()">保存</button>
    </div>
    <p class="hint">默认已允许：x-www-form-urlencoded、multipart/form-data、multipart/related、text/xml、application/xml、application/soap+xml、application/json、application/cloudevents+json、application/cloudevents-batch+json。若业务提交 text/plain 等类型请求体被拦截（规则 920420 请求体类型不受支持），在此追加即可放行该类型。逗号分隔，最多 32 项；保存会重建检测引擎（约 1 秒）并即时生效，追加的类型越多、可绕过的协议面越宽，按需最小化。</p>
  </div>`;
  const semanticMode = $('#sem-mode');
  const retention = $('#retention');
  let retentionEdited = false;
  retention.oninput = () => { retentionEdited = true; };
  const request = api('/api/settings');
  const editor = $('#block-page');
  const retry = $('#block-retry');
  async function loadTemplate(settingsRequest) {
    retry.hidden = true;
    $('#block-status').textContent = '正在读取拦截页…';
    try {
      const data = await settingsRequest;
      if (!editor.isConnected) return;
      if (typeof data?.block_page !== 'string') throw new Error('响应缺少模板');
      editor.value = data.block_page;
      editor.disabled = $('#block-save').disabled = $('#block-preview').disabled = false;
      $('#block-status').textContent = '';
    } catch (e) {
      if (!editor.isConnected || e.message === '未登录') return;
      $('#block-status').textContent = '无法读取拦截页：' + e.message;
      retry.hidden = false;
    }
  }
  retry.onclick = () => loadTemplate(api('/api/settings'));
  void loadTemplate(request);
  try {
    const s = await request;
    if (!semanticMode.isConnected) return;
    semanticMode.value = s.semantic_mode || 'observe';
    $('#geo-mode').value = s.geoip_mode || 'off';
    $('#geo-countries').value = s.geoip_countries || '';
    $('#geo-status').textContent = s.geoip_available === 'true' ? 'IP 地域 库已加载' : 'IP 地域 库未加载，功能不可用';
    $('#trusted-proxies').value = s.trusted_proxies || '';
    if (!retentionEdited && !retention.value) retention.value = s.log_retention_days || 30;
    $('#alert-enabled').value = s.alert_enabled || 'off';
    $('#alert-threshold').value = s.alert_threshold || 50;
    $('#alert-window').value = s.alert_window || 60;
    $('#alert-cooldown').value = s.alert_cooldown || 300;
    for (const key of ALERT_SECRET_KEYS) setSecretField(key, s[key + '_configured'] === 'true');
    $('#body-inspect-kb').value = s.body_inspect_kb || 2048;
    $('#body-scan-kb').value = s.body_scan_kb || 16;
    $('#allowed-ct').value = s.allowed_content_types || '';
    $('#bot-verify-crawlers').checked = s.bot_verify_crawlers === 'on';
    $('#bot-path-limit').value = s.bot_path_limit || '0';
    renderCrawlerSources(s);
    $('#bot-policy-save').onclick = saveBotPolicy;
  } catch (e) { if (semanticMode.isConnected && e.message !== '未登录') toast(e.message, true); }
}

async function saveBotPolicy() {
  try {
    await api('/api/settings', {method: 'PUT', body: {
      bot_verify_crawlers: $('#bot-verify-crawlers').checked ? 'on' : 'off',
      bot_path_limit: $('#bot-path-limit').value,
    }});
    toast('Bot 策略已保存');
    renderCrawlerSources(await api('/api/settings'));
  } catch (e) { toast(e.message, true); }
}

function renderCrawlerSources(config) {
  const target = $('#bot-crawler-sources');
  if (!target) return;
  target.textContent = config.bot_verify_crawlers === 'on' ?
    (config.bot_crawler_sources ? '已加载官方网段：' + config.bot_crawler_sources : '官方网段未就绪，暂按 UA 识别') : '来源验证已关闭';
}

async function initProgramUpdate(panel, showRunningVersion = () => {}) {
  const account = currentAccount;
  const check = panel.querySelector('[data-update-check]');
  const install = panel.querySelector('[data-update-install]');
  const source = panel.querySelector('select');
  const feedback = panel.querySelector('[role=status]');
  const lastResult = panel.querySelector('[data-update-last-result]');
  const retirement = panel.querySelector('[data-upgrade-retirement]');
  const refresh = panel.querySelector('[data-upgrade-refresh]');
  const active = () => panel.isConnected && currentAccount === account;
  const pendingKey = 'niubwaf.program-update.pending';
  const preferred = preferredUpdateSource();
  if (preferred) source.value = preferred;
  const current = panel.querySelector('[data-update-current]');
  let capabilities, release, busy = false, queued = false, refreshing = false;
  // Allow the audit worker to publish its final observation after the service timeout.
  const observationDeadline = () => Date.now() + ((capabilities.observation_seconds || 23 * 60) + 30) * 1000;
  const mismatchMessage = (target, running) => '升级至 ' + target + ' 尚未确认，当前响应版本为 ' + (running || '未知') + '。';
  const resultMessage = (state, version, running) => ({
    succeeded: running === version ? '已升级至 ' + version + (capabilities?.restart_required ? '，Windows 服务已重新启动。' : '，新进程已接管并通过健康检查。') : mismatchMessage(version, running),
    version_mismatch: mismatchMessage(version, running),
    rolled_back: '升级未通过验证，已自动回滚并恢复服务。',
    rollback_failed: '升级失败，自动回滚未通过验证，请查看服务器日志。',
    failed: '未能完成升级，请检查服务器的升级任务日志。',
  })[state];
  const updateRunningVersion = version => {
    if (typeof version !== 'string' || !version) return;
    if (current.textContent !== version || release?.version === version) release = null;
    current.textContent = version;
    showRunningVersion(version);
  };
  const render = () => {
    check.disabled = busy || queued || refreshing || !capabilities?.can_check;
    install.disabled = busy || queued || refreshing || !capabilities?.can_install || !release?.can_apply;
    install.textContent = release?.can_apply ? '升级至 ' + release.version : '立即升级';
    source.disabled = busy || queued;
    if (refresh) refresh.disabled = busy || queued || refreshing;
  };
  const loadCapabilities = async () => {
    refreshing = true;
    render();
    try {
      if (programUpdateSubmission) {
        await programUpdateSubmission.catch(() => {});
        if (!active()) return;
      }
      const data = await api('/api/program-update');
      if (!active()) return;
      capabilities = data;
      updateRunningVersion(data.current);
      const previous = data.last_result;
      const message = previous && resultMessage(previous.state, previous.version, data.current);
      lastResult.hidden = !message;
      lastResult.textContent = message || '';
      const status = data.hot_upgrade;
      if (!retirement) return;
      if (data.restart_required) {
        retirement.textContent = data.reason || 'Windows 服务升级时会短暂停服，重启后管理台会重新连接。';
        if (refresh) refresh.textContent = '刷新更新状态';
        return;
      }
      if (status?.state !== 'available') {
        retirement.textContent = status?.state === 'disabled' ? '进程热升级未启用。' : '热升级退役状态不可用。';
        return;
      }
      const workers = (status.retiring || []).map(worker => {
        const open = worker.open_connections == null ? '连接数不可用' : `${worker.open_connections} 条连接`;
        return `PID ${worker.pid}（已退役 ${worker.elapsed_seconds} 秒，${open}）`;
      });
      const limit = status.retiring_count >= status.retiring_limit ? '已达到上限，排空后可重试升级。' : '';
      retirement.textContent = [`退役工作进程 ${status.retiring_count} / ${status.retiring_limit}。`, limit, workers.join('、')].filter(Boolean).join(' ');
    } catch (error) {
      capabilities = undefined;
      if (active() && retirement) retirement.textContent = '无法读取退役状态，请刷新重试。';
      throw error;
    } finally {
      refreshing = false;
      if (active()) render();
    }
  };
  const track = async job => {
    queued = true;
    release = null;
    source.value = job.source;
    feedback.textContent = '升级任务已提交，正在等待执行…';
    render();
    const params = new URLSearchParams({source: job.source, version: job.version});
    let sawMismatch = false;
    while (active() && Date.now() < job.deadline) {
      try {
        const result = await api('/api/program-update?' + params, {
          signal: globalThis.AbortSignal?.timeout?.(10000),
        });
        if (!active()) return;
        updateRunningVersion(result.current);
        const waitingForVersion = result.state === 'verifying' || (result.state === 'succeeded' && result.current !== job.version);
        sawMismatch = sawMismatch || waitingForVersion;
        const message = resultMessage(result.state, job.version, result.current);
        if (message && !waitingForVersion) {
          lastResult.textContent = message;
          lastResult.hidden = false;
          feedback.textContent = message;
          try { sessionStorage.removeItem(pendingKey); } catch {}
          if (result.state === 'succeeded' && result.current === job.version) {
            location.reload();
            return;
          }
          queued = false;
          release = null;
          render();
          return;
        }
        if (waitingForVersion) {
          lastResult.hidden = true;
          feedback.textContent = mismatchMessage(job.version, result.current);
        } else feedback.textContent = result.state === 'running'
          ? '正在升级并验证新进程，请稍候…' : '升级任务已提交，正在等待执行…';
      } catch {
        if (!active()) return;
        feedback.textContent = '服务可能正在切换，正在重新连接…';
      }
      await new Promise(resolve => setTimeout(resolve, 2500));
    }
    if (!active()) return;
    try { sessionStorage.removeItem(pendingKey); } catch {}
    queued = false;
    release = null;
    feedback.textContent = sawMismatch ? mismatchMessage(job.version, current.textContent) + ' 请查看服务器日志或稍后刷新。'
      : '暂未确认升级结果，请查看服务器日志或稍后刷新。';
    render();
  };
  source.onchange = () => {
    try { localStorage.setItem('niubwaf.program-update.source', source.value); } catch {}
    release = null;
    feedback.textContent = capabilities?.reason || '';
    render();
  };
  const action = async (apply) => {
    if (!active() || (apply ? install.disabled : check.disabled)) return;
    if (apply) {
      const details = capabilities?.restart_required
        ? 'Windows 服务会短暂停止。新版启动失败时会尝试恢复旧版。'
        : '升级后健康检查失败会自动回滚。';
      if (!confirm('升级到 ' + release.version + '？' + details)) return;
    }
    const body = {source: source.value};
    if (apply) body.version = release.version;
    else release = null;
    busy = true;
    feedback.textContent = apply ? '正在提交升级任务…' : '正在检查更新…';
    render();
    try {
      const request = api('/api/program-update', {method: 'POST', body});
      if (apply) programUpdateSubmission = request;
      const result = await request;
      if (currentAccount !== account) return;
      if (apply) {
        const job = {...body, deadline: observationDeadline()};
        try { sessionStorage.setItem(pendingKey, JSON.stringify(job)); } catch {}
        if (active()) void track(job);
      } else if (active()) {
        release = result.version === current.textContent ? null : result;
        const resultText = !release?.version ? '当前已是最新版本。'
          : (result.can_apply ? '可用新版 ' : '需手动升级至 ') + result.version;
        const installReason = release?.version && release.can_apply ? capabilities.reason : '';
        feedback.textContent = [resultText, installReason].filter(Boolean).join(' ');
      }
    } catch (error) {
      if (active()) {
        const platform = body.source === 'gitee' ? 'Gitee' : 'GitHub';
        const detail = error.name === 'TypeError' ? '无法连接管理台，请检查浏览器网络连接后重试。' : error.message;
        feedback.textContent = platform + '：' + detail;
      }
    } finally {
      if (apply) programUpdateSubmission = null;
      busy = false;
      if (active()) render();
    }
  };
  check.onclick = () => void action(false);
  install.onclick = () => void action(true);
  const refreshStatus = async initial => {
    try {
      await loadCapabilities();
      if (!active()) return;
      feedback.textContent = capabilities.reason || '';
      let pending;
      if (capabilities.pending) {
        pending = {...capabilities.pending, deadline: observationDeadline()};
      } else if (!capabilities.observation_seconds) {
        // Older servers only expose a status lookup for a known job.
        try { pending = JSON.parse(sessionStorage.getItem(pendingKey)); } catch {}
      } else {
        try { sessionStorage.removeItem(pendingKey); } catch {}
      }
      if (pending && pending.deadline > Date.now()) {
        void track(pending);
      } else if (initial && capabilities.can_check) {
        if (!preferredUpdateSource() && typeof programUpdateNoticeSource !== 'undefined') source.value = programUpdateNoticeSource;
        await action(false);
      }
    } catch (error) {
      if (active()) feedback.textContent = error.message;
    }
  };
  if (refresh) refresh.onclick = () => {
    if (active() && !refresh.disabled) return refreshStatus(false);
  };
  await refreshStatus(true);
}

// A new operations view must wait for an in-flight submission before reading its status.
let programUpdateSubmission = null;

function preferredUpdateSource() {
  try {
    const value = localStorage.getItem('niubwaf.program-update.source');
    if (value === 'github' || value === 'gitee') return value;
  } catch {}
  return '';
}

async function operations() {
  $('#main').innerHTML = pageHead('运行维护', '引擎版本、运行巡检、配置迁移与备份') + `
  <div class="panel">
    <h3>运行信息</h3>
    <dl id="ops-runtime" class="runtime-info">
      <div><dt>当前程序版本</dt><dd id="ops-version">—</dd></div>
      <div><dt>当前生效配置来源</dt><dd id="ops-config">—</dd></div>
      <div><dt>配置历史</dt><dd id="ops-history"><button class="btn ghost sm" type="button">查看版本</button></dd></div>
      <div><dt>配置发布时间</dt><dd id="ops-published">—</dd></div>
      <div><dt>最近检查</dt><dd id="ops-checked">—</dd></div>
      <div><dt>OWASP CRS</dt><dd id="ops-crs">—</dd></div>
      <div><dt>IP 地域 国家库</dt><dd id="ops-geo">—</dd></div>
    </dl>
  </div>
  <section id="program-update" class="panel inspection-panel" aria-labelledby="program-update-title">
    <div class="inspection-header">
      <div><h2 id="program-update-title">程序更新</h2><p>检查并升级 NiuB WAF 主程序。</p></div>
      <div class="inspection-actions">
        <button class="btn ghost" type="button" data-update-check disabled>检查更新</button>
        <button class="btn" type="button" data-update-install disabled>立即升级</button>
      </div>
    </div>
    <div class="toolbar">
      <label for="program-update-source">下载来源</label>
      <select id="program-update-source">
        <option value="gitee">国内（Gitee）</option>
        <option value="github">海外（GitHub）</option>
      </select>
      <span>当前版本 <strong data-update-current>—</strong></span>
    </div>
    <div class="toolbar">
      <span class="hint" data-upgrade-retirement aria-live="polite">正在读取退役状态…</span>
      <button class="btn ghost sm" type="button" data-upgrade-refresh disabled>刷新退役状态</button>
    </div>
    <p class="inspection-feedback" data-update-last-result aria-live="polite" hidden></p>
    <p class="inspection-feedback" role="status">正在读取程序更新状态…</p>
  </section>
  <section class="panel inspection-panel" aria-labelledby="inspection-title">
    <div class="inspection-header">
      <div>
        <h2 id="inspection-title">运行巡检</h2>
        <p>检查证书、源站、磁盘、备份和地域库。</p>
      </div>
      <div class="inspection-actions">
        <button class="btn" type="button" id="inspection-run" onclick="runInspection()">立即巡检</button>
        <button class="btn ghost" type="button" onclick="loadInspections()">刷新结果</button>
      </div>
    </div>
    <div class="inspection-state">
      <span class="tag blue" id="inspection-running">待命</span>
      <span id="inspection-last">最近巡检：尚未加载</span>
    </div>
    <p class="inspection-feedback" id="inspection-feedback" role="status"></p>
    <div id="inspection-results" aria-busy="true"><p>正在读取巡检结果…</p></div>
    <section class="inspection-section" aria-labelledby="inspection-geo-title">
      <div class="inspection-header">
        <h3 id="inspection-geo-title">IP 离线库</h3>
        <div class="inspection-actions">
          <button class="btn ghost" type="button" id="geo-data-check" onclick="runGeoDataAction(false)" disabled>检查 IP 离线库更新</button>
          <span id="geo-data-install-slot" hidden><button class="btn" type="button" id="geo-data-install" onclick="runGeoDataAction(true)" disabled>更新 IP 离线库</button></span>
        </div>
      </div>
      <p id="inspection-geo-update" role="status">正在读取更新状态…</p>
    </section>
    <details class="inspection-section inspection-settings">
      <summary>巡检设置</summary>
      <p>巡检通知使用<a href="#/settings">安全设置</a>中的告警配置。</p>
      <form id="inspection-settings-form" onsubmit="event.preventDefault(); saveInspectionSettings()">
        <div class="form-grid">${inspectionFieldsHTML()}</div>
        <button class="btn" type="submit" id="inspection-save" disabled>保存巡检设置</button>
        <p class="inspection-feedback" id="inspection-settings-status" role="status">正在读取巡检设置…</p>
      </form>
    </details>
  </section>
  <div class="panel"><h3>Prometheus 指标</h3>
    ${secretField('metrics_token', '抓取令牌')}
    <div class="toolbar">
      <button class="btn" id="metrics-save" disabled onclick="saveMetrics()">保存</button>
      <button class="btn ghost" onclick="copyScrape()">复制抓取配置</button>
    </div>
    <p class="hint">抓取端点 <code>/metrics</code>（管理端口，默认 9443）。已配置令牌时，请将令牌填入 Prometheus 抓取配置。清除令牌后仅允许环回地址访问。指标含请求量与时延直方图、攻击计数、上游健康与排队、超时和拒绝数、信誉封禁数、响应字节与 Go 运行时。</p>
  </div>
  <div class="panel"><h3>响应检测覆盖</h3>
    <p class="hint">统计当前节点自启动以来已启用响应检测的站点。流式和部分下载响应保留原转发方式。</p>
    <dl id="ops-response" class="runtime-info" style="margin-top:12px" aria-live="polite"></dl>
  </div>
  <div class="panel"><h3>审计日志采集</h3>
    <p class="hint">采集器通过 Bearer 令牌读取 <code>/audit/events?after_id=0</code>，使用返回的 <code>X-NiuB-Audit-Next-ID</code> 继续采集。</p>
    <div class="toolbar">
      <input id="audit-token" type="password" autocomplete="new-password" placeholder="新采集令牌">
      <button class="btn" id="audit-feed-enable" disabled>保存令牌</button>
      <button class="btn ghost" id="audit-feed-disable" disabled>停用</button>
      <span class="hint" id="audit-feed-state"></span>
    </div>
  </div>
  <div class="panel"><h3>配置导入与导出</h3>
    <p class="hint">配置包已脱敏但不加密，请按敏感文件保护下载与传输过程；证书、证书私钥和站点认证口令不随包同步，节点本地认证与管理密钥也不会同步。</p>
    <div class="toolbar">
      <input id="config-source" placeholder="来源标签，如 node-a" value="" style="min-width:min(100%,220px)">
      <button class="btn" id="config-export" onclick="exportConfigPackage()">${ico('download')}导出并下载 JSON</button>
    </div>
    <div class="form-grid" style="margin-top:14px">
      <div class="form-row"><label>选择本地 JSON 配置包（最大 4 MiB）</label><input id="config-file" type="file" accept=".json,application/json" onchange="loadConfigPackage(this)"></div>
      <div class="form-row"><label>导入模式</label><select id="config-mode" onchange="resetConfigImportPreview()"><option value="merge">merge（合并，不删除目标独有项）</option><option value="replace">replace（替换，删除目标独有项）</option></select></div>
    </div>
    <div id="config-package-meta" class="hint" style="margin-top:8px">尚未载入配置包；包和预览仅保存在当前页面内存中。</div>
    <div class="toolbar" style="margin-top:10px"><button class="btn" id="config-preview-btn" onclick="previewConfigImport()">预览导入</button><span class="hint">必须先预览，应用时会校验包、目标和预览摘要。</span></div>
    <div id="config-preview" style="margin-top:12px"></div>
  </div>
  ${backupPanel.html}`;
  const runtime = $('#ops-runtime');
  const versionLabel = version => version === 'dev' ? '开发构建' : (version || '未标记');
  const programVersion = $('#ops-version');
  let reportedProgram;
  restoreConfigImportUI();
  inspectionSnapshot = null;
  void loadInspections();
  const history = $('#ops-history');
  let currentVersion;
  history.querySelector('button').onclick = () => showRuntimeVersions(history, currentVersion);
  async function loadSection(url, status, label, render) {
    status.textContent = '正在读取' + label + '…';
    try {
      const data = await api(url);
      if (!runtime.isConnected) return;
      status.textContent = '';
      render(data);
    } catch (e) {
      if (!runtime.isConnected || e.message === '未登录') return;
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.className = 'btn ghost sm';
      retry.textContent = '重试';
      retry.onclick = () => loadSection(url, status, label, render);
      const knownVersion = status === programVersion && reportedProgram ? versionLabel(reportedProgram) + ' · ' : '';
      status.replaceChildren(knownVersion + '无法读取' + label + '：' + e.message + ' ', retry);
    }
  }
  const statsRequest = loadSection('/api/stats', $('#ops-version'), '运行信息', stats => {
    programVersion.textContent = versionLabel(reportedProgram || stats.version);
    const config = stats.runtime_config;
    currentVersion = config?.version;
    if (config) {
      const active = config.version ? (config.program_version || '来源版本未记录') : '尚无生效配置';
      const status = $('#ops-config');
      status.textContent = config.error ? active + ' · ' + config.error + '，请检查服务日志' : active;
      if (config.error) status.setAttribute('role', 'alert');
      $('#ops-published').textContent = config.version ? new Date(config.published_at).toLocaleString() : '—';
      $('#ops-checked').textContent = new Date(config.checked_at).toLocaleString();
    }
    $('#ops-crs').textContent = stats.crs_version || '—';
    $('#ops-geo').textContent = (stats.geoip_available || inspectionSnapshot?.active_geo_bundle) ? '已加载' : '未加载';
    const responseCounts = stats.response_inspection || {};
    const responseLabels = {complete:'完整检查',partial:'正文前缀',blocked:'检测拦截',no_body:'无正文',stream:'流式或升级（仅响应头）',
      range:'分段下载（仅响应头）',media_type:'其他类型（仅响应头）',encoding:'其他编码（仅响应头）',decode_error:'解码失败',read_error:'读取失败',engine_error:'检测未完成'};
    $('#ops-response').innerHTML = Object.entries(responseLabels).filter(([key]) => responseCounts[key] > 0)
      .map(([key, label]) => `<div><dt>${label}</dt><dd>${fmtN(responseCounts[key])}</dd></div>`).join('') || '<div class="hint">暂无检测记录</div>';
  });
  void initProgramUpdate($('#program-update'), version => {
    reportedProgram = version;
    programVersion.textContent = versionLabel(version);
  });
  const settingsRequest = loadSection('/api/settings', $('#inspection-settings-status'), '巡检和指标设置', settings => {
    INSPECT_FIELDS.forEach(([key, , fallback]) => { $('#' + key).value = settings[key] ?? fallback; });
    setSecretField('metrics_token', settings.metrics_token_configured === 'true');
    $('#inspection-save').disabled = $('#metrics-save').disabled = false;
  });
  const auditRequest = loadSection('/api/audit/feed', $('#audit-feed-state'), '审计采集状态', auditFeed => {
    $('#audit-feed-state').textContent = auditFeed.enabled ? '采集已开启' : '采集已关闭';
    $('#audit-feed-enable').onclick = () => configureAuditFeed($('#audit-token').value.trim(), true);
    $('#audit-feed-disable').onclick = () => configureAuditFeed('', false);
    $('#audit-feed-enable').disabled = $('#audit-feed-disable').disabled = false;
  });
  await Promise.all([statsRequest, settingsRequest, auditRequest, backupPanel.refresh()]);
}

async function configureAuditFeed(token, enable) {
  if (enable && !token) { toast('请输入采集令牌', true); return; }
  try {
    const result = await api('/api/audit/feed', {method: 'PUT', body: {token}});
    $('#audit-token').value = '';
    $('#audit-feed-state').textContent = result.enabled ? '采集已开启' : '采集已关闭';
    toast('采集设置已保存');
  } catch (e) { toast(e.message, true); }
}

/* ---------------- 配置同步（包与预览仅存于内存） ---------------- */
let configImportPackage = null;
let configImportPreview = null;
let configImportPreviewMode = '';
let configImportMode = 'merge';
let configImportFileName = '';
let configImportRevision = 0;
function configPackageSummary(pkg) {
  if (!pkg) return '尚未载入配置包；包和预览仅保存在当前页面内存中。';
  return `已载入 ${configImportFileName || '内存配置包'} · 来源 ${pkg.source_label || '-'} · 格式 ${pkg.kind || '-'} v${pkg.format_version ?? '-'} · 导出时间 ${pkg.created_at || '-'}`;
}
function restoreConfigImportUI() {
  const mode = $('#config-mode'), meta = $('#config-package-meta');
  if (mode) mode.value = configImportMode;
  if (meta) meta.textContent = configPackageSummary(configImportPackage);
  if (configImportPreview) renderConfigImportPreview(configImportPreview);
}
function resetConfigImportPreview() {
  const mode = $('#config-mode');
  if (mode) configImportMode = mode.value;
  configImportRevision++;
  configImportPreview = null;
  configImportPreviewMode = '';
  const box = $('#config-preview');
  if (box) box.textContent = '';
}
async function loadConfigPackage(input) {
  resetConfigImportPreview();
  configImportPackage = null;
  configImportFileName = '';
  const file = input.files && input.files[0];
  const meta = $('#config-package-meta');
  if (!file) { if (meta) meta.textContent = configPackageSummary(null); return; }
  try {
    if (file.size > 4 * 1024 * 1024) throw new Error('配置包超过 4 MiB 上限');
    const pkg = JSON.parse(await file.text());
    if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) throw new Error('JSON 顶层必须是配置包对象');
    configImportPackage = pkg;
    configImportFileName = file.name;
    if (meta) meta.textContent = configPackageSummary(pkg);
  } catch (e) {
    input.value = '';
    if (meta) meta.textContent = '配置包读取失败：' + e.message;
    toast('配置包读取失败：' + e.message, true);
  }
}
async function exportConfigPackage() {
  const btn = $('#config-export');
  if (btn) btn.disabled = true;
  try {
    const pkg = await api('/api/config/export', {method: 'POST', body: {source_label: $('#config-source').value.trim()}});
    const url = URL.createObjectURL(new Blob([JSON.stringify(pkg, null, 2)], {type: 'application/json'}));
    const a = document.createElement('a');
    a.href = url; a.download = 'niubwaf-config.json';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
    toast('配置包已导出；已脱敏但不加密，请妥善保管');
  } catch (e) { toast(e.message, true); }
  finally { if (btn) btn.disabled = false; }
}
async function previewConfigImport() {
  if (!configImportPackage) return toast('请先选择本地 JSON 配置包', true);
  const pkg = configImportPackage;
  const mode = $('#config-mode').value;
  configImportMode = mode;
  const revision = ++configImportRevision;
  configImportPreview = null;
  configImportPreviewMode = '';
  const btn = $('#config-preview-btn'), box = $('#config-preview');
  if (btn) btn.disabled = true;
  if (box) box.textContent = '正在生成导入预览…';
  try {
    const preview = await api('/api/config/import/preview', {method: 'POST', body: {package: pkg, mode}});
    if (revision !== configImportRevision || pkg !== configImportPackage) return;
    configImportPreview = preview;
    configImportPreviewMode = mode;
    renderConfigImportPreview(preview);
  } catch (e) {
    if (revision === configImportRevision && box) box.textContent = '预览失败：' + e.message;
    toast(e.message, true);
  } finally { if (btn) btn.disabled = false; }
}
function configDeleteTotal(preview) {
  return Object.values(preview.stats || {}).reduce((total, stat) => total + (+stat.delete || 0), 0);
}
function renderConfigImportPreview(preview) {
  const box = $('#config-preview');
  if (!box) return;
  const stats = Object.entries(preview.stats || {});
  const warnings = Array.isArray(preview.warnings) ? preview.warnings : [];
  const diff = Array.isArray(preview.diff) ? preview.diff : [];
  const deletions = Array.isArray(preview.deletions) ? preview.deletions : [];
  const deleteTotal = configDeleteTotal(preview);
  const resourceName = {sites: '站点', settings: '设置', custom_rules: '自定义规则', exclusions: '规则豁免', ip_lists: 'IP 名单'};
  const boundedNote = (shown, total) => total > shown ? `仅展示前 ${shown} 条，共 ${total} 条。` : '';
  box.innerHTML = `<div class="panel config-preview-panel">
    <h3>导入预览 · ${esc(preview.mode || configImportPreviewMode)}</h3>
    <p class="hint">diff 与 deletions 各最多展示 100 条；删除确认数以完整统计为准，不受展示上限影响。</p>
    <div class="table-scroll"><table><thead><tr><th>资源</th><th>新增</th><th>更新</th><th>跳过</th><th>删除</th><th>不变</th></tr></thead><tbody>
      ${stats.map(([key, stat]) => `<tr><td>${esc(resourceName[key] || key)}</td><td>${fmtN(stat.create)}</td><td>${fmtN(stat.update)}</td><td>${fmtN(stat.skip)}</td><td>${fmtN(stat.delete)}</td><td>${fmtN(stat.unchanged)}</td></tr>`).join('') || emptyHTML(6, '暂无统计')}
    </tbody></table></div>
    <div class="sub-h" style="margin-top:12px">Warnings</div>
    ${warnings.length ? `<ul class="hint">${warnings.slice(0, 50).map(w => `<li>${esc(w)}</li>`).join('')}</ul>` : '<p class="hint">无</p>'}
    <div class="sub-h" style="margin-top:12px">Diff（${diff.length}）</div>
    <p class="hint">${preview.diff_truncated ? '服务端 diff 已截断；统计与 deletions 仍完整。' : ''}${boundedNote(Math.min(diff.length, 100), diff.length)}</p>
    <div class="table-scroll"><table><thead><tr><th>资源</th><th>动作</th><th>自然键</th><th>变化字段</th></tr></thead><tbody>
      ${diff.slice(0, 100).map(d => `<tr><td>${esc(resourceName[d.resource] || d.resource)}</td><td>${esc(d.action)}</td><td class="mono">${esc(d.key)}</td><td>${(d.fields || []).map(f => esc(f)).join(', ') || '-'}</td></tr>`).join('') || emptyHTML(4, '无配置差异')}
    </tbody></table></div>
    <div class="sub-h" style="margin-top:12px">Deletions（${deletions.length}）· 删除总数 ${deleteTotal}</div>
    <p class="hint">${boundedNote(Math.min(deletions.length, 100), deletions.length)}</p>
    <div class="table-scroll"><table><thead><tr><th>资源</th><th>将删除的自然键</th></tr></thead><tbody>
      ${deletions.slice(0, 100).map(d => `<tr><td>${esc(resourceName[d.resource] || d.resource)}</td><td class="mono">${esc(d.key)}</td></tr>`).join('') || emptyHTML(2, '无删除项')}
    </tbody></table></div>
    ${preview.mode === 'replace' ? `<div class="panel" style="padding:12px;margin-top:12px">
      <label class="check"><input id="config-replace-confirm" type="checkbox"> 我明确确认使用 replace，并同意删除预览列出的 ${deleteTotal} 条目标配置</label>
      <div class="form-row" style="margin-top:10px"><label>输入准确删除总数以确认（${deleteTotal}）</label><input id="config-delete-count" type="number" min="0" step="1" placeholder="请输入 ${deleteTotal}"></div>
    </div>` : ''}
    <div class="modal-actions"><button class="btn danger" id="config-apply" onclick="applyConfigImport()">确认应用导入</button></div>
  </div>`;
}
async function applyConfigImport() {
  const preview = configImportPreview, pkg = configImportPackage, mode = configImportPreviewMode;
  if (!preview || !pkg || !mode) return toast('预览已失效，请重新预览', true);
  if ($('#config-mode').value !== mode) return toast('导入模式已变化，请重新预览', true);
  const deletes = configDeleteTotal(preview);
  let confirmDeletes = 0;
  if (mode === 'replace') {
    if (!$('#config-replace-confirm').checked) return toast('请明确勾选 replace 删除确认', true);
    const raw = $('#config-delete-count').value.trim();
    if (!raw || !Number.isInteger(+raw) || +raw !== deletes) return toast(`请输入准确删除总数 ${deletes}`, true);
    confirmDeletes = +raw;
  }
  const revision = configImportRevision;
  const btn = $('#config-apply'), box = $('#config-preview');
  if (btn) btn.disabled = true;
  try {
    await api('/api/config/import/apply', {method: 'POST', body: {
      package: pkg, mode, package_sha256: preview.package_sha256,
      target_sha256: preview.target_sha256, preview_sha256: preview.preview_sha256,
      confirm_deletes: confirmDeletes,
    }});
    if (revision === configImportRevision) {
      configImportRevision++;
      configImportPreview = null;
      configImportPreviewMode = '';
      if (box) box.textContent = '配置已成功应用。原预览已失效；如需再次导入，请重新预览。';
    }
    toast('配置导入已应用');
  } catch (e) {
    if (e.status === 409 && revision === configImportRevision) {
      configImportRevision++;
      configImportPreview = null;
      configImportPreviewMode = '';
      if (e.saved) {
        if (box) box.textContent = e.message;
        toast(e.message, true);
        return;
      }
      if (box) box.textContent = '目标配置已在预览后变化（409），原预览已失效，请重新预览后再应用。';
      toast('目标配置已变化，请重新预览', true);
    } else toast(e.message, true);
  } finally { if (btn) btn.disabled = false; }
}

/* ---------------- 运行巡检 ---------------- */
const INSPECT_FIELDS = [
  ['inspect_interval_sec', '巡检间隔', 60, 30, 3600, '秒'],
  ['inspect_cert_warn_days', '证书到期预警', 14, 1, 90, '天'],
  ['inspect_upstream_failures', '上游异常确认次数', 3, 1, 20, '次'],
  ['inspect_disk_free_percent', '磁盘最小可用比例', 10, 1, 90, '%'],
  ['inspect_disk_free_mb', '磁盘最小可用空间', 1024, 0, 1048576, 'MB'],
  ['inspect_backup_max_age_hours', '备份最大年龄', 26, 7, 8760, '小时'],
  ['inspect_geoip_max_age_days', 'GeoIP 库最大年龄', 35, 1, 3650, '天'],
  ['inspect_ip2region_max_age_days', 'IP2Region 库最大年龄', 90, 1, 3650, '天'],
  ['inspect_geo_warn_days', '地域库提前预警', 5, 0, 3650, '天，0 为关闭'],
  ['inspect_cooldown_sec', '同一发现通知冷却', 21600, 300, 604800, '秒'],
];
function inspectionFieldsHTML() {
  return INSPECT_FIELDS.map(([key, label, , min, max, unit]) => `<div class="form-row"><label for="${key}">${label}</label><div class="inspection-field"><input id="${key}" type="number" required min="${min}" max="${max}" step="1" aria-describedby="${key}-range"><span id="${key}-range">${unit}（${min}–${max}）</span></div></div>`).join('');
}
async function saveInspectionSettings() {
  const button = $('#inspection-save');
  if (!button || button.disabled || button.getAttribute('aria-disabled') === 'true') return;
  button.setAttribute('aria-disabled', 'true');
  inspectionFeedback('正在保存巡检设置…', false, '#inspection-settings-status');
  const body = {};
  INSPECT_FIELDS.forEach(([key]) => { body[key] = $('#' + key).value; });
  try {
    await api('/api/settings', {method: 'PUT', body});
    if (button.isConnected) inspectionFeedback('巡检设置已保存。', false, '#inspection-settings-status');
  } catch (e) {
    if (button.isConnected) inspectionFeedback('保存失败：' + e.message, true, '#inspection-settings-status');
  } finally { button.removeAttribute('aria-disabled'); }
}
let inspectionRunning = false;
let inspectionSnapshot = null;
let geoDataAction = null;
let geoDataRevision = 0;
let inspectionRunRevision = 0;
let inspectionReadSequence = 0;
function inspectionTime(value, empty = '尚未运行') {
  if (!value || String(value).startsWith('0001-')) return empty;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}
function inspectionFeedback(message, error = false, selector = '#inspection-feedback') {
  const node = $(selector);
  if (!node) return;
  node.textContent = message;
  node.classList.toggle('inspection-error', error);
}
function updateInspectionStatus() {
  const running = $('#inspection-running'), last = $('#inspection-last'), btn = $('#inspection-run');
  const busy = inspectionRunning || inspectionSnapshot?.tasks?.some(t => t.name === 'monitor.inspect' && t.running);
  const count = inspectionSnapshot?.findings?.length || 0;
  if (running) {
    running.textContent = (busy ? '巡检中' : '待命') + (count ? ` · ${count} 项活动发现` : '');
    running.className = 'tag ' + (busy || count ? 'orange' : 'blue');
  }
  if (last && inspectionSnapshot) last.textContent = '最近巡检：' + inspectionTime(inspectionSnapshot.last_run);
  if (btn) { btn.setAttribute('aria-disabled', String(inspectionRunning)); btn.textContent = inspectionRunning ? '巡检中…' : '立即巡检'; }
}
function geoDataSelection() {
  const update = inspectionSnapshot?.geo_update;
  const selection = {};
  if (update?.latest && update.latest > (inspectionSnapshot.active_geo_bundle || '')) selection.version = update.latest;
  if (update?.xdb?.latest && update.xdb.latest !== update.xdb.active) selection.xdb_version = update.xdb.latest;
  return selection;
}
function renderGeoDataUpdate() {
  const geoUpdate = $('#inspection-geo-update');
  if (!geoUpdate) return;
  const check = $('#geo-data-check');
  const install = $('#geo-data-install');
  const update = inspectionSnapshot?.geo_update;
  const active = inspectionSnapshot?.active_geo_bundle || '';
  const selection = geoDataSelection();
  const available = !!(selection.version || selection.xdb_version);
  const canInstall = available && (update?.official_updates || update?.signed_updates !== false);
  check.disabled = !update || !!geoDataAction;
  $('#geo-data-install-slot').hidden = !available;
  install.disabled = !canInstall || !!geoDataAction;
  install.textContent = selection.version && !selection.xdb_version ? '更新至 ' + selection.version : '更新 IP 离线库';
  const status = [];
  if (geoDataAction) status.push(geoDataAction === 'install' ? '正在下载、校验并切换…' : '正在检查更新…');
  if (update) {
    status.push('最近检查：' + inspectionTime(update.last_check, '尚未检查'));
    const findings = inspectionSnapshot.findings || [];
    function provider(name, current, latest, newer, error, ageKind) {
      const parts = [name + ' 生效版本：' + current];
      if (error) parts.push('更新失败：' + error);
      if (newer) parts.push('可用新版：' + newer);
      else if (!error && latest) parts.push(current === latest ? '与上游版本一致' : '上游版本：' + latest);
      else if (!error) parts.push('尚未确认上游版本');
      if (findings.some(f => f.kind === ageKind + '_stale')) parts.push('最近巡检：本地库已过期');
      else if (findings.some(f => f.kind === ageKind + '_age_warning')) parts.push('最近巡检：本地库即将超龄');
      status.push(parts.join(' · '));
    }
    provider('DB-IP Lite', active || '未记录', update.latest, selection.version, update.error, 'geoip');
    if (available && !canInstall) status.push('在线安装需要配置签名镜像和可信公钥');
    if (update.xdb) {
      const x = update.xdb;
      const current = x.active?.slice(0, 12) || (x.loaded_digest ? '本地库 ' + x.loaded_digest.slice(0, 12) : '未记录');
      provider('ip2region', current, x.latest?.slice(0, 12), selection.xdb_version?.slice(0, 12), x.error, 'ip2region');
    }
  }
  geoUpdate.textContent = status.join('\n');
}
async function runGeoDataAction(install) {
  if (geoDataAction || !inspectionSnapshot?.geo_update) return;
  const selection = geoDataSelection();
  const {version, xdb_version} = selection;
  const update = inspectionSnapshot.geo_update;
  if (install && ((!version && !xdb_version) || (update.signed_updates === false && !update.official_updates))) return;
  const account = currentAccount;
  const panel = $('#inspection-geo-update');
  const runRevision = inspectionRunRevision;
  geoDataAction = install ? 'install' : 'check';
  renderGeoDataUpdate();
  try {
    const snapshot = await api(install ? '/api/geo-data/update' : '/api/geo-data/check', {
      method: 'POST',
      body: install ? selection : undefined,
    });
    if (currentAccount !== account) return;
    if ($('#inspection-geo-update') !== panel) {
      if ($('#inspection-geo-update')) await loadInspections();
      return;
    }
    ++geoDataRevision;
    ++inspectionReadSequence;
    const currentRunTime = Date.parse(inspectionSnapshot?.last_run);
    const responseRunTime = Date.parse(snapshot.last_run);
    if (inspectionSnapshot && (currentRunTime > responseRunTime ||
      (!(responseRunTime > currentRunTime) && runRevision !== inspectionRunRevision))) {
      renderInspectionSnapshot({...inspectionSnapshot, geo_update: snapshot.geo_update, active_geo_bundle: snapshot.active_geo_bundle});
    } else {
      renderInspectionSnapshot(snapshot);
    }
    const partial = snapshot.geo_update?.error || snapshot.geo_update?.xdb?.error;
    if (partial) toast('有更新源报告失败，请查看各库状态', true);
    else toast(install ? (xdb_version ? 'IP 离线库已更新' : 'IP 离线库 ' + version + ' 已生效') : 'IP 离线库检查完成');
  } catch (e) {
    if (currentAccount !== account || $('#inspection-geo-update') !== panel) return;
    toast(e.message, true);
    await loadInspections();
  } finally {
    geoDataAction = null;
    renderGeoDataUpdate();
  }
}
const inspectionLabels = {
  'cert.issue': '证书签发', 'geo.update': '地域库更新', 'geo.follow': '地域库同步', 'install.report': '装机统计上报',
  'monitor.inspect': '运行巡检', 'config.sync': '配置同步', 'maintenance.logs': '日志清理', 'maintenance.sessions': '会话清理',
  'maintenance.backup': '数据库备份', 'proxy.reload': '代理配置加载', 'proxy.qps': '实时请求统计', 'proxy.analytics': '流量统计写入',
  'proxy.cc-bans': '站点 CC 封禁同步', 'proxy.limiter': '限流记录清理', 'proxy.health': '上游健康检查', 'proxy.attack-alerts': '攻击告警', 'proxy.shield-alerts': '防护告警',
  'proxy.reputation': '信誉数据更新', geo_update_failed: '地域库更新失败', geoip_missing: '地域库缺失', geoip_stale: 'GeoIP 库已过期',
  ip2region_stale: 'ip2region 库已过期', geoip_age_warning: 'GeoIP 库即将超龄', ip2region_age_warning: 'ip2region 库即将超龄',
  certificate_expiry: '证书有效期', upstream_down: '上游不可用', disk_space: '磁盘空间不足', backup_failed: '备份失败', backup_stale: '备份超期',
  'database backup': '数据库备份', 'proxy default certificate': '代理默认证书', 'admin certificate': '管理端证书',
  certificate: '证书', sites: '站点', upstream: '上游服务', disk: '磁盘', backup: '备份', geo: '地域库',
  log_capacity: '日志存储', notify: '告警通知', state: '巡检状态',
};
function inspectionLabel(value) { return Object.prototype.hasOwnProperty.call(inspectionLabels, value) ? inspectionLabels[value] : value; }
const inspectionTaskTiming = {
  'cert.issue': '有待办时处理，每 1 分钟检查',
  'config.sync': '每 5 秒检查',
  'geo.follow': '通常每 1 秒检查，失败时延长间隔',
  'geo.update': '启用后启动时检查，通常每 24 小时',
  'intel.idc': '启动时刷新，之后每 24 小时',
  'intel.spamhaus_drop': '启动时刷新，之后每 2 小时',
  'intel.tor': '启动时刷新，之后每 1 小时',
  'maintenance.backup': '启动时执行，之后每 6 小时',
  'maintenance.logs': '启动时检查，之后每 6 小时',
  'maintenance.sessions': '启动时清理，之后每 6 小时',
  'monitor.inspect': '按巡检间隔，默认 60 秒',
  'program.update-audit': '每 5 秒检查，有排队任务时处理',
  'proxy.analytics': '每 1 分钟写入',
  'proxy.attack-alerts': '每 5 秒检查，满足告警条件时发送',
  'proxy.health': '每 5 秒检查',
  'proxy.cc-bans': '每 0.5 秒检查封禁变更',
  'proxy.limiter': '每 5 分钟清理',
  'proxy.qps': '每 1 秒更新',
  'proxy.reload': '每 30 秒检查，配置保存可触发',
  'proxy.reputation': '每 1 分钟检查',
  'proxy.shield-alerts': '每 15 秒处理待发告警',
};

function renderInspectionSnapshot(snapshot) {
  inspectionSnapshot = snapshot || {last_run: '', findings: [], errors: []};
  const geoBadge = $('#ops-geo');
  if (geoBadge && inspectionSnapshot.active_geo_bundle) geoBadge.textContent = '已加载';
  updateInspectionStatus();
  renderGeoDataUpdate();
  const box = $('#inspection-results');
  if (!box) return;
  const findings = Array.isArray(inspectionSnapshot.findings) ? inspectionSnapshot.findings : [];
  const errors = Array.isArray(inspectionSnapshot.errors) ? inspectionSnapshot.errors : [];
  const tasks = Array.isArray(inspectionSnapshot.tasks)
    ? inspectionSnapshot.tasks.filter(task => task.name !== "install.report") : [];
  box.setAttribute('aria-busy', 'false');
  const checked = inspectionSnapshot.last_run && !String(inspectionSnapshot.last_run).startsWith('0001-');
  const storage = inspectionSnapshot.log_capacity;
  const detailsOpen = box.querySelector?.('.inspection-task-details')?.open || false;
  const taskStates = [
    ['等待下次执行', 'queued'], ['等待首次执行', 'pending'], ['执行中', 'running'],
    ['已完成', 'done'], ['最近执行失败', 'failed'], ['已停止', 'stopped'],
  ];
  const names = {'intel.idc': '云服务商网段更新', 'intel.tor': 'Tor 出口名单更新',
    'intel.spamhaus_drop': 'Spamhaus 黑名单更新', 'program.update-audit': '程序更新审计'};
  const validTime = value => value && !String(value).startsWith('0001-') && Number.isFinite(Date.parse(value));
  const taskRows = tasks.map(task => {
    const failed = validTime(task.last_error) &&
      (!validTime(task.last_success) || Date.parse(task.last_error) >= Date.parse(task.last_success));
    const state = task.running ? 2 : failed ? 4 : task.completed ? 3 :
      task.active ? (validTime(task.last_run) ? 0 : 1) : 5;
    return {task, state, name: names[task.name] || inspectionLabel(task.name)};
  });
  const taskCounts = taskStates.map(() => 0);
  for (const row of taskRows) taskCounts[row.state]++;
  const failedTasks = taskRows.filter(row => row.state === 4);
  box.innerHTML = `<section class="inspection-section" aria-labelledby="inspection-findings-title">
    ${storage && storage.attack_logs_queue_overflow != null ? `<h3>存储写入（本进程累计）</h3>
      <p>攻击日志丢弃 ${esc(storage.dropped_attack_logs)} 条：队列已满 ${esc(storage.attack_logs_queue_overflow)}，数据库写入失败 ${esc(storage.attack_logs_db_write_failed)}，文件写入失败 ${esc(storage.attack_logs_file_write_failed)}。</p>
      <p>流量刷盘失败 ${esc(storage.traffic_flush_failures)} 次，重试成功 ${esc(storage.traffic_retry_success)} 批，重试失败 ${esc(storage.traffic_retry_failure)} 批，最终丢失 ${esc(storage.traffic_lost_requests)} 条请求统计。</p>` : ''}
    <h3 id="inspection-findings-title">活动发现 <span>${findings.length} 项</span></h3>
    ${findings.length ? `<ul class="inspection-list" role="list">${findings.map(f => {
      const cls = f.severity === 'critical' ? 'red' : f.severity === 'warning' ? 'orange' : 'blue';
      const severity = f.severity === 'critical' ? '严重' : f.severity === 'warning' ? '警告' : (f.severity || '提示');
      return `<li class="inspection-entry">
        <div class="inspection-entry-title"><span class="tag ${cls}">${esc(severity)}</span><h4>${esc(inspectionLabel(f.resource || f.kind))}</h4></div>
        <p>${esc(f.message)}</p>
        <dl class="inspection-meta">
          <div><dt>首次发现</dt><dd>${esc(inspectionTime(f.first))}</dd></div>
          <div><dt>最近发现</dt><dd>${esc(inspectionTime(f.last))}</dd></div>
          <div class="inspection-key"><dt>类型 / 标识</dt><dd>${esc(inspectionLabel(f.kind))} · <code>${esc(f.key)}</code></dd></div>
        </dl>
      </li>`;
    }).join('')}</ul>` : `<p>${checked ? '暂无活动发现。' : '尚未执行巡检，可点击「立即巡检」查看结果。'}</p>`}
    </section>
    <section class="inspection-section" aria-labelledby="inspection-errors-title">
      <h3 id="inspection-errors-title">巡检错误 <span>${errors.length} 项</span></h3>
      ${errors.length ? `<ul class="inspection-list" role="list">${errors.map(e => `<li class="inspection-entry">
        <h4>${esc(inspectionLabel(e.resource || e.source || '巡检项'))}</h4><p>${esc(e.message)}</p>
        <dl class="inspection-meta">
          <div><dt>来源</dt><dd>${esc(inspectionLabel(e.source) || '—')}</dd></div>
          <div><dt>发生时间</dt><dd>${esc(inspectionTime(e.time))}</dd></div>
        </dl>
      </li>`).join('')}</ul>` : `<p>${checked ? '暂无巡检错误。' : '巡检完成后显示错误记录。'}</p>`}
    </section>
    <section class="inspection-section" aria-labelledby="inspection-tasks-title">
      <h3 id="inspection-tasks-title">本进程后台任务 <span>${tasks.length} 项</span></h3>
      ${tasks.length ? `
        <div class="inspection-task-bar" aria-hidden="true">${taskStates.map(([, key], i) =>
          taskCounts[i] ? `<span class="task-state-${key}" style="flex-grow:${taskCounts[i]}"></span>` : '').join('')}</div>
        <ul class="inspection-task-legend" role="list">${taskStates.map(([label, key], i) =>
          `<li><span aria-hidden="true" class="task-state-${key}"></span>${label} <strong>${taskCounts[i]}</strong></li>`).join('')}</ul>
        ${failedTasks.length ? `<p class="inspection-task-errors"><strong>异常任务</strong> ${failedTasks.map(row => esc(row.name)).join('、')}</p>` : ''}
        <details class="inspection-task-details"${detailsOpen ? ' open' : ''}>
        <summary>任务详情</summary>
        <div class="table-scroll"><table class="inspection-task-table" aria-labelledby="inspection-tasks-title">
        <thead><tr><th scope="col">任务</th><th scope="col">状态</th><th scope="col">执行时机</th><th scope="col">最近开始</th><th scope="col">最近成功</th><th scope="col">最近失败</th></tr></thead>
        <tbody>${taskRows.map(({task: t, state, name}) => `<tr><th scope="row">${esc(name)}</th>
          <td><span class="tag ${state === 4 ? 'red' : state === 3 ? 'green' : state === 2 ? 'blue' : ''}">${taskStates[state][0]}</span></td>
          <td>${esc(inspectionTaskTiming[t.name] || "—")}</td>
          <td>${esc(inspectionTime(t.last_run, '—'))}</td>
          <td>${esc(inspectionTime(t.last_success, '—'))}</td>
          <td>${esc(inspectionTime(t.last_error, '—'))}${t.last_error_kind === 'timeout' ? '（超时）' : ''}</td></tr>`
        ).join('')}</tbody></table></div></details>` : '<p>暂无后台任务记录。</p>'}
    </section>`;
}
async function loadInspections() {
  const panel = $('#inspection-geo-update');
  const account = currentAccount;
  const sequence = ++inspectionReadSequence;
  const current = () => sequence === inspectionReadSequence && currentAccount === account && $('#inspection-geo-update') === panel;
  updateInspectionStatus();
  if (inspectionSnapshot) inspectionFeedback('正在刷新巡检结果…');
  try {
    const snapshot = await api('/api/inspections');
    if (current()) {
      const refreshing = !!inspectionSnapshot;
      renderInspectionSnapshot(snapshot);
      inspectionFeedback(refreshing ? '巡检结果已刷新。' : '');
    }
  } catch (e) {
    if (current() && e.message !== '未登录') {
      const box = $('#inspection-results');
      if (box) {
        box.setAttribute('aria-busy', 'false');
        if (!inspectionSnapshot) box.textContent = '';
      }
      inspectionFeedback('无法读取巡检结果：' + e.message + '。可点击「刷新结果」重试。', true);
    }
  }
}
async function runInspection() {
  if (inspectionRunning) return;
  const panel = $('#inspection-geo-update');
  const account = currentAccount;
  const geoRevision = geoDataRevision;
  const current = () => currentAccount === account && $('#inspection-geo-update') === panel;
  inspectionRunning = true;
  updateInspectionStatus();
  inspectionFeedback('正在执行巡检…');
  try {
    const snapshot = await api('/api/inspections/run', {method: 'POST'});
    if (!current()) {
      if (currentAccount === account && $('#inspection-geo-update')) await loadInspections();
      return;
    }
    ++inspectionReadSequence;
    if (geoRevision !== geoDataRevision && inspectionSnapshot?.geo_update) {
      // The patrol response may have been captured before a concurrent GeoIP update.
      snapshot.geo_update = inspectionSnapshot.geo_update;
      snapshot.active_geo_bundle = inspectionSnapshot.active_geo_bundle;
    }
    renderInspectionSnapshot(snapshot);
    ++inspectionRunRevision;
    inspectionFeedback('巡检已完成。');
  } catch (e) { if (current()) inspectionFeedback('巡检失败：' + e.message, true); }
  finally { inspectionRunning = false; updateInspectionStatus(); }
}

async function saveSemantic() {
  try {
    await api('/api/settings', {method: 'PUT', body: {semantic_mode: $('#sem-mode').value}});
    toast('语义引擎模式已保存，即时生效');
  } catch (e) { toast(e.message, true); }
}
async function saveGeo() {
  try {
    await api('/api/settings', {method: 'PUT', body: {geoip_mode: $('#geo-mode').value, geoip_countries: $('#geo-countries').value}});
    toast('IP 地域 策略已保存');
  } catch (e) { toast(e.message, true); }
}
async function saveTrusted() {
  try {
    await api('/api/settings', {method: 'PUT', body: {trusted_proxies: $('#trusted-proxies').value}});
    toast('可信代理已保存，即时生效');
  } catch (e) { toast(e.message, true); }
}
async function saveBodyInspect() {
  try {
    await api('/api/settings', {method: 'PUT', body: {body_inspect_kb: $('#body-inspect-kb').value}});
    toast('请求体检查上限已保存，即时生效');
  } catch (e) { toast(e.message, true); }
}
async function saveBodyScan() {
  try {
    await api('/api/settings', {method: 'PUT', body: {body_scan_kb: $('#body-scan-kb').value}});
    toast('请求体送检上限已保存，即时生效');
  } catch (e) { toast(e.message, true); }
}
async function saveAllowedCT() {
  try {
    await api('/api/settings', {method: 'PUT', body: {allowed_content_types: $('#allowed-ct').value.trim()}});
    toast('允许内容类型已保存，检测引擎已重建');
  } catch (e) { toast(e.message, true); }
}
async function saveAlert() {
  const secrets = readSecretFields(ALERT_SECRET_KEYS);
  try {
    await api('/api/settings', {method: 'PUT', body: {
      alert_enabled: $('#alert-enabled').value, alert_threshold: $('#alert-threshold').value,
      alert_window: $('#alert-window').value, alert_cooldown: $('#alert-cooldown').value,
      ...secrets,
    }});
    for (const [key, value] of Object.entries(secrets)) setSecretField(key, !!value);
    toast('告警配置已保存，即时生效');
  } catch (e) { toast(e.message, true); }
}
async function testAlert() {
  try {
    const r = await api('/api/alert/test', {method: 'POST'});
    toast('测试结果 · ' + Object.entries(r).map(([k, v]) => k + '=' + v).join(' · '));
  } catch (e) { toast(e.message, true); }
}
async function saveBlockPage() {
  const editor = $('#block-page');
  const save = $('#block-save');
  if (!editor || editor.disabled || save.disabled) return;
  save.disabled = true;
  try { await api('/api/settings', {method: 'PUT', body: {block_page: editor.value}}); toast('拦截页面已保存'); }
  catch (e) { toast(e.message, true); }
  finally { save.disabled = false; }
}
async function certificates() {
  const main = $('#main');
  main.innerHTML = pageHead('证书管理', 'DNS-01 自动签发与续期 · 支持内网站点和通配符域名') + '<div id="cert-view" class="hint">正在读取证书…</div>';
  const view = $('#cert-view');
  try {
    const [data, sites] = await Promise.all([api('/api/certificates'), api('/api/sites')]);
    if (!view.isConnected) return;
    const providerNames = {alidns: '阿里云 DNS', cloudflare: 'Cloudflare', tencentcloud: '腾讯云 DNSPod'};
    const statusNames = {queued: '待签发', issuing: '正在验证与签发', failed: '失败，等待重试', ready: '已签发', revoking: '等待确认吊销', revoked: '已吊销'};
    const names = c => c.domains.join(', ');
    const expiry = c => c.expires_at ? new Date(c.expires_at * 1000).toLocaleString() : '—';
    const siteBindings = new Map(data.bindings.map(item => [item.site_id, item.certificate_id]));
    const boundCertificates = new Set(siteBindings.values());
    const available = data.certificates.filter(c => !c.staging && c.expires_at * 1000 > Date.now() && !['revoking', 'revoked'].includes(c.status));
    const accounts = data.accounts.map(item => `<option value="${item.id}">${esc(item.name)} · ${esc(providerNames[item.provider])}</option>`).join('');
    view.classList.remove('hint');
    view.innerHTML = `
      <div class="panel"><h3>DNS 服务商账号</h3>
        <form id="cert-account-form" autocomplete="off">
          <div class="form-grid">
            <div class="form-row"><label for="cert-account-edit">账号</label><select id="cert-account-edit"><option value="0">新增账号</option>${accounts}</select></div>
            <div class="form-row"><label for="cert-account-name">名称</label><input id="cert-account-name" required maxlength="100"></div>
            <div class="form-row"><label for="cert-provider">服务商</label><select id="cert-provider">${Object.entries(providerNames).map(([key, label]) => `<option value="${key}">${label}</option>`).join('')}</select></div>
            <div class="form-row"><label for="cert-provider-key" id="cert-key-label">Access Key ID</label><input id="cert-provider-key" type="password" required autocomplete="new-password"></div>
            <div class="form-row"><label for="cert-provider-secret" id="cert-secret-label">Access Key Secret</label><input id="cert-provider-secret" type="password" autocomplete="new-password"></div>
          </div>
          <p class="hint">凭据加密保存，编辑时需重新输入。请使用仅能管理目标 DNS 区域的凭据。</p>
          <button type="submit" class="btn">保存 DNS 账号</button>
          <button type="button" class="btn ghost" id="cert-account-delete" disabled>删除 DNS 账号</button>
        </form>
      </div>
      <div class="panel"><h3>申请托管证书</h3>
        <form id="cert-order-form">
          <div class="form-grid">
            <div class="form-row"><label for="cert-order-account">DNS 账号</label><select id="cert-order-account" required><option value="">请选择</option>${accounts}</select></div>
            <div class="form-row"><label for="cert-order-domains">域名（逗号分隔）</label><input id="cert-order-domains" required placeholder="example.com,*.example.com"></div>
            <div class="form-row"><label for="cert-order-email">联系邮箱</label><input id="cert-order-email" type="email" required></div>
            <div class="form-row"><label for="cert-order-ca">证书环境</label><select id="cert-order-ca"><option value="staging">测试 CA</option><option value="production">生产 CA</option></select></div>
          </div>
          <label class="check"><input id="cert-terms" type="checkbox" required> 我同意 <a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer">Let's Encrypt 服务协议</a></label>
          <button type="submit" class="btn" ${data.accounts.length ? '' : 'disabled'}>开始签发</button>
        </form>
      </div>
      <div class="panel"><h3>签发与续期状态</h3>
        <p class="hint">站点正在使用的证书需先换绑或解绑。吊销会向 CA 提交请求，删除会移除本地证书和续期任务。</p>
        <div class="toolbar"><button type="button" class="btn ghost" id="cert-list-refresh">刷新状态</button></div>
        <div class="table-scroll"><table><thead><tr><th>域名</th><th>环境</th><th>状态</th><th>到期时间</th><th>操作</th></tr></thead>
          <tbody>${data.certificates.length ? data.certificates.map(c => `<tr>
            <td>${esc(names(c))}</td><td>${c.staging ? '测试' : '生产'}</td>
            <td>${c.status !== 'revoked' && c.expires_at && c.expires_at * 1000 <= Date.now() ? '已过期 · ' : ''}${esc(statusNames[c.status] || c.status)}${c.last_error ? `<div class="hint">${esc(c.last_error)}</div>` : ''}</td>
            <td>${esc(expiry(c))}</td><td>
              ${['revoking', 'revoked'].includes(c.status) ? '' : `<button type="button" class="btn ghost sm" data-cert-retry="${c.id}" ${c.status === 'issuing' ? 'disabled' : ''}>重新签发</button>`}
              ${c.expires_at && c.status !== 'revoked' ? `<button type="button" class="btn ghost sm" data-cert-revoke="${c.id}" ${boundCertificates.has(c.id) || c.status === 'issuing' ? 'disabled' : ''}>${c.status === 'revoking' ? '重试吊销' : '吊销'}</button>` : ''}
              <button type="button" class="btn ghost sm" data-cert-delete="${c.id}" ${boundCertificates.has(c.id) || c.status === 'issuing' ? 'disabled' : ''}>删除</button>
            </td>
          </tr>`).join('') : emptyHTML(5, '暂无托管证书')}</tbody></table></div>
      </div>
      <div class="panel"><h3>站点证书绑定</h3>
        <p class="hint">已签发的生产证书可绑定到其覆盖的站点。续期后自动切换；解除绑定后恢复站点原有证书策略。</p>
        <form id="cert-binding-form">
          <div class="form-grid">
            <div class="form-row"><label for="cert-binding-site">防护站点</label><select id="cert-binding-site" required><option value="">请选择</option>${sites.map(s => `<option value="${s.id}">${esc(s.domain)}${siteBindings.has(s.id) ? ' · 已绑定' : ''}</option>`).join('')}</select></div>
            <div class="form-row"><label for="cert-binding-cert">托管证书</label><select id="cert-binding-cert" required><option value="">请选择证书</option>${available.map(c => `<option value="${c.id}">${esc(names(c))}</option>`).join('')}</select></div>
          </div>
          <button type="submit" class="btn" ${sites.length ? '' : 'disabled'}>保存绑定</button>
          <button type="button" class="btn ghost" id="cert-binding-unbind" disabled>解绑</button>
        </form>
      </div>`;
    const element = selector => view.querySelector(selector);
    const value = selector => element(selector).value;
    function credentialLabels() {
      const provider = value('#cert-provider');
      element('#cert-key-label').textContent = {alidns: 'Access Key ID', cloudflare: 'DNS API Token', tencentcloud: 'SecretId'}[provider];
      element('#cert-secret-label').textContent = {alidns: 'Access Key Secret', cloudflare: 'Zone Read Token（可选）', tencentcloud: 'SecretKey'}[provider];
      element('#cert-provider-secret').required = provider !== 'cloudflare';
    }
    element('#cert-provider').addEventListener('change', credentialLabels);
    element('#cert-account-edit').addEventListener('change', () => {
      const account = data.accounts.find(a => a.id === Number(value('#cert-account-edit')));
      element('#cert-account-name').value = account?.name || '';
      element('#cert-provider').value = account?.provider || 'alidns';
      element('#cert-provider').disabled = Boolean(account);
      element('#cert-account-delete').disabled = !account;
      element('#cert-provider-key').value = '';
      element('#cert-provider-secret').value = '';
      credentialLabels();
    });
    credentialLabels();
    element('#cert-binding-site').addEventListener('change', () => {
      const id = siteBindings.get(Number(value('#cert-binding-site'))) || 0;
      element('#cert-binding-unbind').disabled = !id;
      const select = element('#cert-binding-cert');
      select.querySelector('option[data-current]')?.remove();
      if (id && !available.some(c => c.id === id)) {
        const option = new Option('当前绑定的证书不可用', String(id));
        option.dataset.current = '';
        option.disabled = true;
        select.add(option);
      }
      select.value = id ? String(id) : '';
    });
    async function submit(button, path, method, body, success, reloadOnError = false) {
      button.disabled = true;
      try {
        await api(path, {method, body});
        toast(success);
        if (view.isConnected) certificates();
      } catch (e) {
        toast(e.message, true);
        if (reloadOnError && view.isConnected) certificates();
      }
      finally { button.disabled = false; }
    }
    element('#cert-account-form').addEventListener('submit', event => {
      event.preventDefault();
      submit(event.submitter, '/api/certificates/accounts', 'PUT', {
        id: Number(value('#cert-account-edit')), name: value('#cert-account-name'), provider: value('#cert-provider'),
        key: value('#cert-provider-key'), secret: value('#cert-provider-secret'),
      }, 'DNS 账号已保存');
    });
    element('#cert-account-delete').addEventListener('click', event => {
      const account = data.accounts.find(a => a.id === Number(value('#cert-account-edit')));
      if (!account || !confirm(`删除 DNS 账号「${account.name}」及其本地保存的凭据？`)) return;
      submit(event.currentTarget, '/api/certificates/accounts', 'DELETE', {id: account.id}, 'DNS 账号已删除');
    });
    element('#cert-order-form').addEventListener('submit', event => {
      event.preventDefault();
      submit(event.submitter, '/api/certificates', 'POST', {
        account_id: Number(value('#cert-order-account')), domains: value('#cert-order-domains').split(/[,，\s]+/).filter(Boolean),
        email: value('#cert-order-email'), staging: value('#cert-order-ca') === 'staging', accept_terms: element('#cert-terms').checked,
      }, '已加入签发队列');
    });
    element('#cert-binding-form').addEventListener('submit', event => {
      event.preventDefault();
      const selected = element('#cert-binding-cert').selectedOptions[0];
      if (!selected || selected.disabled) return;
      submit(event.submitter, '/api/certificates/binding', 'PUT', {
        site_id: Number(value('#cert-binding-site')), certificate_id: Number(selected.value),
      }, '站点证书绑定已更新');
    });
    element('#cert-binding-unbind').addEventListener('click', event => {
      const site = sites.find(s => s.id === Number(value('#cert-binding-site')));
      const expected = site && siteBindings.get(site.id);
      if (!expected || !confirm(`解绑 ${site.domain} 的托管证书？站点将恢复原有证书策略。`)) return;
      submit(event.currentTarget, '/api/certificates/binding', 'PUT', {site_id: site.id, certificate_id: 0, expected_certificate_id: expected}, '站点证书已解绑', true);
    });
    element('#cert-list-refresh').addEventListener('click', () => certificates());
    view.querySelectorAll('[data-cert-retry]').forEach(button => button.addEventListener('click', () => {
      submit(button, '/api/certificates/retry', 'POST', {id: Number(button.dataset.certRetry)}, '已加入签发队列');
    }));
    view.querySelectorAll('[data-cert-revoke]').forEach(button => button.addEventListener('click', () => {
      const cert = data.certificates.find(c => c.id === Number(button.dataset.certRevoke));
      if (!confirm(`向 CA 吊销 ${names(cert)} 的${cert.staging ? '测试' : '生产'}证书？吊销后证书将失效，此操作不可撤销。`)) return;
      submit(button, '/api/certificates/revoke', 'POST', {id: cert.id}, '证书已吊销', true);
    }));
    view.querySelectorAll('[data-cert-delete]').forEach(button => button.addEventListener('click', () => {
      const cert = data.certificates.find(c => c.id === Number(button.dataset.certDelete));
      const action = cert.expires_at ? '删除本地证书与续期任务' : '删除签发任务';
      if (!confirm(`${action}（${names(cert)}）？${cert.expires_at && cert.status !== 'revoked' ? '若需让 CA 吊销证书，请先执行吊销。' : ''}`)) return;
      submit(button, '/api/certificates', 'DELETE', {id: cert.id}, '证书记录已删除');
    }));
  } catch (e) {
    if (view.isConnected) view.textContent = e.message;
  }
}

async function saveMetrics() {
  const body = readSecretFields(['metrics_token']);
  if (!Object.prototype.hasOwnProperty.call(body, 'metrics_token')) return;
  try {
    await api('/api/settings', {method: 'PUT', body});
    setSecretField('metrics_token', !!body.metrics_token);
    toast(body.metrics_token ? '指标令牌已保存，即时生效' : '指标令牌已清除，仅允许本机抓取');
  } catch (e) { toast(e.message, true); }
}
function copyScrape() {
  const configured = $('#secret-metrics_token').dataset.configured;
  if (configured === undefined) { toast('指标设置尚未加载', true); return; }
  let cfg = `scrape_configs:\n  - job_name: niubwaf\n    scheme: https\n    scrape_interval: 15s\n    static_configs:\n      - targets: [${JSON.stringify(location.host)}]\n`;
  if (configured === 'true') cfg += '    authorization:\n      type: Bearer\n      credentials: "<填写抓取令牌>"\n';
  navigator.clipboard.writeText(cfg).then(() => toast('抓取配置已复制到剪贴板')).catch(() => toast('复制失败，请手动选择', true));
}
async function previewBlock() {
  const editor = $('#block-page');
  if (!editor || editor.disabled) return;
  const tpl = editor.value;
  if (!tpl.trim()) {
    window.open('/api/block-page/preview', '_blank', 'noopener');
    return;
  }
  try {
    const {html} = await api('/api/block-page/preview', {method: 'POST', body: {template: tpl}});
    if (!editor.isConnected || editor.value !== tpl) return;
    $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
      <section class="modal modal-wide" role="dialog" aria-modal="true" aria-label="拦截页预览">
        <div class="panel-head"><h3>拦截页预览</h3><button class="btn ghost sm" onclick="closeModal()">关闭</button></div>
        <iframe id="block-preview-frame" class="block-preview-frame" title="自定义拦截页" sandbox referrerpolicy="no-referrer"></iframe>
      </section></div>`;
    $('#block-preview-frame').srcdoc = html;
  } catch (e) { toast(e.message, true); }
}
async function saveRetention() {
  try { await api('/api/settings', {method: 'PUT', body: {log_retention_days: $('#retention').value}}); toast('已保存'); }
  catch (e) { toast(e.message, true); }
}
function profile() {
  $('#main').innerHTML = pageHead('我的账号', esc(currentAccount.username) + ' · ' + esc(roleNames[currentAccount.role] || currentAccount.role)) + `
    <div class="panel">
      <h3>修改密码</h3>
      <div class="form-grid">
        <div class="form-row"><label for="pw-old">原密码</label><input id="pw-old" type="password" autocomplete="current-password"></div>
        <div class="form-row"><label for="pw-new">新密码</label><input id="pw-new" type="password" autocomplete="new-password"></div>
      </div>
      <button class="btn" onclick="changePass()">修改密码</button>
    </div>`;
}

async function accounts() {
  $('#main').innerHTML = pageHead('账号管理', '操作员可以调整防护规则，只有管理员可以修改站点和系统设置。',
    '<button class="btn" id="account-create">添加账号</button>') + `
    <div class="panel table-panel"><table><thead><tr><th>账号</th><th>角色</th><th>状态</th><th>操作</th></tr></thead>
    <tbody id="account-rows"></tbody></table></div>`;
  $('#account-create').onclick = () => editAccount();
  const body = $('#account-rows');
  try {
    const entries = await api('/api/accounts');
    if (!body.isConnected) return;
    body.innerHTML = entries.map(user => `<tr>
      <td>${esc(user.username)}</td><td>${esc(roleNames[user.role])}</td>
      <td>${user.enabled ? (user.must_change ? '待改密' : '启用') : '停用'}</td>
      <td>${user.username !== currentAccount.username ? `<button class="btn ghost sm" data-account-edit="${esc(user.username)}">编辑</button>` : '当前账号'}</td>
    </tr>`).join('') || emptyHTML(4, '暂无其他账号');
    body.addEventListener('click', e => {
      const button = e.target.closest('[data-account-edit]');
      if (button) editAccount(entries.find(user => user.username === button.dataset.accountEdit));
    });
  } catch (e) { if (e.message !== '未登录') toast(e.message, true); }
}

function editAccount(account) {
  const user = account || {username: '', role: 'viewer', enabled: true};
  $('#modal-root').innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()"><div class="modal" role="dialog" aria-modal="true" aria-label="控制台账号">
    <h3>${account ? '编辑账号' : '添加账号'}</h3>
    <div class="form-grid">
      <div class="form-row"><label for="account-name">账号名</label><input id="account-name" value="${esc(user.username)}" ${account ? 'readonly' : ''} autocomplete="off"></div>
      <div class="form-row"><label for="account-role">角色</label><select id="account-role">
        ${Object.entries(roleNames).map(([role, label]) => `<option value="${role}" ${role === user.role ? 'selected' : ''}>${label}</option>`).join('')}
      </select></div>
    </div>
    <div class="form-row"><label for="account-password">${account ? '新临时密码（留空保留密码）' : '临时密码'}</label>
      <input id="account-password" type="password" autocomplete="new-password" minlength="8" maxlength="256"></div>
    ${account ? `<label class="check"><input type="checkbox" id="account-enabled" ${user.enabled ? 'checked' : ''}>启用账号</label>` : ''}
    <p class="hint">临时密码须同时含字母和数字，账号首次使用临时密码时需改密。</p>
    <div class="modal-actions">
      ${account ? '<button class="btn danger" id="account-delete">删除账号</button>' : ''}
      <button class="btn ghost" onclick="closeModal()">取消</button>
      <button class="btn" id="account-save">保存</button>
    </div>
  </div></div>`;
  const endpoint = '/api/accounts' + (account ? '/' + encodeURIComponent(user.username) : '');
  const save = $('#account-save');
  save.onclick = async () => {
    save.disabled = true;
    try {
      const body = {username: $('#account-name').value.trim(), role: $('#account-role').value, password: $('#account-password').value};
      if (account) body.enabled = $('#account-enabled').checked;
      await api(endpoint, {method: account ? 'PUT' : 'POST', body});
      closeModal();
      await accounts();
    } catch (e) { toast(e.message, true); }
    finally { save.disabled = false; }
  };
  if (account) $('#account-delete').onclick = async () => {
    if (!confirm('删除账号 ' + user.username + '？')) return;
    try {
      await api(endpoint, {method: 'DELETE'});
      closeModal();
      await accounts();
    } catch (e) { toast(e.message, true); }
  };
}

async function changePass() {
  try {
    await api('/api/password', {method: 'PUT', body: {old: $('#pw-old').value, new: $('#pw-new').value}});
    csrfToken = '';
    toast('密码已修改，请重新登录'); doLogout();
  } catch (e) { toast(e.message, true); }
}

/* ---------------- 审计日志 ---------------- */
async function audit() {
  const m = $('#main');
  m.innerHTML = pageHead('审计日志', '控制台全部操作留痕') + `
  <div class="panel table-panel"><table>
  <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>详情</th></tr></thead>
  <tbody id="audit-body"></tbody></table></div>`;
  const body = $('#audit-body');
  try {
    const list = await api('/api/audit');
    if (!body.isConnected) return;
    body.innerHTML = list.length ? list.map(a => `<tr>
      <td class="mono">${esc(a.ts)}</td><td>${esc(a.user)}</td><td>${esc(a.action)}</td><td>${esc(a.detail)}</td></tr>`).join('')
      : emptyHTML(4, '暂无审计记录');
  } catch (e) { if (body.isConnected && e.message !== '未登录') toast(e.message, true); }
}

window.addEventListener('niub-theme-change', () => {
  charts.forEach(chart => setChartOption(chart, chart.getOption()));
});
window.addEventListener('resize', () => {
  charts.forEach(c => c.resize());
  Object.keys(qpsState).forEach(qpsDraw);
});
(async () => {
  try {
    currentAccount = await api('/api/me');
    if (currentAccount.must_change) {
      $('#login-user').value = currentAccount.username;
      showLogin();
    } else {
      watchConsoleExpiry(currentAccount);
      showApp();
    }
  }
  catch { showLogin(); }
})();
