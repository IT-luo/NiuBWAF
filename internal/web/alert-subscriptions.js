'use strict';

const alertEventLabels = {
  attack_spike: '攻击激增', certificate_expiry: '证书到期', auto_shield: '自动加盾',
  inspection: '运行巡检', test: '通道测试',
};
const alertChannelLabels = {webhook: 'Webhook', dingtalk: '钉钉', wecom: '企业微信'};
const subscribableAlertEvents = ['attack_spike', 'certificate_expiry', 'auto_shield'];
const alertResultLabels = {delivered: '已送达', failed: '投递失败', skipped: '已跳过'};
const alertReasonLabels = {
  not_configured: '渠道尚未配置', invalid_endpoint: '通知地址无效', invalid_payload: '消息格式无效',
  timeout: '请求超时', request_failed: '连接或 TLS 请求失败', http_error: '渠道返回异常状态', rejected: '机器人拒绝接收',
};

function alertDeliveryTimeline(records, siteNames) {
  if (!records.length) return '<p class="ops-notice">暂无投递记录</p>';
  return `<ol class="alert-delivery-list">${records.map(record => {
    const sites = record.site_ids?.length ? record.site_ids : record.site_id ? [record.site_id] : [];
    const scope = sites.map(id => siteNames.get(id) || `站点 #${id}`).join('、') || '全局';
    const date = new Date(record.time);
    const time = Number.isNaN(date.getTime()) ? '时间未知' : date.toLocaleString('zh-CN', {hour12: false});
    const reason = Object.prototype.hasOwnProperty.call(alertReasonLabels, record.reason) ? alertReasonLabels[record.reason] : '';
    return `<li class="alert-delivery-row">
      <time datetime="${esc(record.time)}">${esc(time)}</time>
      <div><strong>${esc(alertEventLabels[record.event] || '告警')}</strong><span class="hint">${esc(scope)} · ${esc(alertChannelLabels[record.channel] || '通知渠道')}</span></div>
      <div><span class="ops-status" data-state="${esc(record.result)}">${esc(alertResultLabels[record.result] || '状态未知')}</span>${reason ? `<span class="hint">${esc(reason)}</span>` : ''}</div>
    </li>`;
  }).join('')}</ol>`;
}

async function alertSubscriptions() {
  const base = '/api/alert/subscriptions';
  const root = $('#main');
  root.innerHTML = pageHead('告警订阅', '按站点和事件管理通知渠道，并查看投递结果。') + `
    <div id="alert-subscription-page" class="alert-subscription-page">
      <div class="ops-notice" role="status" data-alert-feedback>正在加载告警配置…</div>
      <div data-alert-routing></div>
      <div data-alert-history></div>
    </div>`;
  const page = $('#alert-subscription-page');
  const feedback = page.querySelector('[data-alert-feedback]');
  const routing = page.querySelector('[data-alert-routing]');
  const history = page.querySelector('[data-alert-history]');
  let state;
  let siteNames;
  let editing = null;
  let busy = false;

  function message(text, failed = false) {
    feedback.textContent = text;
    feedback.hidden = !text;
    feedback.dataset.state = failed ? 'failed' : 'delivered';
  }

  function renderRouting(focusEditor = false) {
    const mode = state.mode === 'subscriptions' ? 'subscriptions' : 'legacy';
    const item = editing || {site_id: 0, event: 'attack_spike', channels: [], enabled: true};
    const siteOptions = Array.from(siteNames, ([id, domain]) =>
      `<option value="${esc(id)}"${id === item.site_id ? ' selected' : ''}>${esc(domain)}</option>`).join('');
    const eventOptions = subscribableAlertEvents.map(event =>
      `<option value="${event}"${event === item.event ? ' selected' : ''}>${alertEventLabels[event]}</option>`).join('');
    const channelOptions = Object.entries(alertChannelLabels).map(([channel, label]) => {
      const selected = item.channels.includes(channel);
      const configured = state.channels[channel];
      return `<label><input name="channel" type="checkbox" value="${channel}"${selected ? ' checked' : ''}${!configured && !selected ? ' disabled' : ''}>
        ${label}${configured ? '' : '（未配置）'}</label>`;
    }).join('');
    const subscriptions = state.subscriptions.map(subscription => {
      const scope = subscription.site_id === 0 ? '所有站点' : siteNames.get(subscription.site_id) || `站点 #${subscription.site_id}`;
      const channels = subscription.channels.map(channel => `${alertChannelLabels[channel] || '通知渠道'}${state.channels[channel] ? '' : '（未配置）'}`);
      return `<li class="alert-subscription-row">
        <div><strong>${esc(scope)}</strong><span class="hint">${esc(alertEventLabels[subscription.event] || '告警')}</span></div>
        <div><span class="ops-status" data-state="${subscription.enabled ? 'delivered' : 'skipped'}">${subscription.enabled ? '已启用' : '已停用'}</span>
          <span class="hint">${esc(channels.join('、'))}</span></div>
        <div class="alert-subscription-actions"><button type="button" class="btn ghost" data-alert-edit="${esc(subscription.id)}">编辑</button>
          <button type="button" class="btn danger" data-alert-delete="${esc(subscription.id)}">删除</button></div>
      </li>`;
    }).join('');
    const hasChannel = Object.values(state.channels).some(Boolean);
    const enabledEvents = new Set(state.subscriptions.filter(subscription => subscription.enabled &&
      subscription.channels.some(channel => state.channels[channel])).map(subscription => subscription.event));
    const missingEvents = subscribableAlertEvents.filter(event => !enabledEvents.has(event)).map(event => alertEventLabels[event]);
    const blockedChannels = (state.blocked_channels || []).map(channel => alertChannelLabels[channel] || '通知渠道');
    routing.innerHTML = `
      <section class="ops-banner" aria-labelledby="alert-routing-title">
        <div><h2 id="alert-routing-title">投递模式</h2>
          <p>${mode === 'subscriptions'
            ? '攻击激增按站点判定。匹配同一事件的订阅共用一次渠道投递，其他巡检告警沿用全局渠道。'
            : '攻击激增按全局阈值判定，攻击与巡检通知使用系统设置中的渠道。'}</p></div>
        <form class="alert-routing-controls" data-alert-mode>
          <label class="form-row"><span>投递方式</span><select name="mode">
            <option value="legacy"${mode === 'legacy' ? ' selected' : ''}>全局告警</option>
            <option value="subscriptions"${mode === 'subscriptions' ? ' selected' : ''}>按订阅投递</option>
          </select></label>
          <button type="submit" class="btn">应用</button>
        </form>
        ${!state.alert_enabled ? '<p class="ops-notice">告警总开关已关闭。<a href="#/settings">前往系统设置</a></p>' : ''}
        ${missingEvents.length ? `<p class="ops-notice">按订阅投递时，以下事件因没有可用订阅而不会发送：${esc(missingEvents.join('、'))}。</p>` : ''}
        ${blockedChannels.length ? `<p class="ops-notice">以下渠道需要更新为 HTTPS 地址才能发送：${esc(blockedChannels.join('、'))}。<a href="#/settings">前往安全设置</a></p>` : ''}
      </section>
      <section class="ops-panel" aria-labelledby="alert-subscription-title">
        <h2 id="alert-subscription-title">${editing ? '编辑订阅' : '添加订阅'}</h2>
        ${!hasChannel ? '<p class="ops-notice">启用订阅前请在<a href="#/settings">系统设置</a>配置通知渠道。</p>' : ''}
        <form data-alert-editor>
          <div class="alert-routing-controls">
            <label class="form-row"><span>站点</span><select name="site_id"><option value="0">所有站点</option>${siteOptions}</select></label>
            <label class="form-row"><span>事件</span><select name="event">${eventOptions}</select></label>
          </div>
          <fieldset class="alert-channel-options"><legend>投递渠道</legend>${channelOptions}</fieldset>
          <div class="alert-subscription-actions">
            <label><input name="enabled" type="checkbox"${item.enabled ? ' checked' : ''}> 启用订阅</label>
            <button type="submit" class="btn"${!hasChannel && !editing ? ' disabled' : ''}>保存订阅</button>
            ${editing ? '<button type="button" class="btn ghost" data-alert-cancel>取消编辑</button>' : ''}
          </div>
        </form>
      </section>
      <section class="ops-panel" aria-labelledby="alert-existing-title">
        <h2 id="alert-existing-title">订阅列表</h2>
        ${subscriptions ? `<ul class="alert-subscription-list">${subscriptions}</ul>` : '<p class="ops-notice">暂无订阅</p>'}
      </section>`;

    const modeForm = routing.querySelector('[data-alert-mode]');
    modeForm.addEventListener('submit', event => {
      event.preventDefault();
      const mode = modeForm.elements.mode.value;
      mutate(base + '/mode', 'PUT', {mode}, '已更新投递模式。');
    });
    const form = routing.querySelector('[data-alert-editor]');
    form.addEventListener('submit', event => {
      event.preventDefault();
      const channels = [...form.querySelectorAll('input[name="channel"]:checked')].map(input => input.value);
      if (!channels.length) {
        message('请选择至少一个通知渠道。', true);
        return;
      }
      const body = {site_id: Number(form.elements.site_id.value), event: form.elements.event.value, channels, enabled: form.elements.enabled.checked};
      mutate(editing ? `${base}/${editing.id}` : base, editing ? 'PUT' : 'POST', body, '已保存订阅。', true);
    });
    routing.querySelector('[data-alert-cancel]')?.addEventListener('click', () => {
      editing = null;
      renderRouting(true);
    });
    routing.querySelectorAll('[data-alert-edit]').forEach(button => button.addEventListener('click', () => {
      editing = state.subscriptions.find(subscription => subscription.id === Number(button.dataset.alertEdit));
      renderRouting(true);
    }));
    routing.querySelectorAll('[data-alert-delete]').forEach(button => button.addEventListener('click', () => {
      const id = Number(button.dataset.alertDelete);
      if (confirm('删除这项告警订阅？')) mutate(`${base}/${id}`, 'DELETE', undefined, '已删除订阅。', editing?.id === id);
    }));
    if (focusEditor) form.elements.site_id.focus();
  }

  async function mutate(url, method, body, success, resetEditor = false) {
    if (busy) return;
    busy = true;
    routing.inert = true;
    message('正在保存…');
    try {
      const result = await api(url, {method, body});
      if (!page.isConnected) return;
      if (url === base + '/mode') {
        state.mode = result.mode;
      } else if (method === 'DELETE') {
        const id = Number(url.substring(base.length + 1));
        state.subscriptions = state.subscriptions.filter(subscription => subscription.id !== id);
      } else if (method === 'POST') {
        state.subscriptions.push(result);
      } else {
        state.subscriptions = state.subscriptions.map(subscription => subscription.id === result.id ? result : subscription);
      }
      if (resetEditor) editing = null;
      renderRouting();
      message(success);
    } catch (error) {
      message(error.message, true);
    } finally {
      routing.inert = false;
      busy = false;
    }
  }

  async function loadHistory() {
    history.innerHTML = `
      <section class="ops-panel" aria-labelledby="alert-history-title">
        <div class="alert-history-heading"><div><h2 id="alert-history-title">投递记录</h2><p class="hint">最近 100 条渠道投递结果</p></div>
          <button type="button" class="btn ghost" data-alert-refresh>${ico('refresh')} 刷新记录</button></div>
        <div data-alert-timeline aria-live="polite"><p class="ops-notice">正在读取投递记录…</p></div>
      </section>`;
    const timeline = history.querySelector('[data-alert-timeline]');
    history.querySelector('[data-alert-refresh]').addEventListener('click', loadHistory);
    try {
      const records = await api('/api/alert/deliveries');
      if (timeline.isConnected) timeline.innerHTML = alertDeliveryTimeline(records, siteNames);
    } catch (error) {
      if (timeline.isConnected) timeline.textContent = error.message;
    }
  }

  try {
    const [config, sites] = await Promise.all([api(base), api('/api/sites')]);
    if (!page.isConnected) return;
    state = config;
    siteNames = new Map(sites.map(site => [site.id, site.domain]));
    renderRouting();
    message('');
    await loadHistory();
  } catch (error) {
    if (page.isConnected) message(error.message, true);
  }
}
