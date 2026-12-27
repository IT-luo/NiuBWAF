function incidentSample(event) {
  const raw = String(event.url || '');
  const rawPath = raw.split(/[?#]/, 1)[0];
  if (!rawPath.startsWith('/') || !event.method) return null;
  try {
    const path = decodeURIComponent(rawPath);
    if (/[\u0000\r\n]/.test(path)) return null;
    return {path, uri:rawPath, method:event.method, ip:event.client_ip || '',
      query_redacted:Boolean(event.query_redacted || raw.includes('?'))};
  } catch {
    return null;
  }
}

function incidentRuleDraft(event, includeIP = false) {
  const sample = incidentSample(event);
  if (!sample || !Number.isSafeInteger(event.site_id) || event.site_id < 1) return null;
  const conds = [{field:'path', op:'eq', value:sample.path}, {field:'method', op:'eq', value:sample.method}];
  if (includeIP && sample.ip) conds.push({field:'ip', op:'eq', value:sample.ip});
  const rate = ['cc', 'auto_shield'].includes(event.action);
  return {
    name: '日志规则 · ' + sample.method + ' ' + [...sample.path].slice(0, 96).join(''),
    site_id:event.site_id, priority:100, logic:'and', conditions:JSON.stringify(conds),
    action:rate ? 'rate_limit' : 'block', action_param:rate ? '10' : '',
    enabled:true, shadow:true, note:'',
  };
}

async function openIncidentDraft(event, anchor) {
  const draft = incidentRuleDraft(event);
  if (!draft || !canOpen('rules')) return;
  anchor.disabled = true;
  const modal = $('#modal-root');
  const previousModal = modal.firstElementChild;
  try {
    const available = await api('/api/sites');
    if (!anchor.isConnected || modal.firstElementChild !== previousModal) return;
    if (!available.some(site => site.id === draft.site_id)) {
      toast('该日志对应的站点已移除', true);
      return;
    }
    ruleSites = available;
    ruleForm(draft, incidentSample(event));
  } catch (error) {
    if (anchor.isConnected && error.message !== '未登录') toast(error.message, true);
  } finally {
    anchor.disabled = false;
  }
}

function incidentSimulationPanel(sample) {
  return `<section class="ops-panel ops-simulation" aria-label="模拟请求">
    <header class="ops-panel-heading"><h4>请求试跑</h4><span>只评估当前草稿</span></header>
    <div class="ops-fields">
      <label>方法<input id="ops-sim-method" class="mono" value="${esc(sample.method)}" maxlength="32"></label>
      <label class="ops-sim-uri">路径<input id="ops-sim-uri" class="mono" value="${esc(sample.uri)}" maxlength="8192"></label>
      <label>来源 IP<input id="ops-sim-ip" class="mono" value="${esc(sample.ip)}" maxlength="64"></label>
    </div>
    ${sample.ip ? '<label class="check"><input type="checkbox" id="ops-draft-source-ip">加入日志来源 IP 匹配条件</label>' : ''}
  </section>`;
}

function wireIncidentSimulation(section, sample) {
  const result = section.querySelector('#ops-sim-result');
  const uri = section.querySelector('#ops-sim-uri');
  const button = section.querySelector('#ops-sim-run');
  let changed = 0;
  const reset = () => {
    changed++;
    result.textContent = '待试跑';
    result.dataset.tone = '';
  };
  section.addEventListener('input', reset);
  section.querySelector('#r-conds').addEventListener('click', event => {
    if (event.target.closest('button')) reset();
  }, {capture:true});
  section.querySelector('#ops-add-condition').addEventListener('click', reset);
  section.querySelector('#ops-draft-source-ip')?.addEventListener('change', event => {
    const container = section.querySelector('#r-conds');
    if (event.target.checked) {
      container.insertAdjacentHTML('beforeend', condRowHTML({field:'ip', op:'eq', value:sample.ip}));
      container.lastElementChild.dataset.incidentSource = 'true';
    } else {
      container.querySelector('[data-incident-source]')?.remove();
    }
  });
  button.addEventListener('click', async () => {
    const draft = readRuleForm();
    if (!draft) return;
    const version = changed;
    button.disabled = true;
    result.textContent = '正在评估…';
    try {
      const run = await api('/api/rules/simulate', {method:'POST', body:{draft, sample:{
        method:section.querySelector('#ops-sim-method').value.trim(),
        uri:uri.value.trim(),
        ip:section.querySelector('#ops-sim-ip').value.trim(),
        query_redacted:sample.query_redacted && uri.value.trim() === sample.uri,
      }}});
      if (!section.isConnected || version !== changed) return;
      result.textContent = {match:'条件命中', no_match:'条件未命中', unknown:'历史记录缺少规则所需字段，无法确认'}[run.result] || '无法评估';
      result.dataset.tone = run.result === 'match' ? 'good' : '';
    } catch (error) {
      if (section.isConnected && version === changed) result.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
}

let incidentGroupSnapshot = '';
let incidentGroupFilters = '';
let incidentGroupRows = [];

function resetIncidentGroups() {
  incidentGroupSnapshot = '';
  incidentGroupFilters = '';
}

function incidentLogTools(event, ref) {
  const canDraft = canOpen('rules') && incidentRuleDraft(event);
  const canUnban = event.action === 'cc_ban' && event.status === 429 && event.req_id && currentAccount.role !== 'viewer';
  return `${event.req_id ? `<button class="btn ghost sm" onclick="openRequestDiagnostic(${ref}.req_id)">诊断</button>` : ''}
    ${canDraft ? `<button class="btn ghost ops-action sm" onclick="openIncidentDraft(${ref},this)">创建规则</button>` : ''}
    ${canUnban ? `<button class="btn ghost sm" onclick="unbanSiteCC(${ref},this)">立即解封</button>` : ''}`;
}

async function unbanSiteCC(event, button) {
  if (!confirm(`解除 ${event.client_ip} 在 ${event.domain} 的 CC 临时封禁？`)) return false;
  button.disabled = true;
  try {
    await api('/api/logs/cc-ban', {
      method: 'DELETE',
      body: {site_id: event.site_id, ip: event.client_ip, req_id: event.req_id},
    });
    button.textContent = '已解封';
    toast('已解除本站 CC 临时封禁');
    return true;
  } catch (e) {
    toast(e.message, true);
    button.disabled = false;
    return false;
  }
}

async function openActiveCCBans() {
  const modal = $('#modal-root');
  const canRelease = currentAccount.role !== 'viewer';
  modal.innerHTML = `<div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <section class="modal" role="dialog" aria-modal="true" aria-labelledby="cc-bans-title">
      <h3 id="cc-bans-title">生效中的 CC 封禁</h3>
      <form class="toolbar"><input name="ip" aria-label="客户端 IP" placeholder="按客户端 IP 查询" maxlength="64">
        <button class="btn" type="submit">查询</button></form>
      <div class="table-panel"><table>
        <thead><tr><th>站点</th><th>客户端 IP</th><th>到期时间</th>${canRelease ? '<th>操作</th>' : ''}</tr></thead>
        <tbody></tbody></table></div>
      <p class="hint" role="status"></p>
      <div class="pager"></div>
      <div class="modal-actions"><button class="btn ghost" onclick="closeModal()">关闭</button></div>
    </section></div>`;
  const panel = modal.querySelector('section');
  const form = panel.querySelector('form');
  const body = panel.querySelector('tbody');
  const status = panel.querySelector('[role="status"]');
  const pager = panel.querySelector('.pager');
  let searchIP = '';
  let request = 0;
  async function load(page) {
    const version = ++request;
    body.innerHTML = '';
    pager.innerHTML = '';
    status.textContent = '正在读取…';
    const query = new URLSearchParams({page, ip:searchIP});
    try {
      const {list, has_next} = await api('/api/logs/cc-ban?' + query);
      if (!panel.isConnected || version !== request) return;
      if (!list.length && page > 1) return load(1);
      status.textContent = list.length ? '' : '暂无符合条件的生效封禁。';
      body.innerHTML = list.map((ban, index) => `<tr>
        <td>${esc(ban.domain)}</td><td class="mono">${esc(ban.client_ip)}</td>
        <td>${esc(inspectionTime(ban.expires_at))}</td>
        ${canRelease ? `<td><button class="btn ghost sm" data-cc-release="${index}">立即解封</button></td>` : ''}</tr>`).join('');
      for (const button of body.querySelectorAll('[data-cc-release]')) {
        button.onclick = async () => {
          const released = await unbanSiteCC(list[Number(button.dataset.ccRelease)], button);
          if (released && panel.isConnected && version === request) await load(page);
        };
      }
      if (page > 1 || has_next) {
        pager.innerHTML = `<button class="btn ghost sm" ${page === 1 ? 'disabled' : ''}>上一页</button>
          <span>第 ${page} 页</span><button class="btn ghost sm" ${has_next ? '' : 'disabled'}>下一页</button>`;
        const [previous, next] = pager.querySelectorAll('button');
        previous.onclick = () => load(page - 1);
        next.onclick = () => load(page + 1);
      }
    } catch (error) {
      if (panel.isConnected && version === request) status.textContent = error.message;
    }
  }
  form.onsubmit = event => {
    event.preventDefault();
    searchIP = form.elements.ip.value.trim();
    load(1);
  };
  await load(1);
}

function incidentGroupTable(result) {
  const summary = $('#log-group-summary');
  if (summary) {
    summary.hidden = false;
    const qualifier = result.hours === 1 ? '最近 1 小时' : (result.hours === 168 ? '最近 7 天' : '最近 24 小时');
    summary.innerHTML = `<span>${qualifier}</span>
      <b>${result.truncated ? '至少 ' : ''}${fmtN(result.total_events)} 次拦截</b>
      <span>${fmtN(result.total_groups)} 个事件组</span>${result.truncated ? '<span>仅统计最近一批匹配事件</span>' : ''}<span>每 5 分钟按站点、来源 IP 与拦截原因归组</span>`;
  }
  incidentGroupRows = (result.groups || []).map(group => ({
    ...group, snapshot:result.snapshot, filters:incidentGroupFilters,
  }));
  return incidentGroupRows.length ? incidentGroupRows.map((group, index) => {
    const row = group.latest;
    return `<tr class="ops-incident-row">
      <td colspan="3"><div class="ops-event-time"><time class="mono">${esc(row.ts)}</time><span>${esc(row.domain)}</span></div></td>
      <td colspan="4"><button class="ops-link mono" onclick="openIPPolicyLookup(incidentGroupRows[${index}].latest.client_ip,incidentGroupRows[${index}].latest.site_id)">${esc(row.client_ip)}</button>${row.external_intel ? ` <span class="tag orange" title="按当前名单匹配">${esc(row.external_intel.source)}</span>` : ''}</td>
      <td>${actionTag(row.action, row.rule_id)}</td><td>${attackDescriptionCell(row)}</td>
      <td><span class="ops-count mono" aria-label="${esc(group.count)} 次">×${esc(group.count)}</span></td>
      <td><button class="btn ghost sm" aria-expanded="false" aria-controls="incident-detail-${index}" onclick="toggleIncidentDetail(${index},this)">查看明细</button></td></tr>
      <tr class="ops-incident-detail" id="incident-detail-${index}" hidden><td colspan="11"><section class="ops-detail-content"></section></td></tr>`;
  }).join('') : emptyHTML(11, '此时间段暂无拦截事件');
}

async function loadIncidentGroups(page, filters) {
  if (filters !== incidentGroupFilters) {
    incidentGroupFilters = filters;
    incidentGroupSnapshot = '';
  }
  const params = new URLSearchParams(filters);
  params.set('page', page);
  if (incidentGroupSnapshot) params.set('snapshot', incidentGroupSnapshot);
  return api('/api/logs/groups?' + params);
}

async function toggleIncidentDetail(index, button) {
  const row = $('#incident-detail-' + index);
  const group = incidentGroupRows[index];
  if (!row || !group) return;
  row.hidden = !row.hidden;
  button.setAttribute('aria-expanded', String(!row.hidden));
  button.textContent = row.hidden ? '查看明细' : '收起明细';
  if (!row.hidden && !group.entries && !group.request) await loadIncidentDetail(index, 1);
}

async function loadIncidentDetail(index, page) {
  const group = incidentGroupRows[index];
  const content = $('#incident-detail-' + index)?.querySelector('.ops-detail-content');
  if (!group || !content) return;
  const request = group.request = {};
  const params = new URLSearchParams(group.filters);
  params.set('group', group.key);
  params.set('page', page);
  params.set('snapshot', group.snapshot);
  content.textContent = '正在读取事件明细…';
  try {
    const result = await api('/api/logs/groups?' + params);
    if (!content.isConnected || group.request !== request) return;
    group.entries = result.list;
    const pages = Math.max(1, Math.ceil(result.total / result.size));
    content.innerHTML = `<header class="ops-panel-heading"><h4>事件明细</h4><span>${esc(group.bucket)} 起 · ${fmtN(result.total)} 条</span></header>
      <ul class="ops-trace-list">${group.entries.map((event, i) => `<li>
        <time class="mono">${esc(event.ts)}</time><code>${esc(event.method)} ${esc(event.url)}</code>
        <span class="ops-status">${esc(event.status)}</span>
        <div>${attackDescriptionCell(event)}</div>
        <div>${incidentLogTools(event, `incidentGroupRows[${index}].entries[${i}]`)}</div>
      </li>`).join('') || '<li>没有可显示的明细</li>'}</ul>
      ${pages > 1 ? `<div class="pager">${page}/${pages} 页
        <button class="btn ghost sm" ${page <= 1 ? 'disabled' : ''} onclick="loadIncidentDetail(${index},${page - 1})">上一页</button>
        <button class="btn ghost sm" ${page >= pages ? 'disabled' : ''} onclick="loadIncidentDetail(${index},${page + 1})">下一页</button></div>` : ''}`;
  } catch (error) {
    if (content.isConnected && group.request === request) content.textContent = error.message;
  } finally {
    if (group.request === request) group.request = null;
  }
}
