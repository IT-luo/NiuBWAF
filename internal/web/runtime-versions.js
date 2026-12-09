async function showRuntimeVersions(host, current) {
  const load = host.querySelector('button');
  load.disabled = true;
  try {
    const versions = await api('/api/runtime-versions');
    if (!host.isConnected) return;
    if (!versions.length) { host.textContent = '暂无成功发布记录'; return; }
    const select = document.createElement('select');
    select.setAttribute('aria-label', '选择要恢复的配置版本');
    for (const item of versions) {
      const label = item.program_version || '来源版本未记录';
      select.add(new Option(`${label}${item.version === current ? '（当前）' : ''} · ${new Date(item.published_at).toLocaleString()}`, item.version));
    }
    const restore = document.createElement('button');
    restore.type = 'button';
    restore.className = 'btn ghost sm';
    restore.textContent = '恢复所选配置';
    const currentOption = versions.find(item => item.version === current);
    if (currentOption) select.value = String(currentOption.version);
    const updateButton = () => { restore.disabled = !select.value || select.value === String(current); };
    select.onchange = updateButton;
    updateButton();
    restore.onclick = async () => {
      const id = select.value;
      if (!id || id === String(current)) return;
      const selected = versions.find(item => String(item.version) === id);
      if (!selected || !confirm(`恢复 ${selected.program_version || '来源版本未记录'} · ${new Date(selected.published_at).toLocaleString()} 的配置？这会覆盖尚未生效的修改，程序版本保持不变。`)) return;
      restore.disabled = select.disabled = true;
      try {
        await api(`/api/runtime-versions/${id}/rollback`, {method:'POST'});
        toast('所选配置已生效');
        if (host.isConnected) await operations();
      } catch (error) { toast(error.message); }
      finally { select.disabled = false; updateButton(); }
    };
    host.replaceChildren(select, restore);
  } catch (error) { toast(error.message); }
  finally { load.disabled = false; }
}