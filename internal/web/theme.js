'use strict';

(() => {
  const key = 'niubwaf-theme';
  const picker = '[data-theme-picker]';
  const root = document.documentElement;
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  const normalize = mode => mode === 'dark' || mode === 'system' ? mode : 'light';
  let preference = 'light';
  try { preference = normalize(window.localStorage.getItem(key)); } catch {}

  function syncPickers() {
    document.querySelectorAll(picker).forEach(select => { select.value = preference; });
  }

  function applyTheme() {
    const theme = preference === 'system' ? (system.matches ? 'dark' : 'light') : preference;
    if (root.dataset.theme === theme) return;
    root.dataset.theme = theme;
    window.dispatchEvent(new Event('niub-theme-change'));
  }

  applyTheme();
  document.addEventListener('DOMContentLoaded', syncPickers);
  document.addEventListener('change', event => {
    if (!event.target.matches(picker)) return;
    preference = normalize(event.target.value);
    try { window.localStorage.setItem(key, preference); } catch {}
    syncPickers();
    applyTheme();
  });
  system.addEventListener('change', applyTheme);
  window.addEventListener('storage', event => {
    if (event.key !== key && event.key !== null) return;
    try {
      const storage = window.localStorage;
      if (event.storageArea !== storage) return;
      // Another tab may have changed the value after this event was queued.
      preference = normalize(storage.getItem(key));
    } catch { return; }
    syncPickers();
    applyTheme();
  });
})();
