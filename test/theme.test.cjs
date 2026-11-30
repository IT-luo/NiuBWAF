const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const key = 'niubwaf-theme';

function page(saved, prefersDark = false, storageDenied = false) {
  const source = readFileSync(path.join(__dirname, '../internal/web/theme.js'), 'utf8');
  const picker = {};
  const root = {dataset: {}};
  const documentListeners = new Map();
  const windowListeners = new Map();
  const media = {matches: prefersDark, addEventListener(_, callback) { this.change = callback; }};
  const storage = {
    getItem(name) { assert.equal(name, key); if (storageDenied) throw Error(); return saved; },
    setItem(name, value) { assert.equal(name, key); if (storageDenied) throw Error(); saved = value; },
  };
  const window = {
    matchMedia: () => media, localStorage: storage,
    addEventListener: (name, callback) => windowListeners.set(name, callback),
    dispatchEvent: event => windowListeners.get(event.type)?.(event),
  };
  const document = {
    documentElement: root,
    querySelectorAll: () => [picker],
    addEventListener: (name, callback) => documentListeners.set(name, callback),
  };
  vm.runInNewContext(source, {window, document, Event});
  documentListeners.get('DOMContentLoaded')();
  return {
    root, picker, saved: () => saved,
    choose(value) {
      picker.value = value;
      picker.matches = selector => selector === '[data-theme-picker]';
      documentListeners.get('change')({target: picker});
    },
    system(matches) { media.matches = matches; media.change(); },
    sync(value, notifiedValue = value) {
      saved = value;
      windowListeners.get('storage')({key, newValue: notifiedValue, storageArea: storage});
    },
  };
}

test('theme defaults to light and persists all three choices', () => {
  const current = page(null, true);
  assert.equal(current.root.dataset.theme, 'light');
  current.choose('dark');
  assert.equal(current.root.dataset.theme, 'dark');
  assert.equal(page(current.saved()).picker.value, 'dark');
  current.choose('system');
  assert.equal(current.saved(), 'system');
  current.system(false);
  assert.equal(current.root.dataset.theme, 'light');
  current.system(true);
  assert.equal(current.root.dataset.theme, 'dark');
  current.sync('light');
  assert.equal(current.picker.value, 'light');
  assert.equal(current.root.dataset.theme, 'light');
});

test('denied storage and invalid preferences keep the page usable', () => {
  assert.equal(page('invalid').picker.value, 'light');
  const current = page(null, false, true);
  current.choose('dark');
  assert.equal(current.root.dataset.theme, 'dark');
});

test('a queued storage event cannot override the latest shared preference', () => {
  const current = page('dark');
  current.choose('light');
  current.sync('light', 'dark');
  assert.equal(current.picker.value, 'light');
  assert.equal(current.root.dataset.theme, 'light');
});
