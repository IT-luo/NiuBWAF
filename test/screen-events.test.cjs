const assert = require('node:assert/strict');
const { existsSync, readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('wallboard starts data feeds before map assets and renders stats without analytics', async () => {
  const html = readFileSync(path.join(__dirname, '../internal/web/screen.html'), 'utf8');
  const script = html.match(/<script>\s*([\s\S]*?)<\/script>/)[1];
  const nodes = new Map();
  const requested = [];
  const node = key => {
    if (!nodes.has(key)) nodes.set(key, {textContent: '', addEventListener() {}, getContext() { return {}; }});
    return nodes.get(key);
  };
  const context = vm.createContext({
    document: {querySelector: node, createElement: () => ({}), head: {append() {}}},
    window: {addEventListener() {}}, matchMedia: () => ({}),
    setInterval() {}, requestAnimationFrame() {}, console, AbortSignal,
    EventSource: class { constructor(url) { requested.push(url); } },
    fetch(url) {
      requested.push(url);
      const data = {
        '/api/stats': {today_reqs: 69, today_blocks: 4, sites_enabled: 1, total_blocks: 4},
        '/api/stats/sites': [{domain: 'api.example.com', enabled: true, today_reqs: 69, today_blocks: 4, previous_minute_qps: 1.25}],
        '/api/logs?screen=1': {list: [history]},
        '/api/qps': {qps: 0, peak: 1},
      };
      return url in data ? Promise.resolve({ok: true, json: async () => data[url]}) : new Promise(() => {});
    }
  });
  vm.runInContext(readFileSync(path.join(__dirname, '../internal/web/screen-events.js'), 'utf8'), context);
  vm.runInContext(script, context);
  await new Promise(setImmediate);
  assert.equal(node('#s-sites').textContent, 1);
  assert.equal(node('#s-reqs').textContent, '69');
  assert.equal(node('#site-stats-table').hidden, false);
  assert.match(node('#site-stats-rows').innerHTML, /api\.example\.com/);
  assert.match(node('#site-stats-rows').innerHTML, />1\.25</);
  assert.ok(node('#clock').textContent);
  assert.ok(requested.includes('/api/events'));
  assert.ok(requested.includes('/api/logs?screen=1'));
  assert.equal(vm.runInContext('timeline.recent.length', context), 1);
});

function timeline() {
  const script = path.join(__dirname, '../internal/web/screen-events.js');
  assert.ok(existsSync(script), 'the wallboard needs a playback queue for both feeds');
  const context = vm.createContext({});
  vm.runInContext(readFileSync(script, 'utf8'), context);
  return vm.runInContext('new ScreenAttackTimeline()', context);
}

const history = {
  id: 42, req_id: '0123456789ab', ts: '2026-11-27 07:09:08',
  client_ip: '203.0.113.5', city: '上海市', country: 'CN',
  domain: 'api.example.com', method: 'GET', url: '/orders',
  status: 403, action: 'waf', msg: 'sample block', lat: 31.23, lon: 121.47
};
const live = {
  req_id: '123456789abc', ts: '2026-11-27 07:10:00', type: 'attack',
  ip: '198.51.100.5', city: '新加坡', country: 'SG',
  domain: 'shop.example.com', method: 'POST', url: '/cart',
  status: 403, action: 'waf', msg: 'sample block', lat: 1.35, lon: 103.82
};

test('recovered history keeps coordinates and plays only as historical replay', () => {
  const screen = timeline();
  screen.mergeHistory([history]);
  assert.equal(screen.recent.length, 1);
  assert.equal(screen.take(0, 4).length, 0);
  const [replay] = screen.take(2100, 4);
  assert.equal(replay.mode, 'replay');
  assert.equal(replay.event.lat, 31.23);
  assert.equal(replay.event.ip, '203.0.113.5');
  assert.equal(screen.take(2101, 4).length, 0);
});

test('live traffic takes priority and remains one row when history catches up', () => {
  const screen = timeline();
  screen.mergeHistory([history]);
  assert.equal(screen.addLive(live, 10000), true);
  screen.mergeHistory([{ ...live, id: 43, type: undefined, client_ip: live.ip, ip: undefined }, history]);
  const [flight] = screen.take(10200, 4);
  assert.equal(flight.mode, 'live');
  assert.equal(flight.event.domain, 'shop.example.com');
  assert.equal(screen.addLive(live, 10300), false);
  assert.equal(screen.recent.length, 2);
  assert.equal(screen.take(10400, 4).length, 0);
});

test('unlocated attacks stay in the feed and observations stay out', () => {
  const screen = timeline();
  assert.equal(screen.addLive({ ...live, lat: 0, lon: 0 }, 200), true);
  assert.equal(screen.addLive({ ...live, req_id: '223456789abc', status: 200 }, 300), false);
  assert.equal(screen.recent.length, 1);
  assert.equal(screen.recent[0].located, false);
  assert.equal(screen.take(10000, 4).length, 0);
});

test('unlocated live events do not delay historical map replay', () => {
  const screen = timeline();
  screen.mergeHistory([history]);
  for (let now = 500; now <= 2000; now += 500) {
    screen.addLive({...live, req_id: String(now), lat: 0, lon: 0}, now);
  }
  assert.equal(screen.take(2100, 4)[0]?.mode, 'replay');
});

test('wallboard map cards contain only a place and IP', () => {
  const html = readFileSync(path.join(__dirname, '../internal/web/screen.html'), 'utf8');
  const card = html.match(/<template id="map-flight-template">([\s\S]*?)<\/template>/)[1];
  assert.deepEqual(Array.from(card.matchAll(/<([a-z]+)\b/g), match => match[1]), ['div', 'strong', 'span']);
});

test('wallboard staggers four trajectories and keeps them visible together', () => {
  const html = readFileSync(path.join(__dirname, '../internal/web/screen.html'), 'utf8');
  const start = html.indexOf('let timeline =');
  const end = html.indexOf("window.addEventListener('resize'", start);
  const template = {content:{firstElementChild:{cloneNode:() => ({
    children:[{},{}], dataset:{}, style:{}, offsetWidth:150, offsetHeight:26, remove() {},
  })}}};
  const rendered = [];
  const paths = [];
  const colors = [];
  const context = vm.createContext({
    $: key => key === '#map-flight-template' ? template : {append() {}, getBoundingClientRect: () => ({})},
    boxW:800, boxH:420, matchMedia:() => ({}), requestAnimationFrame() {},
    screenTarget:null, fallbackTarget:[0,0], project:(lon,lat) => [300 + lon, 180 + lat],
    mapCtx:{clearRect() { rendered.length = paths.length = colors.length = 0; },
      createLinearGradient:() => ({addColorStop(at, color) { if (at === 1) colors.push(color); }}),
      beginPath() {}, moveTo() {}, save() {}, restore() {}, stroke() {}, arc() {},
      quadraticCurveTo(x,y) { paths.push([x,y]); }},
    draw: flight => rendered.push(flight.started),
    records:[
      {...history, client_ip:'45.138.12.88', city:'香港上环', country:'HK', lat:22.32, lon:114.17},
      ...Array.from({length:3}, (_, i) => ({...history, req_id:String(i)})),
    ],
  });
  vm.runInContext(readFileSync(path.join(__dirname, '../internal/web/screen-events.js'), 'utf8'), context);
  vm.runInContext(html.slice(start,end), context);
  vm.runInContext(`
    dot = () => {};
    drawFlight = ((paint) => (...args) => { draw(args[0]); paint(...args); })(drawFlight);
    timeline.mergeHistory(records);
    feedDirty = false;
    for (const event of timeline.recent) feedRows.set(event.key, {classList:{toggle() {}}, getBoundingClientRect:()=>({})});
  `, context);
  for (const [at, wanted] of [[2100,[2100]], [2340,[2100,2340]], [2580,[2100,2340,2580]], [2820,[2100,2340,2580,2820]]]) {
    vm.runInContext(`frame(${at})`, context);
    assert.deepEqual(rendered, wanted);
  }
  vm.runInContext('frame(3000)', context);
  assert.equal(new Set(paths.map(path => path.join(','))).size, 4);
  assert.equal(new Set(colors).size, 4);
  assert.equal(vm.runInContext('flights[0].card.children.map(node => node.textContent).join(" ")', context), '香港上环 45.138.12.88');
  vm.runInContext(`
    frame(4200);
    timeline.addLive({...records[0], req_id:'new-live'}, 4250);
    const newest = timeline.recent.find(event => event.req_id === 'new-live');
    feedRows.set(newest.key, {classList:{toggle() {}}, getBoundingClientRect:()=>({})});
    frame(4250);
  `, context);
  assert.deepEqual(rendered, [4250]);
  assert.equal(vm.runInContext('flights.length === 1 && flights[0].mode === "live"', context), true);
});

test('a newly recovered source enters replay outside the initial snapshot', () => {
  const screen = timeline();
  screen.mergeHistory([history]);
  assert.equal(screen.take(10000, 4)[0].event.domain, 'api.example.com');
  screen.mergeHistory([{ ...live, id: 43, client_ip: live.ip, ip: undefined, lat: 0 }, history]);
  const [replay] = screen.take(20000, 4);
  assert.equal(replay.mode, 'replay');
  assert.equal(replay.event.domain, 'shop.example.com');
  assert.equal(replay.event.lat, 0);
});

test('repeated database refreshes retain previously observed coordinates', () => {
  const screen = timeline();
  screen.addLive(live, 200);
  const stored = { ...live, id: 43, client_ip: live.ip, ip: undefined, lat: undefined, lon: undefined };
  screen.mergeHistory([stored]);
  screen.mergeHistory([stored]);
  assert.equal(screen.recent[0].located, true);
  assert.equal(screen.recent[0].lon, 103.82);
});

test('latest arrivals remain visible when a burst shares the same timestamp', () => {
  const screen = timeline();
  for (let i = 1; i <= 62; i++) {
    screen.addLive({ ...live, req_id: String(i), ip: '192.0.2.' + i }, i);
  }
  assert.equal(screen.recent[0].ip, '192.0.2.62');
  assert.equal(screen.recent.at(-1).ip, '192.0.2.3');
  assert.equal(screen.take(100, 4)[0].event.ip, '192.0.2.3');
});

test('replay fills four slots and rotates through distinct history', () => {
  const screen = timeline();
  const records = Array.from({length: 5}, (_, index) => ({...history, req_id: String(index)}));
  screen.mergeHistory(records);
  const ids = cues => Array.from(cues, cue => cue.event.req_id);
  assert.deepEqual(ids(screen.take(2100, 4)), ['0', '1', '2', '3']);
  assert.deepEqual(ids(screen.take(4200, 4)), ['4', '0', '1', '2']);
});

test('live bursts fill free slots in arrival order and defer replay', () => {
  const screen = timeline();
  screen.mergeHistory([history]);
  for (let i = 0; i < 5; i++) screen.addLive({...live, req_id: String(i)}, 1600 + i);
  assert.equal(screen.take(1650, 0).length, 0);
  const batch = screen.take(1650, 4);
  assert.deepEqual(Array.from(batch, cue => cue.event.req_id), ['0', '1', '2', '3']);
  assert.ok(batch.every(cue => cue.mode === 'live'));
  const remaining = screen.take(2000, 2);
  assert.equal(remaining.length, 1);
  assert.equal(remaining[0].event.req_id, '4');
  assert.equal(screen.take(4099, 4).length, 0);
  assert.equal(screen.take(4100, 4)[0]?.mode, 'replay');
});

test('history reports expired login and reconnects the wallboard after login', async () => {
  const page = readFileSync(path.join(__dirname, '../internal/web/screen.html'), 'utf8');
  const connection = { hidden: true, textContent: '' };
  const streams = [];
  const polls = [];
  let status = 401;
  class EventSource {
    static CLOSED = 2;
    constructor() {
      this.readyState = 0;
      streams.push(this);
    }
  }
  const context = vm.createContext({
    $: () => connection,
    EventSource,
    console: { warn() {} },
    setInterval: poll => polls.push(poll),
    j: async () => {
      if (status !== 200) throw Object.assign(new Error(status), { status });
      return { list: [] };
    },
    timeline: { mergeHistory() {} },
    updateMapPoints() {},
    clearWallboardData() {},
    feedDirty: false,
  });
  const start = page.indexOf('let historyLoading = false;');
  vm.runInContext(page.slice(start, page.indexOf('function loadVisualScript(', start)), context);
  streams[0].readyState = EventSource.CLOSED;
  streams[0].onerror();
  await new Promise(setImmediate);
  assert.equal(connection.hidden, false);
  assert.match(connection.textContent, /重新登录/);

  status = 200;
  await polls[0]();
  assert.equal(streams.length, 2);
  assert.match(connection.textContent, /攻击日志/);
  streams[1].onopen();
  assert.equal(connection.hidden, true);
});
