'use strict';

const SCREEN_EVENT_LIMIT = 60;
const SCREEN_LIVE_MAX_AGE = 20000;
const SCREEN_REPLAY_INTERVAL = 2100;

class ScreenAttackTimeline {
  constructor() {
    this.recent = [];
    this.liveRecent = [];
    this.history = [];
    this.unconfirmed = new Map();
    this.liveKeys = new Set();
    this.pending = [];
    this.replayAfter = SCREEN_REPLAY_INTERVAL;
    this.lastReplayed = '';
  }

  static normalize(raw) {
    const status = Number(raw.status);
    if (!Number.isInteger(status) || status < 100 || status >= 600 || status === 200) return null;

    const ip = raw.ip || raw.client_ip || '';
    const id = Number(raw.id) || 0;
    const key = raw.req_id
      ? JSON.stringify(['request', raw.req_id, raw.action, status])
      : JSON.stringify(id ? ['log', id] : ['legacy', raw.ts, ip, raw.domain, raw.method, raw.url, raw.action, status]);
    const { lat, lon } = raw;
    const located = Number.isFinite(lat) && Number.isFinite(lon) &&
      Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && (lat !== 0 || lon !== 0);
    return { ...raw, id, key, ts: String(raw.ts || ''), ip, source: ip || key, status, located };
  }

  addLive(raw, now) {
    const event = ScreenAttackTimeline.normalize(raw);
    if (!event || this.liveKeys.has(event.key)) return false;
    this.liveKeys.add(event.key);
    if (this.liveKeys.size > SCREEN_EVENT_LIMIT * 2) {
      this.liveKeys.delete(this.liveKeys.values().next().value);
    }
    this.liveRecent.unshift(event);
    if (this.liveRecent.length > SCREEN_EVENT_LIMIT) this.liveRecent.pop();

    this.unconfirmed.set(event.key, event);
    if (this.unconfirmed.size > SCREEN_EVENT_LIMIT) {
      this.unconfirmed.delete(this.unconfirmed.keys().next().value);
    }
    if (event.located) {
      this.replayAfter = now + SCREEN_REPLAY_INTERVAL;
      const queued = this.pending.find(cue => cue.event.source === event.source);
      if (queued) {
        queued.event = event;
        queued.received = now;
      } else {
        this.pending.push({ event, received: now });
        if (this.pending.length > SCREEN_EVENT_LIMIT) this.pending.shift();
      }
    }
    this.updateRecent();
    return true;
  }

  mergeHistory(rows) {
    const previous = new Map(this.recent.map(event => [event.key, event]));
    this.history = [];
    for (const row of rows) {
      const event = ScreenAttackTimeline.normalize(row);
      if (!event) continue;
      const known = this.unconfirmed.get(event.key) || previous.get(event.key);
      if (known?.located && !event.located) {
        Object.assign(event, { lat: known.lat, lon: known.lon, country: known.country, city: known.city });
        event.located = true;
      }
      this.unconfirmed.delete(event.key);
      this.history.push(event);
    }
    this.updateRecent();
  }

  updateRecent() {
    const events = new Map();
    for (const event of [...this.unconfirmed.values()].reverse()) events.set(event.key, event);
    for (const event of this.history) {
      if (!events.has(event.key)) events.set(event.key, event);
    }
    this.recent = [...events.values()]
      .sort((a, b) => b.ts.localeCompare(a.ts))
      .slice(0, SCREEN_EVENT_LIMIT);
  }

  hasLive(now) {
    while (this.pending.length) {
      const {event, received} = this.pending[0];
      if (now - received <= SCREEN_LIVE_MAX_AGE && this.liveRecent.some(row => row.key === event.key)) return true;
      this.pending.shift();
    }
    return false;
  }

  take(now, slots, activeSources = []) {
    if (slots <= 0) return [];
    const cues = [];
    const sources = new Set(activeSources);
    if (this.hasLive(now)) {
      while (cues.length < slots && this.hasLive(now)) {
        const {event} = this.pending.shift();
        if (sources.has(event.source)) continue;
        sources.add(event.source);
        cues.push({ mode: 'live', event });
      }
      this.replayAfter = now + SCREEN_REPLAY_INTERVAL;
      return cues;
    }
    if (now < this.replayAfter) return cues;
    const located = this.recent.filter(event => event.located);
    if (!located.length) return cues;
    this.replayAfter = now + SCREEN_REPLAY_INTERVAL;
    const previous = located.findIndex(event => event.key === this.lastReplayed);
    for (let i = 0; i < located.length && cues.length < slots; i++) {
      const event = located[(previous + 1 + i) % located.length];
      if (sources.has(event.source)) continue;
      sources.add(event.source);
      cues.push({ mode: 'replay', event });
      this.lastReplayed = event.key;
    }
    return cues;
  }
}
