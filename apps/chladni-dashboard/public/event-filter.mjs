export const DEFAULT_MAX_LOG_ENTRIES = 100;

export function normalizeEventType(eventType) {
  if (typeof eventType !== 'string') return 'all';
  const normalized = eventType.trim().toLowerCase();
  if (!normalized || normalized === 'all' || normalized === 'todos') return 'all';
  return normalized;
}

function resolveEventType(event) {
  if (!event || typeof event !== 'object') return 'info';
  const candidate = event.eventType ?? event.type ?? event.kind;
  if (typeof candidate === 'string' && candidate.trim()) {
    return candidate.trim().toLowerCase();
  }
  return 'info';
}

function buildSearchHaystack(event) {
  if (!event || typeof event !== 'object') return String(event ?? '').toLowerCase();
  return [
    event.message,
    event.text,
    event.topic,
    event.source,
    event.metric,
    event.eventType,
    event.type,
    event.kind,
    event.timestamp,
  ]
    .filter((part) => part !== undefined && part !== null && part !== '')
    .map((part) => String(part))
    .join(' ')
    .toLowerCase();
}

/**
 * Filtra uma lista de eventos ao vivo por texto (substring case-insensitive) e tipo de evento.
 * Função pura: nunca muta o array original.
 */
export function filterLiveEvents(events, { query = '', eventType = 'all' } = {}) {
  if (!Array.isArray(events) || events.length === 0) return [];
  const normalizedType = normalizeEventType(eventType);
  const normalizedQuery = typeof query === 'string' ? query.trim().toLowerCase() : '';

  return events.filter((event) => {
    if (normalizedType !== 'all') {
      const evtType = resolveEventType(event);
      const evtTopic = typeof event?.topic === 'string' ? event.topic.trim().toLowerCase() : '';
      if (evtType !== normalizedType && evtTopic !== normalizedType) {
        return false;
      }
    }
    if (normalizedQuery) {
      return buildSearchHaystack(event).includes(normalizedQuery);
    }
    return true;
  });
}

function resolveMaxSize(options) {
  const raw = typeof options === 'number' ? options : options?.maxSize;
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 1) {
    return Math.floor(raw);
  }
  return DEFAULT_MAX_LOG_ENTRIES;
}

/**
 * Controlador de ring-buffer com suporte a pausa/retomada e contagem de eventos pendentes.
 */
export class LiveStreamBuffer {
  constructor(options = {}) {
    this.maxSize = resolveMaxSize(options);
    this._items = [];
    this._pending = [];
    this._paused = false;
    this._bufferedCount = 0;
  }

  get paused() {
    return this._paused;
  }

  get bufferedCount() {
    return this._bufferedCount;
  }

  get size() {
    return this._items.length;
  }

  push(event) {
    if (this._paused) {
      this._bufferedCount += 1;
      this._pending.push(event);
      if (this._pending.length > this.maxSize) {
        this._pending.shift();
      }
      return {
        rendered: false,
        bufferedCount: this._bufferedCount,
        size: this._items.length,
      };
    }

    this._items.push(event);
    if (this._items.length > this.maxSize) {
      this._items.shift();
    }
    return {
      rendered: true,
      bufferedCount: 0,
      size: this._items.length,
    };
  }

  pause() {
    this._paused = true;
    return this.getState();
  }

  resume() {
    if (!this._paused) {
      return {
        flushed: 0,
        events: this.getEvents(),
        size: this._items.length,
        bufferedCount: 0,
        paused: false,
      };
    }

    this._paused = false;
    const flushed = this._bufferedCount;
    if (this._pending.length > 0) {
      const merged = this._items.concat(this._pending);
      this._items = merged.length > this.maxSize ? merged.slice(-this.maxSize) : merged;
    }
    this._pending = [];
    this._bufferedCount = 0;

    return {
      flushed,
      events: this.getEvents(),
      size: this._items.length,
      bufferedCount: 0,
      paused: false,
    };
  }

  clear() {
    this._items = [];
    this._pending = [];
    this._bufferedCount = 0;
    return this.getState();
  }

  getEvents() {
    return this._items.slice();
  }

  getFilteredEvents(filter = {}) {
    return filterLiveEvents(this._items, filter);
  }

  getState() {
    return {
      paused: this._paused,
      bufferedCount: this._bufferedCount,
      size: this._items.length,
      maxSize: this.maxSize,
    };
  }
}
