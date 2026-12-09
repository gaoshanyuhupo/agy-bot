/** A single-owner SSE transport. Native EventSource retries are deliberately disabled:
 * every reconnect uses our validated producer epoch + cursor, never its implicit ID. */
export interface StreamSource {
  onopen: ((event: Event) => void) | null;
  onerror: ((event: Event) => void) | null;
  addEventListener(type: string, listener: (event: Event) => void): void;
  close(): void;
}

export interface StreamCursor { epoch: string; seq: number }
export interface StreamSnapshot { epoch: string; snapshot_seq: number; finished?: boolean }
export type StreamData = Record<string, unknown>;
export type StreamStatus = "connecting" | "connected" | "reconnecting" | "disconnected";

export interface StreamEnvironment {
  createSource(url: string): StreamSource;
  setTimeout(callback: () => void, delay: number): number;
  clearTimeout(id: number): void;
  document: Pick<Document, "hidden" | "addEventListener" | "removeEventListener">;
  window: Pick<Window, "addEventListener" | "removeEventListener">;
  online(): boolean;
}

export interface ResumableStreamOptions<S extends StreamSnapshot = StreamSnapshot> {
  url(cursor: Readonly<StreamCursor>): string;
  events: readonly string[];
  onStatus?(status: StreamStatus): void;
  onAuthError(reason: string, code?: string): void;
  onExpired?(reason: string): void;
  probeSession(): Promise<{ must_change_password?: boolean }>;
  // The snapshot promise must not mutate UI. applySnapshot runs only after generation checks.
  snapshot?(data: StreamData): Promise<S>;
  applySnapshot?(snapshot: S): void;
  environment?: StreamEnvironment;
  lifecycle?: boolean;
  recovery?: boolean;
}

const validSeq = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const errorInfo = (error: unknown): { status?: number; retryAfter?: number; message?: string; code?: string } =>
  error && typeof error === "object" ? error : {};

export class ResumableStream<S extends StreamSnapshot = StreamSnapshot> {
  private readonly env: StreamEnvironment;
  private source: StreamSource | null = null;
  private timer: number | null = null;
  private generation = 0;
  private waking = false;
  private stopped = true;
  private cursor: StreamCursor = { epoch: "", seq: 0 };
  private delay = 1500;
  private recovering: StreamData | null = null;
  // Snapshot HTTP success does not prove SSE capacity/health. Preserve the cause
  // across snapshot retries and lifecycle suspension until a valid event arrives.
  private transportFailure = false;
  private listeners = new Map<string, Set<(event: MessageEvent) => void>>();
  private readonly visibility = () => {
    if (this.env.document.hidden) this.suspend();
    else this.wake();
  };
  private readonly offline = () => this.suspend();
  private readonly wake = () => {
    if (!this.available() || this.waking) return;
    // visible + online commonly arrive in one burst. Invalidate probes immediately,
    // and coalesce the whole burst into one transport replacement.
    this.invalidate();
    this.waking = true;
    this.schedule(50);
  };

  constructor(private readonly options: ResumableStreamOptions<S>) {
    this.env = options.environment || {
      createSource: (url) => new EventSource(url),
      setTimeout: (fn, delay) => window.setTimeout(fn, delay),
      clearTimeout: (id) => window.clearTimeout(id),
      document,
      window,
      online: () => navigator.onLine !== false,
    };
  }

  addEventListener(type: string, listener: (event: MessageEvent) => void): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(listener);
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    if (this.options.lifecycle === false) { this.connect(); return; }
    this.env.document.addEventListener("visibilitychange", this.visibility);
    this.env.window.addEventListener("online", this.wake);
    this.env.window.addEventListener("offline", this.offline);
    this.connect();
  }

  close(): void {
    if (this.stopped) return;
    this.stopped = true;
    this.invalidate();
    this.env.document.removeEventListener("visibilitychange", this.visibility);
    this.env.window.removeEventListener("online", this.wake);
    this.env.window.removeEventListener("offline", this.offline);
    this.options.onStatus?.("disconnected");
  }

  private available(): boolean {
    return !this.stopped && (this.options.lifecycle === false || (!this.env.document.hidden && this.env.online()));
  }

  private current(generation: number): boolean {
    return this.available() && this.generation === generation;
  }

  private invalidate(): void {
    this.generation += 1;
    if (this.timer !== null) this.env.clearTimeout(this.timer);
    this.timer = null;
    this.waking = false;
    this.source?.close();
    this.source = null;
  }

  private suspend(): void {
    if (this.stopped) return;
    this.invalidate();
    this.options.onStatus?.("disconnected");
  }

  private schedule(delay: number): void {
    if (!this.available() || this.timer !== null) return;
    this.timer = this.env.setTimeout(() => {
      this.timer = null;
      this.waking = false;
      this.connect();
    }, delay);
  }

  private retry(error?: unknown): void {
    const info = errorInfo(error);
    if (this.recovering && (info.status === 404 || info.status === 410)) {
      this.close();
      this.options.onExpired?.(info.message || "事件流已过期，请重新同步历史记录。");
      return;
    }
    if (info.status === 401 || info.status === 403) {
      this.authFailure(info.message || "会话已失效，请重新登录", info.code);
      return;
    }
    const hint = typeof info.retryAfter === "number" && Number.isFinite(info.retryAfter)
      ? Math.min(30000, Math.max(1500, info.retryAfter * 1000)) : 0;
    this.schedule(Math.max(this.delay, hint));
    this.delay = Math.min(15000, Math.round(this.delay * 1.6));
  }

  private authFailure(reason: string, code?: string): void {
    this.close();
    this.options.onAuthError(reason, code);
  }

  private connect(): void {
    if (!this.available()) return;
    this.invalidate();
    const generation = this.generation;
    if (this.recovering && this.options.snapshot) {
      this.recover(this.recovering, generation);
      return;
    }
    this.options.onStatus?.(this.cursor.epoch || this.cursor.seq ? "reconnecting" : "connecting");
    const source = this.env.createSource(this.options.url(this.cursor));
    this.source = source;
    const active = () => this.current(generation) && this.source === source;
    for (const type of new Set([...this.options.events, "resync_required", "auth_error"])) {
      source.addEventListener(type, (raw) => {
        if (!active()) return;
        const event = raw as MessageEvent;
        // Network error events have no data and belong exclusively to onerror.
        if (typeof event.data !== "string" || !event.data) return;
        let data: StreamData;
        try {
          const parsed: unknown = JSON.parse(event.data);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
          data = parsed as StreamData;
        } catch { return; }
        if (type === "auth_error") {
          this.authFailure(typeof data.error === "string" ? data.error : "会话鉴权已失效",
            typeof data.code === "string" ? data.code : undefined);
          return;
        }
        if (type === "resync_required") {
          if (this.options.recovery === false) return;
          this.resync(data, event);
          return;
        }
        const epoch = typeof data.epoch === "string" ? data.epoch : "";
        if (epoch && this.cursor.epoch && epoch !== this.cursor.epoch) {
          this.resync({ ...data, current_epoch: epoch, current_seq: Number(event.lastEventId) }, event);
          return;
        }
        const seq = event.lastEventId === "" ? NaN : Number(event.lastEventId);
        if (validSeq(seq) && seq <= this.cursor.seq) return;
        if (data.snapshot_required === true && this.options.snapshot &&
            (type === "done" || type === "aborted" || type === "error")) {
          // Compact terminal frames intentionally omit their large full response.
          // Recover the authoritative text before any terminal UI/queue side effect.
          this.resync({ ...data, current_epoch: epoch || this.cursor.epoch,
            ...(validSeq(seq) ? { current_seq: seq } : {}) }, event);
          return;
        }
        if (epoch) this.cursor.epoch = epoch;
        if (validSeq(seq)) this.cursor.seq = seq;
        this.delay = 1500;
        this.transportFailure = false;
        this.emit(type, event);
      });
    }
    source.onopen = () => {
      if (active()) this.options.onStatus?.("connected");
    };
    source.onerror = (event) => {
      if (!active() || this.options.recovery === false ||
          (typeof (event as MessageEvent).data === "string" && (event as MessageEvent).data)) return;
      this.invalidate();
      const probeGeneration = this.generation;
      this.options.onStatus?.("reconnecting");
      this.transportFailure = true;
      if (this.options.snapshot) {
        // EventSource hides HTTP status. /auth/me alone cannot detect an expired
        // turn or revoked bot ownership: the session may still be valid. Probe the
        // authorized turn snapshot instead, which also gives a lossless watermark
        // if the producer restarted while this connection was unavailable.
        this.recovering = {};
        this.recover(this.recovering, probeGeneration);
        return;
      }
      void this.options.probeSession().then((session) => {
        if (!this.current(probeGeneration)) return;
        if (session.must_change_password) {
          this.authFailure("password_change_required", "password_change_required");
        } else this.retry();
      }).catch((error: unknown) => {
        if (this.current(probeGeneration)) this.retry(error);
      });
    };
  }

  private emit(type: string, event: MessageEvent): void {
    for (const listener of this.listeners.get(type) || []) {
      if (this.stopped) break;
      listener(event);
    }
  }

  private resync(data: StreamData, event: MessageEvent): void {
    this.invalidate();
    const generation = this.generation;
    this.options.onStatus?.("reconnecting");
    if (this.options.snapshot) {
      this.transportFailure = false;
      this.recovering = data;
      this.recover(data, generation);
    } else {
      const epoch = typeof data.current_epoch === "string" ? data.current_epoch : data.epoch;
      const seq = validSeq(data.current_seq) ? data.current_seq : data.latest_seq;
      this.cursor = { epoch: typeof epoch === "string" ? epoch : "", seq: validSeq(seq) ? seq : 0 };
      this.emit("resync_required", event);
      // Reopen only after adopting the fresh epoch/watermark; App owns its one refresh.
      this.schedule(50);
    }
  }

  private recover(data: StreamData, generation: number): void {
    void this.options.snapshot!(data).then((snapshot) => {
      if (!this.current(generation)) return;
      const expected = typeof data.current_epoch === "string" ? data.current_epoch : data.epoch;
      const minimum = validSeq(data.current_seq) ? data.current_seq : 0;
      if (!snapshot.epoch || !validSeq(snapshot.snapshot_seq) ||
          (snapshot.epoch === expected && snapshot.snapshot_seq < minimum) ||
          (snapshot.epoch === this.cursor.epoch && snapshot.snapshot_seq < this.cursor.seq)) {
        this.retry();
        return;
      }
      this.cursor = { epoch: snapshot.epoch, seq: snapshot.snapshot_seq };
      this.recovering = null;
      this.options.applySnapshot?.(snapshot);
      if (!this.current(generation)) return;
      if (snapshot.finished) this.close();
      else if (this.transportFailure) this.retry();
      else this.schedule(0);
    }).catch((error: unknown) => {
      if (this.current(generation)) this.retry(error);
    });
  }
}
