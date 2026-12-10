import type { BotRosterItem, StudioEventEnvelope } from "./types";

export interface TimerScheduler {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
}

const DEFAULT_TIMER_SCHEDULER: TimerScheduler = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
};

export interface SingleFlightRefresherOptions {
  run: () => Promise<void>;
  coalesceDelayMs?: number;
  timers?: TimerScheduler;
}

export interface SingleFlightRefresherState {
  inFlight: boolean;
  pending: boolean;
  hasTimer: boolean;
  disposed: boolean;
}

/**
 * Single-flight coalescing refresher:
 * - At most 1 active request in flight.
 * - Overlapping triggers set at most 1 pending flag without aborting or
 *   invalidating the active request.
 * - After settle, if pending, schedules 1 non-resetting bounded timer
 *   (`<= 1000 ms`, default `150 ms`) so continuous SSE heartbeats cannot starve
 *   either the initial load or the coalesced follow-up refresh.
 */
export class SingleFlightCoalescedRefresher {
  private readonly runFn: () => Promise<void>;
  private readonly coalesceDelayMs: number;
  private readonly timers: TimerScheduler;
  private inFlight = false;
  private pending = false;
  private disposed = false;
  private timerId: unknown = null;

  constructor(options: SingleFlightRefresherOptions) {
    this.runFn = options.run;
    const rawDelay = options.coalesceDelayMs ?? 150;
    this.coalesceDelayMs = Math.max(0, Math.min(1000, rawDelay));
    this.timers = options.timers ?? DEFAULT_TIMER_SCHEDULER;
  }

  trigger(): boolean {
    if (this.disposed) return false;
    if (this.inFlight) {
      this.pending = true;
      return false;
    }
    if (this.timerId !== null) {
      // Bounded timer already pending; do not reset/delay it on repeated events.
      return false;
    }
    this.startRun();
    return true;
  }

  private startRun(): void {
    if (this.disposed || this.inFlight) return;
    this.inFlight = true;
    this.pending = false;
    let p: Promise<void>;
    try {
      p = Promise.resolve(this.runFn());
    } catch {
      p = Promise.resolve();
    }
    void p.catch(() => {}).finally(() => {
      this.inFlight = false;
      if (!this.disposed && this.pending) {
        this.pending = false;
        this.scheduleCoalesced();
      }
    });
  }

  private scheduleCoalesced(): void {
    if (this.disposed || this.timerId !== null) return;
    this.timerId = this.timers.setTimeout(() => {
      this.timerId = null;
      if (!this.disposed && !this.inFlight) {
        this.startRun();
      }
    }, this.coalesceDelayMs);
  }

  dispose(): void {
    this.disposed = true;
    this.pending = false;
    if (this.timerId !== null) {
      this.timers.clearTimeout(this.timerId);
      this.timerId = null;
    }
  }

  getState(): SingleFlightRefresherState {
    return {
      inFlight: this.inFlight,
      pending: this.pending,
      hasTimer: this.timerId !== null,
      disposed: this.disposed,
    };
  }
}

export interface BotControlSseHandlers {
  onBotsUpdated: () => void;
  onFederationUpdated: () => void;
  onGatewaysUpdated: () => void;
  onWorkbenchStateUpdated: () => void;
}

/**
 * Shared App -> Workspace SSE event router for bot/gateway/federation/workbench
 * invalidations. Keeps `bots_updated` and `gateways_updated` reactivity intact
 * while downstream refreshers coalesce continuous heartbeats without starvation.
 */
export function routeStudioBotSseEvent(
  ev: StudioEventEnvelope,
  handlers: BotControlSseHandlers,
): boolean {
  if (ev.type === "bots_updated") {
    handlers.onBotsUpdated();
    return true;
  }
  if (ev.type === "federation_updated") {
    handlers.onFederationUpdated();
    return true;
  }
  if (ev.type === "gateways_updated") {
    handlers.onGatewaysUpdated();
    return true;
  }
  if (ev.type === "workbench_state_updated") {
    handlers.onWorkbenchStateUpdated();
    return true;
  }
  return false;
}

/**
 * Pure helper for initial roster bot selection used by `WorkspaceView`.
 */
export function selectInitialRosterBot(
  roster: BotRosterItem[],
  currentBot: string,
  preferSingleBot: boolean,
  isSpecialTargetFn: (target: string) => boolean,
  teamTargetId: string,
): { nextBot: string; consumedPreferSingleBot: boolean; pickedNew: boolean } {
  if (currentBot && !(preferSingleBot && isSpecialTargetFn(currentBot))) {
    return {
      nextBot: currentBot,
      consumedPreferSingleBot: preferSingleBot,
      pickedNew: false,
    };
  }
  const onlineCoord = roster.find((b) => b.online && b.role === "coordinator");
  const fallbackSingle =
    onlineCoord?.handle ||
    roster.find((b) => b.role === "coordinator")?.handle ||
    roster.find((b) => b.online)?.handle ||
    roster[0]?.handle ||
    "";
  const pick = preferSingleBot ? fallbackSingle : teamTargetId;
  return {
    nextBot: pick,
    consumedPreferSingleBot: false,
    pickedNew: Boolean(pick),
  };
}
