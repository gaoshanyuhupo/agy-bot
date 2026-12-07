import { useSyncExternalStore } from "react";

export type ThemeMode = "light" | "dark" | "auto";
export type ResolvedTheme = "light" | "dark";

export interface ThemePreferences {
  readonly mode: ThemeMode;
  readonly lightStart: string;
  readonly lightEnd: string;
}

export interface ThemeSnapshot {
  readonly preferences: ThemePreferences;
  readonly resolved: ResolvedTheme;
}

export const THEME_STORAGE_KEY = "agy.studio.theme.v1";
export const DEFAULT_THEME_PREFERENCES: ThemePreferences = Object.freeze({
  mode: "auto",
  lightStart: "07:00",
  lightEnd: "19:00",
});

const TIME_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/;

function isValidSchedule(start: unknown, end: unknown): start is string {
  return typeof start === "string" && typeof end === "string"
    && TIME_RE.test(start) && TIME_RE.test(end) && start !== end;
}

/** Reject the entire record, rather than silently accepting a partially corrupt preference. */
export function validateThemePreferences(value: unknown): ThemePreferences {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return DEFAULT_THEME_PREFERENCES;
  }
  const record = value as Record<string, unknown>;
  if ((record.mode !== "light" && record.mode !== "dark" && record.mode !== "auto")
    || !isValidSchedule(record.lightStart, record.lightEnd)) {
    return DEFAULT_THEME_PREFERENCES;
  }
  return Object.freeze({
    mode: record.mode,
    lightStart: record.lightStart,
    lightEnd: record.lightEnd as string,
  });
}

export function parseThemePreferences(raw: string | null): ThemePreferences {
  try {
    return validateThemePreferences(raw === null ? null : JSON.parse(raw));
  } catch {
    return DEFAULT_THEME_PREFERENCES;
  }
}

function minutes(time: string): number {
  const [hour, minute] = time.split(":").map(Number);
  return hour * 60 + minute;
}

/** Browser-local, half-open [start, end); wrapping intervals are intentionally supported. */
export function resolveTheme(preferences: ThemePreferences, now = new Date()): ResolvedTheme {
  const prefs = validateThemePreferences(preferences);
  if (prefs.mode !== "auto") return prefs.mode;
  const current = now.getHours() * 60 + now.getMinutes();
  const start = minutes(prefs.lightStart);
  const end = minutes(prefs.lightEnd);
  const isLight = start < end
    ? current >= start && current < end
    : current >= start || current < end;
  return isLight ? "light" : "dark";
}

export function applyTheme(root: HTMLElement, snapshot: ThemeSnapshot): void {
  root.classList.remove("light", "dark");
  root.classList.add(snapshot.resolved);
  root.dataset.theme = snapshot.resolved;
  root.dataset.themeMode = snapshot.preferences.mode;
  root.style.colorScheme = snapshot.resolved;
}

function samePreferences(a: ThemePreferences, b: ThemePreferences): boolean {
  return a.mode === b.mode && a.lightStart === b.lightStart && a.lightEnd === b.lightEnd;
}

/** One external store per page; timers/listeners are owned by its active React subscriptions. */
export function createThemeStore(win: Window, doc: Document, now = () => new Date()) {
  let storage: Storage | null = null;
  try {
    storage = win.localStorage;
  } catch {
    // Private browsing / sandboxed WebViews still get a fully functional in-memory theme.
  }

  const readPreferences = (): ThemePreferences | null => {
    if (!storage) return null;
    try {
      return parseThemePreferences(storage.getItem(THEME_STORAGE_KEY));
    } catch {
      storage = null; // Never retry a denied store on each timer, render or visibility event.
      return null;
    }
  };

  const initial = readPreferences() ?? DEFAULT_THEME_PREFERENCES;
  let snapshot: ThemeSnapshot = Object.freeze({ preferences: initial, resolved: resolveTheme(initial, now()) });
  const listeners = new Set<() => void>();
  let timer: number | undefined;

  const clearTimer = () => {
    if (timer !== undefined) win.clearTimeout(timer);
    timer = undefined;
  };

  const schedule = () => {
    clearTimer();
    if (listeners.size === 0 || snapshot.preferences.mode !== "auto") return;
    const date = now();
    // Recursive timeout, NOT a drifting interval: also realigns after suspension or clock changes.
    const delay = 60_000 - (date.getSeconds() * 1_000 + date.getMilliseconds());
    timer = win.setTimeout(refresh, delay);
  };

  const update = (preferences: ThemePreferences, persist: boolean) => {
    const resolved = resolveTheme(preferences, now());
    const preferencesChanged = !samePreferences(preferences, snapshot.preferences);
    const changed = preferencesChanged || resolved !== snapshot.resolved;
    if (changed) snapshot = Object.freeze({ preferences, resolved });
    applyTheme(doc.documentElement, snapshot);
    if (persist && preferencesChanged && storage) {
      try {
        storage.setItem(THEME_STORAGE_KEY, JSON.stringify(preferences));
      } catch {
        storage = null;
      }
    }
    schedule();
    if (changed) for (const listener of listeners) listener();
  };

  function refresh(): void {
    update(snapshot.preferences, false);
  }

  const onVisibility = () => {
    if (doc.visibilityState === "visible") refresh();
  };
  const onStorage = (event: StorageEvent) => {
    if (event.key !== THEME_STORAGE_KEY && event.key !== null) return;
    if (event.storageArea && event.storageArea !== storage) return;
    update(parseThemePreferences(event.newValue), false); // Never echo another tab's write.
  };

  applyTheme(doc.documentElement, snapshot);
  return {
    getSnapshot: () => snapshot,
    refresh,
    subscribe(listener: () => void) {
      const subscription = () => listener();
      const first = listeners.size === 0;
      listeners.add(subscription);
      if (first) {
        win.addEventListener("storage", onStorage);
        doc.addEventListener("visibilitychange", onVisibility);
        update(readPreferences() ?? snapshot.preferences, false);
      }
      let subscribed = true;
      return () => {
        if (!subscribed) return;
        subscribed = false;
        listeners.delete(subscription);
        if (listeners.size === 0) {
          clearTimer();
          win.removeEventListener("storage", onStorage);
          doc.removeEventListener("visibilitychange", onVisibility);
        }
      };
    },
    setMode(mode: ThemeMode) {
      update(validateThemePreferences({ ...snapshot.preferences, mode }), true);
    },
    setSchedule(lightStart: string, lightEnd: string): boolean {
      if (!isValidSchedule(lightStart, lightEnd)) return false;
      update(validateThemePreferences({ ...snapshot.preferences, lightStart, lightEnd }), true);
      return true;
    },
    resetSchedule() {
      update(validateThemePreferences({
        ...DEFAULT_THEME_PREFERENCES,
        mode: snapshot.preferences.mode,
      }), true);
    },
  };
}

type ThemeStore = ReturnType<typeof createThemeStore>;
let themeStore: ThemeStore | undefined;

function getThemeStore(): ThemeStore {
  // Lazy by design: importing this module must not run ahead of magic-fragment scrubbing.
  themeStore ??= createThemeStore(window, document);
  return themeStore;
}

/** Called synchronously after magic-fragment capture, before the first React render. */
export function initTheme(): void {
  getThemeStore().refresh();
}

export function useTheme() {
  const store = getThemeStore();
  const snapshot = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  return {
    ...snapshot,
    setMode: store.setMode,
    setSchedule: store.setSchedule,
    resetSchedule: store.resetSchedule,
  };
}
