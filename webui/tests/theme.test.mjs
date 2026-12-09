import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import test from "node:test";

// Load the real module without generated files or requiring Node TS/JSX support.
const sourceUrl = new URL("../src/theme.ts", import.meta.url);
const require = createRequire(sourceUrl);
const ts = require("typescript");
const source = await readFile(sourceUrl, "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 },
}).outputText.replace(
  /from\s+(["'])react\1/g,
  `from ${JSON.stringify(pathToFileURL(require.resolve("react")).href)}`,
);
const theme = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
const {
  THEME_STORAGE_KEY,
  DEFAULT_THEME_PREFERENCES,
  parseThemePreferences,
  validateThemePreferences,
  resolveTheme,
  applyTheme,
  createThemeStore,
} = theme;

const DEFAULTS = { mode: "auto", lightStart: "07:00", lightEnd: "19:00" };
const prefs = (mode = "auto", lightStart = "07:00", lightEnd = "19:00") => ({
  mode, lightStart, lightEnd,
});
const localTime = (hour, minute = 0, second = 0, millis = 0) =>
  new Date(2026, 0, 15, hour, minute, second, millis);

class FakeTarget {
  listeners = new Map();

  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(listener);
  }

  removeEventListener(type, listener) {
    this.listeners.get(type)?.delete(listener);
  }

  dispatch(type, event = {}) {
    for (const listener of [...(this.listeners.get(type) ?? [])]) {
      if (typeof listener === "function") listener({ type, ...event });
      else listener.handleEvent({ type, ...event });
    }
  }

  listenerCount(type) {
    return this.listeners.get(type)?.size ?? 0;
  }

  totalListeners() {
    return [...this.listeners.values()].reduce((sum, group) => sum + group.size, 0);
  }
}

function fakeRoot() {
  const classes = new Set(["unrelated"]);
  return {
    dataset: {},
    style: { colorScheme: "" },
    classList: {
      contains: (name) => classes.has(name),
      add: (...names) => names.forEach((name) => classes.add(name)),
      remove: (...names) => names.forEach((name) => classes.delete(name)),
      toggle(name, force) {
        const add = force === undefined ? !classes.has(name) : force;
        if (add) classes.add(name);
        else classes.delete(name);
        return add;
      },
    },
    setAttribute(name, value) {
      if (name.startsWith("data-")) {
        const key = name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
        this.dataset[key] = String(value);
      }
    },
  };
}

function environment(initial = null, options = {}) {
  const win = new FakeTarget();
  const doc = new FakeTarget();
  const values = new Map(initial === null ? [] : [[THEME_STORAGE_KEY, initial]]);
  const writes = [];
  const reads = [];
  const timers = new Map();
  let timerId = 0;
  let nowMillis = (options.now ?? localTime(12)).getTime();
  const storage = {
    getItem(key) {
      reads.push(key);
      if (options.throwRead) throw new Error("Test storage read disabled");
      return values.get(key) ?? null;
    },
    setItem(key, value) {
      writes.push({ key, value });
      if (options.throwWrite) throw new Error("Test storage write disabled");
      values.set(key, String(value));
    },
    removeItem(key) { values.delete(key); },
  };
  Object.defineProperty(win, "localStorage", {
    get() {
      if (options.throwAccess) throw new Error("Test storage access disabled");
      return storage;
    },
  });
  win.setTimeout = (callback, delay) => {
    assert.ok(Number.isFinite(delay) && delay > 0, "Timer must have a positive finite delay");
    const id = ++timerId;
    timers.set(id, { callback, due: nowMillis + delay, delay });
    return id;
  };
  win.clearTimeout = (id) => timers.delete(id);
  doc.documentElement = fakeRoot();
  doc.visibilityState = "visible";
  doc.hidden = false;
  const env = {
    win, doc, storage, values, writes, reads, timers,
    now: () => new Date(nowMillis),
    jump(date) { nowMillis = date.getTime(); },
    runNextTimer() {
      assert.equal(timers.size, 1, "Only one minute timer may be pending per store");
      const [id, timer] = [...timers.entries()][0];
      timers.delete(id);
      nowMillis = timer.due;
      timer.callback();
    },
    storageEvent(key, newValue, extra = {}) {
      if (key === null) values.clear();
      else if (newValue === null) values.delete(key);
      else values.set(key, newValue);
      win.dispatch("storage", { key, newValue, storageArea: storage, ...extra });
    },
    resume(date) {
      nowMillis = date.getTime();
      doc.visibilityState = "visible";
      doc.hidden = false;
      doc.dispatch("visibilitychange");
    },
  };
  return env;
}

function storeFor(env) {
  return createThemeStore(env.win, env.doc, env.now);
}

function assertRoot(root, mode, resolved) {
  assert.equal(root.classList.contains("light"), resolved === "light");
  assert.equal(root.classList.contains("dark"), resolved === "dark");
  assert.equal(root.classList.contains("unrelated"), true);
  assert.equal(root.dataset.theme, resolved);
  assert.equal(root.dataset.themeMode, mode);
  assert.equal(root.style.colorScheme, resolved);
}

test("T5: strict preferences parsing returns whole defaults for malformed payloads", () => {
  assert.equal(THEME_STORAGE_KEY, "agy.studio.theme.v1");
  assert.deepEqual(DEFAULT_THEME_PREFERENCES, DEFAULTS);
  const badValues = [
    null, false, 42, "dark", [], {},
    prefs("system"), prefs("AUTO"), prefs(null),
    prefs("dark", "24:00", "19:00"), prefs("light", "07:60", "19:00"),
    prefs("dark", "7:00", "19:00"), prefs("dark", "07:00:00", "19:00"),
    prefs("light", "", "19:00"), prefs("dark", 700, "19:00"),
    prefs("dark", "07:00", null), prefs("dark", "09:00", "09:00"),
  ];
  for (const value of badValues) {
    assert.deepEqual(validateThemePreferences(value), DEFAULTS, JSON.stringify(value));
    assert.deepEqual(parseThemePreferences(JSON.stringify(value)), DEFAULTS, JSON.stringify(value));
  }
  for (const raw of [null, "", "{broken", "undefined", "[object Object]"]) {
    assert.deepEqual(parseThemePreferences(raw), DEFAULTS, String(raw));
  }
  for (const value of [prefs(), prefs("light", "00:00", "23:59"), prefs("dark", "19:00", "07:00")]) {
    assert.deepEqual(validateThemePreferences(value), value);
    assert.deepEqual(parseThemePreferences(JSON.stringify(value)), value);
  }
  const withUnrelatedFields = { ...prefs("dark"), credential: "EXAMPLE_NOT_A_REAL_CREDENTIAL", session: "EXAMPLE_NOT_A_SESSION" };
  assert.deepEqual(validateThemePreferences(withUnrelatedFields), prefs("dark"));
  assert.deepEqual(parseThemePreferences(JSON.stringify(withUnrelatedFields)), prefs("dark"));
});

test("T4: default auto schedule is local-time half-open at both minute boundaries", () => {
  const examples = [
    [localTime(0), "dark"],
    [localTime(6, 59, 59, 999), "dark"],
    [localTime(7), "light"],
    [localTime(12), "light"],
    [localTime(18, 59, 59, 999), "light"],
    [localTime(19), "dark"],
    [localTime(23, 59, 59, 999), "dark"],
  ];
  for (const [now, expected] of examples) assert.equal(resolveTheme(prefs(), now), expected);
});

test("T4: midnight-wrapping schedules include start, exclude end, and support 00:00", () => {
  const wrapped = prefs("auto", "19:00", "07:00");
  for (const [hour, minute, expected] of [
    [0, 0, "light"], [6, 59, "light"], [7, 0, "dark"],
    [12, 0, "dark"], [18, 59, "dark"], [19, 0, "light"], [23, 59, "light"],
  ]) assert.equal(resolveTheme(wrapped, localTime(hour, minute)), expected);
  assert.equal(resolveTheme(prefs("auto", "00:00", "01:00"), localTime(0)), "light");
  assert.equal(resolveTheme(prefs("auto", "23:00", "00:00"), localTime(0)), "dark");
});

test("T4: manual light and dark ignore time and the retained schedule", () => {
  for (const mode of ["light", "dark"]) {
    for (const hour of [0, 6, 7, 12, 19, 23]) {
      assert.equal(resolveTheme(prefs(mode, "19:00", "07:00"), localTime(hour)), mode);
    }
  }
});

test("T2: applying a snapshot keeps root classes, datasets, and color-scheme consistent", () => {
  const root = fakeRoot();
  root.classList.add("light", "dark");
  for (const [mode, resolved] of [["auto", "light"], ["dark", "dark"], ["auto", "dark"], ["light", "light"]]) {
    applyTheme(root, { preferences: prefs(mode), resolved });
    assertRoot(root, mode, resolved);
  }
});

test("T5/T6: hydration is read-only and unchanged snapshots are referentially stable", () => {
  const env = environment(JSON.stringify(prefs("dark", "09:30", "20:15")));
  const store = storeFor(env);
  const first = store.getSnapshot();
  assert.deepEqual(first, { preferences: prefs("dark", "09:30", "20:15"), resolved: "dark" });
  assert.equal(store.getSnapshot(), first);
  store.refresh();
  assert.equal(store.getSnapshot(), first);
  assert.equal(env.writes.length, 0);
  assert.equal(env.timers.size, 0);
  assert.equal(env.win.totalListeners() + env.doc.totalListeners(), 0);
});

test("T6: one minute-aligned auto timer updates the root without storage writes", () => {
  const env = environment(null, { now: localTime(6, 59, 37, 500) });
  const store = storeFor(env);
  let notifications = 0;
  const cleanup = store.subscribe(() => { notifications += 1; });
  try {
    assert.equal(env.timers.size, 1);
    assert.equal([...env.timers.values()][0].delay, 22_500);
    assert.equal(store.getSnapshot().resolved, "dark");
    env.runNextTimer();
    assert.equal(store.getSnapshot().resolved, "light");
    assertRoot(env.doc.documentElement, "auto", "light");
    assert.equal(env.timers.size, 1);
    assert.equal([...env.timers.values()][0].delay, 60_000);
    const afterBoundary = store.getSnapshot();
    const afterNotifications = notifications;
    env.runNextTimer();
    assert.equal(store.getSnapshot(), afterBoundary);
    assert.equal(notifications, afterNotifications);
    assert.equal(env.writes.length, 0);
  } finally { cleanup(); }
  assert.equal(env.timers.size, 0);
});

test("T6: subscribers share resources and StrictMode subscribe/cleanup cycles leak nothing", () => {
  const env = environment();
  const store = storeFor(env);
  for (let cycle = 0; cycle < 12; cycle += 1) {
    const cleanupA = store.subscribe(() => {});
    const cleanupB = store.subscribe(() => {});
    assert.equal(env.timers.size, 1);
    assert.equal(env.win.listenerCount("storage"), 1);
    assert.equal(env.doc.listenerCount("visibilitychange"), 1);
    cleanupA();
    cleanupA(); // React/user cleanup callers may invoke disposal more than once.
    assert.equal(env.timers.size, 1);
    assert.equal(env.win.listenerCount("storage"), 1);
    cleanupB();
    cleanupB();
    assert.equal(env.timers.size, 0);
    assert.equal(env.win.totalListeners(), 0);
    assert.equal(env.doc.totalListeners(), 0);
  }
  assert.equal(env.writes.length, 0);
});

test("T4/T6: manual mode cancels the clock and clock/resume changes cannot override it", () => {
  const env = environment(null, { now: localTime(6, 59) });
  const store = storeFor(env);
  const cleanup = store.subscribe(() => {});
  try {
    store.setMode("light");
    assert.equal(env.timers.size, 0);
    const manual = store.getSnapshot();
    env.jump(localTime(23));
    store.refresh();
    env.resume(localTime(0));
    assert.equal(store.getSnapshot(), manual);
    assertRoot(env.doc.documentElement, "light", "light");
    store.setMode("dark");
    env.resume(localTime(12));
    assert.equal(store.getSnapshot().resolved, "dark");
    assert.equal(env.timers.size, 0);
    store.setMode("auto");
    assert.equal(store.getSnapshot().resolved, "light");
    assert.equal(env.timers.size, 1);
  } finally { cleanup(); }
});

test("T6: visibility resume reconciles an auto schedule after a background clock jump", () => {
  const env = environment(null, { now: localTime(8) });
  const store = storeFor(env);
  const cleanup = store.subscribe(() => {});
  try {
    env.doc.visibilityState = "hidden";
    env.doc.hidden = true;
    env.doc.dispatch("visibilitychange");
    env.resume(localTime(20, 15, 10));
    assert.equal(store.getSnapshot().resolved, "dark");
    assertRoot(env.doc.documentElement, "auto", "dark");
    assert.equal(env.timers.size, 1);
    assert.equal(env.writes.length, 0);
  } finally { cleanup(); }
});

test("T5/T7: setters persist changed preferences only and a new store restores them", () => {
  const env = environment();
  const store = storeFor(env);
  store.setMode("auto");
  assert.equal(store.setSchedule("07:00", "19:00"), true);
  assert.equal(env.writes.length, 0);
  store.setMode("dark");
  assert.equal(env.writes.length, 1);
  store.setMode("dark");
  assert.equal(env.writes.length, 1);
  assert.equal(store.setSchedule("19:30", "07:45"), true);
  assert.equal(env.writes.length, 2);
  assert.equal(store.setSchedule("19:30", "07:45"), true);
  assert.equal(env.writes.length, 2);
  for (const write of env.writes) {
    assert.equal(write.key, THEME_STORAGE_KEY);
    assert.deepEqual(Object.keys(JSON.parse(write.value)).sort(), ["lightEnd", "lightStart", "mode"]);
  }
  const reloaded = storeFor(env);
  assert.deepEqual(reloaded.getSnapshot(), {
    preferences: prefs("dark", "19:30", "07:45"), resolved: "dark",
  });
  assert.equal(env.writes.length, 2, "Reload must not echo the hydrated preferences");
});

test("T5: hydration drops unknown fields before any changed preference is serialized", () => {
  const env = environment(JSON.stringify({
    ...prefs("dark"), credential: "EXAMPLE_NOT_A_REAL_CREDENTIAL", session: "EXAMPLE_NOT_A_SESSION",
  }));
  const store = storeFor(env);
  assert.deepEqual(store.getSnapshot().preferences, prefs("dark"));
  store.setMode("light");
  assert.equal(env.writes.length, 1);
  assert.deepEqual(JSON.parse(env.writes[0].value), prefs("light"));
});

test("T5: invalid schedule edits are rejected without mutating or persisting state", () => {
  const env = environment(JSON.stringify(prefs("light", "08:30", "21:30")));
  const store = storeFor(env);
  const snapshot = store.getSnapshot();
  for (const [start, end] of [["", "21:30"], ["24:00", "21:30"], ["07:60", "21:30"], ["8:30", "21:30"], ["08:30", "08:30"], [null, "21:30"], ["08:30", 2130]]) {
    assert.equal(store.setSchedule(start, end), false);
    assert.equal(store.getSnapshot(), snapshot);
  }
  assert.equal(env.writes.length, 0);
});

test("T5/T7: schedule reset restores default times while preserving the selected mode", () => {
  const env = environment(JSON.stringify(prefs("dark", "20:30", "08:15")));
  const store = storeFor(env);
  store.resetSchedule();
  assert.deepEqual(store.getSnapshot(), { preferences: prefs("dark"), resolved: "dark" });
  assert.equal(env.writes.length, 1);
  const reset = store.getSnapshot();
  store.resetSchedule();
  assert.equal(store.getSnapshot(), reset);
  assert.equal(env.writes.length, 1);
});

test("T5: inaccessible storage and denied reads/writes fall back to usable in-memory state", () => {
  for (const options of [{ throwAccess: true }, { throwRead: true }, { throwWrite: true }]) {
    const env = environment(null, options);
    const store = storeFor(env);
    const cleanup = store.subscribe(() => {});
    try {
      assert.deepEqual(store.getSnapshot().preferences, DEFAULTS);
      store.setMode("dark");
      assert.equal(store.setSchedule("20:00", "08:00"), true);
      const memory = store.getSnapshot();
      assert.deepEqual(memory, { preferences: prefs("dark", "20:00", "08:00"), resolved: "dark" });
      const writes = env.writes.length;
      store.setMode("dark");
      store.setSchedule("20:00", "08:00");
      store.refresh();
      env.resume(localTime(23));
      assert.equal(store.getSnapshot(), memory);
      assert.equal(env.writes.length, writes, "Failed writes must not cause an echo/retry loop");
      assert.equal(env.timers.size, 0);
    } finally { cleanup(); }
    assert.equal(env.win.totalListeners() + env.doc.totalListeners(), 0);
  }
});

test("T6: relevant cross-tab storage events apply once without echo; unrelated keys are ignored", () => {
  const env = environment();
  const store = storeFor(env);
  let notifications = 0;
  const cleanup = store.subscribe(() => { notifications += 1; });
  try {
    const first = store.getSnapshot();
    env.storageEvent("unrelated.preference", JSON.stringify(prefs("dark")));
    assert.equal(store.getSnapshot(), first);
    env.win.dispatch("storage", {
      key: THEME_STORAGE_KEY, newValue: JSON.stringify(prefs("dark")), storageArea: {},
    });
    assert.equal(store.getSnapshot(), first, "A different storage area must not mutate the theme");
    const before = notifications;
    env.storageEvent(THEME_STORAGE_KEY, JSON.stringify(prefs("dark", "20:00", "08:00")));
    assert.deepEqual(store.getSnapshot(), { preferences: prefs("dark", "20:00", "08:00"), resolved: "dark" });
    assert.equal(notifications, before + 1);
    assert.equal(env.timers.size, 0);
    assertRoot(env.doc.documentElement, "dark", "dark");
    const received = store.getSnapshot();
    env.storageEvent(THEME_STORAGE_KEY, JSON.stringify(prefs("dark", "20:00", "08:00")));
    assert.equal(store.getSnapshot(), received);
    assert.equal(notifications, before + 1);
    assert.equal(env.writes.length, 0);
  } finally { cleanup(); }
});

test("T5/T6: malformed, removed, and localStorage.clear events restore safe defaults without writes", () => {
  const env = environment(JSON.stringify(prefs("dark")));
  const store = storeFor(env);
  const cleanup = store.subscribe(() => {});
  try {
    for (const payload of ["{bad", JSON.stringify(prefs("light", "09:00", "09:00")), null]) {
      env.storageEvent(THEME_STORAGE_KEY, JSON.stringify(prefs("dark")));
      env.storageEvent(THEME_STORAGE_KEY, payload);
      assert.deepEqual(store.getSnapshot(), { preferences: DEFAULTS, resolved: "light" });
      assert.equal(env.timers.size, 1);
    }
    env.storageEvent(THEME_STORAGE_KEY, JSON.stringify(prefs("dark")));
    env.storageEvent(null, null);
    assert.deepEqual(store.getSnapshot(), { preferences: DEFAULTS, resolved: "light" });
    assertRoot(env.doc.documentElement, "auto", "light");
    assert.equal(env.writes.length, 0);
  } finally { cleanup(); }
});

// UI refinement regressions use the real TS implementations, without a browser or generated files.
const sidebarSource = await readFile(new URL("../src/workspaceSidebar.ts", import.meta.url), "utf8");
function loadCommonJs(sourceText, imports = {}) {
  const output = ts.transpileModule(sourceText, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  }).outputText;
  const module = { exports: {} };
  new Function("require", "module", "exports", output)(
    (id) => Object.hasOwn(imports, id) ? imports[id] : require(id), module, module.exports,
  );
  return module.exports;
}
const sidebar = loadCommonJs(sidebarSource);

test("C1 sidebar clamps saved and dragged widths across portrait, landscape and split panes", () => {
  const { clampProjectSidebarWidth: clamp, DEFAULT_PROJECT_SIDEBAR_WIDTH: defaultWidth } = sidebar;
  for (const container of [264, 280, 320, 360, 390, 430, 639, 640, 768, 1000, 1440]) {
    for (const requested of [-100, 0, 120, 180, defaultWidth, 480, 100000, NaN, Infinity]) {
      const width = clamp(requested, container);
      assert.ok(Number.isFinite(width));
      assert.ok(width >= 120, `${container}: sidebar minimum`);
      assert.ok(width <= Math.min(480, Math.floor(container * 0.72)));
      assert.ok(container - width - 14 >= (container >= 640 ? 280 : 130));
    }
  }
  assert.equal(clamp(480, 390), 246);
  assert.equal(clamp(480, 1000), 480);
  assert.equal(clamp(480, 200), 56, "impossibly small panes yield sidebar space to chat");
  assert.equal(clamp(480, 0), 0);
  assert.equal(clamp(480, NaN), 0);
});

test("C1/C3 sidebar preference rejects corrupt values, round-trips, and tolerates private mode", () => {
  const { readProjectSidebarWidth: read, writeProjectSidebarWidth: write, PROJECT_SIDEBAR_WIDTH_STORAGE_KEY: key } = sidebar;
  let raw = null;
  const writes = [];
  const storage = {
    getItem(k) { assert.equal(k, key); return raw; },
    setItem(k, value) { assert.equal(k, key); writes.push(value); raw = value; },
  };
  for (raw of [null, "", " ", "garbage", "NaN", "Infinity", "-1", "0", "{}", '"200"']) {
    assert.equal(read(storage), 256, String(raw));
  }
  write(231.4, storage);
  assert.equal(read(storage), 231);
  for (const bad of [NaN, Infinity, 0, -1]) write(bad, storage);
  assert.deepEqual(writes, ["231"]);
  const denied = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); } };
  assert.equal(read(denied), 256);
  assert.doesNotThrow(() => write(220, denied));
  const old = globalThis.window;
  try {
    globalThis.window = { get localStorage() { throw new Error("private mode"); } };
    assert.equal(read(), 256);
    assert.doesNotThrow(() => write(220));
  } finally { globalThis.window = old; }
});

function sidebarHarness(initialWidth = 800, initialOpen = true) {
  const oldWindow = globalThis.window;
  const oldObserver = globalThis.ResizeObserver;
  const hooks = [];
  const effects = [];
  let cursor = 0;
  let dirty = false;
  let current;
  let open = initialOpen;
  let measuredWidth = initialWidth;
  let observer;
  const listeners = new Map();
  const writes = [];
  const classes = new Set();
  const root = { classList: { add: (v) => classes.add(v), remove: (v) => classes.delete(v) } };
  const container = { getBoundingClientRect: () => ({ width: measuredWidth }) };
  const captures = new Set();
  const element = {
    ownerDocument: { documentElement: root },
    focus() {},
    setPointerCapture: (id) => captures.add(id),
    hasPointerCapture: (id) => captures.has(id),
    releasePointerCapture: (id) => captures.delete(id),
  };
  globalThis.window = {
    localStorage: { getItem: () => null, setItem: (key, value) => writes.push([key, value]) },
    addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, new Set()); listeners.get(type).add(fn); },
    removeEventListener(type, fn) { listeners.get(type)?.delete(fn); },
  };
  globalThis.ResizeObserver = class {
    constructor(fn) { this.callback = fn; observer = this; }
    observe() {}
    disconnect() { this.disconnected = true; }
  };
  const same = (a, b) => a && b && a.length === b.length && a.every((v, i) => Object.is(v, b[i]));
  const react = {
    useRef(initial) { const index = cursor++; return hooks[index] ??= { current: index === 0 ? container : initial }; },
    useState(initial) {
      const index = cursor++;
      if (!(index in hooks)) hooks[index] = typeof initial === "function" ? initial() : initial;
      return [hooks[index], (value) => {
        const next = typeof value === "function" ? value(hooks[index]) : value;
        if (!Object.is(next, hooks[index])) { hooks[index] = next; dirty = true; }
      }];
    },
    useCallback(fn, deps) {
      const index = cursor++;
      if (!same(hooks[index]?.deps, deps)) hooks[index] = { fn, deps };
      return hooks[index].fn;
    },
    useLayoutEffect(fn, deps) {
      const index = cursor++;
      if (!same(hooks[index]?.deps, deps)) {
        effects.push(() => { hooks[index]?.cleanup?.(); hooks[index] = { deps, cleanup: fn() }; });
      }
    },
  };
  const { useProjectSidebarResize } = loadCommonJs(sidebarSource, { react });
  const render = () => {
    do {
      dirty = false;
      cursor = 0;
      current = useProjectSidebarResize(open);
      for (const effect of effects.splice(0)) effect();
    } while (dirty);
    return current;
  };
  render();
  return {
    get current() { return current; }, writes, classes, captures,
    event(overrides = {}) { return { isPrimary: true, button: 0, pointerId: 1, clientX: 100, currentTarget: element, preventDefault() {}, ...overrides }; },
    act(handler, event) { current.separatorProps[handler](event); return render(); },
    resize(width) { measuredWidth = width; observer.callback(); return render(); },
    setOpen(value) { open = value; return render(); },
    blur() { for (const fn of listeners.get("blur") ?? []) fn(); return render(); },
    close() {
      for (const hook of hooks) hook?.cleanup?.();
      assert.equal(classes.size, 0, "unmount restores text selection");
      assert.equal(captures.size, 0, "unmount releases capture");
      assert.ok(observer.disconnected);
      for (const callbacks of listeners.values()) assert.equal(callbacks.size, 0, "no orphan listeners");
      globalThis.window = oldWindow;
      globalThis.ResizeObserver = oldObserver;
    },
  };
}

test("C2 pointer capture, touch cancel, lost capture, collapse, blur and unmount release every drag", () => {
  for (const termination of ["onPointerUp", "onPointerCancel", "onLostPointerCapture", "collapse", "blur", "unmount"]) {
    const h = sidebarHarness();
    try {
      h.act("onPointerDown", h.event());
      assert.equal(h.current.dragging, true);
      assert.ok(h.classes.has("studio-sidebar-resizing"));
      assert.ok(h.captures.has(1));
      h.act("onPointerMove", h.event({ pointerId: 2, clientX: 900 }));
      assert.equal(h.current.width, 256, "secondary pointer cannot resize");
      h.act("onPointerMove", h.event({ clientX: 900 }));
      assert.equal(h.current.width, 480, "captured movement outside handle is clamped");
      h.act("onPointerMove", h.event({ clientX: 800 }));
      assert.equal(h.current.width, 380, "reversing at a bound responds immediately");
      if (termination === "collapse") h.setOpen(false);
      else if (termination === "blur") h.blur();
      else if (termination !== "unmount") h.act(termination, h.event());
      if (termination !== "unmount") {
        assert.equal(h.current.dragging, false);
        assert.equal(h.classes.size, 0);
        assert.equal(h.captures.size, 0);
        assert.equal(h.writes.at(-1)[1], "380");
      }
    } finally { h.close(); }
  }
});

test("C1/C3 keyboard, double-click and ResizeObserver preserve bounds without opening collapsed panes", () => {
  const h = sidebarHarness(800, false);
  try {
    h.act("onPointerDown", h.event());
    assert.equal(h.current.dragging, false);
    h.setOpen(true);
    h.act("onKeyDown", h.event({ key: "ArrowRight" }));
    assert.equal(h.current.width, 264);
    h.act("onKeyDown", h.event({ key: "ArrowLeft", shiftKey: true }));
    assert.equal(h.current.width, 240);
    h.act("onKeyDown", h.event({ key: "End" }));
    assert.equal(h.current.width, 480);
    const writes = h.writes.length;
    h.resize(390);
    assert.equal(h.current.width, 246);
    assert.equal(h.writes.length, writes, "rotation must not destroy saved desktop preference");
    h.resize(800);
    assert.equal(h.current.width, 480);
    h.act("onDoubleClick");
    assert.equal(h.current.width, 256);
    h.act("onKeyDown", h.event({ key: "Home" }));
    assert.equal(h.current.width, 120);
    h.setOpen(false);
    h.setOpen(true);
    assert.equal(h.current.width, 120);
  } finally { h.close(); }
});

test("C4 real route resolver accepts settings and hash settings without regressing aliases", async () => {
  const app = await readFile(new URL("../src/App.tsx", import.meta.url), "utf8");
  const fn = app.match(/function resolveRouteFromLocation\([\s\S]*?\n}\n/)[0];
  const { resolve } = loadCommonJs(`${fn}\nexport const resolve = resolveRouteFromLocation;`);
  for (const path of ["/settings", "/settings/"]) assert.equal(resolve(path, "").tab, "settings");
  assert.equal(resolve("/", "#/settings").tab, "settings");
  for (const [path, tab, redirectUrl] of [
    ["/jobs", "attention", "/attention?tab=jobs"],
    ["/files", "attention", "/attention?tab=files"],
    ["/security-card", "openbao", "/openbao"],
    ["/costs", "overview", "/overview#costs"],
    ["/federation", "bots", "/bots"],
    ["/federation-workbench", "workspace", "/workspace"],
  ]) {
    assert.equal(resolve(path, "").tab, tab);
    assert.equal(resolve(path, "").redirectUrl, redirectUrl);
  }
  assert.equal(resolve("/federation-workbench", "").workspaceTarget, "__federation__");
  assert.equal(resolve("/overview", "#costs").overviewFocusCosts, true);
  assert.equal(resolve("/untrusted", "").tab, "workspace");
});

test("C5 settings preserves identity/role/login track and only password sessions expose password action", async () => {
  const React = require("react");
  const { renderToStaticMarkup } = require("react-dom/server");
  const settingsSource = await readFile(new URL("../src/components/SettingsView.tsx", import.meta.url), "utf8");
  const { SettingsView } = loadCommonJs(settingsSource, {
    "../theme": theme,
    "./ThemeSwitcher": { ThemeSwitcher: () => React.createElement("div", { "data-test-theme": true }) },
    "./SttSettingsCard": { SttSettingsCard: () => React.createElement("div", { "data-test-stt-settings": true }) },
  });
  for (const auth_track of ["password", "telegram", "magic_link"]) {
    for (const role of ["admin", "readonly"]) {
      const markup = renderToStaticMarkup(React.createElement(SettingsView, {
        session: { auth_track, role }, accountLabel: "<user&name>", isPasswordTrack: auth_track === "password",
        onLogout() {}, onOpenPasswordModal() {},
      }));
      assert.equal(markup.includes("修改密码"), auth_track === "password");
      assert.ok(markup.includes("退出登录"));
      assert.ok(markup.includes(role));
      assert.ok(markup.includes("&lt;user&amp;name&gt;"));
      assert.ok(markup.includes({ password: "账号密码", telegram: "Telegram", magic_link: "一次性链接" }[auth_track]));
      assert.ok(markup.includes("data-test-theme"));
      assert.equal((markup.match(/<button/g) ?? []).length, (markup.match(/type="button"/g) ?? []).length);
    }
  }
});
