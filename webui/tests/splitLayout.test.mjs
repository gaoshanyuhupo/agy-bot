import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const ts = require("typescript");
function load(source, overrides = {}) {
  const output = ts.transpileModule(source, { compilerOptions: {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX,
  } }).outputText;
  const module = { exports: {} };
  new Function("require", "module", "exports", output)((name) => overrides[name] ?? require(name), module, module.exports);
  return module.exports;
}
const layout = load(await readFile(new URL("../src/splitLayout.ts", import.meta.url), "utf8"));
const handleSource = await readFile(new URL("../src/components/SplitHandle.tsx", import.meta.url), "utf8");
const storageFor = (raw) => ({ getItem: () => raw, setItem() {} });
const denied = { getItem() { throw Error("denied"); }, setItem() { throw Error("denied"); } };

test("L1 navigation collapse accepts only boolean true; corrupt/private storage expands safely", () => {
  for (const raw of [null, "", "broken", "{}", "[]", '"true"', "1", "false", "null"])
    assert.equal(layout.readNavCollapsed(storageFor(raw)), false, String(raw));
  assert.equal(layout.readNavCollapsed(storageFor("true")), true);
  assert.equal(layout.readNavCollapsed(denied), false);
  let saved;
  const storage = { getItem: () => saved, setItem(key, value) { assert.equal(key, layout.NAV_COLLAPSED_KEY); saved = value; } };
  layout.writeLayoutPreference(layout.NAV_COLLAPSED_KEY, true, storage);
  assert.equal(layout.readNavCollapsed(storage), true);
  layout.writeLayoutPreference(layout.NAV_COLLAPSED_KEY, false, storage);
  assert.equal(layout.readNavCollapsed(storage), false);
});

test("L2 all layout widths reject damaged JSON, out-of-range and non-finite storage", () => {
  for (const kind of ["nav", "files", "browser"]) {
    const config = layout.WIDTH_CONFIG[kind];
    for (const raw of [null, "", "{bad", "NaN", "Infinity", "1e309", "-1", "0", "99999", '"208"', "true", "{}"])
      assert.equal(layout.readLayoutWidth(kind, storageFor(raw)), config.default, `${kind}:${raw}`);
    for (const number of [config.min, config.default, config.max])
      assert.equal(layout.readLayoutWidth(kind, storageFor(String(number))), number);
    assert.equal(layout.readLayoutWidth(kind, denied), config.default);
  }
});

test("L2 navigation and both drawer bounds reserve main space through viewport resize", () => {
  for (const kind of ["nav", "files", "browser"]) {
    const config = layout.WIDTH_CONFIG[kind];
    for (const extent of [0, 100, 320, 520, 640, 768, 1024, 1440, NaN, Infinity]) {
      for (const value of [-100, 0, config.default, 10000, NaN, Infinity, -Infinity]) {
        const width = layout.clampLayoutWidth(kind, value, extent);
        const { min, max } = layout.layoutWidthBounds(kind, extent);
        assert.ok(Number.isFinite(width) && width >= min && width <= max);
        if (Number.isFinite(extent) && extent >= config.reserve) assert.ok(extent - width >= config.reserve);
        if (kind === "nav" && Number.isFinite(extent)) assert.ok(width <= Math.floor(extent * 0.42));
      }
    }
  }
  assert.equal(layout.clampLayoutWidth("nav", 9999, 768), 322);
  assert.equal(layout.clampLayoutWidth("files", 9999, 1000), 720);
  assert.equal(layout.clampLayoutWidth("browser", 9999, 1000), 680);
});

test("L3 2/3/4 layout preferences default, round-trip, and reject invalid ratios", () => {
  for (const count of [2, 3]) {
    for (const raw of [null, "{bad", "[]", "{}", "[50]", "[50,40]", "[0,100]", "[-1,101]", '["50",50]', "[1e309,50]", "[null,50]"])
      assert.deepEqual(layout.readSplitRatios("split", count, storageFor(raw)), layout.equalSplitRatios(count));
    const expected = count === 2 ? [40, 60] : [20, 35, 45];
    assert.deepEqual(layout.readSplitRatios("split", count, storageFor(JSON.stringify(expected))), expected);
  }
});

test("L3 2/3 columns and 2x2 row/column clamps preserve totals and safe minimums", () => {
  for (const [count, axis] of [[2, "vertical"], [3, "vertical"], [2, "horizontal"]]) {
    for (const extent of [0, 100, 300, 480, 800, 1600, NaN, Infinity]) {
      const input = count === 3 ? [1, 1, 98] : [1, 99];
      const parts = layout.clampSplitRatios(input, count, extent, axis);
      const min = layout.minimumSplitRatio(count, extent, axis);
      assert.ok(Math.abs(parts.reduce((a, b) => a + b) - 100) < 1e-8);
      assert.ok(parts.every((part) => Number.isFinite(part) && part >= min - 1e-8));
      assert.deepEqual(layout.clampSplitRatios(parts, count, extent, axis), parts);
    }
  }
});

test("L3 split movement changes only neighboring columns, clamps both directions and resets", () => {
  const original = [30, 35, 35];
  const moved = layout.resizeSplitRatios(original, 1, 100, 1000);
  assert.deepEqual(original, [30, 35, 35]);
  assert.deepEqual(moved, [30, 45, 25]);
  for (const axis of ["vertical", "horizontal"]) {
    for (const delta of [-1e10, 1e10]) {
      const parts = layout.resizeSplitRatios([50, 50], 0, delta, 1000, axis);
      const min = layout.minimumSplitRatio(2, 1000, axis);
      assert.ok(parts.every((part) => part >= min - 1e-8));
      assert.equal(parts[0] + parts[1], 100);
    }
  }
  for (const delta of [NaN, Infinity]) assert.deepEqual(layout.resizeSplitRatios([50, 50], 0, delta, 1000), [50, 50]);
  assert.deepEqual(layout.resizeSplitRatios([50, 50], 0, 100, NaN), [50, 50]);
  assert.deepEqual(layout.equalSplitRatios(2), [50, 50]);
});

test("L1/L3 denied localStorage getters/writes never throw or save non-finite values", () => {
  const old = globalThis.window;
  try {
    globalThis.window = { get localStorage() { throw Error("private"); } };
    assert.equal(layout.readNavCollapsed(), false);
    assert.equal(layout.readLayoutWidth("browser"), 460);
    assert.deepEqual(layout.readSplitRatios("split", 2), [50, 50]);
    assert.doesNotThrow(() => layout.writeLayoutPreference("split", [50, 50]));
    assert.doesNotThrow(() => layout.writeLayoutPreference("split", [50, 50], denied));
    const bad = { setItem() { assert.fail("must not persist non-finite values"); } };
    layout.writeLayoutPreference("bad", NaN, bad);
    layout.writeLayoutPreference("bad", [Infinity, 1], bad);
  } finally { globalThis.window = old; }
});

function handleHarness(axis = "vertical") {
  const oldWindow = globalThis.window;
  const oldDocument = globalThis.document;
  const hooks = [], effects = [], cleanups = [];
  const listeners = new Map(), captures = new Set(), classes = new Set(), deltas = [];
  let cursor = 0, resets = 0, closed = false;
  const target = {
    addEventListener(name, fn) { listeners.set(name, fn); },
    removeEventListener(name) { listeners.delete(name); },
    classList: { add: (name) => classes.add(name), remove: (name) => classes.delete(name) },
  };
  globalThis.window = target;
  globalThis.document = { ...target, documentElement: target, hidden: false };
  const react = {
    useRef(value) { return hooks[cursor++] ??= { current: value }; },
    useState(initial) { const index = cursor++; if (!(index in hooks)) hooks[index] = initial; return [hooks[index], (value) => { hooks[index] = value; }]; },
    useCallback(fn) { cursor++; return fn; },
    useLayoutEffect(fn) { const index = cursor++; if (!hooks[index]) { hooks[index] = true; effects.push(fn); } },
  };
  const { SplitHandle } = load(handleSource, { react, "../splitLayout": layout });
  const render = () => { cursor = 0; const props = SplitHandle({ label: "test", axis, value: 50, onDelta: (d) => deltas.push(d), onReset: () => resets++ }).props; for (const fn of effects.splice(0)) cleanups.push(fn()); return props; };
  const element = { focus() {}, setPointerCapture: (id) => captures.add(id), hasPointerCapture: (id) => captures.has(id), releasePointerCapture: (id) => captures.delete(id) };
  const event = (pointerId = 1, position = 100) => ({ pointerId, button: 0, currentTarget: element, clientX: position, clientY: position, preventDefault() {}, stopPropagation() {} });
  return {
    render, event, captures, classes, deltas, listeners,
    get resets() { return resets; },
    close() { if (closed) return; closed = true; for (const cleanup of cleanups) cleanup(); globalThis.window = oldWindow; globalThis.document = oldDocument; },
  };
}

test("L4 pointer capture, foreign pointers, cancellation, lost capture and blur release safely", () => {
  for (const termination of ["onPointerUp", "onPointerCancel", "onLostPointerCapture", "onBlur", "window-blur", "resize", "visibilitychange", "unmount"]) {
    const env = handleHarness();
    try {
      let props = env.render();
      props.onPointerDown(env.event());
      props = env.render();
      assert.equal(props["data-dragging"], true);
      assert.equal(env.captures.size, 1);
      props.onPointerMove(env.event(2, 150));
      props.onPointerMove(env.event(1, 120));
      assert.deepEqual(env.deltas, [20]);
      if (termination === "unmount") env.close();
      else if (termination === "window-blur") env.listeners.get("blur")();
      else if (termination === "resize") env.listeners.get("resize")();
      else if (termination === "visibilitychange") { globalThis.document.hidden = true; env.listeners.get("visibilitychange")(); }
      else props[termination](env.event());
      assert.equal(env.captures.size, 0, termination);
      assert.equal(env.classes.size, 0, termination);
    } finally { env.close(); }
    assert.equal(env.listeners.size, 0);
  }
});

test("L4 separators support keyboard, row axis and default reset without pointer gestures", () => {
  const env = handleHarness("horizontal");
  try {
    const props = env.render();
    assert.equal(props.role, "separator");
    assert.equal(props["aria-orientation"], "horizontal");
    assert.equal(props.tabIndex, 0);
    for (const [key, shiftKey] of [["ArrowDown", false], ["ArrowUp", true], ["ArrowRight", false]]) props.onKeyDown({ key, shiftKey, preventDefault() {} });
    assert.deepEqual(env.deltas, [8, -32]);
    props.onDoubleClick();
    props.onKeyDown({ key: "Home", preventDefault() {} });
    assert.equal(env.resets, 2);
  } finally { env.close(); }
});
