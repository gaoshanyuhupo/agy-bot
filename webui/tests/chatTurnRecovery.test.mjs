import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";

const ts = createRequire(import.meta.url)("typescript");
async function load(path) {
  const compiled = ts.transpileModule(await readFile(new URL(path, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
}
const { createChatTurnRecovery, takeQueuedChatTurn } = await load("../src/chatTurnRecovery.ts");
const { ResumableStream } = await load("../src/resumableStream.ts");

class Target {
  hidden = false;
  listeners = new Map();
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) { this.listeners.get(type)?.delete(fn); }
  emit(type, event = new Event(type)) { for (const fn of this.listeners.get(type) || []) fn(event); }
}
class Source extends Target {
  onopen = null;
  onerror = null;
  closed = false;
  close() { this.closed = true; }
  data(type, seq, data) {
    this.emit(type, new MessageEvent(type, { data: JSON.stringify(data), lastEventId: String(seq) }));
  }
  disconnect() { this.onerror?.(new Event("error")); }
}
const flush = async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); };
function attach(mode, snapshot = async () => ({ epoch: "A", snapshot_seq: 5, finished: false, status: "running" })) {
  const sources = [], timers = new Map(), completions = [], rendered = [], sent = [], histories = [];
  const state = { mounted: true, readonly: false, team: false, federation: false, streaming: true, interrupting: false };
  let now = 0, timerId = 0, queue = ["next", "later"], stale = false, notices = 0;
  const setTimer = (fn, delay) => { timers.set(++timerId, { fn, at: now + delay }); return timerId; };
  const recovery = createChatTurnRecovery({
    mode, isStale: () => stale,
    reconnecting: () => { notices++; },
    finish(completion) {
      completions.push(completion);
      state.streaming = false;
      stream.close();
      if (completion.alignHistory) histories.push(completion.conversationId);
      if (completion.drainQueue && queue.length) setTimer(() => {
        if (stale) return;
        const item = takeQueuedChatTurn(queue, state);
        if (!item) return;
        queue = item.rest;
        sent.push(item.next);
        state.streaming = true;
      }, 80);
    },
  });
  const stream = new ResumableStream({
    url: ({ epoch, seq }) => `/chat?mode=${mode}&epoch=${epoch}&after_seq=${seq}`,
    events: ["text_delta", "done", "aborted", "error"],
    probeSession: async () => ({}), onAuthError: () => assert.fail("unexpected auth error"),
    snapshot, applySnapshot: value => recovery.snapshot(value), onStatus: value => recovery.status(value),
    environment: {
      createSource(url) { const source = new Source(); source.url = url; sources.push(source); return source; },
      setTimeout: setTimer, clearTimeout: id => timers.delete(id),
      document: new Target(), window: new Target(), online: () => true,
    },
  });
  recovery.bind(stream, Object.fromEntries(["done", "aborted", "error"].map(status =>
    [status, data => rendered.push({ status, data })])));
  stream.start();
  return {
    sources, completions, rendered, sent, histories, stream, recovery, state,
    get queue() { return queue; }, get notices() { return notices; },
    setStale() { stale = true; },
    tick(ms) {
      const end = now + ms;
      for (;;) {
        const next = [...timers.entries()].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!next) break;
        now = next[1].at; timers.delete(next[0]); next[1].fn();
      }
      now = end;
    },
  };
}

for (const mode of ["remote", "local"]) {
  test(`C5 ${mode} attachment survives disconnect, then done finishes and consumes exactly one queued turn`, async () => {
    const h = attach(mode);
    h.sources[0].data("text_delta", 1, { epoch: "A", delta: "partial" });
    h.sources[0].disconnect();
    await flush();
    assert.equal(h.state.streaming, true);
    assert.deepEqual(h.completions, []);
    assert.deepEqual(h.sent, []);
    assert.deepEqual(h.queue, ["next", "later"]);
    h.tick(1500);
    assert.equal(h.sources.length, 2);
    assert.match(h.sources[1].url, /epoch=A&after_seq=5/);
    assert.ok(h.notices > 0);
    h.sources[1].data("done", 6, { epoch: "A", conversation_id: "cid", response: "final" });
    assert.equal(h.completions.length, 1);
    assert.equal(h.state.streaming, false);
    assert.deepEqual(h.histories, mode === "remote" ? ["cid"] : []);
    assert.deepEqual(h.sent, []);
    h.tick(80);
    h.sources[1].data("done", 7, { epoch: "A", conversation_id: "cid" });
    h.recovery.snapshot({ finished: true, status: "done", conversation_id: "cid" });
    h.tick(10000);
    assert.equal(h.completions.length, 1);
    assert.equal(h.rendered.length, 1);
    assert.deepEqual(h.sent, ["next"]);
    assert.deepEqual(h.queue, ["later"]);
  });
  for (const terminal of ["aborted", "error"]) {
    test(`C5 ${mode} ${terminal} closes the turn without consuming any pending queue item`, () => {
      const h = attach(mode);
      h.sources[0].data(terminal, 1, { epoch: "A", conversation_id: "cid", error: "failed" });
      h.tick(10000);
      assert.equal(h.state.streaming, false);
      assert.deepEqual(h.completions, [{ conversationId: "cid", alignHistory: mode === "remote", drainQueue: false }]);
      assert.deepEqual(h.sent, []);
      assert.deepEqual(h.queue, ["next", "later"]);
      assert.equal(h.rendered[0].status, terminal);
    });
  }
  for (const status of ["aborted", "error"]) {
    test(`C5 ${mode} finished ${status} snapshot never drains the queue`, async () => {
      const h = attach(mode, async () => ({ epoch: "A", snapshot_seq: 5, finished: true, status, conversation_id: "cid" }));
      h.sources[0].data("resync_required", 4, { current_epoch: "A", current_seq: 4 });
      await flush(); h.tick(10000);
      assert.equal(h.completions.length, 1);
      assert.equal(h.completions[0].drainQueue, false);
      assert.deepEqual(h.sent, []);
      assert.deepEqual(h.queue, ["next", "later"]);
    });
  }
  test(`C5 ${mode} ongoing snapshot keeps the turn; finished snapshot alone completes and drains once`, async () => {
    let value = { epoch: "A", snapshot_seq: 5, status: "running", finished: false, conversation_id: "cid" };
    const h = attach(mode, async () => value);
    h.sources[0].data("resync_required", 4, { current_epoch: "A", current_seq: 4 });
    await flush(); h.tick(0);
    assert.equal(h.state.streaming, true);
    assert.equal(h.completions.length, 0);
    assert.deepEqual(h.queue, ["next", "later"]);
    assert.equal(h.sources.length, 2);
    value = { ...value, snapshot_seq: 7, status: "done", finished: true };
    h.sources[1].data("resync_required", 6, { current_epoch: "A", current_seq: 6 });
    await flush();
    assert.equal(h.completions.length, 1);
    assert.equal(h.state.streaming, false);
    h.recovery.snapshot(value);
    h.tick(80);
    assert.deepEqual(h.sent, ["next"]);
    assert.deepEqual(h.queue, ["later"]);
    assert.equal(h.completions.length, 1);
  });
}

test("C5 stale attachment and a generation change before delayed queue drain cannot consume queued work", () => {
  const h = attach("remote");
  h.setStale();
  h.sources[0].data("done", 1, { epoch: "A" });
  h.recovery.snapshot({ finished: true, status: "done" });
  assert.deepEqual(h.completions, []);
  h.stream.close();
  const next = attach("local");
  next.sources[0].data("done", 1, { epoch: "A" });
  next.setStale(); next.tick(80);
  assert.deepEqual(next.sent, []);
  assert.deepEqual(next.queue, ["next", "later"]);
});

test("C5 the actual queue pop preserves all ChatPane dispatch guards", () => {
  const allowed = { mounted: true, readonly: false, team: false, federation: false, streaming: false, interrupting: false };
  const queue = ["first", "second"];
  for (const [key, value] of Object.entries(allowed)) {
    assert.equal(takeQueuedChatTurn(queue, { ...allowed, [key]: !value }), null, key);
  }
  assert.equal(takeQueuedChatTurn([], allowed), null);
  assert.deepEqual(takeQueuedChatTurn(queue, allowed), { next: "first", rest: ["second"] });
  assert.deepEqual(queue, ["first", "second"]);
});

test("C5 ChatPane uses the tested controller for both attachments, snapshots, status, terminal render and queue pop", async () => {
  const source = await readFile(new URL("../src/components/WorkspaceView.tsx", import.meta.url), "utf8");
  assert.match(source, /import \{ createChatTurnRecovery, takeQueuedChatTurn, type ChatTurnCompletion \} from "\.\.\/chatTurnRecovery"/);
  assert.match(source, /const recovery = createChatTurnRecovery\(\{\s*mode,/);
  assert.match(source, /recovery\.snapshot\(snapshot\)/);
  assert.match(source, /recovery\.status\(status\)/);
  assert.match(source, /recovery\.bind\(es, \{/);
  assert.doesNotMatch(source, /es\.addEventListener\("(?:done|aborted|error)"/);
  assert.match(source, /takeQueuedChatTurn\(pendingQueueRef\.current,/);
  assert.match(source, /attachStream\(res\.turn_id,[^;]+, "remote"\)/);
  assert.match(source, /attachStream\(res\.turn_id,[^;]+, "local"\)/);
});
