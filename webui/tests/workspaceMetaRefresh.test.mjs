import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";

const ts = createRequire(import.meta.url)("typescript");
async function load(relPath) {
  const src = await readFile(new URL(relPath, import.meta.url), "utf8");
  const compiled = ts.transpileModule(src, {
    compilerOptions: {
      module: ts.ModuleKind.ES2022,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
}

const { WorkspaceMetaRefreshCoordinator } = await load("../src/workspaceMetaRefresh.ts");

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const flush = async () => {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve();
  }
};

function createFakeTimers() {
  let now = 0;
  let nextId = 1;
  const timers = new Map();
  return {
    get now() {
      return now;
    },
    api: {
      setTimeout(fn, ms) {
        const id = nextId++;
        timers.set(id, { fn, at: now + ms });
        return id;
      },
      clearTimeout(id) {
        timers.delete(id);
      },
    },
    tick(ms) {
      const end = now + ms;
      for (;;) {
        const due = [...timers.entries()]
          .filter(([, t]) => t.at <= end)
          .sort((a, b) => a[1].at - b[1].at)[0];
        if (!due) break;
        now = due[1].at;
        timers.delete(due[0]);
        due[1].fn();
      }
      now = end;
    },
  };
}

function makeModelsRes(overrides = {}) {
  return {
    ok: true,
    bot: "bot_a",
    active_model: "gemini-4-neon",
    effective_model: "gemini-4-neon",
    model_mode: "custom",
    default_effort: "medium",
    default_project: "proj-a",
    efforts: ["low", "medium", "high"],
    models: [{ id: "gemini-4-neon", label: "Gemini 4 Neon" }],
    projects: [
      { id: "proj-a", name: "Project A" },
      { id: "proj-b", name: "Project B" },
    ],
    ipc_online: true,
    ...overrides,
  };
}

function makeConfigRes(overrides = {}) {
  return {
    ok: true,
    ipc_online: true,
    can_edit: true,
    handle: "bot_a",
    display_name: "Bot A",
    role: "worker",
    specialty: "",
    model_mode: "custom",
    configured_model: "gemini-4-neon",
    effective_model: "gemini-4-neon",
    dm_model: "",
    env_default_model: "",
    default_effort: "medium",
    default_project: "proj-a",
    efforts: ["low", "medium", "high"],
    models: [{ id: "gemini-4-neon", label: "Gemini 4 Neon" }],
    projects: [
      { id: "proj-a", name: "Project A" },
      { id: "proj-b", name: "Project B" },
    ],
    skills: [],
    mcp_servers: [],
    busy: false,
    queue_depth: 0,
    ...overrides,
  };
}

test("P5_projects_render_before_config_and_recover_independently", async () => {
  const timers = createFakeTimers();
  const states = [];
  const echoes = [];
  const authErrors = [];
  const patchCalls = [];

  let modelsQueue = [];
  let configQueue = [];

  const coord = new WorkspaceMetaRefreshCoordinator({
    fetchModels: async () => {
      const d = deferred();
      modelsQueue.push(d);
      return d.promise;
    },
    fetchBotConfig: async () => {
      const d = deferred();
      configQueue.push(d);
      return d.promise;
    },
    updateBotConfig: async (bot, patch) => {
      patchCalls.push({ bot, patch });
      return makeConfigRes({ handle: bot });
    },
    onAuthError: (err) => {
      if (err && err.status === 401 && err.source === "studio_auth") {
        authErrors.push(err);
        return true;
      }
      return false;
    },
    onStateChange: (st) => states.push(st),
    onModelEcho: (ev) => echoes.push(ev),
    timers: timers.api,
  });

  // 1. models resolves at 50ms with A/B while config hangs for 20s -> projects render immediately!
  coord.setContext({ bot: "bot_a", isFederationMode: false, isReadonly: false });
  assert.equal(modelsQueue.length, 1);
  assert.equal(configQueue.length, 1);

  modelsQueue[0].resolve(makeModelsRes());
  await flush();

  let latest = states.at(-1);
  assert.equal(latest.projectsStatus, "loaded");
  assert.deepEqual(
    latest.meta.projects.map((p) => p.id),
    ["proj-a", "proj-b"],
  );
  // P7 invariant: hung config must NOT infer can_edit from models.ipc_online!
  assert.equal(latest.botConfigCanEdit, false);
  assert.equal(latest.configLoading, true);

  // Simulate newer models arriving while slow config#1 is still hanging
  coord.notifyEvent();
  assert.equal(modelsQueue.length, 2);
  modelsQueue[1].resolve(
    makeModelsRes({
      projects: [
        { id: "proj-a", name: "Project A" },
        { id: "proj-b", name: "Project B" },
        { id: "proj-c", name: "Project C" },
      ],
    }),
  );
  await flush();

  // Now slow config#1 settles with stale [A, B] -> must NOT overwrite newer models.projects [A, B, C]!
  configQueue[0].resolve(makeConfigRes());
  await flush();
  latest = states.at(-1);
  assert.deepEqual(
    latest.meta.projects.map((p) => p.id),
    ["proj-a", "proj-b", "proj-c"],
  );
  assert.equal(latest.botConfigCanEdit, true);

  // 2. Dual failure after loaded -> preserves same-bot projects and exposes recoverable error
  coord.notifyEvent();
  modelsQueue.at(-1).reject(new Error("models 503"));
  configQueue.at(-1).reject(new Error("config 504"));
  await flush();
  latest = states.at(-1);
  assert.deepEqual(
    latest.meta.projects.map((p) => p.id),
    ["proj-a", "proj-b", "proj-c"],
  );
  assert.ok(latest.metaError);

  // 3. Authoritative empty projects (`projects: []` on models success) clears deleted projects
  coord.retry();
  modelsQueue.at(-1).resolve(makeModelsRes({ projects: [] }));
  configQueue.at(-1).resolve(makeConfigRes({ projects: [] }));
  await flush();
  latest = states.at(-1);
  assert.equal(latest.projectsStatus, "loaded");
  assert.equal(latest.metaError, null);
  assert.deepEqual(latest.meta.projects, []);

  // 4. First load on new bot: models fails while config succeeds -> config independently supplies projects
  coord.setContext({ bot: "bot_b", isFederationMode: false, isReadonly: false });
  modelsQueue.at(-1).reject(new Error("models timeout"));
  await flush();
  latest = states.at(-1);
  assert.equal(latest.projectsStatus, "loading");
  configQueue.at(-1).resolve(
    makeConfigRes({
      handle: "bot_b",
      projects: [{ id: "proj-only-cfg", name: "Config Recovered" }],
    }),
  );
  await flush();
  latest = states.at(-1);
  assert.equal(latest.projectsStatus, "loaded");
  assert.deepEqual(
    latest.meta.projects.map((p) => p.id),
    ["proj-only-cfg"],
  );

  // 5. Dual failure on first load -> unloaded ("error"), NOT falsely claiming empty loaded
  coord.setContext({ bot: "bot_c", isFederationMode: false, isReadonly: false });
  modelsQueue.at(-1).reject(new Error("models offline"));
  configQueue.at(-1).reject(new Error("config offline"));
  await flush();
  latest = states.at(-1);
  assert.equal(latest.projectsStatus, "error");
  assert.equal(latest.meta, null);
  assert.ok(latest.metaError);

  // 6. Auth revocation triggers immediately without waiting for peer request
  coord.setContext({ bot: "bot_d", isFederationMode: false, isReadonly: false });
  modelsQueue.at(-1).reject(Object.assign(new Error("revoked"), { status: 401, source: "studio_auth" }));
  await flush();
  assert.equal(authErrors.length, 1);
  assert.equal(patchCalls.length, 0);
  coord.dispose();
});

test("B4_transient_models_failure_does_not_revoke_authoritative_projects_against_late_config", async () => {
  const timers = createFakeTimers();
  const states = [];
  const modelsQueue = [];
  const configQueue = [];

  const coord = new WorkspaceMetaRefreshCoordinator({
    fetchModels: async () => {
      const d = deferred();
      modelsQueue.push(d);
      return d.promise;
    },
    fetchBotConfig: async () => {
      const d = deferred();
      configQueue.push(d);
      return d.promise;
    },
    updateBotConfig: async () => makeConfigRes(),
    onAuthError: () => false,
    onStateChange: (st) => states.push(st),
    onModelEcho: () => {},
    timers: timers.api,
  });

  // (a) config#1 pending -> models#1 commits new authoritative project -> models#2 fails -> config#1 returns old project
  coord.setContext({ bot: "bot_a", isFederationMode: false, isReadonly: false });
  modelsQueue[0].resolve(
    makeModelsRes({
      bot: "bot_a",
      projects: [{ id: "new-authoritative", name: "New Authoritative" }],
    }),
  );
  await flush();
  assert.deepEqual(
    states.at(-1).meta.projects.map((p) => p.id),
    ["new-authoritative"],
  );

  coord.notifyEvent(); // launches models#2 while config#1 is still pending
  assert.equal(modelsQueue.length, 2);
  modelsQueue[1].reject(new Error("transient 503"));
  await flush();
  assert.equal(states.at(-1).projectsStatus, "loaded");
  assert.ok(states.at(-1).metaError);

  // Late config#1 resolves with stale projects -> MUST NOT overwrite newer authoritative projects!
  configQueue[0].resolve(
    makeConfigRes({
      handle: "bot_a",
      projects: [{ id: "old-config", name: "Old Config" }],
    }),
  );
  await flush();
  assert.deepEqual(
    states.at(-1).meta.projects.map((p) => p.id),
    ["new-authoritative"],
  );

  // (b) config#1 pending -> models#1 commits authoritative empty [] -> models#2 fails -> config#1 returns non-empty old project
  coord.setContext({ bot: "bot_b", isFederationMode: false, isReadonly: false });
  const cfgB = configQueue.at(-1);
  modelsQueue.at(-1).resolve(makeModelsRes({ bot: "bot_b", projects: [] }));
  await flush();
  assert.deepEqual(states.at(-1).meta.projects, []);

  coord.notifyEvent(); // launches models#2 on bot_b while cfgB is still pending
  modelsQueue.at(-1).reject(new Error("transient 502"));
  await flush();

  cfgB.resolve(
    makeConfigRes({
      handle: "bot_b",
      projects: [{ id: "deleted-old-proj", name: "Deleted Old" }],
    }),
  );
  await flush();
  assert.deepEqual(
    states.at(-1).meta.projects,
    [],
    "Late config must never resurrect deleted projects after authoritative empty models[]",
  );
  coord.dispose();
});

test("P7_passive_echo_zero_writeback_and_bot_patch_generation_races", async () => {
  const timers = createFakeTimers();
  const states = [];
  const echoes = [];
  const patchCalls = [];
  const patchSuccesses = [];
  const patchErrors = [];

  const modelsDeferreds = [];
  const configDeferreds = [];
  const patchDeferreds = [];

  const coord = new WorkspaceMetaRefreshCoordinator({
    fetchModels: async (bot) => {
      const d = deferred();
      modelsDeferreds.push({ bot, d });
      return d.promise;
    },
    fetchBotConfig: async (bot) => {
      const d = deferred();
      configDeferreds.push({ bot, d });
      return d.promise;
    },
    updateBotConfig: async (bot, patch) => {
      patchCalls.push({ bot, patch });
      const d = deferred();
      patchDeferreds.push({ bot, d });
      return d.promise;
    },
    onAuthError: () => false,
    onStateChange: (st) => states.push(st),
    onModelEcho: (ev) => echoes.push(ev),
    onPatchSuccess: (res, bot) => patchSuccesses.push({ res, bot }),
    onPatchError: (err, rollback, bot) => patchErrors.push({ err, rollback, bot }),
    coalesceDelayMs: 150,
    timers: timers.api,
  });

  // 1. Initial load for Bot A
  coord.setContext({ bot: "bot_a", isFederationMode: false, isReadonly: false });
  modelsDeferreds[0].d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-initial", default_effort: "low" }));
  configDeferreds[0].d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-initial", default_effort: "low", can_edit: true }));
  await flush();
  assert.equal(echoes.at(-1).effectiveModel, "m-initial");
  assert.equal(echoes.at(-1).defaultEffort, "low");

  // 2. C8 Passive echo after cross-device update while a refresh is in flight -> coalesces <= 1s, ZERO reverse PATCH
  coord.notifyEvent();
  assert.equal(modelsDeferreds.length, 2);
  assert.equal(configDeferreds.length, 2);
  // While first refresh is still in flight, cross-device change triggers another bots_updated event
  coord.notifyEvent();
  modelsDeferreds[1].d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-initial", default_effort: "low" }));
  configDeferreds[1].d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-initial", default_effort: "low" }));
  await flush();

  // Bounded coalesce window <= 1000ms triggers follow-up refresh
  timers.tick(200);
  assert.equal(modelsDeferreds.length, 3);
  assert.equal(configDeferreds.length, 3);
  modelsDeferreds[2].d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-tg-remote", default_effort: "xhigh" }));
  configDeferreds[2].d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-tg-remote", default_effort: "xhigh" }));
  await flush();
  assert.equal(echoes.at(-1).effectiveModel, "m-tg-remote");
  assert.equal(echoes.at(-1).defaultEffort, "xhigh");
  assert.equal(patchCalls.length, 0, "Passive echo must issue ZERO reverse PATCH calls");

  // 3. Stale GET started before PATCH cannot roll back completed PATCH
  coord.notifyEvent(); // launches GET #4
  assert.equal(modelsDeferreds.length, 4);
  assert.equal(configDeferreds.length, 4);

  coord.patchBotConfig(
    "bot_a",
    { model_mode: "custom", model: "m-patched", default_effort: "high" },
    { model: "m-tg-remote", effort: "xhigh", provider: "all" },
  );
  assert.equal(patchCalls.length, 1);
  patchDeferreds[0].d.resolve(
    makeConfigRes({
      handle: "bot_a",
      effective_model: "m-patched",
      configured_model: "m-patched",
      default_effort: "high",
      can_edit: true,
    }),
  );
  await flush();
  assert.equal(patchSuccesses.length, 1);
  assert.equal(states.at(-1).meta.effective_model, "m-patched");

  // Now the older GET #4 resolves with pre-PATCH "m-tg-remote" & stale can_edit=false -> MUST NOT roll back or pollute bucket.configRes!
  modelsDeferreds[3].d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-tg-remote", default_effort: "xhigh" }));
  configDeferreds[3].d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-tg-remote", default_effort: "xhigh", can_edit: false }));
  await flush();
  assert.equal(states.at(-1).meta.effective_model, "m-patched");
  assert.equal(states.at(-1).meta.default_effort, "high");
  assert.equal(states.at(-1).botConfigCanEdit, true);

  // Trigger a models-only completion while next config GET #5 is still pending -> MUST NOT roll back via polluted configRes!
  coord.notifyEvent();
  assert.equal(modelsDeferreds.length, 5);
  assert.equal(configDeferreds.length, 5);
  modelsDeferreds[4].d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-patched", default_effort: "high" }));
  await flush();
  assert.equal(states.at(-1).meta.effective_model, "m-patched");
  assert.equal(states.at(-1).meta.default_effort, "high");
  assert.equal(echoes.at(-1).effectiveModel, "m-patched");
  assert.equal(echoes.at(-1).defaultEffort, "high");
  assert.equal(states.at(-1).botConfigCanEdit, true);

  // Settle config GET #5 cleanly before ABA test
  configDeferreds[4].d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-patched", default_effort: "high", can_edit: true }));
  await flush();

  // 4. Rapid A -> B -> A switch (ABA generation fence)
  coord.notifyEvent(); // launches GET for A (gen=1)
  const staleModelsA = modelsDeferreds.at(-1);
  const staleConfigA = configDeferreds.at(-1);

  coord.setContext({ bot: "bot_b", isFederationMode: false, isReadonly: false });
  const staleModelsB = modelsDeferreds.at(-1);
  const staleConfigB = configDeferreds.at(-1);
  // While B's config is still pending, B must have can_edit=false even if B's models has ipc_online=true
  staleModelsB.d.resolve(makeModelsRes({ bot: "bot_b", projects: [{ id: "b-proj", name: "B" }], ipc_online: true }));
  await flush();
  assert.equal(states.at(-1).botConfigCanEdit, false);

  coord.setContext({ bot: "bot_a", isFederationMode: false, isReadonly: false });
  const freshModelsA = modelsDeferreds.at(-1);
  const freshConfigA = configDeferreds.at(-1);

  // Old A (gen=1) and B (gen=2) resolve late -> BOTH must be discarded!
  staleModelsA.d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-stale-aba", projects: [{ id: "stale", name: "Stale" }] }));
  staleConfigA.d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-stale-aba" }));
  staleConfigB.d.resolve(makeConfigRes({ handle: "bot_b", effective_model: "m-from-b", can_edit: false }));
  await flush();
  assert.notEqual(states.at(-1).meta.effective_model, "m-stale-aba");
  assert.notEqual(states.at(-1).meta.effective_model, "m-from-b");

  // Fresh A (gen=3) resolves cleanly
  freshModelsA.d.resolve(makeModelsRes({ bot: "bot_a", effective_model: "m-patched" }));
  freshConfigA.d.resolve(makeConfigRes({ handle: "bot_a", effective_model: "m-patched", can_edit: true }));
  await flush();
  assert.equal(states.at(-1).meta.effective_model, "m-patched");
  assert.equal(states.at(-1).botConfigCanEdit, true);

  // 5. Readonly mode blocks edits & patches
  coord.setContext({ bot: "bot_a", isFederationMode: false, isReadonly: true });
  assert.equal(states.at(-1).botConfigCanEdit, false);
  assert.equal(
    coord.patchBotConfig("bot_a", { model_mode: "default" }, { model: "m-patched", effort: "high", provider: "all" }),
    null,
  );
  assert.equal(patchCalls.length, 1);

  // 6. Unmount / dispose prevents any late state writes
  const statesBeforeDispose = states.length;
  coord.dispose();
  coord.notifyEvent();
  timers.tick(500);
  await flush();
  assert.equal(states.length, statesBeforeDispose);
});

test("C8_static_source_invariants_remain_wired_in_App_and_WorkspaceView", async () => {
  const wsSrc = await readFile(new URL("../src/components/WorkspaceView.tsx", import.meta.url), "utf8");
  const appSrc = await readFile(new URL("../src/App.tsx", import.meta.url), "utf8");
  assert.match(appSrc, /routeStudioBotSseEvent/);
  assert.match(appSrc, /ev\.type === "gateways_updated"/);
  assert.match(appSrc, /ev\.type === "workbench_state_updated"/);
  assert.match(wsSrc, /WorkspaceMetaRefreshCoordinator/);
  assert.match(wsSrc, /SingleFlightCoalescedRefresher/);
  assert.match(wsSrc, /botConfigPatchSeqRef/);
});
