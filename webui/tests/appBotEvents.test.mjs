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

const {
  SingleFlightCoalescedRefresher,
  routeStudioBotSseEvent,
  selectInitialRosterBot,
} = await load("../src/botEventScheduler.ts");
const { WorkspaceMetaRefreshCoordinator } = await load("../src/workspaceMetaRefresh.ts");

function createFakeClockAndTimers() {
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
    async advanceBy(ms, step = 25) {
      const target = now + ms;
      while (now < target) {
        const sliceEnd = Math.min(target, now + step);
        for (;;) {
          const due = [...timers.entries()]
            .filter(([, t]) => t.at <= sliceEnd)
            .sort((a, b) => a[1].at - b[1].at)[0];
          if (!due) break;
          now = due[1].at;
          timers.delete(due[0]);
          due[1].fn();
          await Promise.resolve();
          await Promise.resolve();
        }
        now = sliceEnd;
        await Promise.resolve();
        await Promise.resolve();
      }
    },
  };
}

test("P6_continuous_bot_gateway_events_do_not_starve_initial_or_inflight_loads", async () => {
  const clock = createFakeClockAndTimers();
  const states = [];
  let selectedBot = "";
  let roster = [];

  let activeModels = 0;
  let maxModelsConcurrent = 0;
  let totalModelsCalls = 0;
  let activeConfig = 0;
  let maxConfigConcurrent = 0;
  let totalConfigCalls = 0;
  let activeRoster = 0;
  let maxRosterConcurrent = 0;
  let totalRosterCalls = 0;

  let firstModelsCommitAt = null;
  let firstConfigCommitAt = null;
  let firstRosterCommitAt = null;
  const projectSnapshotsDuringStorm = [];

  const coord = new WorkspaceMetaRefreshCoordinator({
    fetchModels: (bot) => {
      totalModelsCalls += 1;
      activeModels += 1;
      maxModelsConcurrent = Math.max(maxModelsConcurrent, activeModels);
      return new Promise((resolve) => {
        clock.api.setTimeout(() => {
          activeModels -= 1;
          resolve({
            ok: true,
            bot: bot || "coord_bot",
            active_model: "gemini-4-neon",
            effective_model: "gemini-4-neon",
            model_mode: "custom",
            default_effort: "high",
            default_project: "agy-cli-bot",
            efforts: ["low", "medium", "high"],
            models: [{ id: "gemini-4-neon", label: "Gemini 4 Neon" }],
            projects: [
              { id: "agy-cli-bot", name: "agy-cli-bot" },
              { id: "bbw", name: "bbw" },
            ],
            ipc_online: true,
          });
        }, 5000);
      });
    },
    fetchBotConfig: (bot) => {
      totalConfigCalls += 1;
      activeConfig += 1;
      maxConfigConcurrent = Math.max(maxConfigConcurrent, activeConfig);
      return new Promise((resolve) => {
        clock.api.setTimeout(() => {
          activeConfig -= 1;
          resolve({
            ok: true,
            ipc_online: true,
            can_edit: true,
            handle: bot,
            display_name: "Coord Bot",
            role: "coordinator",
            specialty: "",
            model_mode: "custom",
            configured_model: "gemini-4-neon",
            effective_model: "gemini-4-neon",
            dm_model: "",
            env_default_model: "",
            default_effort: "high",
            default_project: "agy-cli-bot",
            efforts: ["low", "medium", "high"],
            models: [{ id: "gemini-4-neon", label: "Gemini 4 Neon" }],
            projects: [
              { id: "agy-cli-bot", name: "agy-cli-bot" },
              { id: "bbw", name: "bbw" },
            ],
            skills: [],
            mcp_servers: [],
            busy: false,
            queue_depth: 0,
          });
        }, 20000);
      });
    },
    updateBotConfig: async () => {
      throw new Error("unexpected PATCH during read storm");
    },
    onAuthError: () => false,
    onStateChange: (st) => {
      states.push({ at: clock.now, st });
      if (st.meta && st.meta.projects.length > 0 && firstModelsCommitAt === null) {
        firstModelsCommitAt = clock.now;
      }
      if (st.botConfigCanEdit && firstConfigCommitAt === null) {
        firstConfigCommitAt = clock.now;
      }
      if (firstModelsCommitAt !== null) {
        projectSnapshotsDuringStorm.push(st.meta?.projects?.map((p) => p.id) ?? []);
      }
    },
    onModelEcho: () => {},
    coalesceDelayMs: 150,
    timers: clock.api,
  });

  const rosterRefresher = new SingleFlightCoalescedRefresher({
    run: () => {
      totalRosterCalls += 1;
      activeRoster += 1;
      maxRosterConcurrent = Math.max(maxRosterConcurrent, activeRoster);
      return new Promise((resolve) => {
        clock.api.setTimeout(() => {
          activeRoster -= 1;
          roster = [{ handle: "coord_bot", role: "coordinator", online: true }];
          const pick = selectInitialRosterBot(
            roster,
            selectedBot,
            true,
            (t) => t === "__team__",
            "__team__",
          );
          if (pick.pickedNew) {
            selectedBot = pick.nextBot;
            if (firstRosterCommitAt === null) {
              firstRosterCommitAt = clock.now;
            }
            coord.setContext({ bot: selectedBot, isFederationMode: false, isReadonly: false });
          }
          resolve();
        }, 2000);
      });
    },
    coalesceDelayMs: 150,
    timers: clock.api,
  });

  // Wire App -> Workspace SSE dispatcher exactly like App.tsx
  const fireSse = (type, data = {}) => {
    routeStudioBotSseEvent(
      { type, data },
      {
        onBotsUpdated: () => {
          rosterRefresher.trigger();
          coord.notifyEvent();
        },
        onFederationUpdated: () => {},
        onGatewaysUpdated: () => {
          rosterRefresher.trigger();
          coord.notifyEvent();
        },
        onWorkbenchStateUpdated: () => {},
      },
    );
  };

  // Initial mount trigger
  rosterRefresher.trigger();

  // Inject continuous 1s `bots_updated` + interleaved `gateways_updated` for 60s non-stop
  for (let sec = 1; sec <= 60; sec += 1) {
    await clock.advanceBy(1000, 50);
    fireSse("bots_updated", { source: "watcher", ts: sec });
    if (sec % 3 === 0) {
      fireSse("gateways_updated", { id: `gw_${sec}`, ts: sec });
    }
    // Single-flight bound check at every tick
    assert.ok(activeModels <= 1, `activeModels exceeded 1 at ${sec}s`);
    assert.ok(activeConfig <= 1, `activeConfig exceeded 1 at ${sec}s`);
    assert.ok(activeRoster <= 1, `activeRoster exceeded 1 at ${sec}s`);
  }

  // Initial roster picked bot at t=2000ms (never starved!)
  assert.equal(selectedBot, "coord_bot");
  assert.equal(firstRosterCommitAt, 2000);

  // Initial models committed at t = 2000 + 5000 = 7000ms (first request completed, did NOT wait for storm stop!)
  assert.equal(firstModelsCommitAt, 7000);

  // Initial config committed at t = 2000 + 20000 = 22000ms (first request completed, did NOT wait for storm stop!)
  assert.equal(firstConfigCommitAt, 22000);

  assert.equal(maxModelsConcurrent, 1);
  assert.equal(maxConfigConcurrent, 1);
  assert.equal(maxRosterConcurrent, 1);

  // Bounded coalesced refreshes ran periodically after settle (never starved, never flooded)
  assert.ok(totalModelsCalls >= 10 && totalModelsCalls <= 15, `unexpected models call count: ${totalModelsCalls}`);
  assert.ok(totalConfigCalls >= 2 && totalConfigCalls <= 4, `unexpected config call count: ${totalConfigCalls}`);
  assert.ok(totalRosterCalls >= 20 && totalRosterCalls <= 35, `unexpected roster call count: ${totalRosterCalls}`);

  // Projects NEVER cleared / flickered to empty ("unassigned") once loaded
  assert.ok(projectSnapshotsDuringStorm.length > 0);
  for (const projList of projectSnapshotsDuringStorm) {
    assert.deepEqual(projList, ["agy-cli-bot", "bbw"]);
  }

  rosterRefresher.dispose();
  coord.dispose();
});
