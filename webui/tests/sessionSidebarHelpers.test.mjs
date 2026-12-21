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
  formatChildRunLabel,
  formatSessionDisplayTitle,
  getSessionChildRunsCount,
  resolveChildRunStatusMeta,
  resolveSessionDisplayTitle,
  resolveSessionSourceBadge,
  sortSidebarSessions,
  sortSidebarProjectGroups,
} = await load("../src/sessionSidebarHelpers.ts");

function makeSession(overrides = {}) {
  return {
    cid: "cid-0001-abcdef",
    title: "默认标题",
    preview: "默认预览",
    updated_at: "2026-12-18T10:00:00Z",
    project_id: "bbw",
    source: "tg",
    bot: "demo_coord",
    busy: false,
    ...overrides,
  };
}

test("S5_manual_sessionRenames_wins_and_revert_restores_auto_title", () => {
  const item = makeSession({
    cid: "cid-s5-001",
    title: "修复侧栏会话标题逻辑",
    auto_title: "修复侧栏会话标题逻辑",
    title_source: "auto",
  });
  const renames = { "cid-s5-001": "主人自定义置顶标题" };
  assert.equal(resolveSessionDisplayTitle(item, renames), "主人自定义置顶标题");

  // Even if auto_title updates later, manual rename stays dominant
  const updatedItem = { ...item, auto_title: "新版本自动摘要标题", title: "新版本自动摘要标题" };
  assert.equal(resolveSessionDisplayTitle(updatedItem, renames), "主人自定义置顶标题");

  // User clears manual rename -> auto title immediately restored
  const cleared = {};
  assert.equal(resolveSessionDisplayTitle(updatedItem, cleared), "新版本自动摘要标题");
});

test("S4_fallback_unnamed_when_title_missing_or_wrapper_only", () => {
  const fb = makeSession({
    cid: "cid-fb-123456789",
    title: "cid-fb-12345",
    preview: "",
    title_source: "fallback",
  });
  assert.equal(formatSessionDisplayTitle(fb), "未命名会话");

  const wrapperOnly = makeSession({
    cid: "cid-wrap-123456789",
    title: "[AGY_MEMORY_READONLY=1] secret",
    preview: "[ACB_COORDINATOR_ROLE] bot=@example_bot",
  });
  assert.equal(formatSessionDisplayTitle(wrapperOnly), "未命名会话");
});

test("S6_source_badge_mapping_is_strict_and_never_guesses_from_text", () => {
  assert.equal(
    resolveSessionSourceBadge(makeSession({ source_label: "TG·BBW群", source_kind: "tg_bbw_group" })).label,
    "TG·BBW群",
  );
  assert.equal(
    resolveSessionSourceBadge(makeSession({ source_label: "TG·开发群", source_kind: "tg_dev_group" })).label,
    "TG·开发群",
  );
  assert.equal(
    resolveSessionSourceBadge(makeSession({ source_label: "TG·私聊", source_kind: "tg_dm" })).label,
    "TG·私聊",
  );
  assert.equal(
    resolveSessionSourceBadge(makeSession({ source_label: "Web", source_kind: "web" })).label,
    "Web",
  );
  // Unknown / forged label / raw numeric id in source_label falls back safely to 来源未知
  const fakeRawId = "-" + "100" + "11111111";
  assert.equal(
    resolveSessionSourceBadge(makeSession({ source_label: fakeRawId, source_kind: "unknown", source: "tg", title: "Web TG·BBW群" })).label,
    "来源未知",
  );
});

test("S7_stable_session_tie_breaker_and_fixed_project_order", () => {
  const sA = makeSession({ cid: "cid-aaa", updated_at: "2026-12-18T10:00:00Z" });
  const sB = makeSession({ cid: "cid-zzz", updated_at: "2026-12-18T10:00:00Z" });
  const sPinned = makeSession({ cid: "cid-pin", updated_at: "2026-12-17T01:00:00Z" });

  const sorted = sortSidebarSessions([sA, sB, sPinned], new Set(["cid-pin"]));
  assert.deepEqual(
    sorted.map((x) => x.cid),
    ["cid-pin", "cid-zzz", "cid-aaa"],
  );

  // Fixed project order does not change regardless of session timestamps
  const groups = [
    { id: "default-cli-project", rawName: "CLI Project" },
    { id: "custom-z", rawName: "Zebra" },
    { id: "proj-agy-cli-bot", rawName: "agy-cli-bot" },
    { id: "bbw", rawName: "bbw (Bigbigworld)" },
  ];
  const ordered = sortSidebarProjectGroups(groups);
  assert.deepEqual(
    ordered.map((g) => g.id),
    ["bbw", "proj-agy-cli-bot", "custom-z", "default-cli-project"],
  );
});

test("SC8_child_runs_helpers_plain_text_xss_and_unknown_status_safe_fallback", () => {
  assert.equal(getSessionChildRunsCount(makeSession({})), 0);
  assert.equal(
    getSessionChildRunsCount(makeSession({ child_count: 25, child_runs: [{ job_id: "job-1" }] })),
    25,
  );
  assert.equal(
    getSessionChildRunsCount(makeSession({ child_count: -3, child_runs: [{ job_id: "job-1" }, { job_id: "job-2" }] })),
    2,
  );

  assert.equal(resolveChildRunStatusMeta("running").label, "运行中");
  assert.equal(resolveChildRunStatusMeta("done").label, "完成");
  assert.equal(resolveChildRunStatusMeta("error").label, "异常");
  assert.equal(resolveChildRunStatusMeta("cancelled").label, "已取消");
  assert.equal(resolveChildRunStatusMeta("queued").label, "排队");
  assert.equal(resolveChildRunStatusMeta("unknown_effect").label, "待确认");
  // Unknown / adversarial status values fall back strictly to allowlisted neutral metadata
  assert.equal(resolveChildRunStatusMeta("toString").key, "unknown");
  assert.equal(resolveChildRunStatusMeta("__proto__").label, "未知");
  assert.equal(resolveChildRunStatusMeta("<script>alert(1)</script>").key, "unknown");

  const xssPayload = "<img src=x onerror=alert(1)>";
  const formatted = formatChildRunLabel({ job_id: "job-xss-1", bot: "worker_a", label: xssPayload });
  assert.equal(formatted, xssPayload);
  assert.equal(
    formatChildRunLabel({ job_id: "job-empty-1", bot: "worker_a", label: "   " }),
    "@" + "worker_a",
  );
  assert.equal(
    formatChildRunLabel({ job_id: "job-empty-2", bot: "", label: "" }),
    "job-empty-2",
  );
});
