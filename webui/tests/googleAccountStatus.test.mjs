import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import test from "node:test";

// Exercise real TSX components as static React markup; no browsers, accounts,
// credentials or generated project files are involved in unit tests.
const sourceUrl = new URL("../src/components/GoogleAccountStatus.tsx", import.meta.url);
const require = createRequire(sourceUrl);
const ts = require("typescript");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
const source = await readFile(sourceUrl, "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ES2022, target: ts.ScriptTarget.ES2022 },
}).outputText.replace(
  /from\s+(["'])(react\/jsx-runtime)\1/g,
  (_match, _quote, name) => `from ${JSON.stringify(pathToFileURL(require.resolve(name)).href)}`,
);
const status = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);
const renderQuota = (props) => renderToStaticMarkup(React.createElement(status.QuotaMiniBar, {
  label: "Claude / GPT 5h", resetAt: "2099-12-07T07:00:00Z", ...props,
}));

const sourceState = (changes = {}) => ({
  outcome: "success", freshness: "fresh", quality: "partial", attempted_at: "2099-12-07T06:00:00Z",
  succeeded_at: "2099-12-07T06:00:00Z", observed_at: "2099-12-07T06:00:00Z", expires_at: "2099-12-07T06:10:00Z",
  next_attempt_at: "", source_kind: "native_usage", source_version: "normalized_v1", safe_error_code: "", ...changes,
});
const accountFixture = (changes = {}) => ({
  account_id: "example", alias: "Example", status: "ready", last_error: "", plan_tier: "pro", plan_label: "Pro", sources: { quota: sourceState(), tier: sourceState(), catalog: sourceState() },
  quota_summary: { has_quota: true, groups: [{ group_id: "future-group", display_name: "未来共享池", mapping_evidence: "explicit_model_ids", buckets: [{
    id: "daily-future", bucket_id: "daily-future", display_name: "新模型日窗口", window_raw: "daily", fraction: { state: "explicit", value: 0.72 },
    reset_at: "2099-12-07T07:00:00Z", model_ids: ["future/model-x"], mapping_source: "explicit_model_ids",
  }] }] }, ...changes,
});
const renderComponent = (name, props) => renderToStaticMarkup(React.createElement(status[name], props));

test("C1 missing bucket means unreturned or unknown, never plan denial or numeric quota", () => {
  const html = renderQuota({ pct: null, hasQuota: true, poolHint: "池 0%" });
  assert.match(html, /本次未返回 \/ 未确认/);
  assert.match(html, /data-quota-state="missing"/);
  assert.doesNotMatch(html, /该套餐无此项|progressbar|account-quota-track|width:|0%|重置/);
});

test("C1 real explicit zero is exhausted and accessible; positive fractions retain precision", () => {
  const html = renderQuota({ pct: 0, hasQuota: true });
  assert.match(html, /0% · 已耗尽/);
  assert.match(html, /data-quota-state="exhausted"/);
  assert.match(html, /role="progressbar"[^>]*aria-valuenow="0"/);
  assert.match(html, /account-quota-fill-exhausted/);
  assert.match(html, /服务报告重置：2099-12-07 15:00:00 北京时间/);
  assert.doesNotMatch(html, /该套餐无此项|仅身份同步/);
  for (const pct of [1, 15, 16, 45, 46, 72, 99.5, 100]) {
    const positive = renderQuota({ pct, hasQuota: true });
    assert.match(positive, new RegExp(`${pct}% · 剩余`));
    assert.match(positive, new RegExp(`aria-valuenow="${pct}"`));
    assert.doesNotMatch(positive, /该套餐无此项|仅身份同步|已耗尽/);
  }
});

test("C1 no quota evidence cannot turn stale supplied numbers into a balance", () => {
  for (const pct of [null, 0, 72]) {
    const html = renderQuota({ pct, hasQuota: false });
    assert.match(html, /仅身份同步 · 额度未确认/);
    assert.doesNotMatch(html, /该套餐无此项|progressbar|account-quota-track|width:|%|重置/);
  }
});

test("C2 arbitrary groups, model IDs and daily windows render without weekly projection", () => {
  const html = renderComponent("AccountQuotaDetails", { account: accountFixture() });
  for (const text of ["未来共享池", "新模型日窗口", "daily", "future/model-x", "72%", "2099-12-07 15:00:00 北京时间"]) assert.ok(html.includes(text), text);
  assert.doesNotMatch(html, /weekly|周额度|5h|该套餐无此项/);
});

test("C2 fraction presence never treats missing, invalid or bad numeric data as zero", () => {
  for (const fractionState of ["missing", "invalid"]) {
    const html = renderQuota({ pct: 0, fractionState });
    assert.match(html, /未确认/);
    assert.doesNotMatch(html, /0%|耗尽|progressbar|重置/);
  }
  for (const pct of [-1, 101, NaN, Infinity, "0", undefined]) {
    const html = renderQuota({ pct });
    assert.doesNotMatch(html, /progressbar|已耗尽|width:/);
  }
  assert.match(renderQuota({ pct: 0, fractionState: "schema_default" }), /schema 定义的默认零值/);
});

test("C2 unknown tiers distinguish pending, failed and unrecognized without free fallback", () => {
  for (const [state, label] of [["pending", "待确认"], ["failed", "采集失败"], ["unrecognized", "未识别档位"]]) {
    const account = accountFixture({ plan_tier: "unknown", tier: { classification_state: state, raw_id: "future-tier", raw_name: "未来档位" } });
    assert.equal(status.accountTierLabel(account), `Unknown · ${label}`);
    const html = renderComponent("AccountTierDetails", { account });
    assert.match(html, /future-tier.*未来档位/);
    assert.doesNotMatch(html, /Free/);
  }
});

test("C3 stale and failed quota is gray history with source-owned last success", () => {
  for (const outcome of ["success", "transient_error", "eligibility_blocked", "permission_denied", "verification_required"]) {
    const quotaSource = sourceState({ outcome, freshness: "stale", succeeded_at: "2026-12-06T05:00:00Z" });
    const account = accountFixture({ sources: { identity: sourceState(), quota: quotaSource } });
    const html = renderComponent("AccountQuotaDetails", { account });
    assert.match(html, /查看上次观测/);
    assert.match(html, /data-quota-state="historical"/);
    assert.match(html, /var\(--account-quota-muted\)/);
    assert.match(html, /2026-12-06 13:00:00 北京时间/);
    assert.doesNotMatch(html, /account-quota-fill-available|data-quota-state="available"|72% · 剩余/);
  }
  assert.equal(status.sourceIsCurrent(sourceState({ expires_at: "2026-01-01T00:00:00Z" })), false);
});

test("C4 any blocked account source or legacy eligibility suppresses green balance and recommendation", () => {
  for (const name of ["identity", "token", "tier", "quota", "catalog"]) {
    for (const outcome of ["auth_required", "permission_denied", "eligibility_blocked", "verification_required"]) {
      const account = accountFixture({ sources: { quota: sourceState(), [name]: sourceState({ outcome }) } });
      assert.equal(status.accountQuotaIsCurrent(account), false, `${name}/${outcome}`);
      const html = renderComponent("AccountQuotaDetails", { account });
      assert.match(html, /data-quota-state="historical"/);
      assert.doesNotMatch(html, /account-quota-fill-available|72% · 剩余/);
    }
  }
  assert.equal(status.accountQuotaIsCurrent(accountFixture({ last_error: status.ELIGIBILITY_LOCATION_ERROR })), false);
  assert.equal(status.sourceIsCurrent(sourceState({ expires_at: "" })), false);
});

test("C3 expired reset is an observation awaiting confirmation, not an automatic refill", () => {
  const html = renderQuota({ pct: 0, resetAt: "2026-01-01T00:00:00Z" });
  assert.match(html, /已到报告时刻，待刷新确认/);
  assert.match(html, /0% · 已耗尽/);
  assert.doesNotMatch(html, /即将重置|100%|后重置/);
});

test("C4 partial refresh and eligibility use fixed neutral text, never account-country guesses", () => {
  assert.equal(status.accountRefreshWarning({ quota_ok: true, tier_ok: true, eligibility_blocked: false }), null);
  for (const result of [
    { quota_ok: false, tier_ok: false, eligibility_blocked: true },
    { quota_ok: false, tier_ok: true, quota_error: status.ELIGIBILITY_LOCATION_ERROR },
  ]) assert.match(status.accountRefreshWarning(result), /资格或位置受限.*历史额度不能代表当前可用性/);
  assert.match(status.accountRefreshWarning({ quota_ok: true, tier_ok: false }), /无法确认档位/);
  assert.match(status.accountRefreshWarning({ quota_ok: false, tier_ok: true }), /无法确认当前额度/);
  for (const result of [undefined, {}, { quota_error: "UNTRUSTED_PRIVATE_MESSAGE", tier_error: "UNTRUSTED_PRIVATE_MESSAGE" }]) {
    const warning = status.accountRefreshWarning(result);
    assert.match(warning, /无法确认档位与当前额度/);
    assert.doesNotMatch(warning, /UNTRUSTED|绑定地区|关联国家/);
  }
  const blocked = renderComponent("AccountDiagnostic", { error: status.ELIGIBILITY_LOCATION_ERROR });
  assert.match(blocked, /资格或位置受限/);
  assert.match(blocked, /不能据此确认账号绑定国家/);
  assert.match(blocked, /role="status"/);
  assert.doesNotMatch(blocked, /当前账号绑定地区暂不支持|账号设置中核查关联国家/);
  const generic = renderComponent("AccountDiagnostic", { error: "UNTRUSTED_PRIVATE_MESSAGE <script>alert(1)</script>" });
  assert.match(generic, /账号同步异常/);
  assert.doesNotMatch(generic, /UNTRUSTED|<script>/);
  assert.match(status.accountRefreshWarning({ sources: { quota: sourceState({ outcome: "verification_required" }) } }), /需要人工验证.*停止自动采集/);
});

test("source details and receipts separate all five sources and retry times", () => {
  const sources = Object.fromEntries(["identity", "token", "tier", "quota", "catalog"].map((name) => [name, sourceState()]));
  const html = renderComponent("AccountSourceDetails", { account: accountFixture({ sources }) });
  for (const name of Object.keys(sources)) assert.match(html, new RegExp(`data-source="${name}"`));
  for (const receiptStatus of ["started", "joined", "cached", "cooldown", "blocked"]) {
    const text = status.refreshReceiptMessage({ status: receiptStatus, sources: { quota: { status: receiptStatus, next_attempt_at: "2099-12-07T07:00:00Z" } } });
    assert.match(text, /额度：.*最早重试 2099-12-07 15:00:00 北京时间/);
  }
});

test("catalog listing, selectable, disabled, entitlement and quota linkage are separate facts", () => {
  const account = accountFixture({ catalog: { observed_at: "2099-12-07T06:00:00Z", entitlement: "unknown", models: [
    { id: "future/model-x", provenance: "native", selectable: true, disabled: true, entitlement: "unknown", quota_bucket_refs: ["daily-future"] },
  ] } });
  const html = renderComponent("AccountCatalogDetails", { account });
  for (const text of ["客户端列出（native）", "客户端可选", "明确禁用", "授权未确认", "daily-future", "2099-12-07 14:00:00 北京时间"]) assert.ok(html.includes(text), text);
  assert.doesNotMatch(html, /确定可用|已授权且可调用|剩余.*72%/);
  for (const [provenance, label] of [["static", "静态配置"], ["alias", "别名映射"], ["unknown", "目录来源未确认"]]) {
    const listed = renderComponent("AccountCatalogDetails", { account: accountFixture({ catalog: { models: [{ id: "model-fixture", provenance, entitlement: "unknown" }] } }) });
    assert.match(listed, new RegExp(label));
    assert.doesNotMatch(listed, /客户端列出/);
  }
});

test("panel uses dynamic facts and fresh coverage without summed quota or identity freshness", async () => {
  const panel = await readFile(new URL("../src/components/GoogleAccountsPanel.tsx", import.meta.url), "utf8");
  assert.match(panel, /accountRefreshWarning\(res\.quota_tier\)/);
  assert.match(panel, /<AccountQuotaCompact account=\{acct\}/);
  assert.match(panel, /<AccountQuotaDetails account=\{acct\}/);
  assert.match(panel, /<AccountSourceDetails account=\{acct\}/);
  assert.match(panel, /<AccountCatalogDetails account=\{acct\}/);
  assert.match(panel, /accountQuotaIsCurrent\(acct\)/);
  assert.match(panel, /不同账号百分比不相加为官方总额度/);
  assert.match(panel, /用户估计周重置锚点/);
  assert.match(panel, /formatAccountTime\(acct\.last_checked_at\)/);
  assert.match(panel, /utcWeeklyToBeijing\(acct\.weekly_reset_utc\.weekday,\s*acct\.weekly_reset_utc\.hour\)/);
  assert.match(panel, /beijingWeeklyToUtc\(editWeekday,\s*editHour\)/);
  assert.doesNotMatch(panel, /replace\("Z",\s*" UTC"\)|用户估计周重置锚点（非服务观察）: UTC|UTC 星期|UTC 小时/);
  assert.match(panel, /data-testid="accounts-summary-bar"/);
  assert.match(panel, /data-testid="accounts-compact-grid"/);
  assert.match(panel, /<details[\s\S]*技术详情与来源状态[\s\S]*<AccountTierDetails account=\{acct\} \/>[\s\S]*<AccountSourceDetails account=\{acct\} embedded \/>[\s\S]*<AccountQuotaDetails account=\{acct\} embedded \/>[\s\S]*<AccountCatalogDetails account=\{acct\} embedded \/>[\s\S]*<\/details>/);
  assert.doesNotMatch(panel, /<details[^>]*\bopen\b/);
  assert.doesNotMatch(panel, /total_remaining_fraction|更新于 \{acct\.last_checked_at|该套餐无此项/);
  assert.doesNotMatch(source, /!pct\b|truncate|line-clamp|whitespace-nowrap/);
});

test("compact quota view renders buckets directly without hiding behind details and preserves truth states", () => {
  const freshHtml = renderComponent("AccountQuotaCompact", { account: accountFixture() });
  assert.doesNotMatch(freshHtml, /<details/);
  assert.match(freshHtml, /data-quota-compact="current"/);
  assert.match(freshHtml, /未来共享池 · 新模型日窗口/);
  assert.match(freshHtml, /72% · 剩余/);
  assert.match(freshHtml, /2099-12-07 15:00:00 北京时间/);

  const exhaustedHtml = renderComponent("AccountQuotaCompact", {
    account: accountFixture({
      quota_summary: {
        has_quota: true,
        groups: [{
          group_id: "g1", display_name: "Claude",
          buckets: [{ id: "b1", display_name: "5h", fraction: { state: "explicit", value: 0 }, reset_at: "2099-12-07T07:00:00Z" }],
        }],
      },
    }),
  });
  assert.match(exhaustedHtml, /0% · 已耗尽/);
  assert.match(exhaustedHtml, /data-quota-state="exhausted"/);

  const missingHtml = renderComponent("AccountQuotaCompact", {
    account: accountFixture({
      quota_summary: {
        has_quota: true,
        groups: [{
          group_id: "g1", display_name: "Gemini",
          buckets: [{ id: "b1", display_name: "5h", fraction: { state: "missing" }, reset_at: null }],
        }],
      },
    }),
  });
  assert.match(missingHtml, /data-quota-state="missing"/);
  assert.doesNotMatch(missingHtml, /progressbar|0%/);

  const historicalHtml = renderComponent("AccountQuotaCompact", {
    account: accountFixture({
      sources: { identity: sourceState(), quota: sourceState({ outcome: "transient_error", freshness: "stale" }) },
    }),
  });
  assert.match(historicalHtml, /data-quota-compact="historical"/);
  assert.match(historicalHtml, /data-quota-state="historical"/);
  assert.match(historicalHtml, /var\(--account-quota-muted\)/);
  assert.doesNotMatch(historicalHtml, /account-quota-fill-available|72% · 剩余/);

  for (const name of ["AccountSourceDetails", "AccountQuotaDetails", "AccountCatalogDetails"]) {
    const embeddedHtml = renderComponent(name, { account: accountFixture({ sources: { quota: sourceState({ freshness: "stale" }) } }), embedded: true });
    assert.doesNotMatch(embeddedHtml, /<details/, `${name} embedded should not wrap nested details`);
  }
});

function variables(block) {
  return Object.fromEntries([...block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)].map((match) => [match[1], match[2]]));
}
function contrast(a, b) {
  const luminance = (hex) => [1, 3, 5].map((start) => parseInt(hex.slice(start, start + 2), 16) / 255)
    .map((channel) => channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4)
    .reduce((total, channel, index) => total + channel * [0.2126, 0.7152, 0.0722][index], 0);
  const values = [luminance(a), luminance(b)].sort((a, b) => a - b);
  return (values[1] + 0.05) / (values[0] + 0.05);
}

test("C7 both palettes meet text AA 4.5:1 and state marks 3:1 with opaque surfaces", async () => {
  const css = await readFile(new URL("../src/index.css", import.meta.url), "utf8");
  const palettes = [
    variables(css.match(/\[data-theme-preserve="dark"\]\s*\{([^{}]*)\}/)[1]),
    variables(css.match(/html\.light\s*\{([^{}]*)\}/)[1]),
  ];
  for (const palette of palettes) {
    const color = (key) => palette[`--account-${key}`];
    for (const key of ["quota-text", "quota-muted"]) {
      const ratio = contrast(color(key), color("quota-surface"));
      assert.ok(ratio >= 4.5, `${key}: ${ratio}`);
    }
    for (const key of ["quota-critical", "quota-low", "quota-available"]) {
      for (const bg of ["quota-track", "quota-surface"]) {
        const ratio = contrast(color(key), color(bg));
        assert.ok(ratio >= 3, `${key}/${bg}: ${ratio}`);
      }
    }
    assert.ok(contrast(color("quota-border"), color("quota-surface")) >= 3);
    for (const kind of ["warning", "error"]) {
      assert.ok(contrast(color(`${kind}-text`), color(`${kind}-bg`)) >= 4.5);
      assert.ok(contrast(color(`${kind}-border`), color(`${kind}-bg`)) >= 3);
    }
  }
  assert.match(css, /\.account-quota-heading\s*\{[^{}]*flex-wrap:\s*wrap/);
  assert.match(css, /\.account-diagnostic\s*\{[^{}]*overflow-wrap:\s*anywhere/);
  assert.match(css, /\.account-quota-missing\s*\{[^{}]*border:\s*1px dashed/);
});

test("TZ1-TZ3 formatAccountTime converts UTC and explicit offsets to fixed Beijing time and fails closed", () => {
  assert.equal(status.formatAccountTime("2026-12-31T20:30:00Z"), "2027-01-01 04:30:00 北京时间");
  assert.equal(status.formatAccountTime("2026-06-15T16:00:00Z"), "2026-06-16 00:00:00 北京时间");
  assert.equal(status.formatAccountTime("2027-01-01T15:00:00+08:00"), "2027-01-01 15:00:00 北京时间");
  assert.equal(status.formatAccountTime("2027-01-01T02:00:00-05:00"), "2027-01-01 15:00:00 北京时间");
  for (const invalid of [null, undefined, "", "not-a-date", "999999-99-99T00:00:00Z", "+275760-09-13T00:00:00.000Z"]) {
    assert.equal(status.formatAccountTime(invalid), "未记录", String(invalid));
  }
});

test("TZ1-TZ3 utcWeeklyToBeijing and beijingWeeklyToUtc handle week/day boundaries and round-trip", () => {
  const cases = [
    { utc: { weekday: 4, hour: 23 }, bj: { weekday: 5, hour: 7 } },
    { utc: { weekday: 6, hour: 19 }, bj: { weekday: 0, hour: 3 } },
    { utc: { weekday: 5, hour: 16 }, bj: { weekday: 6, hour: 0 } },
    { utc: { weekday: 6, hour: 16 }, bj: { weekday: 0, hour: 0 } },
  ];
  for (const { utc, bj } of cases) {
    assert.deepEqual(status.utcWeeklyToBeijing(utc.weekday, utc.hour), bj);
    assert.deepEqual(status.beijingWeeklyToUtc(bj.weekday, bj.hour), utc);
  }
  for (let weekday = 0; weekday < 7; weekday += 1) {
    for (let hour = 0; hour < 24; hour += 1) {
      const bj = status.utcWeeklyToBeijing(weekday, hour);
      assert.ok(bj.weekday >= 0 && bj.weekday <= 6 && bj.hour >= 0 && bj.hour <= 23);
      assert.deepEqual(status.beijingWeeklyToUtc(bj.weekday, bj.hour), { weekday, hour });
    }
  }
});
