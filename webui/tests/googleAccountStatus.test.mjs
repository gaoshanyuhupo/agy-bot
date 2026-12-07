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

test("C6 observed plan null bucket is unavailable, with no track, percentage or reset", () => {
  const html = renderQuota({ pct: null, hasQuota: true, poolHint: "池 0%" });
  assert.match(html, /该套餐无此项/);
  assert.match(html, /data-quota-state="missing"/);
  assert.doesNotMatch(html, /仅身份同步|progressbar|account-quota-track|width:|0%|后重置|即将重置/);
});

test("C6 real zero retains an accessible red exhausted progressbar and percentage", () => {
  const html = renderQuota({ pct: 0, hasQuota: true });
  assert.match(html, /0% · 已耗尽/);
  assert.match(html, /data-quota-state="exhausted"/);
  assert.match(html, /role="progressbar"[^>]*aria-valuenow="0"/);
  assert.match(html, /account-quota-fill-exhausted/);
  assert.match(html, /后重置/);
  assert.doesNotMatch(html, /该套餐无此项|仅身份同步/);
});

test("C6 positive quota is labelled remaining, not missing or exhausted", () => {
  for (const pct of [1, 15, 16, 45, 46, 72, 100]) {
    const html = renderQuota({ pct, hasQuota: true });
    assert.match(html, new RegExp(`${pct}% · 剩余`));
    assert.match(html, new RegExp(`aria-valuenow="${pct}"`));
    assert.doesNotMatch(html, /该套餐无此项|仅身份同步|已耗尽/);
  }
});

test("C6 no quota evidence is identity-only even if a stale number is supplied", () => {
  for (const pct of [null, 0, 72]) {
    const html = renderQuota({ pct, hasQuota: false });
    assert.match(html, /仅身份同步/);
    assert.doesNotMatch(html, /该套餐无此项|progressbar|account-quota-track|width:|%|后重置/);
  }
});

test("C5 identity refresh distinguishes full, eligibility and quota/tier partial results", () => {
  assert.equal(status.accountRefreshWarning({ quota_ok: true, tier_ok: true, eligibility_blocked: false }), null);
  for (const result of [
    { quota_ok: false, tier_ok: false, eligibility_blocked: true },
    { quota_ok: false, tier_ok: false, quota_error: status.ELIGIBILITY_LOCATION_ERROR },
  ]) assert.match(status.accountRefreshWarning(result), /已同步身份.*当前账号绑定地区暂不支持 Antigravity/);
  assert.match(status.accountRefreshWarning({ quota_ok: true, tier_ok: false }), /已同步身份与额度.*无法拉取套餐/);
  assert.match(status.accountRefreshWarning({ quota_ok: false, tier_ok: true }), /已同步身份与套餐.*无法拉取额度/);
  for (const result of [undefined, {}, { quota_error: "UNTRUSTED_PRIVATE_MESSAGE", tier_error: "UNTRUSTED_PRIVATE_MESSAGE" }]) {
    const warning = status.accountRefreshWarning(result);
    assert.match(warning, /已同步身份.*无法拉取套餐与额度/);
    assert.doesNotMatch(warning, /UNTRUSTED/);
  }
});

test("C5/C7 diagnostic cards render only fixed account-country verification guidance", () => {
  const blocked = renderToStaticMarkup(React.createElement(status.AccountDiagnostic, { error: status.ELIGIBILITY_LOCATION_ERROR }));
  assert.match(blocked, /地区资格受限/);
  assert.match(blocked, /当前账号绑定地区暂不支持 Antigravity/);
  assert.match(blocked, /Google 账号设置中核查关联国家\/地区/);
  assert.match(blocked, /按 Google 官方指引申请更正/);
  assert.match(blocked, /role="status"/);
  const generic = renderToStaticMarkup(React.createElement(status.AccountDiagnostic, { error: "UNTRUSTED_PRIVATE_MESSAGE <script>alert(1)</script>" }));
  assert.match(generic, /账号同步异常/);
  assert.doesNotMatch(generic, /UNTRUSTED|<script>|地区资格受限/);
});

test("C6 panel respects quota evidence and uses real refresh response classification", async () => {
  const panel = await readFile(new URL("../src/components/GoogleAccountsPanel.tsx", import.meta.url), "utf8");
  assert.match(panel, /accountRefreshWarning\(res\.quota_tier\)/);
  assert.match(panel, /\{qs\.has_quota && \(/);
  assert.match(panel, /!qs\.has_quota && <p[^>]*>仅身份同步/);
  assert.match(panel, /hasQuota=\{Object\.values\(tier\.pools\)\.some/);
  assert.doesNotMatch(source, /!pct\b|truncate|line-clamp|whitespace-nowrap/);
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
