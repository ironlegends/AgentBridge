import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

test("the sandboxed missions view renders only results from its initialized parent", async (t) => {
  const html = await readFile(new URL("../../../rust/cli/src/missions_view.html", import.meta.url), "utf8");
  const browser = await chromium.launch({ executablePath: process.env.AGENT_BRIDGE_TEST_CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  // Give the parent an origin while keeping the fixture entirely offline.
  const host = "https://host.test/";
  await page.route(host, route => route.fulfill({ contentType: "text/html", body:
    `<script>window.replies = []; onmessage = e => replies.push(e.data);</script>
    <iframe sandbox="allow-scripts" width="320"></iframe>` }));
  await page.goto(host);
  await page.locator("iframe").evaluate((frame, content) => { frame.srcdoc = content; }, html);
  const send = message => page.evaluate(m => frames[0].postMessage({jsonrpc: "2.0", ...m}, "*"), message);
  const wait = method => page.waitForFunction(m => replies.some(r => r.method === m), method);
  const request = async (id, method) => {
    await send({ id, method });
    return (await page.waitForFunction(key => replies.find(r => r.id === key), id)).jsonValue();
  };
  await wait("ui/initialize");
  const frame = page.frames()[1];
  const goal = "<em>Review</em> " + "a".repeat(140);
  const rows = [{ mission_id: "mis_1", status: "active", updated_at: "2026-12-11", goal }];
  const result = params => send({ method: "ui/notifications/tool-result", params });
  const show = () => result({ content: [{ type: "text", text: JSON.stringify(rows) }] });
  await show();
  await send({ id: 1, result: { protocolVersion: "2026-01-26", hostCapabilities: {},
    hostInfo: { name: "fixture", version: "1" }, hostContext: {} } });
  await wait("ui/notifications/initialized");
  const rowsShown = frame.locator("tbody tr");
  assert.equal(await rowsShown.count(), 0, "pre-initialize result was accepted");
  await send({ method: "ui/notifications/tool-input", params: { arguments: {} } });
  await show();
  await rowsShown.waitFor();
  assert.equal(await frame.locator("td").first().textContent(), goal);
  assert.equal(await frame.locator("em").count(), 0);
  assert.ok(await frame.evaluate(() => document.body.scrollWidth <= innerWidth));
  await frame.evaluate(() => window.postMessage({ jsonrpc: "2.0", method: "ui/notifications/tool-cancelled" }, "*"));
  assert.deepEqual((await request(2, "ping")).result, {});
  assert.equal(await rowsShown.count(), 1, "a non-parent notification cleared the table");
  await send({ method: "ui/notifications/tool-input", params: { arguments: {} } });
  assert.deepEqual((await request(5, "ping")).result, {});
  assert.equal(await rowsShown.count(), 0, "stale missions remained visible during a new call");
  await show();
  await rowsShown.waitFor();
  await result({ isError: true, structuredContent: { missions: rows } });
  await frame.locator("table").waitFor({ state: "hidden" });
  assert.equal(await rowsShown.count(), 0);
  await result({ content: [null], structuredContent: { missions: rows } });
  await rowsShown.waitFor();
  await send({ method: "ui/notifications/tool-cancelled", params: {} });
  await frame.getByText("Mission listing cancelled.", { exact: true }).waitFor();
  assert.equal(await rowsShown.count(), 0);
  await result({ structuredContent: { invitations: rows } });
  assert.equal((await request(3, "unknown/operation")).error?.code, -32601);
  assert.equal(await rowsShown.count(), 0);
  await show();
  await rowsShown.waitFor();
  assert.deepEqual((await request(4, "ui/resource-teardown")).result, {});
  await show();
  assert.equal(await rowsShown.count(), 0);
  assert.ok(await page.evaluate(() => replies.every(m => !m.method || m.method.startsWith("ui/"))));
  await page.evaluate(() => { replies.length = 0; });
  await page.locator("iframe").evaluate((iframe, content) => { iframe.srcdoc = content; }, html);
  await wait("ui/initialize");
  await send({ id: 1, result: { protocolVersion: "2026-01-26" } });
  await show();
  await page.frames()[1].getByText("The host did not open the view.", { exact: true }).waitFor();
  assert.deepEqual(errors, []);
});
