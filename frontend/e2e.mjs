// Run against the disposable local dashboard described in the frontend guide.
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { mkdir, readFile } from "node:fs/promises";
const url = "http://127.0.0.1:8765";
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("response", (r) => {
    if (r.status() >= 400 && !r.url().endsWith("ai/health")) console.log(r.url(), r.status());
  });
  await page.route("**/*", (route) =>
    route
      .request()
      .url()
      .startsWith(url + "/")
      ? route.continue()
      : route.abort(),
  );
  const response = await page.goto(url);
  assert.equal(
    response.headers()["x-traceguard-store"],
    "temporary",
    "Start with npm start -- --temporary",
  );
  const click = (name) => page.getByRole("button", { name, exact: true }).click();
  const visible = (text) => page.getByText(text, { exact: true }).first().waitFor();
  await visible("API connected");
  await click("Import samples");
  await click("Import all samples");
  await page.getByText(/Samples imported/).waitFor();
  await click("Dismiss");
  await visible("1 native · 6 offline");
  const folder = "../reports/dashboard/" + Date.now();
  await mkdir(folder, { recursive: true });
  console.log("Screenshots", folder);
  const capture = async (name) => {
    await page.mouse.move(0, 0);
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(300);
    await page.screenshot({ path: folder + "/" + name + ".png", fullPage: true });
  };
  await capture("overview");
  const nav = async (name, heading = name) => {
    if (page.viewportSize().width <= 800) await click("Toggle sidebar");
    await page.getByRole("link", { name, exact: true }).click();
    await page.getByRole("heading", { name: heading, exact: true }).first().waitFor();
  };
  await nav("Event explorer", "Security events");
  await click("Next page");
  await click("demo-001");
  await visible("Linked alerts");
  await page.getByRole("dialog").getByText("Repeated Failed Authentication").click();
  await visible("Linked evidence (5)");
  await visible("inventory mirror");
  await capture("evidence");
  await click("Open AI workspace");
  await visible("Run investigation");
  await visible("Missing context · account");
  const live = process.argv.includes("--live");
  if (live) {
    await page.getByText(/^Ready · /).waitFor({ timeout: 26000 });
    const result = page.waitForResponse((r) => r.url().endsWith("/investigate"), {
      timeout: 190000,
    });
    const started = Date.now();
    await click("Run investigation");
    await visible("Processing locally…");
    const answer = await result;
    assert.equal(answer.status(), 200);
    const output = await answer.json();
    assert.equal(output.verified_facts.length, 5);
    assert.equal(output.confirmed_incident, false);
    console.log("Local investigation", Date.now() - started, "ms", output.interpretation);
    await visible("Verified facts at capture");
    await visible("Unknown information");
    await click("Dismiss");
    await page.getByText(/^Ready · /).waitFor({ timeout: 26000 });
    await capture("investigation");
    await click("needs-review");
    await page.getByText(/Review #.* saved/).waitFor();
    await click("Dismiss");
  } else {
    await page.getByText(/Local AI disabled/).waitFor();
    assert(await page.getByRole("button", { name: "Run investigation" }).isDisabled());
  }
  await nav("Security alerts");
  await page.getByText("Training account activity").first().click();
  await visible("Offline evidence");
  await page.keyboard.press("Escape");
  await nav("Incident timeline");
  await nav("MITRE ATT&CK");
  await visible("Brute Force");
  await nav("Review history", "Investigation history");
  if (live) {
    await page.locator(".listing button").first().click();
    assert(await page.getByRole("button", { name: "needs-review", exact: true }).isDisabled());
  }
  await nav("AI evaluation");
  await visible("33.33% classification accuracy");
  await visible("Context and decision coverage");
  await click("All scenarios · 60");
  await click("Held-out · 36");
  const contextDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Export context metrics" }).click();
  const contextFile = await contextDownload;
  assert.deepEqual(
    JSON.parse(await readFile(await contextFile.path(), "utf8")),
    JSON.parse(await readFile("src/context-benchmark.json", "utf8")),
  );
  await capture("evaluation");
  await click("All cases · 27");
  await page.getByLabel("Matrix method").selectOption("qwen3:8b (v3)");
  await visible("Confusion matrix · All cases");
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Export metrics" }).click();
  const file = await download;
  const actual = JSON.parse(await readFile(await file.path(), "utf8"));
  assert.deepEqual(actual, JSON.parse(await readFile("src/benchmark.json", "utf8")));
  await nav("System health", "System health & settings");
  await visible("Offline mode · No manager test evidence");
  await capture("wazuh-status");
  await page.getByLabel("Compact table rows").check();
  await page.getByLabel("Compact table rows").uncheck();
  await click("Toggle sidebar");
  await nav("Overview", "Security overview");
  await click("Toggle sidebar");
  for (const width of [1024, 768, 390]) {
    await page.setViewportSize({ width, height: 860 });
    for (const link of await page.locator("nav a").all()) {
      const href = await link.getAttribute("href");
      await page.goto(url + "/" + href);
      await page.waitForTimeout(160);
      assert(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        width + " overflow " + href,
      );
    }
  }
  await nav("Overview", "Security overview");
  await capture("mobile");
  await page.route("**/api/v1/events", (r) =>
    r.fulfill({ status: 503, json: { detail: "Local storage unavailable" } }),
  );
  await click("Refresh workspace");
  await page.getByRole("alert").waitFor();
  assert.deepEqual(errors, []);
  console.log(
    "Browser passed: nine pages, imports, evidence, mobile navigation, error handling and responsive widths.",
    live ? "Local AI and review" : "AI disabled",
  );
} finally {
  await browser.close();
}
