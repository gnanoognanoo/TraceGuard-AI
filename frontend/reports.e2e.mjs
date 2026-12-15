// Real downloads against a disposable local store. No AI requests.
import { chromium } from "playwright-core";
import { mkdir, readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";

const url = "http://127.0.0.1:8765";
const browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.route("**/*", (route) =>
    route
      .request()
      .url()
      .startsWith(url + "/") && !route.request().url().endsWith("/investigate")
      ? route.continue()
      : route.abort(),
  );
  const response = await page.goto(url + "/#reports");
  assert.equal(response.headers()["x-traceguard-store"], "temporary");
  const dir = "../reports/exports/" + Date.now() + "/";
  await mkdir(dir, { recursive: true });
  const click = (name) => page.getByRole("button", { name, exact: true }).click();
  for (const kind of ["native", "offline"]) {
    if (kind === "offline") {
      await page.getByRole("link", { name: "Security alerts" }).click();
      await page.getByText("Training account activity").first().click();
      await click("Create incident report");
    }
    await click("Generate report");
    await page.getByText("Report ready").waitFor({ timeout: 43000 });
    await page.getByText("Download PDF").waitFor({ timeout: 3000 });
    const saved = {};
    for (const [ext, label] of Object.entries({
      pdf: "PDF",
      html: "HTML",
      json: "JSON",
      sha256: "checksums",
    })) {
      const event = page.waitForEvent("download");
      await page.getByText("Download " + label, { exact: true }).click();
      const file = await event;
      const name = file.suggestedFilename();
      assert.match(name, /^TG-[a-f0-9]{32}\.(pdf|html|json|sha256)$/);
      assert(name.endsWith("." + ext));
      await file.saveAs(dir + name);
      saved[ext] = await readFile(dir + name);
    }
    const report = JSON.parse(saved.json);
    const manifest = saved.sha256.toString().trim().split("\n");
    assert.equal(manifest.length, 3);
    for (const ext of ["pdf", "html", "json"]) {
      const digest = createHash("sha256").update(saved[ext]).digest("hex");
      assert(manifest.includes(digest + "  " + report.report_id + "." + ext));
    }
    assert.equal(report.verified_evidence.length, kind === "native" ? 5 : 1);
    if (kind === "native" && process.argv.includes("--reviewed")) {
      const review = report.investigation;
      assert.equal(review.review_status, "needs-review");
      assert.equal(review.evidence_current, true);
      assert.equal(review.validation, "verified");
      assert.deepEqual(
        review.findings.supporting_evidence_ids,
        report.verified_evidence.map((e) => e.event_id),
      );
      assert.deepEqual(
        review.findings.context_ids,
        report.context.records.map((r) => r.id),
      );
      assert.deepEqual(report.context.conflicts, ["device"]);
      assert.equal(report.confirmed_incident, false);
    } else {
      assert.equal(report.investigation, null);
    }
    console.log("Export folder", dir);
    assert(saved.pdf.toString("ascii", 0, 5) === "%PDF-");
    assert(saved.html.includes(report.report_id));
    const preview = await browser.newPage({ offline: true, javaScriptEnabled: false });
    await preview.setContent(saved.html.toString());
    assert.equal(await preview.locator("script,iframe,img,link").count(), 0);
    assert.equal(await preview.locator("tbody tr").count(), report.verified_evidence.length);
    await preview.close();
    console.log(
      kind,
      report.report_id,
      report.source,
      report.generated_at,
      saved.pdf.length,
      "bytes, all SHA-256 values match",
    );
    await page.screenshot({ path: dir + kind + ".png", fullPage: true });
  }
  for (const width of [1024, 768, 390]) {
    await page.setViewportSize({ width, height: 860 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
