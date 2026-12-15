// Fixed stdin-to-stdout bridge. No URLs or paths from the caller.
import { chromium } from "playwright-core";
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);

const browser = await chromium.launch({ channel: "chrome", chromiumSandbox: true, timeout: 10000 });
try {
  const page = await browser.newPage({
    javaScriptEnabled: false,
    offline: true,
    serviceWorkers: "block",
  });
  await page.route("**/*", (route) => route.abort());
  await page.setContent(Buffer.concat(chunks).toString("utf8"), { timeout: 6000 });
  const pdf = await page.pdf({
    format: "A4",
    printBackground: true,
    displayHeaderFooter: true,
    headerTemplate: "<div></div>",
    footerTemplate:
      '<div style="font:9px Arial;color:#496172;width:100%;margin:0 15mm;display:flex;justify-content:space-between"><span>TraceGuard AI &nbsp; / &nbsp; Synthetic lab</span><span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>',
    margin: { top: "13mm", bottom: "17mm", left: "15mm", right: "15mm" },
  });
  process.stdout.write(pdf);
} finally {
  await browser.close();
}
