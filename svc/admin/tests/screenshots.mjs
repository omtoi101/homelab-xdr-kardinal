// The pictures in docs/img, from svc/admin/demo.py (a made-up lab): run it again when the console changes.
//   npm i --no-save playwright-core && node svc/admin/tests/screenshots.mjs [OUT, default docs/img]
// CHROMIUM=/path/to/chromium and NODE_FROM=/dir/with/node_modules/ are optional. FRAMES=/some/dir also saves the steps of
// the approval as frames (docs/img/approve.gif: python3 svc/admin/tests/frames_to_gif.py FRAMES docs/img/approve.gif).
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const require = createRequire(process.env.NODE_FROM ? process.env.NODE_FROM + "/x.js" : import.meta.url);
const { chromium } = require("playwright-core");
const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const out = process.argv[2] ?? here("../../../docs/img");
const py = spawn("python3", [here("../demo.py"), "--json"], { stdio: ["pipe", "pipe", "inherit"] });
const { url, token, password } = JSON.parse(await new Promise((ok, no) => {
  createInterface({ input: py.stdout }).once("line", ok); py.once("exit", () => no(new Error("the demo did not start")));
}));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? "/usr/bin/chromium" });

async function signIn(width, height, theme, scale = 1.5) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: scale });
  page.setDefaultTimeout(10000);
  page.on("dialog", (d) => d.accept());
  await page.addInitScript((t) => localStorage.setItem("lab-theme", t), theme);
  await page.goto(url);
  await page.getByRole("button", { name: "Use an access token instead" }).click();
  await page.getByLabel("Access token").fill(token);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.locator("#app:not(.hide)").waitFor();
  return page;
}
async function open(page, hash) {
  await page.evaluate((h) => { location.hash = h; }, hash);
  await page.waitForFunction(() => !document.querySelector("#main .skel") && document.querySelector("#main").textContent.trim());
  await page.mouse.move(2, 2);
  await page.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
  await page.waitForTimeout(300);
}
const shot = (page, name) => page.screenshot({ path: `${out}/${name}.png` });

const wide = await signIn(1280, 860, "dark");
for (const [hash, name] of [["overview", "status"], ["fixes", "fixes"], ["security/cves", "cves"], ["changes", "lab-changes"]]) {
  await open(wide, hash); await shot(wide, name);
}
const light = await signIn(1280, 860, "light"); await open(light, "overview"); await shot(light, "status-light");
const phone = await signIn(390, 780, "dark", 2); await open(phone, "actions"); await phone.locator("#main .card").first().scrollIntoViewIfNeeded(); await shot(phone, "phone-needs-you");

if (process.env.FRAMES) {          // approve one fix, step by step: NNN-MILLISECONDS.png
  const page = await signIn(1100, 720, "dark", 1);
  let n = 0;
  const frame = (ms) => page.screenshot({ path: `${process.env.FRAMES}/${String(n++).padStart(3, "0")}-${ms}.png` });
  await open(page, "overview"); await frame(2000);
  await page.locator('#nav [data-tab="actions"]').hover(); await frame(500);
  await open(page, "actions"); await frame(1200);
  const card = page.locator("#act_0000000000a1"), field = card.getByPlaceholder("your password");
  await card.evaluate((e) => scrollTo(0, e.getBoundingClientRect().top + scrollY - 90)); await frame(3200);
  await field.click();
  for (const c of password) { await page.keyboard.type(c); await frame(110); }
  await card.getByRole("button", { name: "Approve and run" }).hover(); await frame(700);
  await card.getByRole("button", { name: "Approve and run" }).click(); await page.waitForTimeout(600); await frame(1600);
  await page.waitForTimeout(5500); await open(page, "actions");
  await page.evaluate(() => scrollTo(0, document.body.scrollHeight)); await page.waitForTimeout(200);
  await page.locator('#t_done tr[data-id="0000000000a1"]').click(); await page.waitForTimeout(600);
  await page.locator("#act_0000000000a1").evaluate((e) => scrollTo(0, e.getBoundingClientRect().top + scrollY - 200)); await frame(4000);
}
await browser.close(); py.stdin.end();
