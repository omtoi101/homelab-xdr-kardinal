// The console in a real browser: every page against WCAG 2.2 A + AA (axe-core) in both themes and on a phone, then what a
// checker cannot see: the keyboard, focus, announcements, and the two decision pages. Fake upstreams, nothing leaves here.
//   npm i --no-save playwright-core axe-core && node svc/admin/tests/browser.mjs
// CHROMIUM=/path/to/chromium, NODE_FROM=/dir/with/node_modules/ and SHOTS=/some/dir are optional.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const require = createRequire(process.env.NODE_FROM ? process.env.NODE_FROM + "/x.js" : import.meta.url);
const { chromium } = require("playwright-core");
const axe = require("fs").readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const py = spawn("python3", [fileURLToPath(new URL("browser_server.py", import.meta.url))], { stdio: ["pipe", "pipe", "inherit"] });
const { url, token, password, viewer } = JSON.parse(await new Promise((ok, no) => {
  createInterface({ input: py.stdout }).once("line", ok); py.once("exit", () => no(new Error("the test server did not start")));
}));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? "/usr/bin/chromium" });
const PAGES = ["overview", "hosts", "host/gpu1", "addclient", "resources", "attack", "actions", "fixes", "activity", "security/findings", "security/cves",
  "security/sources", "changes", "backups", "coding", "services", "settings", "audit"];
let failed = 0;
const test = async (name, fn) => { try { await fn(); console.log("ok   " + name); } catch (e) { failed++; console.log(`FAIL ${name}\n     ${String(e.message).split("\n").slice(0, 24).join("\n     ")}`); } };

async function signIn({ width = 1280, height = 900, theme = "dark", as = token } = {}) {
  const page = await browser.newPage({ viewport: { width, height }, bypassCSP: true });      // axe is injected; the CSP has its own tests
  page.setDefaultTimeout(8000); page.problems = [];
  page.on("pageerror", (e) => page.problems.push(e.message));
  page.on("dialog", (d) => d.accept());
  await page.addInitScript((t) => localStorage.setItem("lab-theme", t), theme);
  await page.goto(url);
  await page.getByRole("button", { name: "Use an access token instead" }).click();
  await page.getByLabel("Access token").fill(as);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.locator("#app:not(.hide)").waitFor();
  return page;
}
async function open(page, hash) {
  await page.evaluate((h) => { location.hash = h; }, hash);
  await page.waitForFunction(() => !document.querySelector("#main .skel") && document.querySelector("#main").textContent.trim());
}
async function check(page, where) {
  await page.evaluate(axe);
  const r = await page.evaluate(() => axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] }));
  return r.violations.map((v) => `${where}: ${v.id}: ${v.help}\n    ${v.nodes.slice(0, 3).map((n) => n.html.slice(0, 160) + " " + (n.any[0]?.message ?? "")).join("\n    ")}`);
}

for (const [name, opt] of [["dark", {}], ["light", { theme: "light" }], ["phone", { width: 390, height: 800, theme: "light" }], ["read-only role", { as: viewer }]])
  await test(`WCAG 2.2 AA, every page: ${name}`, async () => {
    const page = await signIn(opt), bad = [];
    for (const p of PAGES) {
      await open(page, p); bad.push(...await check(page, p));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${name}-${p.replace("/", "-")}.png`, fullPage: true });
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (wide > 1) bad.push(`${p}: scrolls sideways by ${wide}px`);
    }
    assert.deepEqual(page.problems, []); assert.equal(bad.length, 0, bad.join("\n"));
    await page.close();
  });

await test("sign-in page: WCAG 2.2 AA, and a wrong token is announced", async () => {
  const page = await browser.newPage({ bypassCSP: true }); await page.goto(url); await page.locator("#login:not(.hide)").waitFor();
  assert.deepEqual(await check(page, "login"), []);
  await page.getByRole("button", { name: "Use an access token instead" }).click();
  await page.getByLabel("Access token").fill("nope"); await page.keyboard.press("Enter");
  await page.locator("#lerr[role=alert] .msg").waitFor(); await page.close();
});

await test("your own changes and security fixes are on separate pages, each with its count", async () => {
  const page = await signIn();
  await page.locator('#nav [data-tab="changes"] .cnt').waitFor();
  assert.match(await page.locator('#nav [data-tab="changes"]').innerText(), /Lab changes\s*2/);
  assert.match(await page.locator('#nav [data-tab="actions"]').innerText(), /Needs you\s*1/);
  await open(page, "changes");
  const lab = (await page.locator("#main").innerText()).replace(/\s+/g, " ");
  assert.match(lab, /gpu1 share its desktop look with the other hosts, every night/); assert.match(lab, /homeserver copy the source host's desktop look/);
  assert.ok(!lab.includes("shadow readable"), "no security fix here");
  assert.equal(await page.locator('#nav [aria-current="page"]').innerText().then((t) => t.split("\n")[0]), "Lab changes");
  await open(page, "actions");
  const sec = (await page.locator("#main").innerText()).replace(/\s+/g, " ");
  assert.match(sec, /shadow readable/); assert.ok(!sec.includes("desktop look"), "no lab change here"); assert.match(sec, /2 changes of your own wait on Lab changes/);
  await page.close();
});

await test("Backups: the change is shown as waiting, and leads to its card", async () => {
  const page = await signIn(); await open(page, "backups");
  await page.getByRole("button", { name: "change waits for your approval" }).click();
  await page.waitForFunction(() => document.activeElement?.id === "act_bbbbbbbbbbbb");
  assert.match(page.url(), /#changes$/); await page.close();
});

await test("keyboard only: skip link, open a row, approve; errors and results are announced", async () => {
  const page = await signIn(); await page.reload(); await page.locator("#main .kpis").waitFor();
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Skip to the page");
  await page.keyboard.press("Enter"); assert.equal(await page.evaluate(() => document.activeElement.id), "main");
  await page.locator("#ov_lab button.rowb").first().focus(); await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.activeElement?.id.startsWith("act_"));
  const card = page.locator("#act_bbbbbbbbbbbb"), pw = card.getByLabel("Your password, for gpu1: share its desktop look");
  await card.getByRole("button", { name: "Approve and run" }).focus(); await page.keyboard.press("Enter");
  assert.equal(await page.locator("#say").textContent(), "Error: enter your password to approve");
  assert.ok(await pw.evaluate((e) => e === document.activeElement), "and the focus goes to the password");
  await page.keyboard.type(password); await page.keyboard.press("Tab"); await page.keyboard.press("Enter");
  await page.waitForFunction(() => !/enter your password|^$/.test(document.querySelector("#say").textContent));
  assert.doesNotMatch(await page.locator("#say").textContent(), /^Error/);
  await page.close();
});

await test("Add client: one token, a line for Linux and one for Windows; switching keeps what is typed", async () => {
  const page = await signIn(); await open(page, "addclient");
  const host = page.getByLabel("Host name"), os = page.getByLabel("The host's system"), line = page.locator("#cl_line");
  await host.fill("desktop"); await os.selectOption("windows"); await page.getByLabel("Your password").fill(password); await page.keyboard.press("Enter");
  await line.getByText("-Token 'SECRET-TOKEN'").waitFor();
  assert.match(await line.innerText(), /Run this on desktop: PowerShell as administrator[\s\S]*Terminal \(Admin\)/i);
  assert.equal(await line.getByRole("button", { name: "copy" }).getAttribute("data-t"), "& { x -Token 'SECRET-TOKEN' }");
  assert.deepEqual(await check(page, "addclient with a line"), []);
  await host.fill("laptop3"); await os.selectOption("linux");
  await line.getByText("--token SECRET-TOKEN").waitFor(); assert.ok(!(await line.innerText()).includes("PowerShell"));
  assert.equal(await host.inputValue(), "laptop3"); assert.match(await page.locator("#say").textContent(), /line for Linux/);
  await page.close();
});

await test("the 20 s refresh keeps the keyboard's place; a new page starts at its heading", async () => {
  const page = await signIn(); await open(page, "hosts");
  assert.equal(await page.evaluate(() => document.activeElement.id), "title");
  for (const sel of ['#main button[data-act="hostaudit"]', '#nav [data-tab="backups"]', "#t_hosts button.rowb"]) {
    await page.locator(sel).first().focus(); const before = await page.evaluate(() => document.activeElement.outerHTML);
    await page.evaluate(() => render()); assert.equal(await page.evaluate(() => document.activeElement.outerHTML), before, sel);
  }
  await page.close();
});

await test("phone: the menu opens, takes the focus and closes with Esc; closed, it cannot be tabbed into", async () => {
  const page = await signIn({ width: 390, height: 800 });
  const menu = page.getByRole("button", { name: "Menu" });
  assert.equal(await page.locator("#side").evaluate((e) => getComputedStyle(e).visibility), "hidden");
  await menu.click(); assert.equal(await menu.getAttribute("aria-expanded"), "true");
  await page.waitForFunction(() => document.querySelector("#nav").contains(document.activeElement));
  await page.keyboard.press("Escape"); assert.equal(await menu.getAttribute("aria-expanded"), "false");
  assert.ok(await menu.evaluate((e) => e === document.activeElement)); await page.close();
});

await browser.close(); py.stdin.end();
console.log(failed ? `browser: ${failed} FAILED` : "browser: all passed"); process.exit(failed ? 1 : 0);
