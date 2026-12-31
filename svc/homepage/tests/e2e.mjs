// Browser tests against a mocked backend. Needs Chromium and playwright-core:
//   npm i --no-save playwright-core && node tests/e2e.mjs
// CHROMIUM=/path/to/chromium and SHOTS=/some/dir are optional.
import assert from "node:assert/strict";
import { readFile, writeFile, mkdtemp } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { extname, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL("../web/", import.meta.url));
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2", ".webmanifest": "application/manifest+json" };
const server = createServer(async (req, res) => {
  const file = normalize(req.url === "/" ? "/index.html" : new URL(req.url, "http://x").pathname);
  await readFile(join(web, file)).then((body) => res.writeHead(200, { "content-type": types[extname(file)] }).end(body), () => res.writeHead(404).end());
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const { chromium } = createRequire(process.env.PLAYWRIGHT_FROM ?? import.meta.url)("playwright-core");
const base = `http://127.0.0.1:${server.address().port}`;
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? "/usr/bin/chromium" });

const svc = (host, name, extra = {}) => ({ id: `${host}:${name}`, name, host, href: `https://${name.toLowerCase().replaceAll(" ", "")}.home.lan`, check: true, icon: "/icons/mdi-web.svg", ...extra });
const SERVICES = [
  { name: "Media", services: [svc("box", "Music", { description: "Songs" }), svc("box", "Files"), svc("box", "Photos")] },
  { name: "Development", services: [svc("gpu1", "Git", { icon: "/icons/forgejo.png" }), svc("gpu1", "Broken"), svc("gpu1", "Odd API")] },
  { name: "Other", services: [svc("", "Router", { check: false, icon: "" })] },
];
const PAGE = { title: "My lab", search: "https://searxng.home.lan/search?q=", setup: {}, machines: true, iconsFromCdn: false, problem: "", hint: "" };

const series = (host, name, value, labels = {}) => ({ metric: { __name__: name, host, ...labels }, value: [0, String(value)] });
const FLEET = { status: "success", data: { result: [
  series("gpu1", "lab_host_up", 1), series("gpu1", "labxdr_host_info", 1, { os: "Debian 13" }), series("gpu1", "labxdr_agent_last_seen_seconds", 20),
  series("gpu1", "lab_host_cpu_ratio", 0.42), series("gpu1", "lab_host_memory_total_bytes", 32e9), series("gpu1", "lab_host_memory_available_bytes", 8e9),
  series("gpu1", "lab_host_disk_size_bytes", 1e12, { mount: "/" }), series("gpu1", "lab_host_disk_free_bytes", 5e10, { mount: "/" }),
  series("gpu1", "lab_gpu_utilization_ratio", 0.9, { gpu: "0", name: "RTX 4050" }), series("gpu1", "lab_gpu_temperature_celsius", 71, { gpu: "0", name: "RTX 4050" }),
  series("desktop", "lab_host_up", 0), series("desktop", "labxdr_agent_last_seen_seconds", 7200), series("desktop", "lab_host_cpu_ratio", 0.1),
  series("a-very-long-machine-name-that-has-to-wrap.home.lan", "lab_host_up", 1), series("a-very-long-machine-name-that-has-to-wrap.home.lan", "lab_host_memory_total_bytes", 1e9),
] } };

async function open({ down = false, services = SERVICES, settings, viewport = { width: 1280, height: 900 }, scheme = "dark", context, fleet = FLEET, info = PAGE } = {}) {
  const ctx = context ?? (await browser.newContext({ viewport, colorScheme: scheme, acceptDownloads: true }));
  const page = await ctx.newPage();
  const state = { down, services, fleet, info, codes: { Broken: 502, "Odd API": 404, Git: 401 }, calls: [] };
  page.problems = [];
  page.state = state;
  page.on("pageerror", (e) => page.problems.push(e.message));
  page.on("console", (m) => m.type() === "error" && !/Failed to load resource/.test(m.text()) && page.problems.push(m.text()));
  await page.route(/\/(api\/|fleet$)/, (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace("/api/", "");
    state.calls.push(url.pathname + url.search);
    if (state.down) return route.fulfill({ status: 502 });
    const body = {
      services: state.services,
      page: state.info,
      check: { status: state.codes[url.searchParams.get("id")?.split(":")[1]] ?? 200, latency: 12.3 },
      "/fleet": state.fleet,
    }[path];
    return route.fulfill({ json: body });
  });
  if (settings) await page.addInitScript((s) => localStorage.getItem("home.settings") ?? localStorage.setItem("home.settings", s), JSON.stringify(settings));
  await page.goto(base);
  if (!down) await page.waitForFunction(() => document.querySelector("#checked").textContent.includes("Checked"));
  return page;
}
const names = (page, section) => page.locator(`[data-section="${section}"] .name`).allTextContents();
const saved = (page) => page.evaluate(() => JSON.parse(localStorage.getItem("home.settings")));
const MEDIA = "Media";

const tests = {
  async "shows services, states, machines and the page's own title"() {
    const page = await open();
    assert.equal(await page.textContent("#headline"), "Broken is down");
    assert.equal(await page.textContent("#note"), "Odd API needs a look.");
    assert.equal(await page.title(), "(1 down) My lab");
    assert.equal(await page.textContent("#brand"), "My lab");
    assert.equal(await page.evaluate(() => document.documentElement.dataset.mode), "dark");
    assert.deepEqual(await names(page, MEDIA), ["Music", "Files", "Photos"]);
    assert.equal(await page.locator('.state[data-state="up"]').count(), 4);
    assert.equal(await page.locator(".port").count(), 6);
    assert.deepEqual(await page.locator(".cage-name").allTextContents(), ["box", "gpu1"]);
    const link = page.locator('[data-id="gpu1:Git"] a');
    assert.equal(await link.getAttribute("href"), "https://git.home.lan/");
    assert.equal(await link.getAttribute("target"), "_blank");
    return page;
  },
  async "dark even on a light device, until the person picks another theme"() {
    const page = await open({ scheme: "light" });
    assert.equal(await page.evaluate(() => document.documentElement.dataset.mode), "dark");
    return page;
  },
  async "the server's starting setup: used until this browser has its own, and again after a reset"() {
    const page = await open({ info: { ...PAGE, setup: { v: 1, pinned: ["gpu1:Git"], accent: "teal" } } });
    assert.deepEqual(await names(page, "pinned"), ["Git"]);
    assert.equal(await page.evaluate(() => document.documentElement.dataset.accent), "teal");
    assert.equal(await saved(page), null);
    await page.click("#customize");
    await page.check('[name=accent][value=pink]');
    await page.reload();
    await page.waitForSelector(".tile");
    assert.equal(await page.evaluate(() => document.documentElement.dataset.accent), "pink");
    page.on("dialog", (d) => d.accept());
    await page.click("#customize");
    await page.click("#reset");
    assert.equal(await page.evaluate(() => document.documentElement.dataset.accent), "teal");
    return page;
  },
  async "an empty lab says what to do; a broken settings file says what is wrong"() {
    const page = await open({ services: [], info: { ...PAGE, hint: "No host has reported yet." }, down: true });
    page.state.down = false;
    await page.click("#refresh");
    await page.waitForFunction(() => document.querySelector("#headline").textContent === "No services yet");
    assert.match(await page.textContent("#alert"), /No host has reported yet.*No services found yet/);
    page.state.services = SERVICES;
    page.state.info = { ...PAGE, problem: "The settings file has a problem." };
    await page.click("#refresh");
    await page.waitForSelector(".tile");
    assert.match(await page.textContent("#alert"), /settings file has a problem/);
    return page;
  },
  async "machines: every host, details, offline, open state kept"() {
    const page = await open();
    const hosts = () => page.locator("#machine details").evaluateAll((all) => all.map((d) => d.dataset.host));
    assert.deepEqual(await hosts(), ["a-very-long-machine-name-that-has-to-wrap.home.lan", "desktop", "gpu1"]);
    const gpu1 = page.locator('#machine [data-host="gpu1"]');
    assert.match(await gpu1.locator("summary").textContent(), /Debian 13.*CPU42%.*Memory75%.*Disk95%.*GPU90%/);
    assert.equal(await gpu1.locator("summary .high").count(), 2);
    const fill = await gpu1.locator("summary .meter").first().evaluate((bar) => bar.firstChild.getBoundingClientRect().width / bar.getBoundingClientRect().width);
    assert.ok(Math.abs(fill - 0.42) < 0.02, `CPU bar is filled to ${fill}`);
    assert.match(await page.locator('[data-host="desktop"] summary').textContent(), /Offline, last seen 2h 0m ago$/);
    await gpu1.locator("summary").focus();
    await page.keyboard.press("Enter");
    assert.match(await gpu1.locator(".all").innerText(), /50 GB free of 1.0 TB[^]*90% busy, 71 °C/);
    page.state.fleet = { data: { result: [...FLEET.data.result, series("box", "lab_host_up", 1), series("box", "lab_host_cpu_ratio", 0.77), series("box", "lab_host_memory_total_bytes", 1)] } };
    await page.click("#refresh");
    await page.waitForFunction(() => document.querySelector('[data-host="box"]')?.textContent.includes("77%"));
    assert.equal((await hosts()).filter((h) => h === "box").length, 1);
    assert.equal(await gpu1.getAttribute("open"), "");
    return page;
  },
  async "machines: no readings, or switched off by the lab: no list"() {
    const none = await open({ fleet: { data: { result: [] } } });
    assert.equal(await none.isVisible("#machine"), false);
    const page = await open({ info: { ...PAGE, machines: false } });
    assert.equal(await page.isVisible("#machine"), false);
    assert.equal(page.state.calls.includes("/fleet"), false);
    return page;
  },
  async "check now notices recovery and config edits"() {
    const page = await open();
    page.state.codes = {};
    page.state.services = [...SERVICES, { name: "new", services: [svc("x", "Fresh")] }];
    await page.click("#refresh");
    await page.waitForFunction(() => document.querySelector("#headline").textContent === "Everything is running");
    assert.deepEqual(await names(page, "new"), ["Fresh"]);
    assert.equal(await page.title(), "My lab");
    return page;
  },
  async "details: answer, machine, id for the settings file, pin"() {
    const page = await open();
    await page.click('[data-id="box:Music"] .state');
    assert.match(await page.textContent("#details"), /200 in 12 ms.*Runs onbox.*Id in the settings filebox:Music/);
    await page.click("#details >> text=Pin");
    assert.deepEqual(await names(page, "pinned"), ["Music"]);
    assert.equal(await page.locator("#details").isVisible(), false);
    return page;
  },
  async "search: slash key, app match, web fallback, escape"() {
    const page = await open();
    await page.evaluate(() => { window.open = (url) => { window.opened = url; }; });
    await page.keyboard.press("/");
    await page.keyboard.type("mus");
    assert.match(await page.locator(".result").first().textContent(), /Music/);
    await page.keyboard.press("Enter");
    assert.equal(await page.evaluate(() => window.opened), "https://music.home.lan/");
    await page.fill("#q", "cats & dogs");
    await page.keyboard.press("Enter");
    assert.equal(await page.evaluate(() => window.opened), "https://searxng.home.lan/search?q=cats%20%26%20dogs");
    await page.fill("#q", "mus");
    await page.keyboard.press("ArrowDown");
    assert.equal(await page.getAttribute("#q", "aria-activedescendant"), "result-1");
    await page.keyboard.press("Escape");
    assert.equal(await page.inputValue("#q"), "");
    return page;
  },
  async "appearance settings apply at once and survive a reload"() {
    const page = await open();
    await page.click("#customize");
    await page.check('[name=theme][value=light]');
    await page.check('[name=accent][value=pink]');
    await page.check('[name=density][value=compact]');
    await page.uncheck("[name=panel]");
    await page.uncheck("[name=machine]");
    await page.uncheck("[name=descriptions]");
    await page.uncheck("[name=newTab]");
    const check = async () => {
      assert.deepEqual(await page.evaluate(() => ({ ...document.documentElement.dataset })), { mode: "light", accent: "pink", density: "compact" });
      assert.equal(await page.isVisible("#switch"), false);
      assert.equal(await page.isVisible("#machine"), false);
      assert.equal(await page.locator("text=Songs").count(), 0);
      assert.equal(await page.locator(".tile-link").first().getAttribute("target"), null);
    };
    await check();
    await page.reload();
    await page.waitForSelector(".tile");
    await check();
    await page.click("#customize");
    await page.keyboard.press("Escape");
    assert.equal(await page.isVisible("#panel"), false);
    return page;
  },
  async "arrange: move, pin, hide, show, sections, keyboard focus"() {
    const page = await open();
    await page.click("#customize");
    await page.click("#arrange");
    await page.click('[aria-label="Move Music later"]');
    assert.deepEqual(await names(page, MEDIA), ["Files", "Music", "Photos"]);
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute("aria-label")), "Move Music later");
    await page.click('[aria-label="Hide Broken"]');
    await page.click('[aria-label="Pin Git"]');
    await page.click('[aria-label="Move Development up"]');
    await page.click("#done");
    assert.deepEqual(await names(page, "Development"), ["Odd API"]);
    assert.deepEqual(await names(page, "pinned"), ["Git"]);
    assert.equal(await page.textContent("#headline"), "Nothing is down");
    assert.deepEqual(await page.locator(".section").evaluateAll((n) => n.map((x) => x.dataset.section)), ["pinned", "Development", MEDIA, "Other"]);
    await page.reload();
    await page.waitForSelector(".tile");
    assert.deepEqual(await names(page, MEDIA), ["Files", "Music", "Photos"]);
    await page.click("#customize");
    await page.click("#arrange");
    await page.click('[aria-label="Show Broken"]');
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => document.querySelector("#headline").textContent === "Broken is down");
    return page;
  },
  async "arrange: drag and drop both ways"() {
    const page = await open();
    await page.click("#customize");
    await page.click("#arrange");
    const t = (n) => page.locator(`[data-id="box:${n}"]`);
    await t("Music").dragTo(t("Photos"));
    assert.deepEqual(await names(page, MEDIA), ["Files", "Photos", "Music"]);
    await t("Music").dragTo(t("Files"));
    assert.deepEqual(await names(page, MEDIA), ["Music", "Files", "Photos"]);
    await t("Music").dragTo(page.locator('[data-id="gpu1:Git"]'));
    assert.deepEqual(await names(page, MEDIA), ["Music", "Files", "Photos"]);
    return page;
  },
  async "personal links: add, reject bad address, remove"() {
    const page = await open();
    await page.click("#customize");
    await page.fill("#add-link [name=name]", "<b>Router</b>");
    await page.fill("#add-link [name=url]", "javascript:alert(1)");
    await page.click("text=Add link");
    assert.equal(await page.isVisible("#link-error"), true);
    await page.fill("#add-link [name=url]", "router.home.lan");
    await page.click("text=Add link");
    assert.deepEqual(await names(page, "links"), ["<b>Router</b>"]);
    await page.click('[aria-label="Remove <b>Router</b>"]');
    assert.equal(await page.locator('[data-section="links"]').count(), 0);
    return page;
  },
  async "export, reset, import round trip and bad files"() {
    const page = await open({ settings: { theme: "light", pinned: ["gpu1:Git"] } });
    const dir = await mkdtemp(join(tmpdir(), "home-"));
    await page.click("#customize");
    const [download] = await Promise.all([page.waitForEvent("download"), page.click("#export")]);
    await download.saveAs(join(dir, "s.json"));
    assert.equal(JSON.parse(await readFile(join(dir, "s.json"))).theme, "light");
    page.on("dialog", (d) => d.accept());
    await page.click("#reset");
    assert.deepEqual(await saved(page), null);
    await writeFile(join(dir, "bad.json"), "nope");
    await page.setInputFiles("#import-file", join(dir, "bad.json"));
    await page.waitForSelector("text=isn't a start page setup export");
    await page.setInputFiles("#import-file", join(dir, "s.json"));
    await page.waitForSelector('[data-section="pinned"]');
    assert.equal((await saved(page)).theme, "light");
    return page;
  },
  async "backend down: explains, keeps cached links, recovers"() {
    const page = await open({ down: true });
    await page.waitForSelector("#alert:not([hidden])");
    assert.equal(await page.textContent("#headline"), "Services unavailable");
    page.state.down = false;
    await page.click("#refresh");
    await page.waitForFunction(() => document.querySelector("#headline").textContent === "Broken is down");
    assert.equal(await page.isVisible("#alert"), false);
    page.state.down = true;
    await page.reload();
    await page.waitForSelector("#alert:not([hidden])");
    assert.equal(await page.locator(".tile").count(), 7);
    assert.match(await page.textContent("#alert"), /links below still work/);
    assert.equal(await page.textContent("#headline"), "Status unavailable");
    return page;
  },
  async "corrupt storage does not break the page"() {
    const page = await open({ settings: { items: 5, hidden: "x", theme: 9, links: [{}] } });
    assert.equal(await page.locator(".tile").count(), 7);
    return page;
  },
  async "no sideways scrolling, 320px to 1920px"() {
    for (const width of [320, 390, 768, 1024, 1920]) {
      const page = await open({ viewport: { width, height: 800 } });
      for (const step of [null, "#customize", "#arrange"]) {
        if (step) await page.click(step);
        const over = await page.evaluate(() => {
          const limit = document.documentElement.clientWidth;
          return [...document.querySelectorAll("body *")].filter((n) => n.getClientRects().length && n.getBoundingClientRect().right > limit + 16 && !n.closest(".skip,.toast")).map((n) => n.className).slice(0, 3);
        });
        assert.deepEqual(over, [], `${width}px after ${step}`);
      }
      await page.context().close();
    }
  },
  async "text contrast is at least 4.5 in both themes and every accent"() {
    const page = await open();
    const bad = await page.evaluate(() => {
      const lum = (c) => { const [r, g, b] = c.match(/\w\w/g).map((h) => parseInt(h, 16) / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
      const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
      const out = [];
      for (const mode of ["light", "dark"]) for (const accent of ["blue", "teal", "violet", "pink", "orange", "grey"]) {
        Object.assign(document.documentElement.dataset, { mode, accent });
        const v = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
        for (const [a, b] of [["--ink", "--page"], ["--soft", "--page"], ["--soft", "--tile"], ["--accent", "--page"], ["--on-accent", "--accent"], ["--warn-text", "--tile"], ["--down-text", "--tile"], ["--down-text", "--sheet"], ["--face-soft", "--face"]])
          if (ratio(v(a), v(b)) < 4.5) out.push(`${mode} ${accent} ${a} on ${b}: ${ratio(v(a), v(b)).toFixed(2)}`);
      }
      return out;
    });
    assert.deepEqual(bad, []);
    return page;
  },
};

let failed = 0;
for (const [name, run] of Object.entries(tests)) {
  try {
    const page = await run();
    if (page) assert.deepEqual(page.problems, [], "console errors");
    console.log(`ok    ${name}`);
  } catch (error) {
    failed++;
    console.log(`FAIL  ${name}\n      ${error.message.split("\n").slice(0, 12).join("\n      ")}`);
  }
}
await browser.close();
server.close();
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
