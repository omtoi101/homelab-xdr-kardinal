import test from "node:test";
import assert from "node:assert/strict";
import * as lib from "../web/lib.js";

const S = (over) => lib.cleanSettings(over);
const svc = (id, name, extra = {}) => ({ id, name, href: `https://${name.toLowerCase()}`, ...extra });
const groups = [
  { name: "Media", services: [svc("box:1", "A"), svc("box:2", "B", { description: "Music", host: "box" })] },
  { name: "Monitoring", services: [svc("gpu1:3", "Grafana (gpu1)", { host: "gpu1" })] },
  { name: "Other", services: [svc("own:d", "D")] },
];
const sections = lib.toSections(groups);

test("safeUrl accepts web addresses only", () => {
  assert.equal(lib.safeUrl("router.home.lan"), "https://router.home.lan/");
  assert.equal(lib.safeUrl("router:8080/x"), "https://router:8080/x");
  assert.equal(lib.safeUrl("http://1.2.3.4"), "http://1.2.3.4/");
  for (const bad of ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "", null, "https://"]) assert.equal(lib.safeUrl(bad), null, String(bad));
});

test("cleanSettings survives junk and drops unsafe links", () => {
  for (const junk of [null, 5, "x", [], { items: 3, links: "no", hidden: {}, theme: "neon", interval: 1 }]) assert.deepEqual(S(junk), { ...lib.DEFAULTS });
  const s = S({ theme: "dark", hidden: ["a", "a", 1], links: [{ name: "x", url: "javascript:alert(1)" }, { name: " ok ", url: "ok.lan" }, null] });
  assert.equal(s.theme, "dark");
  assert.deepEqual(s.hidden, ["a"]);
  assert.deepEqual(s.links, [{ id: "links/ok", name: "ok", url: "https://ok.lan/" }]);
  assert.deepEqual(S(s), s);
});

test("sections keep the server's order and drop what is unusable", () => {
  assert.deepEqual(sections.map((s) => [s.id, s.title, s.items.length]), [["Media", "Media", 2], ["Monitoring", "Monitoring", 1], ["Other", "Other", 1]]);
  assert.deepEqual(lib.toSections([{ name: "x", services: [{ name: "no id" }] }, { name: "empty" }, {}, null]), []);
  assert.deepEqual(lib.toSections({ error: 1 }), []);
});

test("arrange applies pins, order, hiding and new services", () => {
  const [a, b] = sections[0].items.map((i) => i.id);
  const out = lib.arrange(sections, S({ pinned: [b], sections: ["Monitoring"], hidden: ["Other"] }));
  assert.deepEqual(out.map((s) => s.id), ["pinned", "Monitoring", "Media"]);
  assert.deepEqual(out[2].items.map((i) => i.id), [a]);
  assert.deepEqual(lib.arrange(sections, S({ items: { [sections[0].id]: [b] } }))[0].items.map((i) => i.id), [b, a]);
  assert.equal(lib.arrange(sections, S({ hidden: [a, b] })).length, 2);
  assert.equal(lib.arrange(sections, S({ hidden: [a, b] }), { showHidden: true }).length, 3);
});

test("move by offset and in front of another", () => {
  assert.deepEqual(lib.move(["a", "b", "c"], "a", 1), ["b", "a", "c"]);
  assert.deepEqual(lib.move(["a", "b", "c"], "a", -1), ["a", "b", "c"]);
  assert.deepEqual(lib.move(["a", "b", "c"], "c", "a"), ["c", "a", "b"]);
  assert.deepEqual(lib.move(["a", "b", "c"], "a", null), ["b", "c", "a"]);
  assert.deepEqual(lib.move(["a"], "z", 1), ["a"]);
});

test("judge separates down, needs a look, and login pages", () => {
  const j = (m) => lib.judge(m).state;
  assert.equal(j({ status: 200, latency: 5 }), "up");
  assert.equal(j({ status: 401, latency: 5 }), "up");
  assert.equal(j({ status: 404 }), "warn");
  assert.equal(j({ status: 502 }), "down");
  assert.equal(j({ error: true }), "down");
  assert.equal(j(undefined), "none");
});

test("headline reads naturally", () => {
  const r = (name, state) => ({ name, state });
  assert.equal(lib.headline([r("A", "up")]).text, "Everything is running");
  assert.equal(lib.headline([r("A", "down"), r("B", "up")]).text, "A is down");
  assert.equal(lib.headline([r("A", "down"), r("B", "down")]).text, "A and B are down");
  assert.equal(lib.headline(["a", "b", "c", "d"].map((n) => r(n, "down"))).text, "4 services are down");
  assert.equal(lib.headline([r("A", "warn")]).note, "A needs a look.");
  assert.equal(lib.headline([r("A", "up"), r("B", "wait")]).text, "Checking your services");
  assert.equal(lib.headline([]).text, "No services to check");
});

test("formatting", () => {
  assert.equal(lib.formatBytes(6057533440), "6.1 GB");
  assert.equal(lib.formatBytes(999999), "1.0 MB");
  assert.equal(lib.formatBytes(0), "0 B");
  assert.equal(lib.formatBytes(undefined), "–");
  assert.equal(lib.formatUptime(274075), "3d 4h");
  assert.equal(lib.formatUptime(120), "2m");
});

test("search finds apps and builds engine addresses", () => {
  assert.equal(lib.findApps(sections, "music")[0].item.name, "B");
  assert.equal(lib.findApps(sections, "gpu1 graf")[0].item.name, "Grafana (gpu1)");
  assert.equal(lib.findApps(sections, "zzz").length, 0);
  const engine = lib.searchEngine(S({}), "https://searxng.home.lan/search?q=");
  assert.equal(engine.name, "SearXNG");
  assert.equal(lib.searchEngine(S({}), "").name, "DuckDuckGo");
  assert.equal(lib.searchUrl(engine, " a&b "), "https://searxng.home.lan/search?q=a%26b");
  assert.equal(lib.searchUrl(lib.searchEngine(S({ engine: "custom", engineUrl: "https://x.y/%s/go" })), "hi"), "https://x.y/hi/go");
});

test("icons: the server's own files, the public collection only for a bare name", () => {
  assert.deepEqual(lib.iconSources("").urls, []);
  assert.deepEqual(lib.iconSources("/icons/mdi-web.svg"), { mono: true, urls: ["/icons/mdi-web.svg"] });
  assert.deepEqual(lib.iconSources("/icons/grafana.png"), { mono: false, urls: ["/icons/grafana.png"] });
  assert.match(lib.iconSources("sonarr").urls[0], /^https:.*png\/sonarr\.png$/);
});

test("the page starts dark", () => assert.equal(S(null).theme, "dark"));

test("toMachines groups the agents' metrics and survives junk", () => {
  const s = (host, name, value, labels) => ({ metric: { __name__: name, host, ...labels }, value: [0, value] });
  const [a, b] = lib.toMachines({ data: { result: [
    s("b", "lab_host_up", "0"), s("b", "labxdr_agent_last_seen_seconds", "90"),
    s("a", "lab_host_up", "1"), s("a", "lab_host_memory_total_bytes", "10e9"), s("a", "lab_host_memory_available_bytes", "4e9"), s("a", "lab_host_cpu_ratio", "NaN"),
    s("a", "lab_host_disk_size_bytes", "100", { mount: "/" }), s("a", "lab_host_disk_free_bytes", "90", { mount: "/" }),
    s("a", "lab_host_disk_size_bytes", "100", { mount: "/data" }), s("a", "lab_host_disk_free_bytes", "5", { mount: "/data" }),
    s("audited-only", "labxdr_host_info", "1", { os: "x" }), { metric: {} }, s(undefined, "lab_host_up", "1"),
  ] } });
  assert.deepEqual([a.name, a.up, b.name, b.up, b.lastSeen], ["a", true, "b", false, 90]);
  assert.deepEqual(lib.machineSummary(a).map(([term, value]) => `${term} ${value}`), ["Memory 60%", "Fullest disk 95%"]);
  assert.deepEqual(lib.machineDetails(a).map(([term, value]) => `${term}: ${value}`), ["Memory: 4.0 GB free of 10 GB", "Disk /: 90 B free of 100 B", "Disk /data: 5 B free of 100 B"]);
  for (const junk of [null, {}, { data: { result: "x" } }]) assert.deepEqual(lib.toMachines(junk), []);
});
