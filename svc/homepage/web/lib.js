// Pure helpers: no DOM, no network. Covered by tests/lib.test.mjs.

export const ACCENTS = ["blue", "teal", "violet", "pink", "orange", "grey"];

export const DEFAULTS = Object.freeze({
  v: 1,
  theme: "dark",
  accent: "blue",
  density: "comfortable",
  descriptions: true,
  latency: true,
  panel: true,
  machine: true,
  clock: "auto",
  newTab: true,
  engine: "default",
  engineUrl: "",
  interval: 60,
  sections: [],
  items: {},
  hidden: [],
  pinned: [],
  links: [],
});

const CHOICES = {
  theme: ["system", "light", "dark"],
  accent: ACCENTS,
  density: ["comfortable", "compact"],
  clock: ["auto", "12", "24"],
  engine: ["default", "duckduckgo", "google", "custom"],
  interval: [30, 60, 300, 0],
};

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const strings = (v) => (Array.isArray(v) ? [...new Set(v.filter((x) => typeof x === "string"))] : []);

/** Returns a normalised http(s) URL, or null when the text is not one. */
export function safeUrl(text) {
  if (typeof text !== "string" || !text.trim()) return null;
  let value = text.trim();
  if (!/^[a-z][a-z0-9+.-]*:/i.test(value) || /^[^/:]+:\d+(\/|$)/.test(value)) value = `https://${value}`;
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

/** Turns anything (old storage, an imported file) into valid settings. */
export function cleanSettings(raw) {
  const out = structuredClone(DEFAULTS);
  if (!isObject(raw)) return out;
  for (const [key, allowed] of Object.entries(CHOICES)) if (allowed.includes(raw[key])) out[key] = raw[key];
  for (const key of ["descriptions", "latency", "panel", "machine", "newTab"])
    if (typeof raw[key] === "boolean") out[key] = raw[key];
  if (typeof raw.engineUrl === "string" && safeUrl(raw.engineUrl.replaceAll("%s", "x"))) out.engineUrl = raw.engineUrl.trim();
  out.sections = strings(raw.sections);
  out.hidden = strings(raw.hidden);
  out.pinned = strings(raw.pinned);
  if (isObject(raw.items))
    out.items = Object.fromEntries(Object.entries(raw.items).map(([key, list]) => [key, strings(list)]));
  if (Array.isArray(raw.links))
    for (const link of raw.links) {
      const url = isObject(link) && safeUrl(link.url);
      if (!url || typeof link.name !== "string" || !link.name.trim()) continue;
      const id = typeof link.id === "string" && link.id ? link.id : `links/${link.name.trim()}`;
      if (!out.links.some((l) => l.id === id)) out.links.push({ id, name: link.name.trim().slice(0, 60), url });
    }
  return out;
}

/** Turns the /api/services answer into sections. Every service brings its own lasting id. */
export function toSections(groups) {
  return (Array.isArray(groups) ? groups : [])
    .filter((g) => typeof g?.name === "string")
    .map((g) => ({ id: g.name, title: g.name, items: (g.services ?? []).filter((s) => s?.name && s.id) }))
    .filter((g) => g.items.length);
}

/** Saved ids first, in their saved order; anything new keeps its config order at the end. */
export function sortBySaved(list, saved = []) {
  const rank = new Map(saved.map((id, i) => [id, i]));
  return list
    .map((item, i) => [item, rank.get(item.id) ?? saved.length + i])
    .sort((a, b) => a[1] - b[1])
    .map(([item]) => item);
}

/** Applies order, pins, personal links and (unless arranging) hiding. */
export function arrange(sections, settings, { showHidden = false } = {}) {
  const hidden = new Set(settings.hidden);
  const pinned = new Set(settings.pinned);
  const all = [...sections];
  if (settings.links.length)
    all.push({
      id: "links",
      title: "My links",
      items: settings.links.map((l) => ({ id: l.id, name: l.name, href: l.url, host: "My links", personal: true })),
    });
  const pins = all.flatMap((s) => s.items).filter((i) => pinned.has(i.id));
  const visible = (id) => showHidden || !hidden.has(id);
  const result = sortBySaved(all, settings.sections)
    .filter((s) => visible(s.id))
    .map((s) => ({ ...s, items: sortBySaved(s.items.filter((i) => !pinned.has(i.id) && visible(i.id)), settings.items[s.id]) }))
    .filter((s) => s.items.length);
  const shownPins = pins.filter((i) => visible(i.id));
  if (shownPins.length)
    result.unshift({ id: "pinned", title: "Pinned", items: sortBySaved(shownPins, settings.pinned) });
  return result;
}

/** Moves an id by an offset, or directly in front of another id (null for the end). */
export function move(ids, id, where) {
  const from = ids.indexOf(id);
  if (from < 0) return [...ids];
  const rest = ids.filter((x) => x !== id);
  if (typeof where === "number") rest.splice(Math.max(0, Math.min(rest.length, from + where)), 0, id);
  else {
    const at = where === null ? -1 : rest.indexOf(where);
    rest.splice(at < 0 ? rest.length : at, 0, id);
  }
  return rest;
}

/**
 * One state per service. 401/403 mean the app is up and wants a login; other 4xx mean
 * something answered but not with a page; 5xx or no answer means it is down.
 */
export function judge(answer) {
  if (!answer) return { state: "none", label: "Not checked" };
  const code = Number(answer.status);
  if (answer.error || !code) return { state: "down", label: "No answer" };
  if (code >= 500) return { state: "down", label: `Error ${code}` };
  if (code >= 400 && code !== 401 && code !== 403) return { state: "warn", label: `Answers ${code}` };
  return { state: "up", label: answer.latency != null ? `${Math.max(1, Math.round(answer.latency))} ms` : "Up" };
}

export function joinNames(names) {
  if (names.length < 2) return names[0] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

/** The sentence at the top of the page. */
export function headline(results) {
  const by = (state) => results.filter((r) => r.state === state).map((r) => r.name);
  const [down, warn, waiting] = [by("down"), by("warn"), by("wait")];
  const checked = results.filter((r) => r.state !== "none" && r.state !== "wait").length;
  const warnText = warn.length > 3 ? `${warn.length} services need` : `${joinNames(warn)} ${warn.length === 1 ? "needs" : "need"}`;
  const note = warn.length ? `${warnText} a look.` : "";
  if (down.length) {
    const who = down.length > 3 ? `${down.length} services are` : `${joinNames(down)} ${down.length === 1 ? "is" : "are"}`;
    return { state: "down", text: `${who} down`, note };
  }
  if (waiting.length) return { state: "wait", text: "Checking your services", note: "" };
  if (!checked) return { state: "none", text: "No services to check", note: "" };
  if (warn.length) return { state: "warn", text: "Nothing is down", note };
  return { state: "up", text: "Everything is running", note: "" };
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "–";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let value = bytes;
  let unit = 0;
  while (value >= 999.5 && unit < units.length - 1) [value, unit] = [value / 1000, unit + 1];
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

export function formatUptime(seconds) {
  if (!Number.isFinite(seconds)) return "–";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  return h ? `${h}h ${m}m` : `${m}m`;
}

/** Apps matching every typed word; name-prefix matches come first. */
export function findApps(sections, query) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const score = (item, section) => {
    const name = item.name.toLowerCase();
    const text = `${name} ${item.description ?? ""} ${section.id} ${item.host ?? ""} ${item.href ?? ""}`.toLowerCase();
    if (!words.every((w) => text.includes(w))) return -1;
    if (name.startsWith(words[0])) return 3;
    if (name.split(/[\s(-]+/).some((part) => part.startsWith(words[0]))) return 2;
    return name.includes(words[0]) ? 1 : 0;
  };
  return sections
    .flatMap((section) => section.items.map((item) => ({ item, section, score: item.href ? score(item, section) : -1 })))
    .filter((r) => r.score >= 0)
    .sort((a, b) => b.score - a.score);
}

const ENGINES = {
  duckduckgo: { name: "DuckDuckGo", url: "https://duckduckgo.com/?q=" },
  google: { name: "Google", url: "https://www.google.com/search?q=" },
};

export function searchEngine(settings, pageDefault) {
  if (ENGINES[settings.engine]) return ENGINES[settings.engine];
  if (settings.engine === "custom" && settings.engineUrl)
    return { name: new URL(settings.engineUrl.replaceAll("%s", "x")).hostname, url: settings.engineUrl };
  const url = safeUrl(pageDefault);
  if (!url) return ENGINES.duckduckgo;
  const host = new URL(url).hostname;
  return { name: host.startsWith("searxng.") ? "SearXNG" : host, url };
}

export function searchUrl(engine, query) {
  const q = encodeURIComponent(query.trim());
  return engine.url.includes("%s") ? engine.url.replaceAll("%s", q) : engine.url + q;
}

/** Where an icon can be loaded from. The server names a file of its own ("/icons/x.png"); a bare name is one it does not
 * have, sent only when the settings file allows the public icon collection. */
export function iconSources(icon) {
  if (!icon) return { mono: false, urls: [] };
  if (/^(https?:\/\/|\/)/.test(icon)) return { mono: /\/mdi-[^/]+\.svg$/.test(icon), urls: [icon] };
  const mdi = icon.match(/^mdi-([a-z0-9-]+)$/i);
  if (mdi) return { mono: true, urls: [`https://cdn.jsdelivr.net/npm/@mdi/svg@7/svg/${mdi[1]}.svg`] };
  const file = /\.(png|svg|webp)$/i.test(icon) ? icon : `${icon}.png`;
  return { mono: false, urls: [`https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/${file.split(".").pop().toLowerCase()}/${encodeURIComponent(file)}`] };
}

const FLEET_FIELDS = {
  lab_host_cpu_ratio: "cpu", lab_host_load1: "load", lab_host_memory_total_bytes: "memTotal", lab_host_memory_available_bytes: "memFree",
  lab_host_swap_total_bytes: "swapTotal", lab_host_swap_free_bytes: "swapFree", lab_host_uptime_seconds: "uptime",
  lab_host_processes: "processes", lab_host_threads: "threads", lab_host_containers: "containers", lab_host_failed_units: "failedUnits",
  lab_host_oom_kills_total: "oomKills", labxdr_agent_last_seen_seconds: "lastSeen",
};
// metric -> [list, label that names the entry, field]
const FLEET_LISTS = {
  lab_host_disk_size_bytes: ["disks", "mount", "size"], lab_host_disk_free_bytes: ["disks", "mount", "free"],
  lab_host_temperature_celsius: ["temps", "sensor", "celsius"],
  lab_host_network_receive_bytes_per_second: ["network", "iface", "down"], lab_host_network_transmit_bytes_per_second: ["network", "iface", "up"],
  lab_host_disk_read_bytes_per_second: ["io", "device", "read"], lab_host_disk_write_bytes_per_second: ["io", "device", "write"],
  lab_gpu_utilization_ratio: ["gpus", "gpu", "load"], lab_gpu_temperature_celsius: ["gpus", "gpu", "celsius"],
  lab_gpu_memory_used_bytes: ["gpus", "gpu", "memUsed"], lab_gpu_memory_total_bytes: ["gpus", "gpu", "memTotal"],
  lab_gpu_power_watts: ["gpus", "gpu", "watts"], lab_gpu_fan_ratio: ["gpus", "gpu", "fan"],
};
const machine = (name) => ({ name, up: true, os: "", disks: [], temps: [], network: [], io: [], gpus: [] });

/** Turns a Prometheus answer with the lab agents' metrics into one entry per machine, by name. */
export function toMachines(answer) {
  const machines = new Map();
  const result = answer?.data?.result;
  for (const { metric, value } of Array.isArray(result) ? result : []) {
    const number = Number(value?.[1]);
    if (!metric?.host || !Number.isFinite(number)) continue;
    if (!machines.has(metric.host)) machines.set(metric.host, { ...machine(metric.host), up: false });
    const host = machines.get(metric.host);
    const name = metric.__name__;
    if (name === "lab_host_up") host.up = number === 1;
    else if (name === "labxdr_host_info") host.os = metric.os ?? "";
    else if (FLEET_FIELDS[name]) host[FLEET_FIELDS[name]] = number;
    else if (FLEET_LISTS[name]) {
      const [list, label, field] = FLEET_LISTS[name];
      const id = metric[label] ?? "";
      let entry = host[list].find((e) => e.id === id);
      if (!entry) host[list].push((entry = { id, name: list === "gpus" ? metric.name || "GPU" : id }));
      entry[field] = number;
    }
  }
  // A host the lab has only audited, never measured, has nothing to show.
  return [...machines.values()].filter((m) => m.lastSeen != null || m.memTotal != null).sort((a, b) => a.name.localeCompare(b.name));
}

const used = (total, free) => (total > 0 && free != null ? 100 * (1 - free / total) : null);
const degrees = (value) => `${Math.round(value)} °C`;
const percent = (ratio) => `${Math.round(100 * ratio)}%`;
const space = (total, free) => `${formatBytes(free)} free of ${formatBytes(total)}`;

/** The few numbers on a machine's row: [term, value, percent for the bar]. */
export function machineSummary(m) {
  const disks = m.disks.map((d) => ({ ...d, used: used(d.size, d.free) })).filter((d) => d.used != null).sort((a, b) => b.used - a.used);
  const hottest = Math.max(...m.temps.map((t) => t.celsius ?? -Infinity));
  const gpu = m.gpus.filter((g) => g.load != null).sort((a, b) => b.load - a.load)[0];
  const memory = used(m.memTotal, m.memFree);
  return [
    m.cpu != null && ["CPU", percent(m.cpu), 100 * m.cpu],
    memory != null && ["Memory", `${Math.round(memory)}%`, memory],
    disks.length && [disks.length > 1 ? "Fullest disk" : "Disk", `${Math.round(disks[0].used)}%`, disks[0].used],
    gpu && ["GPU", percent(gpu.load), 100 * gpu.load],
    Number.isFinite(hottest) && ["Temperature", degrees(hottest)],
  ].filter(Boolean);
}

/** Everything known about a machine: [term, value, percent for the bar]. */
export function machineDetails(m) {
  const rows = [];
  const add = (term, value, bar) => rows.push([term, value, bar]);
  const rate = (value) => `${formatBytes(value ?? 0)}/s`;
  if (m.uptime != null) add("Running for", formatUptime(m.uptime));
  if (m.load != null) add("Load (1 min)", m.load.toFixed(2));
  if (m.memTotal != null && m.memFree != null) add("Memory", space(m.memTotal, m.memFree), used(m.memTotal, m.memFree));
  if (m.swapTotal > 0 && m.swapFree != null) add("Swap", space(m.swapTotal, m.swapFree), used(m.swapTotal, m.swapFree));
  for (const d of m.disks) if (d.size > 0 && d.free != null) add(`Disk ${d.name}`, space(d.size, d.free), used(d.size, d.free));
  m.gpus.forEach((g) => {
    const facts = [g.load != null && `${percent(g.load)} busy`, g.celsius != null && degrees(g.celsius), g.watts != null && `${Math.round(g.watts)} W`, g.fan != null && `fan ${percent(g.fan)}`];
    add(g.name, facts.filter(Boolean).join(", ") || "–");
    if (g.memTotal > 0 && g.memUsed != null) add(`${g.name} memory`, space(g.memTotal, g.memTotal - g.memUsed), (100 * g.memUsed) / g.memTotal);
  });
  for (const t of m.temps) if (t.celsius != null) add(`Temperature ${t.name}`, degrees(t.celsius));
  for (const n of m.network) add(`Network ${n.name}`, `${rate(n.down)} in, ${rate(n.up)} out`);
  for (const d of m.io) add(`Disk activity ${d.name}`, `${rate(d.read)} read, ${rate(d.write)} written`);
  if (m.processes != null) add("Processes", `${m.processes}${m.threads != null ? ` (${m.threads} threads)` : ""}`);
  if (m.containers != null) add("Containers", String(m.containers));
  if (m.failedUnits != null) add("Failed units", String(m.failedUnits));
  if (m.oomKills != null) add("Out-of-memory kills", String(m.oomKills));
  return rows;
}
