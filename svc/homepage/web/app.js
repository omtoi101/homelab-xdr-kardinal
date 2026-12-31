import {
  ACCENTS, DEFAULTS, arrange, cleanSettings, findApps, formatUptime, headline,
  iconSources, judge, move, safeUrl, machineDetails, machineSummary,
  searchEngine, searchUrl, toMachines, toSections,
} from "./lib.js";

const $ = (id) => document.getElementById(id);
const STORE = "home.settings";
const CACHE = "home.services";
const root = document.documentElement;
const darkQuery = matchMedia("(prefers-color-scheme: dark)");

/** el("p.note", { title: "x" }, "text", child) – text is always set as text, never HTML. */
function el(spec, props = {}, ...children) {
  const [tag, ...classes] = spec.split(".");
  const node = document.createElement(tag);
  if (classes.length) node.className = classes.join(" ");
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node && typeof value === "boolean") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c != null && c !== false));
  return node;
}

const read = (key) => {
  try { return JSON.parse(localStorage.getItem(key)); } catch { return null; }
};
const write = (key, value) => {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; }
};

let page = read(CACHE)?.page ?? {}; // title, search engine and starting setup, from the settings file on the server
let settings = cleanSettings(read(STORE) ?? page.setup);
let sections = [];
let arranging = false;
let offline = false; // the server of this page is not answering
let lastCheck = null;
let round = 0;
const monitors = new Map(); // service id -> /api/check answer

async function api(path) {
  const response = await fetch(`/api/${path}`, { signal: AbortSignal.timeout(20000), cache: "no-store" });
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  return response.json();
}

/* ---------- state ---------- */

const shown = () => arrange(sections, settings);
const linkTarget = () => (settings.newTab ? { target: "_blank", rel: "noopener" } : {});

function statusOf(item) {
  if (offline) return { state: "none", label: "Not checked" };
  if (item.check && !monitors.has(item.id)) return { state: "wait", label: "Checking" };
  return judge(monitors.get(item.id));
}

function save(changes) {
  settings = cleanSettings({ ...settings, ...changes });
  if (!write(STORE, settings)) toast("This browser is blocking storage, so changes won't be kept");
}

/* ---------- rendering ---------- */

function applyLook() {
  const dark = settings.theme === "dark" || (settings.theme === "system" && darkQuery.matches);
  root.dataset.mode = dark ? "dark" : "light";
  root.dataset.accent = settings.accent;
  root.dataset.density = settings.density;
}

function icon(item) {
  const { mono, urls } = iconSources(item.icon);
  const letter = item.name.slice(0, 1).toUpperCase();
  const box = el("span.icon", { "aria-hidden": "true" }, letter);
  const attempt = (i) => {
    if (i >= urls.length) return;
    const img = el("img", { alt: "", src: urls[i] });
    img.addEventListener("error", () => { box.replaceChildren(letter); attempt(i + 1); });
    if (!mono) return box.replaceChildren(img);
    img.addEventListener("load", () => {
      const glyph = el("span.glyph");
      glyph.style.setProperty("--glyph", `url("${img.src}")`);
      box.replaceChildren(glyph);
    });
  };
  attempt(0);
  return box;
}

function tool(label, text, key, action, props = {}) {
  return el("button.tool", { type: "button", "aria-label": label, title: label, "data-key": key, onclick: action, ...props }, text);
}

function tile(item, section, index) {
  const isHidden = settings.hidden.includes(item.id);
  const isPinned = settings.pinned.includes(item.id);
  const href = safeUrl(item.href);
  const node = el(
    `div.tile${arranging && isHidden ? ".is-hidden" : ""}`,
    { "data-id": item.id, draggable: arranging ? "true" : null },
    el(href ? "a.tile-link" : "div.tile-link", href ? { href, ...linkTarget(), draggable: "false", tabindex: arranging ? "-1" : null } : {},
      icon(item),
      el("span.text", {},
        el("span.name", {}, item.name),
        settings.descriptions && item.description && el("span.about", {}, item.description))),
  );
  if (arranging) {
    node.append(el("div.tools", {},
      tool(`Move ${item.name} earlier`, "←", `${item.id}|back`, () => moveItem(section, item.id, -1), { disabled: index === 0 }),
      tool(`Move ${item.name} later`, "→", `${item.id}|on`, () => moveItem(section, item.id, 1), { disabled: index === section.items.length - 1 }),
      tool(`${isPinned ? "Unpin" : "Pin"} ${item.name}`, isPinned ? "Unpin" : "Pin", `${item.id}|pin`, () => toggle("pinned", item.id)),
      tool(`${isHidden ? "Show" : "Hide"} ${item.name}`, isHidden ? "Show" : "Hide", `${item.id}|hide`, () => toggle("hidden", item.id))));
  } else if (item.check) {
    node.append(el("button.state", { type: "button", onclick: () => openDetails(item) }, el("span.lamp"), el("span.state-text")));
  }
  return node;
}

function renderSections() {
  const focusKey = document.activeElement?.dataset?.key;
  const list = arrange(sections, settings, { showHidden: arranging });
  document.body.classList.toggle("is-arranging", arranging);
  $("arranging").hidden = !arranging;
  const movable = list.filter((s) => s.id !== "pinned");
  $("sections").replaceChildren(...list.map((section) => {
    const isHidden = settings.hidden.includes(section.id);
    const at = movable.indexOf(section);
    return el(`section.section${arranging && isHidden ? ".is-hidden" : ""}`, { "aria-label": section.id, "data-section": section.id },
      el("header", {},
        el("h2", {}, section.title),
        arranging && section.id !== "pinned" && el("div.tools", {},
          tool(`Move ${section.title} up`, "↑", `${section.id}|up`, () => moveSection(movable, section.id, -1), { disabled: at === 0 }),
          tool(`Move ${section.title} down`, "↓", `${section.id}|down`, () => moveSection(movable, section.id, 1), { disabled: at === movable.length - 1 }),
          tool(`${isHidden ? "Show" : "Hide"} ${section.title}`, isHidden ? "Show" : "Hide", `${section.id}|hide`, () => toggle("hidden", section.id)))),
      el("div.tiles", {}, ...section.items.map((item, i) => tile(item, section, i))));
  }));
  if (!list.length && sections.length)
    $("sections").append(el("p.alert", {}, "Every section is hidden. Open Customize, then “Arrange, pin or hide” to bring some back."));
  if (focusKey) {
    const buttons = [...document.querySelectorAll("[data-key]")];
    const same = buttons.find((b) => b.dataset.key === focusKey);
    const target = same?.disabled ? [...same.parentElement.children].find((b) => !b.disabled) : same;
    (target ?? $("done")).focus();
  }
  renderSwitch();
  renderStatus();
}

function renderSwitch() {
  const cages = new Map();
  for (const section of arrange(sections, { ...settings, pinned: [], links: [] }))
    for (const item of section.items)
      if (item.check) cages.set(item.host || "Added", [...(cages.get(item.host || "Added") ?? []), item]);
  $("switch").hidden = !settings.panel || !cages.size;
  $("switch").replaceChildren(...[...cages].map(([host, items]) =>
    el("div.cage", {},
      el("div.cage-ports", {}, ...items.map((item) =>
        el("a.port", { href: safeUrl(item.href), ...linkTarget(), tabindex: "-1", "data-port": item.id, "data-name": item.name }, el("i")))),
      el("div.cage-name", {}, host))));
}

function renderStatus() {
  const results = new Map();
  for (const item of shown().flatMap((s) => s.items))
    if (item.check) results.set(item.id, { name: item.name, ...statusOf(item) });
  for (const node of document.querySelectorAll("[data-port]")) node.dataset.state = results.get(node.dataset.port)?.state ?? "none";
  for (const node of document.querySelectorAll(".tile")) {
    const button = node.querySelector(".state");
    const result = results.get(node.dataset.id);
    if (!button || !result) continue;
    button.dataset.state = result.state;
    button.lastChild.textContent = result.state === "up" && !settings.latency ? "" : result.label;
    const word = { up: "up", warn: "needs a look", down: "down", wait: "being checked", none: "not checked" }[result.state];
    button.setAttribute("aria-label", `${result.name} is ${word}, ${result.label}. Show details`);
  }
  if (!sections.length) return;
  const { state, text, note } = offline ? { text: "Status unavailable", note: "" } : headline([...results.values()]);
  if ($("headline").textContent !== text) $("headline").textContent = text;
  $("note").textContent = note;
  const down = [...results.values()].filter((r) => r.state === "down").length;
  const title = page.title || "Home";
  document.title = state === "down" ? `(${down} down) ${title}` : title;
}

function renderChecked() {
  if (!lastCheck) return;
  const seconds = Math.round((Date.now() - lastCheck) / 1000);
  const text = seconds < 10 ? "Checked just now." : seconds < 60 ? "Checked less than a minute ago." : `Checked ${formatUptime(seconds)} ago.`;
  if ($("checked").textContent !== text) $("checked").textContent = text;
}

function renderClock() {
  const now = new Date();
  const hour12 = { 12: true, 24: false }[settings.clock];
  const time = now.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit", hour12 });
  const date = now.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" });
  if ($("clock").dataset.text !== date + time) {
    $("clock").dataset.text = date + time;
    $("clock").dateTime = now.toISOString();
    $("clock").replaceChildren(el("span", {}, date), el("b", {}, time));
  }
}

/* ---------- arranging ---------- */

function moveItem(section, id, where) {
  const ids = move(section.items.map((i) => i.id), id, where);
  if (section.id === "pinned") save({ pinned: [...ids, ...settings.pinned.filter((p) => !ids.includes(p))] });
  else save({ items: { ...settings.items, [section.id]: ids } });
  renderSections();
}

function moveSection(list, id, by) {
  save({ sections: move(list.map((s) => s.id), id, by) });
  renderSections();
}

function toggle(key, id) {
  const list = settings[key];
  const showing = key === "hidden" && list.includes(id);
  save({ [key]: list.includes(id) ? list.filter((x) => x !== id) : [...list, id] });
  renderSections();
  if (showing) checkSites(); // hidden services are not checked, so catch this one up
}

function setArranging(on) {
  arranging = on;
  closePanel();
  renderSections();
  if (on) $("done").focus();
  else $("customize").focus();
}

let dragged = null;
const dropTarget = (event) => {
  const over = event.target.closest?.(".tile");
  return dragged && over && over !== dragged && over.parentElement === dragged.parentElement ? over : null;
};
const clearDrop = () => document.querySelectorAll(".drop").forEach((n) => n.classList.remove("drop"));
$("sections").addEventListener("dragstart", (event) => {
  dragged = arranging ? event.target.closest?.(".tile") : null;
  if (!dragged) return;
  event.dataTransfer.effectAllowed = "move";
  event.dataTransfer.setData("text/plain", dragged.dataset.id);
  dragged.classList.add("dragging");
});
$("sections").addEventListener("dragover", (event) => {
  const over = dropTarget(event);
  clearDrop();
  if (!over) return;
  event.preventDefault();
  over.classList.add("drop");
});
$("sections").addEventListener("drop", (event) => {
  const over = dropTarget(event);
  if (!over) return;
  event.preventDefault();
  const id = over.closest("[data-section]").dataset.section;
  const section = arrange(sections, settings, { showHidden: true }).find((s) => s.id === id);
  const ids = section.items.map((i) => i.id);
  const forward = ids.indexOf(dragged.dataset.id) < ids.indexOf(over.dataset.id);
  const before = forward ? (ids[ids.indexOf(over.dataset.id) + 1] ?? null) : over.dataset.id;
  moveItem(section, dragged.dataset.id, before);
});
$("sections").addEventListener("dragend", () => {
  dragged?.classList.remove("dragging");
  dragged = null;
  clearDrop();
});

/* ---------- details ---------- */

function openDetails(item) {
  const fill = () => {
    const status = statusOf(item);
    const monitor = monitors.get(item.id);
    const rows = [
      ["Status", { up: "Up", warn: "Needs a look", down: "Down", wait: "Checking", none: "Not checked" }[status.state]],
      monitor && ["Response", monitor.status ? `${monitor.status} in ${Math.max(1, Math.round(monitor.latency ?? 0))} ms` : "No answer"],
      item.host && !item.personal && ["Runs on", item.host],
      item.href && ["Address", item.href.replace(/^https?:\/\//, "")],
      !item.personal && ["Id in the settings file", item.id],
    ].filter(Boolean);
    list.replaceChildren(...rows.flatMap(([term, value]) => [el("dt", {}, term), el("dd", {}, value)]));
  };
  const list = el("dl");
  const href = safeUrl(item.href);
  const pinned = settings.pinned.includes(item.id);
  $("details").replaceChildren(
    el("div.details-head", {}, icon(item), el("div", {}, el("h2", { id: "details-title" }, item.name), item.description && el("p", {}, item.description))),
    list,
    el("div.row", {},
      href && el("a.button.primary", { href, ...linkTarget() }, "Open"),
      el("button.button", { type: "button", onclick: () => { toggle("pinned", item.id); $("details").close(); toast(pinned ? `Unpinned ${item.name}` : `Pinned ${item.name}`); } }, pinned ? "Unpin" : "Pin"),
      el("button.button", { type: "button", onclick: () => $("details").close() }, "Close")));
  fill();
  $("details").showModal();
}
$("details").addEventListener("click", (event) => {
  if (event.target !== $("details")) return;
  const box = $("details").getBoundingClientRect();
  if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) $("details").close();
});

/* ---------- loading ---------- */

async function loadConfig() {
  let problem = "";
  try {
    const [groups, info] = await Promise.all([api("services"), api("page")]);
    if (!Array.isArray(groups)) throw new Error("unexpected answer");
    offline = false;
    const previous = JSON.stringify(sections);
    sections = toSections(groups);
    page = info;
    if (!read(STORE)) { settings = cleanSettings(page.setup); applyLook(); schedule(); } // this browser has no setup of its own
    write(CACHE, { groups, page });
    problem = [page.problem, page.hint, sections.length ? "" : "No services found yet."].filter(Boolean).join(" ");
    if (!sections.length) $("headline").textContent = "No services yet";
    if (previous !== JSON.stringify(sections)) renderSections();
  } catch {
    offline = true;
    const cached = read(CACHE);
    if (!sections.length && cached) {
      sections = toSections(cached.groups);
      renderSections();
    }
    renderStatus();
    $("machine").hidden = true;
    problem = sections.length
      ? "Live status is unavailable because the start page's server isn't answering. Your links below still work."
      : "Your services couldn't be loaded because the start page's server isn't answering. Check that its container is running, then choose Check now.";
    if (!sections.length) $("headline").textContent = "Services unavailable";
  }
  $("alert").textContent = problem;
  $("alert").hidden = !problem;
  renderPage();
}

/** What the settings file on the server decides. */
function renderPage() {
  $("brand").textContent = page.title || "Home";
  $("engine-default").textContent = searchEngine(DEFAULTS, page.search).name;
  if (!sections.length) document.title = page.title || "Home";
}

async function checkSites(all = false) {
  const mine = all ? ++round : round;
  const queue = shown().flatMap((s) => s.items).filter((i) => i.check && (all || !monitors.has(i.id)));
  const worker = async () => {
    for (let item = queue.shift(); item; item = queue.shift()) {
      const answer = await api(`check?${new URLSearchParams({ id: item.id })}`).catch(() => ({ error: true }));
      if (mine !== round) return;
      monitors.set(item.id, answer);
      renderStatus();
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
}

async function loadFleet() {
  const response = await fetch("/fleet", { signal: AbortSignal.timeout(20000), cache: "no-store" });
  if (!response.ok) throw new Error(`fleet answered ${response.status}`);
  return toMachines(await response.json());
}

/** Every machine with a lab agent. */
async function loadMachine() {
  if (!settings.machine || page.machines === false) return void ($("machine").hidden = true);
  const machines = await loadFleet().catch(() => []);
  const open = new Set([...$("machine").querySelectorAll("details[open]")].map((d) => d.dataset.host));
  const focused = document.activeElement?.closest?.("#machine details")?.dataset.host;
  $("machine").replaceChildren(
    el("h2", {}, "Machines"),
    ...machines.map((m) => machineRow(m, open.has(m.name))),
  );
  if (focused) [...$("machine").querySelectorAll("details")].find((d) => d.dataset.host === focused)?.querySelector("summary").focus({ preventScroll: true });
  $("machine").hidden = !settings.machine || !machines.length;
}

function machineRow(m, open) {
  const cells = (rows) => rows.map(([term, value, bar]) => el("div", {}, el("dt", {}, term), el("dd", {}, value, bar != null && meter(bar))));
  const seen = m.lastSeen != null ? `Offline, last seen ${formatUptime(m.lastSeen)} ago` : "Offline";
  return el("details.host", { open, "data-host": m.name, "data-up": String(m.up) },
    el("summary", {},
      el("span.host-name", {}, el("b", {}, m.name), el("small", {}, m.up ? m.os || "Online" : seen)),
      m.up && el("dl", {}, ...cells(machineSummary(m)))),
    !m.up && el("p.note", {}, "These are the last readings before it went offline."),
    el("dl.all", {}, ...cells(machineDetails(m))));
}

function meter(percent) {
  const bar = el(percent >= 90 ? "i.high" : "i");
  bar.style.width = `${Math.max(1, Math.min(100, percent))}%`;
  return el("div.meter", { "aria-hidden": "true" }, bar);
}

let running = null;
function refresh() {
  running ??= (async () => {
    $("refresh").textContent = "Checking…";
    await loadConfig();
    if (sections.length && !offline) {
      await Promise.all([checkSites(true), loadMachine()]);
      lastCheck = Date.now();
      renderChecked();
    }
  })().finally(() => {
    running = null;
    $("refresh").textContent = "Check now";
  });
  return running;
}

/* ---------- search ---------- */

let options = [];
let active = -1;

function openSearch(option) {
  if (settings.newTab) window.open(option.href, "_blank", "noopener");
  else location.href = option.href;
  $("q").value = "";
  showResults();
}

function setActive(index) {
  active = index;
  [...$("results").children].forEach((node, i) => {
    node.setAttribute("aria-selected", String(i === index));
    if (i === index) node.scrollIntoView({ block: "nearest" });
  });
  if (index >= 0) $("q").setAttribute("aria-activedescendant", `result-${index}`);
  else $("q").removeAttribute("aria-activedescendant");
}

function showResults() {
  const query = $("q").value.trim();
  const engine = searchEngine(settings, page.search);
  options = query
    ? [
        ...findApps(shown(), query).slice(0, 6).map(({ item, section }) => ({ label: item.name, hint: item.host || section.title, item, href: safeUrl(item.href) })),
        { label: `Search for “${query}”`, hint: engine.name, href: searchUrl(engine, query) },
      ].filter((o) => o.href)
    : [];
  $("results").replaceChildren(...options.map((option, i) =>
    el("div.result", { role: "option", id: `result-${i}`, onmousemove: () => active !== i && setActive(i), onclick: () => openSearch(option) },
      option.item && icon(option.item), el("span", {}, option.label), el("span", {}, option.hint))));
  $("results").hidden = !options.length;
  $("q").setAttribute("aria-expanded", String(options.length > 0));
  setActive(options.length ? 0 : -1);
}

$("q").addEventListener("input", showResults);
$("q").addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    if ($("results").hidden) $("q").blur();
    $("q").value = "";
    showResults();
  } else if ((event.key === "ArrowDown" || event.key === "ArrowUp") && options.length) {
    event.preventDefault();
    setActive((active + (event.key === "ArrowDown" ? 1 : -1) + options.length) % options.length);
  }
});
$("q").addEventListener("focus", () => $("q").value && showResults());
$("search").addEventListener("submit", (event) => {
  event.preventDefault();
  if (options[active]) openSearch(options[active]);
});
document.addEventListener("pointerdown", (event) => {
  if (!$("search").contains(event.target)) {
    $("results").hidden = true;
    $("q").setAttribute("aria-expanded", "false");
  }
});
document.addEventListener("keydown", (event) => {
  const typing = event.target.closest?.("input, select, textarea");
  if ($("details").open) return;
  if ((event.key === "/" && !typing && !event.ctrlKey && !event.metaKey) || (event.key.toLowerCase() === "k" && (event.ctrlKey || event.metaKey))) {
    event.preventDefault();
    $("q").focus();
    $("q").select();
  } else if (event.key === "Escape" && !typing?.matches("#q")) {
    if ($("panel").open) closePanel(true);
    else if (arranging) setArranging(false);
  }
});

/* ---------- customize panel ---------- */

function closePanel(refocus = false) {
  $("panel").close();
  $("customize").setAttribute("aria-expanded", "false");
  if (refocus) $("customize").focus();
}

function fillPanel() {
  for (const field of $("settings").elements) {
    if (!field.name) continue;
    if (field.type === "radio") field.checked = field.value === settings[field.name];
    else if (field.type === "checkbox") field.checked = settings[field.name];
    else field.value = String(settings[field.name]);
  }
  $("engine-url").hidden = settings.engine !== "custom";
  $("links").replaceChildren(...settings.links.map((link) =>
    el("li", {}, link.name, el("button.tool", { type: "button", "aria-label": `Remove ${link.name}`, onclick: () => removeLink(link) }, "Remove"))));
}

function redraw() {
  applyLook();
  renderClock();
  renderSections();
  fillPanel();
}

function removeLink(link) {
  save({ links: settings.links.filter((l) => l.id !== link.id), pinned: settings.pinned.filter((p) => p !== link.id) });
  redraw();
  $("add-link").elements.name.focus();
  toast(`Removed ${link.name}`);
}

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  $("toast").classList.add("on");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("toast").classList.remove("on"), 3500);
}

$("cables").append(...ACCENTS.map((name) => {
  const swatch = el("span");
  swatch.style.setProperty("--swatch", { blue: "#4d93d9", teal: "#35b3a6", violet: "#9a7fe6", pink: "#df6fa4", orange: "#e38a4e", grey: "#8fa5ad" }[name]);
  return el("label", { title: name[0].toUpperCase() + name.slice(1) }, el("input", { type: "radio", name: "accent", value: name, "aria-label": name }), swatch);
}));
$("customize").addEventListener("click", () => {
  if ($("panel").open) return closePanel();
  fillPanel();
  $("panel").show();
  $("customize").setAttribute("aria-expanded", "true");
});
$("panel").querySelector("[data-close]").addEventListener("click", () => closePanel(true));
$("settings").addEventListener("submit", (event) => event.preventDefault());
$("settings").addEventListener("change", ({ target }) => {
  const value = target.type === "checkbox" ? target.checked : target.name === "interval" ? Number(target.value) : target.value;
  if (target.name === "engineUrl" && value.trim() && !safeUrl(value.replaceAll("%s", "x"))) return toast("That search address isn't a web address");
  save({ [target.name]: value });
  applyLook();
  renderClock();
  renderSections();
  $("engine-url").hidden = settings.engine !== "custom";
  if (target.name === "machine") loadMachine();
  if (target.name === "interval") schedule();
});
$("arrange").addEventListener("click", () => setArranging(true));
$("done").addEventListener("click", () => setArranging(false));
$("refresh").addEventListener("click", refresh);

$("add-link").addEventListener("submit", (event) => {
  event.preventDefault();
  const { name, url } = $("add-link").elements;
  const href = safeUrl(url.value);
  const error = !name.value.trim() ? "Give the link a name." : !href ? "Enter a web address, such as router.home.lan." : "";
  $("link-error").textContent = error;
  $("link-error").hidden = !error;
  if (error) return (name.value.trim() ? url : name).focus();
  const added = name.value.trim();
  save({ links: [...settings.links, { id: `links/${Date.now()}`, name: added, url: href }] });
  $("add-link").reset();
  redraw();
  name.focus();
  toast(`Added ${added}`);
});

$("export").addEventListener("click", () => {
  const url = URL.createObjectURL(new Blob([JSON.stringify(settings, null, 2)], { type: "application/json" }));
  el("a", { href: url, download: "start-page-setup.json" }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast("Exported your setup");
});
$("import").addEventListener("click", () => $("import-file").click());
$("import-file").addEventListener("change", async () => {
  const [file] = $("import-file").files;
  $("import-file").value = "";
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    if (data?.v !== 1) throw new Error("not a setup file");
    settings = cleanSettings(data);
    save({});
    redraw();
    schedule();
    loadMachine();
    checkSites();
    toast("Imported your setup");
  } catch {
    toast("That file isn't a start page setup export");
  }
});
$("reset").addEventListener("click", () => {
  if (!confirm("Reset the page to its defaults? This removes your pins, order and links from this browser.")) return;
  settings = cleanSettings(page.setup);
  localStorage.removeItem(STORE);
  redraw();
  schedule();
  loadMachine();
  checkSites();
  toast("Reset to defaults");
});

/* ---------- start ---------- */

let timer;
function schedule() {
  clearInterval(timer);
  if (settings.interval) timer = setInterval(() => !document.hidden && !arranging && refresh(), settings.interval * 1000);
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && settings.interval && lastCheck && Date.now() - lastCheck > settings.interval * 1000) refresh();
});
darkQuery.addEventListener("change", applyLook);
addEventListener("storage", (event) => {
  if (event.key !== STORE) return;
  settings = cleanSettings(read(STORE) ?? page.setup);
  redraw();
  schedule();
});
setInterval(() => { renderClock(); renderChecked(); }, 1000);

applyLook();
renderPage();
renderClock();
schedule();
refresh();
