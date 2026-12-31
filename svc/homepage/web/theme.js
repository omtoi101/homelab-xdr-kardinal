// Runs before first paint so a saved theme never flashes.
(() => {
  const root = document.documentElement;
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem("home.settings")) || {}; } catch { /* use defaults */ }
  const dark = saved.theme !== "light" && (saved.theme !== "system" || matchMedia("(prefers-color-scheme: dark)").matches);
  root.dataset.mode = dark ? "dark" : "light";
  if (/^[a-z]+$/.test(saved.accent)) root.dataset.accent = saved.accent;
  if (saved.density === "compact") root.dataset.density = "compact";
})();
