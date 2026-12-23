// Seul script de l'interface (CSP : script-src 'self') : impression des rapports, cases du bloatware.
document.addEventListener("DOMContentLoaded", () => {
  const b = document.getElementById("print");
  if (b) b.addEventListener("click", () => window.print());
});

document.addEventListener("DOMContentLoaded", () => {
  const boxes = () => document.querySelectorAll('input[name="pkg"][data-in]:not([disabled])');
  document.querySelectorAll("input[data-group]").forEach((g) => g.addEventListener("change", () => {
    document.querySelectorAll(`input[data-in="${g.dataset.group}"]:not([disabled])`).forEach((b) => { b.checked = g.checked; });
  }));
  const safe = document.getElementById("check-safe");
  if (safe) safe.addEventListener("click", () => boxes().forEach((b) => { if (b.dataset.removal === "delete") b.checked = true; }));
  const none = document.getElementById("check-none");
  if (none) none.addEventListener("click", () => boxes().forEach((b) => { b.checked = false; }));
});
