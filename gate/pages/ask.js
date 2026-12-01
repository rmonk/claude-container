// The gate loads this into ttyd's page. In ask mode the egress proxy holds requests to hosts
// its policy doesn't cover; this shows each such host in a card at the top right of the
// terminal, with buttons to allow or deny it once, for a while, or always. Cards don't take
// the keyboard: typing goes to the terminal until you click a button. The state comes from
// /auth/ask/events (see ask.go); a decision made in any tab clears the card everywhere.
(() => {
  const host = document.createElement("div");
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    :host { all: initial; }
    .stack { position: fixed; top: 12px; right: 12px; z-index: 2147483647; display: grid; gap: 8px;
             width: min(26rem, calc(100vw - 24px)); max-height: calc(100vh - 24px); overflow-y: auto;
             font: 14px/1.4 system-ui, sans-serif; color: #fff; color-scheme: dark; }
    .card { background: #111; border: 1px solid #555; border-radius: 8px; padding: 12px;
            box-shadow: 0 6px 24px #000a; display: grid; gap: 8px; }
    .host { font: 600 15px "JetBrains Mono", ui-monospace, monospace; overflow-wrap: anywhere; }
    .meta { color: #999; font-size: 12px; }
    .row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
    button { font: inherit; font-size: 13px; padding: 6px 4px; border-radius: 6px; cursor: pointer;
             border: 1px solid #fff; background: #fff; color: #000; font-weight: 600; }
    button.deny { background: transparent; color: #f88; border-color: #844; font-weight: 400; }
    button:disabled { opacity: .5; cursor: default; }
    button:focus-visible { outline: 2px solid #8af; outline-offset: 1px; }
    .error { color: #f88; font-size: 12px; }
    .error:empty { display: none; }
  </style><div class="stack" role="region" aria-label="Egress requests waiting for approval"></div>`;
  const stack = root.querySelector(".stack");
  const cards = new Map(); // host -> { el, deadline, count, meta }
  let state = { pending: [], temporary: 60 };
  let skew = 0; // proxy clock minus browser clock, in seconds
  const baseTitle = () => document.title.replace(/^\(\d+\) /, "");

  const span = (minutes) =>
    minutes % 1440 === 0 ? `${minutes / 1440}d` : minutes % 60 === 0 ? `${minutes / 60}h` : `${minutes}m`;

  const focusTerminal = () => document.querySelector(".xterm-helper-textarea")?.focus();

  const notify = (p) => {
    if (!document.hidden || !("Notification" in window) || Notification.permission !== "granted") return;
    try {
      const n = new Notification("claude wants to reach a new host", { body: p.host, tag: `ask-${p.host}` });
      n.onclick = () => { window.focus(); n.close(); };
    } catch {} // e.g. not a secure context
  };

  async function decide(card, hostName, action, scope) {
    card.querySelectorAll("button").forEach((b) => (b.disabled = true));
    card.querySelector(".error").textContent = "";
    // Ask once, from this click, so later questions can notify while the tab is hidden.
    if ("Notification" in window && Notification.permission === "default") Notification.requestPermission();
    try {
      const res = await fetch("/auth/ask/decide", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ host: hostName, action, scope }),
      });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `failed (${res.status})`);
    } catch (e) {
      card.querySelector(".error").textContent = e.message;
      card.querySelectorAll("button").forEach((b) => (b.disabled = false));
      return;
    }
    focusTerminal(); // the card goes when the proxy's new state arrives
  }

  function newCard(p) {
    const el = document.createElement("div");
    el.className = "card";
    el.setAttribute("role", "alertdialog");
    const name = document.createElement("div");
    name.className = "host";
    name.textContent = p.host;
    const meta = document.createElement("div");
    meta.className = "meta";
    const rows = [
      [["allow", "once", "Allow once"], ["allow", "temporary", ""], ["allow", "always", "Allow always"]],
      [["deny", "once", "Deny once"], ["deny", "temporary", ""], ["deny", "always", "Deny always"]],
    ];
    const timed = []; // the "temporary" buttons, relabelled when the policy's duration changes
    const error = document.createElement("div");
    error.className = "error";
    el.append(name, meta);
    for (const row of rows) {
      const div = document.createElement("div");
      div.className = "row";
      for (const [action, scope, label] of row) {
        const b = document.createElement("button");
        b.textContent = label;
        if (scope === "temporary") timed.push([b, action === "allow" ? "Allow" : "Deny"]);
        if (action === "deny") b.className = "deny";
        b.addEventListener("click", () => decide(el, p.host, action, scope));
        div.append(b);
      }
      el.append(div);
    }
    el.append(error);
    el.setAttribute("aria-label", `Allow claude to reach ${p.host}?`);
    return { el, meta, timed };
  }

  function tick() {
    const now = Date.now() / 1000 + skew;
    for (const [, c] of cards) {
      const left = Math.max(0, Math.round(c.deadline - now));
      const waiting = c.count === 1 ? "1 request waiting" : `${c.count} requests waiting`;
      c.meta.textContent = `${waiting}${c.clients ? ` from ${c.clients}` : ""} · refused in ${left}s unless allowed`;
    }
    const n = cards.size;
    const title = baseTitle();
    document.title = n && document.hidden ? `(${n}) ${title}` : title;
  }

  function render() {
    const seen = new Set();
    for (const p of state.pending || []) {
      seen.add(p.host);
      let c = cards.get(p.host);
      if (!c) {
        c = newCard(p);
        cards.set(p.host, c);
        stack.append(c.el);
        notify(p);
      }
      Object.assign(c, { deadline: p.deadline, count: p.count, clients: (p.clients || []).join(", ") });
      // A reload may change the duration while the card waits; the proxy applies the new one.
      for (const [b, verb] of c.timed) b.textContent = `${verb} ${span(state.temporary)}`;
    }
    for (const [h, c] of cards) {
      if (!seen.has(h)) {
        c.el.remove();
        cards.delete(h);
      }
    }
    tick();
  }

  function connect() {
    const es = new EventSource("/auth/ask/events");
    es.onmessage = (e) => {
      try {
        state = JSON.parse(e.data);
      } catch {
        return;
      }
      if (typeof state.now === "number") skew = state.now - Date.now() / 1000;
      render();
    };
    // A refused or failed stream (e.g. signed out) is closed for good; try again later.
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) setTimeout(connect, 30000);
    };
  }

  const start = () => {
    document.body.append(host);
    setInterval(tick, 1000);
    document.addEventListener("visibilitychange", tick);
    connect();
  };
  if (document.body) start();
  else document.addEventListener("DOMContentLoaded", start);
})();
