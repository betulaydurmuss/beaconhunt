// Panel controller: data loading, live stream, hash routing and pages.
"use strict";

(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const SEV = { critical: "#ff4d6a", high: "#ff8f3d", medium: "#ffd24d", low: "#4db8ff", info: "#6b8a84" };
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const PORT_COLORS = ["#39ff9f", "#3ad6ff", "#ffb020", "#ff8f3d", "#a98bff", "#ff4d6a", "#4db8ff", "#6b8a84"];
  const WEIGHTS = { skew: 0.2, dispersion: 0.35, coverage: 0.25, size: 0.2 };

  const token = (() => {
    const q = new URLSearchParams(location.search).get("token");
    try {
      if (q) sessionStorage.setItem("beaconhunt.token", q);
      return q || sessionStorage.getItem("beaconhunt.token") || "";
    } catch {
      return q || "";
    }
  })();

  const state = { meta: null, summary: null, beacons: [], techs: null, conns: [], rate: new Array(36).fill(0) };

  // ---------- helpers ----------
  async function api(path) {
    const u = new URL(path, location.origin);
    if (token) u.searchParams.set("token", token);
    const r = await fetch(u, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  }

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const n = v => Number(v || 0).toLocaleString("en-US");
  const when = t => new Date(t).toLocaleString("en-GB", { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const clock = t => new Date(t).toLocaleTimeString("en-GB");
  const bytes = v => {
    v = Number(v || 0);
    if (v < 1024) return `${Math.round(v)} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1073741824) return `${(v / 1048576).toFixed(1)} MB`;
    return `${(v / 1073741824).toFixed(2)} GB`;
  };
  const pct = v => `${Math.round(v * 100)}%`;
  const dest = b => b.host || b.dst;
  const keyOf = c => `${c.src}>${c.host || c.dst}:${c.port}`;
  const color = b => (b.allowed ? SEV.info : SEV[b.severity] || SEV.info);
  const sev = (s, allowed) => `<span class="sev" data-c="${allowed ? SEV.info : SEV[s] || SEV.info}">${allowed ? "allowed" : esc(s)}</span>`;
  const meter = (v, c) => `<div class="meter"><div class="track"><span data-c="${c}" data-w="${Math.round(v * 100)}%"></span></div><b>${v.toFixed(2)}</b></div>`;
  const techTags = b => (b.techniques || []).map(t => `<a class="tag" href="#/attack" title="${esc(t.name)}">${esc(t.id)}</a>`).join("");

  // CSP forbids inline style attributes, so dynamic styling goes through
  // data attributes and the CSSOM.
  function hydrate(root) {
    $$("[data-c]", root).forEach(el => el.style.setProperty("--c", el.dataset.c));
    $$("[data-w]", root).forEach(el => { el.style.width = el.dataset.w; });
    return root;
  }

  function empty(title, text) {
    return `<div class="empty">
      <svg viewBox="0 0 170 70" fill="none" stroke-linecap="round" stroke-linejoin="round">
        <path d="M4 40h40l6-24 8 44 8-30 5 10h90" stroke="#39ff9f" stroke-opacity=".35" stroke-width="2"/>
        <path d="M4 40h160" stroke="#39ff9f" stroke-opacity=".12" stroke-dasharray="2 5"/>
        <circle cx="150" cy="40" r="5" stroke="#39ff9f" stroke-width="2"/>
      </svg>
      <b>${esc(title)}</b><span>${esc(text)}</span></div>`;
  }

  const beaconByKey = () => new Map(state.beacons.map(b => [b.key, b]));

  // ---------- tooltip & toasts ----------
  const tip = {
    el: $("#tip"),
    show(ev, html) {
      this.el.innerHTML = html;
      this.el.classList.add("on");
      const r = this.el.getBoundingClientRect();
      let x = ev.clientX + 14, y = ev.clientY + 14;
      if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 14;
      if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 14;
      this.el.style.left = x + "px";
      this.el.style.top = y + "px";
    },
    hide() { this.el.classList.remove("on"); },
  };

  function toast(b) {
    const stack = $("#toasts");
    const a = document.createElement("a");
    a.className = "toast";
    a.href = `#/beacon/${encodeURIComponent(b.id)}`;
    a.innerHTML = `<i class="stripe" data-c="${color(b)}"></i><div><b>New beacon</b> ${sev(b.severity)}<p>${esc(b.summary)}</p></div>`;
    hydrate(a);
    stack.prepend(a);
    while (stack.children.length > 3) stack.lastChild.remove();
    setTimeout(() => { a.classList.add("out"); setTimeout(() => a.remove(), 400); }, 6500);
  }

  // ---------- chrome ----------
  function chrome() {
    const s = state.summary;
    if (!s) return;
    const risk = $("#risk-pill");
    risk.querySelector("b").textContent = s.risk;
    risk.style.setProperty("--rc", s.risk >= 92 ? SEV.critical : s.risk >= 85 ? SEV.high : s.risk >= 75 ? SEV.medium : "#39ff9f");
    $("#span-chip").textContent = s.conns ? `${when(s.from).slice(0, 13)} to ${when(s.to).slice(0, 13)}` : "no traffic yet";
    const hot = state.beacons.filter(b => !b.allowed && (b.severity === "critical" || b.severity === "high")).length;
    $("#nav-beacons").textContent = hot;
    $("#nav-beacons").hidden = !hot;
    if (state.meta) $("#mode").textContent = `${state.meta.mode} · ${state.meta.version}`;
  }

  function rateTick() {
    state.rate.push(0);
    state.rate.shift();
    Viz.sparkline($("#rate-spark"), state.rate, "#39ff9f");
    $("#rate-text").textContent = `${state.rate.slice(-12).reduce((a, b) => a + b, 0)} conns / min`;
  }

  // ---------- pages ----------
  const pages = {};
  let current = null;

  pages.overview = {
    title: "Overview",
    sub: "Outbound rhythm at a glance: what calls home, how often, and how regularly",
    async render(view) {
      const s = state.summary;
      const by = s.by_severity || {};
      const smax = Math.max(1, ...SEV_ORDER.map(k => by[k] || 0));
      const riskColor = s.risk >= 92 ? SEV.critical : s.risk >= 85 ? SEV.high : s.risk >= 75 ? SEV.medium : "#39ff9f";
      const top = state.beacons.filter(b => !b.allowed).slice(0, 5);
      const tl = s.timeline || [];
      view.innerHTML = `
        <div class="grid g-hero">
          <div class="card scope-card">
            <div class="scope-top"><div class="card-head" style-reset><h2>Pulse monitor</h2></div><a class="btn" href="#/scope">open scope</a></div>
            <div class="scope-stage"><canvas id="mini-scope" aria-label="Recent check-ins of the top beacons"></canvas></div>
          </div>
          <div class="card">
            <div class="card-head"><h2>Risk</h2><span class="hint">best beacon score</span></div>
            <div class="ring"><svg id="risk-ring"></svg></div>
            <div class="sev-list">${SEV_ORDER.map(k => `
              <div class="sev-row"><span>${k}</span><div class="bar"><span data-c="${SEV[k]}" data-w="${((by[k] || 0) / smax) * 100}%"></span></div><b>${by[k] || 0}</b></div>`).join("")}
            </div>
          </div>
        </div>
        <div class="grid g-kpi mt">
          ${kpi("Connections", s.conns, "#3ad6ff", "k-conns", `${n(s.lines)} records read`)}
          ${kpi("Conversations", s.pairs, "#a98bff", "k-pairs", `${n(s.candidates)} had enough check-ins`)}
          ${kpi("Beacons", state.beacons.filter(b => !b.allowed).length, "#39ff9f", "k-beacons", `${state.beacons.filter(b => b.allowed).length} more allowlisted`)}
          ${kpi("Internal hosts", s.hosts, "#ffb020", "k-hosts", `${n(s.dests)} destinations`)}
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-head"><h2>Traffic</h2><span class="hint"><span class="tag">all</span> <span class="tag" data-c="#39ff9f">beacon</span></span></div><svg class="chart" id="traffic"></svg></div>
          <div class="card"><div class="card-head"><h2>Destination ports</h2></div>
            <div class="donut-wrap"><svg id="ports"></svg><div class="legend">${(s.ports || []).map((p, i) => `
              <div class="legend-item"><i data-c="${PORT_COLORS[i % PORT_COLORS.length]}"></i>${p.port}<b>${n(p.conns)}</b></div>`).join("")}</div></div>
          </div>
        </div>
        <div class="grid g-2e mt">
          <div class="card"><div class="card-head"><h2>Strongest beacons</h2><a class="hint" href="#/beacons">all beacons</a></div>
            ${top.length ? top.map(b => `
              <a class="bmini" href="#/beacon/${encodeURIComponent(b.id)}" data-c="${color(b)}">
                <i class="stripe"></i>
                <div><div class="ttl">${esc(dest(b))}:${b.port}</div><div class="meta">${esc(b.src)} every ${Viz.fmtSpan(b.period * 1000)}, jitter ${pct(b.jitter)}</div></div>
                <div class="sc">${b.score.total.toFixed(3)}</div>
              </a>`).join("") : empty("No beacons", "Nothing calls home on a schedule.")}
          </div>
          <div class="card"><div class="card-head"><h2>Live connections</h2><a class="hint" href="#/conns">connection log</a></div><div class="feed" id="feed"></div></div>
        </div>`;
      $$("[style-reset]", view).forEach(el => { el.style.margin = "0"; el.removeAttribute("style-reset"); });
      hydrate(view);
      Viz.ring($("#risk-ring"), s.risk, riskColor);
      Viz.sparkline($("#k-conns"), tl.map(b => b.conns), "#3ad6ff");
      Viz.sparkline($("#k-pairs"), tl.map(b => b.conns - b.beacon), "#a98bff");
      Viz.sparkline($("#k-beacons"), state.beacons.filter(b => !b.allowed).slice(0, 14).map(b => b.score.total * 100), "#39ff9f", { bars: true });
      Viz.sparkline($("#k-hosts"), (s.top_hosts || []).slice(0, 16).map(h => h.conns), "#ffb020", { bars: true });
      Viz.traffic($("#traffic"), tl, tip);
      Viz.donut($("#ports"), (s.ports || []).map((p, i) => ({ value: p.conns, color: PORT_COLORS[i % PORT_COLORS.length] })));
      this.renderFeed();

      const data = await api("/api/scope?n=5&window=10m");
      const cv = $("#mini-scope");
      if (!cv) return;
      const scope = new Viz.Scope(cv, { rowH: 52, labelW: 250, onSelect: t => { location.hash = `#/beacon/${encodeURIComponent(t.id)}`; } });
      scope.setData(data, state.meta.live);
      scope.start();
      this.scope = scope;
      return () => scope.stop();
    },
    renderFeed() {
      const feed = $("#feed");
      if (!feed) return;
      const keys = beaconByKey();
      feed.innerHTML = state.conns.slice(0, 11).map(c => feedRow(c, keys)).join("");
      hydrate(feed);
    },
    live(u) {
      for (const c of u.conns || []) this.scope?.add(keyOf(c), c.time);
      this.renderFeed();
    },
  };

  function kpi(label, value, c, id, delta) {
    return `<div class="card kpi"><div class="label"><i data-c="${c}"></i>${label}</div>
      <div class="value">${n(value)}</div><div class="delta">${delta}</div><svg class="spark" id="${id}"></svg></div>`;
  }

  function feedRow(c, keys) {
    const b = keys.get(keyOf(c));
    const hit = b && !b.allowed;
    return `<div class="feed-row ${hit ? "hit" : ""}" ${hit ? `data-c="${color(b)}"` : ""}><span class="t">${clock(c.time)}</span>
      <span>${esc(c.src)} &rarr; <span class="dst">${esc(c.host || c.dst)}:${c.port}</span></span><span class="t">${bytes(c.bytes_out)}</span></div>`;
  }

  pages.scope = {
    title: "Scope",
    sub: "Every beacon as a trace: pulses are check-ins, dashed ghosts are the next one due",
    win: "15m",
    async render(view) {
      view.innerHTML = `
        <div class="card scope-card">
          <div class="scope-top">
            <div class="seg" id="win">${["5m", "15m", "1h", "6h"].map(w => `<button data-v="${w}" class="${w === this.win ? "on" : ""}">${w}</button>`).join("")}</div>
            <span class="hint" id="scope-hint"></span>
          </div>
          <div class="scope-stage"><canvas id="scope" aria-label="Oscilloscope of beacon check-ins"></canvas></div>
        </div>
        <div class="card flush mt"><div class="card-head"><h2>Schedule</h2><span class="hint">last call seen and when the next one is due</span></div><div id="due"></div></div>`;
      $("#win").addEventListener("click", e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.win = b.dataset.v;
        $$("#win button").forEach(x => x.classList.toggle("on", x === b));
        this.load();
      });
      this.scope = new Viz.Scope($("#scope"), {
        rowH: 60, labelW: 320,
        onSelect: t => { location.hash = `#/beacon/${encodeURIComponent(t.id)}`; },
        onHover: t => {
          $("#scope-hint").textContent = t ? `${t.src} → ${t.dst}:${t.port}  ·  ${t.times.length} calls in view  ·  click for detail` : this.hint;
        },
      });
      await this.load();
      this.scope.start();
      return () => this.scope.stop();
    },
    async load() {
      const data = await api(`/api/scope?n=14&window=${this.win}`);
      this.scope?.setData(data, state.meta.live);
      this.hint = `${state.meta.live ? "live" : "static"} · ${this.win} window · ${data.tracks.length} beacon${data.tracks.length === 1 ? "" : "s"}`;
      const hint = $("#scope-hint");
      if (hint) hint.textContent = this.hint;
      const due = $("#due");
      if (!due) return;
      const keys = beaconByKey();
      due.innerHTML = data.tracks.length ? `<table class="tbl"><thead><tr><th>Beacon</th><th>Severity</th><th class="num">Period</th><th class="num">Calls in view</th><th>Last call</th><th>Next due</th></tr></thead><tbody>
        ${data.tracks.map(t => {
          const last = t.times.at(-1), b = keys.get(t.key) || {};
          const next = last ? new Date(+new Date(last) + t.period * 1000) : null;
          return `<tr class="click" data-id="${esc(t.id)}"><td class="mono">${esc(t.src)} &rarr; ${esc(t.dst)}:${t.port}</td><td>${sev(t.severity, t.allowed)}</td>
            <td class="num">${Viz.fmtSpan(t.period * 1000)}</td><td class="num">${t.times.length}</td>
            <td class="mono dim">${last ? clock(last) : "outside window"}</td><td class="mono">${next ? clock(next) : "-"}${next && b.jitter ? ` <span class="dim">&plusmn;${Viz.fmtSpan(b.jitter * t.period * 1000)}</span>` : ""}</td></tr>`;
        }).join("")}</tbody></table>` : empty("No beacons", "Nothing to schedule yet.");
      hydrate(due);
      $$("tr.click", due).forEach(tr => tr.addEventListener("click", () => { location.hash = `#/beacon/${encodeURIComponent(tr.dataset.id)}`; }));
    },
    live(u) { for (const c of u.conns || []) this.scope?.add(keyOf(c), c.time); },
    refresh() { this.load(); },
  };

  pages.rhythm = {
    title: "Rhythm map",
    sub: "Every conversation with enough check-ins: period against jitter, sized by check-ins",
    render(view) {
      const pts = state.summary.rhythm || [];
      const flagged = pts.filter(p => p.beacon && !p.allowed).length;
      view.innerHTML = `
        <div class="grid g-side">
          <div class="card"><div class="card-head"><h2>Period and jitter</h2><span class="hint">${n(pts.length)} scored conversations</span></div><svg class="chart tall" id="rhythm"></svg></div>
          <div class="card prose">
            <h2>Reading the map</h2>
            <p>Software that calls home on a timer lands in the green band at the top: a steady interval and little spread around it. People browsing land lower and to the left, because their gaps are short and irregular.</p>
            <p>Jitter here is the median absolute deviation of the gaps divided by their median, so a single missed check-in does not move a point.</p>
            <dl class="kv mt">
              <dt>flagged beacons</dt><dd>${flagged}</dd>
              <dt>allowlisted</dt><dd>${pts.filter(p => p.allowed).length}</dd>
              <dt>below threshold</dt><dd>${pts.filter(p => !p.beacon).length}</dd>
            </dl>
            <div class="legend mt">${["critical", "high", "medium", "low"].map(k => `<div class="legend-item"><i data-c="${SEV[k]}"></i>${k}</div>`).join("")}
              <div class="legend-item"><i data-c="#4f6f68"></i>allowlisted</div><div class="legend-item"><i data-c="#2c4a44"></i>not a beacon</div></div>
          </div>
        </div>`;
      hydrate(view);
      Viz.rhythm($("#rhythm"), pts, { tip, onSelect: p => { location.hash = `#/beacon/${encodeURIComponent(p.id)}`; } });
    },
    refresh() { if (current === this) render(); },
  };

  pages.beacons = {
    title: "Beacons",
    sub: "Conversations whose rhythm looks machine-made, strongest first",
    floor: "low",
    allowed: false,
    q: "",
    render(view, arg) {
      if (arg) this.q = decodeURIComponent(arg);
      view.innerHTML = `
        <div class="toolbar">
          <div class="seg" id="floor">${["low", "medium", "high", "critical"].map(k => `<button data-v="${k}" class="${k === this.floor ? "on" : ""}">${k === "low" ? "all" : k + "+"}</button>`).join("")}</div>
          <input class="input" id="q" placeholder="filter by host, destination or technique" value="${esc(this.q)}">
          <label class="check"><input type="checkbox" id="allowed" ${this.allowed ? "checked" : ""}> show allowlisted</label>
        </div>
        <div class="card flush"><div class="scroll" id="btable"></div></div>`;
      $("#floor").addEventListener("click", e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.floor = b.dataset.v;
        $$("#floor button").forEach(x => x.classList.toggle("on", x === b));
        this.table();
      });
      $("#q").addEventListener("input", e => { this.q = e.target.value.trim(); this.table(); });
      $("#allowed").addEventListener("change", e => { this.allowed = e.target.checked; this.table(); });
      this.table();
    },
    table() {
      const el = $("#btable");
      if (!el) return;
      const floor = SEV_ORDER.indexOf(this.floor), q = this.q.toLowerCase();
      const rows = state.beacons.filter(b =>
        (b.allowed ? this.allowed : SEV_ORDER.indexOf(b.severity) <= floor) &&
        (!q || [b.src, b.dst, b.host, String(b.port), ...(b.techniques || []).map(t => t.id)].join(" ").toLowerCase().includes(q)));
      el.innerHTML = rows.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Source</th><th>Destination</th><th class="num">Period</th><th class="num">Jitter</th><th class="num">Check-ins</th><th class="num">Out / call</th><th>Score</th><th>Techniques</th></tr></thead><tbody>
        ${rows.map(b => `<tr class="click ${b.allowed ? "allowed" : ""}" data-id="${esc(b.id)}">
          <td>${sev(b.severity, b.allowed)}</td><td class="mono">${esc(b.src)}</td>
          <td class="mono">${esc(dest(b))}:${b.port}${b.host ? `<div class="dim">${esc(b.dst)}</div>` : ""}</td>
          <td class="num">${Viz.fmtSpan(b.period * 1000)}</td><td class="num">${pct(b.jitter)}</td><td class="num">${n(b.checkins)}</td>
          <td class="num">${bytes(b.bytes_out)}</td><td>${meter(b.score.total, color(b))}</td><td><div class="tags">${techTags(b)}</div></td></tr>`).join("")}
        </tbody></table>` : empty("No beacons match", "Loosen the severity floor or clear the filter.");
      hydrate(el);
      $$("tr.click", el).forEach(tr => tr.addEventListener("click", e => { if (!e.target.closest("a")) location.hash = `#/beacon/${encodeURIComponent(tr.dataset.id)}`; }));
    },
    refresh() { this.table(); },
  };

  pages.beacon = {
    title: "Beacon",
    sub: "Why this conversation scored the way it did",
    nav: "beacons",
    async render(view, id) {
      view.innerHTML = `<div class="card">${empty("Loading", "Fetching the conversation.")}</div>`;
      let b;
      try {
        b = await api(`/api/beacons/${encodeURIComponent(id)}`);
      } catch {
        view.innerHTML = `<a class="back" href="#/beacons">&larr; beacons</a><div class="card">${empty("Not found", "This conversation is no longer in the window.")}</div>`;
        return;
      }
      const c = color(b);
      const parts = [
        ["skew", "Skew", "Gaps are symmetric around their median (Bowley skewness)."],
        ["dispersion", "Dispersion", "Gaps are tight around their median (MAD / median)."],
        ["coverage", "Coverage", "Check-ins cover the whole observed span evenly."],
        ["size", "Size", "Bytes sent per check-in barely change."],
      ];
      view.innerHTML = `
        <a class="back" href="#/beacons">&larr; all beacons</a>
        <div class="card">
          <div class="detail-head">
            <div class="ring"><svg id="b-ring"></svg></div>
            <div>${sev(b.severity, b.allowed)} <span class="tags" style-inline>${techTags(b)}</span>
              <h2>${esc(b.src)} &rarr; ${esc(dest(b))}:${b.port}</h2><p>${esc(b.summary)}</p></div>
            <div class="tags">${b.techniques.map((t, i) => `<a class="btn" href="${esc(b.technique_urls[i])}" target="_blank" rel="noopener noreferrer">${esc(t.id)} &nearr;</a>`).join("")}</div>
          </div>
          <div class="stats4">
            <div class="stat"><span>period</span><b>${Viz.fmtSpan(b.period * 1000)}</b></div>
            <div class="stat"><span>jitter</span><b>${pct(b.jitter)}</b></div>
            <div class="stat"><span>check-ins</span><b>${n(b.checkins)}</b></div>
            <div class="stat"><span>out / in per call</span><b>${bytes(b.bytes_out)} / ${bytes(b.bytes_in)}</b></div>
            <div class="stat"><span>active for</span><b>${Viz.fmtSpan(new Date(b.last) - new Date(b.first))}</b></div>
          </div>
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-head"><h2>Interval histogram</h2><span class="hint">gaps between check-ins</span></div><svg class="chart mid" id="hist"></svg></div>
          <div class="card"><div class="card-head"><h2>Score breakdown</h2><span class="hint">weighted into ${b.score.total.toFixed(3)}</span></div>
            <div class="score-bars">${parts.map(([k, label, text]) => `
              <div class="sbar"><div class="top"><span>${label}<em>weight ${WEIGHTS[k]}</em></span><b>${b.score[k].toFixed(3)}</b></div>
              <div class="track"><span data-w="${b.score[k] * 100}%"></span></div><p>${text}</p></div>`).join("")}</div>
          </div>
        </div>
        <div class="card mt"><div class="card-head"><h2>Gap series</h2><span class="hint">green band is median &plusmn; MAD, orange dots are outliers</span></div><svg class="chart mid" id="series"></svg></div>
        <div class="card flush mt"><div class="card-head"><h2>Recent calls</h2><span class="hint">latest ${b.recent.length}</span></div>
          <div class="log scroll">${b.recent.map(x => connRow(x, new Map([[b.key, b]]))).join("")}</div></div>`;
      $$("[style-inline]", view).forEach(el => { el.style.display = "inline-flex"; el.removeAttribute("style-inline"); });
      hydrate(view);
      Viz.ring($("#b-ring"), Math.round(b.score.total * 100), c, "SCORE");
      Viz.histogram($("#hist"), b.intervals || [], b.period, tip);
      Viz.series($("#series"), b.intervals || [], b.period, b.jitter);
    },
  };

  pages.hosts = {
    title: "Hosts",
    sub: "Internal sources ranked by their strongest beacon",
    render(view) {
      const hs = state.summary.top_hosts || [];
      const cmax = Math.max(1, ...hs.map(h => h.conns));
      view.innerHTML = `<div class="card flush"><div class="scroll">${hs.length ? `<table class="tbl"><thead><tr><th>Host</th><th>Worst</th><th>Strongest beacon</th><th class="num">Beacons</th><th class="num">Destinations</th><th>Connections</th></tr></thead><tbody>
        ${hs.map(h => `<tr class="click" data-addr="${esc(h.addr)}"><td class="mono">${esc(h.addr)}</td><td>${h.worst ? sev(h.worst) : `<span class="dim">-</span>`}</td>
          <td>${h.max_score ? meter(h.max_score, SEV[h.worst] || "#39ff9f") : `<span class="dim">-</span>`}</td>
          <td class="num">${h.beacons}</td><td class="num">${n(h.dests)}</td>
          <td>${meter(h.conns / cmax, "#3ad6ff").replace(/<b>.*<\/b>/, `<b>${n(h.conns)}</b>`)}</td></tr>`).join("")}</tbody></table>` : empty("No hosts", "No traffic has been read yet.")}</div></div>`;
      hydrate(view);
      $$("tr.click", view).forEach(tr => tr.addEventListener("click", () => { location.hash = `#/beacons/${encodeURIComponent(tr.dataset.addr)}`; }));
    },
    refresh() { if (current === this) render(); },
  };

  pages.dests = {
    title: "Destinations",
    sub: "Where traffic goes, with the beacons that reach each place",
    render(view) {
      const ds = state.summary.top_dests || [];
      view.innerHTML = `<div class="card flush"><div class="scroll">${ds.length ? `<table class="tbl"><thead><tr><th>Destination</th><th>Worst</th><th>Addresses</th><th>Ports</th><th class="num">Sources</th><th class="num">Connections</th><th class="num">Sent</th><th class="num">Received</th></tr></thead><tbody>
        ${ds.map(d => `<tr class="click" data-name="${esc(d.name)}"><td class="mono">${esc(d.name)}</td><td>${d.worst ? sev(d.worst) : `<span class="dim">-</span>`}</td>
          <td class="mono dim">${esc(d.addrs.join(", "))}</td><td><div class="tags">${d.ports.map(p => `<span class="tag">${p}</span>`).join("")}</div></td>
          <td class="num">${d.sources}</td><td class="num">${n(d.conns)}</td><td class="num">${bytes(d.bytes_out)}</td><td class="num">${bytes(d.bytes_in)}</td></tr>`).join("")}</tbody></table>` : empty("No destinations", "No traffic has been read yet.")}</div></div>`;
      hydrate(view);
      $$("tr.click", view).forEach(tr => tr.addEventListener("click", () => { location.hash = `#/conns/${encodeURIComponent(tr.dataset.name)}`; }));
    },
    refresh() { if (current === this) render(); },
  };

  pages.attack = {
    title: "ATT&CK",
    sub: "Techniques the beacons give evidence for",
    render(view) {
      const hits = new Map((state.summary.techniques || []).map(t => [t.id, t]));
      view.innerHTML = `<div class="card"><div class="card-head"><h2>Command and control, exfiltration</h2><span class="hint">tinted cells have at least one non-allowlisted beacon</span></div>
        <div class="matrix">${state.techs.tactics.map(tac => {
          const ts = state.techs.techniques.filter(t => t.tactic === tac);
          const hot = ts.some(t => hits.get(t.id)?.count);
          return `<div class="tactic"><h3 class="${hot ? "hot" : ""}">${esc(tac)}</h3><div class="tcells">${ts.map(t => {
            const h = hits.get(t.id);
            return `<a class="tcell ${h?.count ? "hit" : ""}" ${h?.count ? `data-c="${SEV[h.severity]}"` : ""} href="#/beacons/${encodeURIComponent(t.id)}">
              <span class="id">${esc(t.id)}</span><span class="nm">${esc(t.name.replace(/^[^:]+: /, ""))}</span>
              <span class="ct">${h?.count ? `${h.count} beacon${h.count > 1 ? "s" : ""}, worst ${h.severity}` : "no evidence"}</span></a>`;
          }).join("")}</div></div>`;
        }).join("")}</div></div>`;
      hydrate(view);
    },
    refresh() { if (current === this) render(); },
  };

  function connRow(c, keys, fresh) {
    const b = keys.get(keyOf(c));
    const hit = b && !b.allowed;
    return `<div class="log-row ${fresh ? "fresh" : ""} ${hit ? "hit" : ""}" ${hit ? `data-c="${color(b)}"` : ""}>
      <span class="dim">${when(c.time)}</span><a class="src" href="#/beacons/${encodeURIComponent(c.src)}">${esc(c.src)}</a>
      <span class="dst">${esc(c.host || c.dst)}:${c.port} <span class="dim">${esc(c.service || c.proto || "")}</span></span>
      <span class="r">${(c.duration || 0).toFixed(2)}s</span><span class="r">${bytes(c.bytes_out)} / ${bytes(c.bytes_in)}</span></div>`;
  }

  pages.conns = {
    title: "Connections",
    sub: "Parsed records, newest first; calls that belong to a beacon glow",
    paused: false,
    async render(view, arg) {
      this.dst = arg ? decodeURIComponent(arg) : "";
      view.innerHTML = `
        <div class="toolbar">${this.dst ? `<span class="chip">destination <b class="mono">${esc(this.dst)}</b> <a href="#/conns">&times;</a></span>` : ""}
          <button class="btn" id="pause">${this.paused ? "resume" : "pause"} stream</button></div>
        <div class="card flush"><div class="log scroll" id="log"></div></div>`;
      $("#pause").addEventListener("click", e => { this.paused = !this.paused; e.target.textContent = `${this.paused ? "resume" : "pause"} stream`; });
      const q = new URLSearchParams({ limit: 400 });
      if (this.dst) q.set("dst", this.dst);
      const cs = await api(`/api/conns?${q}`);
      const el = $("#log");
      if (!el) return;
      const keys = beaconByKey();
      el.innerHTML = cs.length ? cs.map(c => connRow(c, keys)).join("") : empty("No connections", "Nothing matches yet.");
      hydrate(el);
    },
    live(u) {
      const el = $("#log");
      if (!el || this.paused) return;
      const keys = beaconByKey();
      const cs = (u.conns || []).filter(c => !this.dst || c.dst === this.dst || c.host === this.dst);
      if (!cs.length) return;
      if (el.querySelector(".empty")) el.innerHTML = "";
      for (const c of cs) el.insertAdjacentHTML("afterbegin", connRow(c, keys, true));
      while (el.children.length > 400) el.lastElementChild.remove();
      hydrate(el);
    },
  };

  pages.about = {
    title: "About",
    sub: "What this instance reads and how it scores",
    render(view) {
      const m = state.meta, c = m.config || {};
      view.innerHTML = `
        <div class="grid g-2">
          <div class="card prose">
            <h2>How scoring works</h2>
            <p>Connections are grouped into conversations by source, destination (the TLS or proxy host name when known) and port. Calls less than <code>${Viz.fmtSpan((c.merge || 1e9) / 1e6)}</code> apart are merged into one check-in. A conversation needs ${c.min_checkins} check-ins before it is scored.</p>
            <p>Four robust measures each give a value from 0 to 1: <b>skew</b> (Bowley skewness of the gaps, weight 0.2), <b>dispersion</b> (one minus MAD over median, weight 0.35), <b>coverage</b> (share of period-sized buckets across the span that saw a check-in, weight 0.25) and <b>size</b> (uniformity of bytes sent per check-in, weight 0.2). Conversations scoring ${c.min_score} or more are beacons; 0.75, 0.85 and 0.92 mark medium, high and critical.</p>
            <p>Implants add jitter to dodge exactly this kind of check. Jitter widens the gaps but keeps them symmetric and keeps coverage high, so a jittered implant drops from critical to high rather than disappearing.</p>
            <p>beaconhunt only reads logs; it never sends traffic. The panel listens on loopback unless started with <code>-allow-remote</code>.</p>
          </div>
          <div class="card">
            <div class="card-head"><h2>This instance</h2></div>
            <dl class="kv">
              <dt>version</dt><dd>${esc(m.version)}</dd><dt>mode</dt><dd>${esc(m.mode)}${m.live ? " (live)" : ""}</dd>
              <dt>started</dt><dd>${when(m.started)}</dd><dt>inputs</dt><dd>${esc((m.inputs || []).join(", ") || "-")}</dd>
              <dt>allowlist entries</dt><dd>${m.allow_entries}</dd><dt>records read</dt><dd>${n(state.summary.lines)}</dd>
              <dt>min check-ins</dt><dd>${c.min_checkins}</dd><dt>min score</dt><dd>${c.min_score}</dd>
              <dt>min period</dt><dd>${Viz.fmtSpan((c.min_period || 0) / 1e6)}</dd>
            </dl>
          </div>
        </div>`;
    },
  };

  // ---------- routing ----------
  let cleanup = null;

  async function render() {
    const [, name = "overview", ...rest] = location.hash.replace(/^#/, "").split("/");
    const page = pages[name] || pages.overview;
    if (cleanup) { cleanup(); cleanup = null; }
    tip.hide();
    current = page;
    const navName = page.nav || (pages[name] ? name : "overview");
    $$(".nav a").forEach(a => a.classList.toggle("active", a.dataset.page === navName));
    $("#page-title").textContent = page.title;
    $("#page-sub").textContent = page.sub;
    document.title = `${page.title} · beaconhunt`;
    const view = $("#view");
    view.style.animation = "none";
    view.offsetHeight;
    view.style.animation = "";
    const out = await page.render(view, rest.join("/"));
    if (typeof out === "function") cleanup = out;
  }

  // ---------- data & live stream ----------
  let refreshTimer = 0;
  function scheduleRefresh() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(async () => {
      refreshTimer = 0;
      try {
        [state.summary, state.beacons] = await Promise.all([api("/api/summary"), api("/api/beacons")]);
        chrome();
        current?.refresh?.();
      } catch { /* the next analysis retries */ }
    }, 400);
  }

  function connect() {
    const live = $("#live");
    const url = new URL("/api/stream", location.origin);
    if (token) url.searchParams.set("token", token);
    const es = new EventSource(url);
    es.addEventListener("hello", () => { live.className = "live on"; live.lastElementChild.textContent = state.meta.live ? "live" : "static"; });
    es.addEventListener("update", ev => {
      const u = JSON.parse(ev.data);
      if (u.conns?.length) {
        state.conns.unshift(...u.conns.slice().reverse());
        state.conns.length = Math.min(state.conns.length, 400);
        state.rate[state.rate.length - 1] += u.conns.length;
        current?.live?.(u);
      }
      if (u.analyzed) {
        for (const b of u.new_beacons || []) if (!b.allowed && (b.severity === "critical" || b.severity === "high")) toast(b);
        scheduleRefresh();
      }
    });
    es.onerror = () => { live.className = "live off"; live.lastElementChild.textContent = "reconnecting"; };
  }

  async function boot() {
    try {
      [state.meta, state.summary, state.beacons, state.techs, state.conns] = await Promise.all([
        api("/api/meta"), api("/api/summary"), api("/api/beacons"), api("/api/techniques"), api("/api/conns?limit=60"),
      ]);
    } catch (err) {
      $("#view").innerHTML = `<div class="card">${empty("Cannot reach the API", String(err.message).includes("401") ? "This panel needs its token: open the URL printed by beaconhunt serve." : String(err.message))}</div>`;
      return;
    }
    chrome();
    window.addEventListener("hashchange", render);
    await render();
    connect();
    rateTick();
    setInterval(rateTick, 5000);
  }

  boot();
})();
