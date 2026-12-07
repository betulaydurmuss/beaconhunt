// Visual building blocks: sparklines, the traffic chart, the score ring,
// the port donut, the oscilloscope, the rhythm map and the interval plots.
"use strict";

window.Viz = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const TAU = Math.PI * 2;
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  let gid = 0;

  function svg(tag, attrs = {}, parent) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (parent) parent.appendChild(el);
    return el;
  }

  function gradient(defs, stops, vertical = true) {
    const id = "g" + (++gid);
    const g = svg("linearGradient", vertical ? { id, x1: 0, y1: 0, x2: 0, y2: 1 } : { id, x1: 0, y1: 0, x2: 1, y2: 0 }, defs);
    for (const [off, color, op = 1] of stops) svg("stop", { offset: off, "stop-color": color, "stop-opacity": op }, g);
    return `url(#${id})`;
  }

  function size(el, fallbackW, fallbackH) {
    const w = el.clientWidth || fallbackW, h = el.clientHeight || fallbackH;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    return [w, h];
  }

  // ---------- sparkline ----------
  function sparkline(el, values, color, { bars = false } = {}) {
    el.replaceChildren();
    const w = 120, h = 40;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    el.setAttribute("preserveAspectRatio", "none");
    if (!values.length) return;
    const max = Math.max(1, ...values);
    const defs = svg("defs", {}, el);
    if (bars) {
      const bw = w / values.length;
      values.forEach((v, i) => {
        const bh = Math.max(1.5, (v / max) * (h - 6));
        svg("rect", { x: i * bw + bw * 0.2, y: h - bh, width: bw * 0.6, height: bh, rx: 1, fill: color, opacity: 0.3 + 0.7 * (v / max) }, el);
      });
      return;
    }
    const step = values.length > 1 ? w / (values.length - 1) : w;
    const pts = values.map((v, i) => [i * step, h - 3 - (v / max) * (h - 8)]);
    const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
    svg("path", { d: `${line}L${w} ${h}L0 ${h}Z`, fill: gradient(defs, [[0, color, 0.32], [1, color, 0]]) }, el);
    svg("path", { d: line, fill: "none", stroke: color, "stroke-width": 1.5, "vector-effect": "non-scaling-stroke" }, el);
  }

  // ---------- traffic chart ----------
  function traffic(el, buckets, tip) {
    el.replaceChildren();
    const [w, h] = size(el, 800, 210);
    const pad = { l: 40, r: 10, t: 10, b: 24 };
    if (!buckets.length) return;
    const defs = svg("defs", {}, el);
    const max = Math.max(4, ...buckets.map(b => b.conns));
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const x = i => pad.l + (buckets.length > 1 ? (i / (buckets.length - 1)) * iw : iw / 2);
    const y = v => pad.t + ih - (v / max) * ih;
    for (let k = 0; k <= 4; k++) {
      const v = Math.round((max * k) / 4), yy = y(v);
      svg("line", { x1: pad.l, x2: w - pad.r, y1: yy, y2: yy, class: "gridline" }, el);
      svg("text", { x: pad.l - 8, y: yy + 3, "text-anchor": "end", class: "axis" }, el).textContent = v;
    }
    const ticks = Math.min(7, buckets.length);
    for (let k = 0; k < ticks; k++) {
      const i = Math.round((k / Math.max(1, ticks - 1)) * (buckets.length - 1));
      svg("text", { x: x(i), y: h - 6, "text-anchor": "middle", class: "axis" }, el).textContent =
        new Date(buckets[i].start).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
    }
    const area = (key, color, op) => {
      const pts = buckets.map((b, i) => [x(i), y(b[key])]);
      const d = pts.map((p, i) => (i ? "L" : "M") + p[0] + " " + p[1]).join("");
      svg("path", { d: `${d}L${pts.at(-1)[0]} ${pad.t + ih}L${pts[0][0]} ${pad.t + ih}Z`, fill: gradient(defs, [[0, color, op], [1, color, 0.02]]) }, el);
      svg("path", { d, fill: "none", stroke: color, "stroke-width": 1.6 }, el);
    };
    area("conns", "#3ad6ff", 0.28);
    area("beacon", "#39ff9f", 0.4);
    const cursor = svg("line", { y1: pad.t, y2: pad.t + ih, stroke: "rgba(255,255,255,.25)", "stroke-dasharray": "3 3", opacity: 0 }, el);
    const hit = svg("rect", { x: pad.l, y: pad.t, width: iw, height: ih, fill: "transparent" }, el);
    hit.addEventListener("mousemove", ev => {
      const r = el.getBoundingClientRect();
      const px = ((ev.clientX - r.left) / r.width) * w;
      const i = Math.max(0, Math.min(buckets.length - 1, Math.round(((px - pad.l) / iw) * (buckets.length - 1))));
      cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i)); cursor.setAttribute("opacity", 1);
      const b = buckets[i];
      tip?.show(ev, `<b>${new Date(b.start).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}</b><br><span class="muted">all</span> ${b.conns} &nbsp; <span class="muted">beacon</span> ${b.beacon}`);
    });
    hit.addEventListener("mouseleave", () => { cursor.setAttribute("opacity", 0); tip?.hide(); });
  }

  // ---------- score ring ----------
  function ring(el, value, color, caption = "RISK") {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 170 170");
    const c = 85, r = 70;
    svg("circle", { cx: c, cy: c, r, fill: "none", stroke: "rgba(120,255,200,.07)", "stroke-width": 12 }, el);
    for (let i = 0; i < 60; i++) {
      const a = (i / 60) * TAU;
      svg("line", { x1: c + 80 * Math.cos(a), y1: c + 80 * Math.sin(a), x2: c + (i % 5 ? 82 : 84) * Math.cos(a), y2: c + (i % 5 ? 82 : 84) * Math.sin(a), stroke: "rgba(120,255,200,.25)" }, el);
    }
    const len = TAU * r;
    const p = svg("circle", {
      cx: c, cy: c, r, fill: "none", stroke: color, "stroke-width": 12, "stroke-linecap": "round",
      "stroke-dasharray": `${len} ${len}`, "stroke-dashoffset": len * (1 - Math.min(1, value / 100)), transform: `rotate(-90 ${c} ${c})`,
    }, el);
    p.style.filter = `drop-shadow(0 0 8px ${color})`;
    if (!reduced()) {
      p.style.strokeDashoffset = len;
      p.getBoundingClientRect();
      p.style.transition = "stroke-dashoffset 1.1s cubic-bezier(.2,.8,.2,1)";
      requestAnimationFrame(() => { p.style.strokeDashoffset = len * (1 - Math.min(1, value / 100)); });
    }
    svg("text", { x: c, y: c + 10, "text-anchor": "middle", class: "num" }, el).textContent = value;
    svg("text", { x: c, y: c + 30, "text-anchor": "middle", class: "cap" }, el).textContent = caption;
  }

  // ---------- donut ----------
  function donut(el, parts) {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 150 150");
    const total = parts.reduce((a, p) => a + p.value, 0) || 1;
    const c = 75, r = 56;
    let a0 = -Math.PI / 2;
    for (const p of parts) {
      const a1 = a0 + (p.value / total) * TAU;
      const large = a1 - a0 > Math.PI ? 1 : 0;
      svg("path", {
        d: `M${c + r * Math.cos(a0)} ${c + r * Math.sin(a0)}A${r} ${r} 0 ${large} 1 ${c + r * Math.cos(a1 - 0.015)} ${c + r * Math.sin(a1 - 0.015)}`,
        fill: "none", stroke: p.color, "stroke-width": 16,
      }, el);
      a0 = a1;
    }
    svg("text", { x: c, y: c + 2, "text-anchor": "middle", fill: "#e3f2ee", "font-size": 20, "font-weight": 700, "font-family": "Consolas, monospace" }, el).textContent = total.toLocaleString("en-US");
    svg("text", { x: c, y: c + 18, "text-anchor": "middle", fill: "#6c8a84", "font-size": 9, "letter-spacing": 2 }, el).textContent = "CONNS";
  }

  // ---------- oscilloscope ----------
  // One trace per conversation. Each call is drawn as a pulse on the
  // trace; a ghost marks where the next one is due. In live mode the
  // traces scroll in real time.
  const SEV = { critical: "#ff4d6a", high: "#ff8f3d", medium: "#ffd24d", low: "#4db8ff", info: "#4f6f68" };

  class Scope {
    constructor(canvas, { rowH = 58, labelW = 300, onSelect, onHover } = {}) {
      this.cv = canvas;
      this.g = canvas.getContext("2d");
      this.rowH = rowH;
      this.labelW = labelW;
      this.onSelect = onSelect;
      this.onHover = onHover;
      this.tracks = [];
      this.hover = -1;
      this.raf = 0;
      this.ro = new ResizeObserver(() => this.resize());
      this.ro.observe(canvas);
      canvas.addEventListener("mousemove", e => this.move(e));
      canvas.addEventListener("mouseleave", () => { this.hover = -1; this.onHover?.(null); if (reduced()) this.paint(); });
      canvas.addEventListener("click", () => this.hover >= 0 && this.onSelect?.(this.tracks[this.hover]));
    }

    setData(data, live) {
      this.window = data.window * 1000;
      this.end = +new Date(data.end);
      this.skew = Date.now() - this.end;
      this.live = live;
      this.tracks = data.tracks.map(t => ({ ...t, ms: t.times.map(x => +new Date(x)) }));
      this.cv.style.height = Math.max(160, 34 + this.tracks.length * this.rowH) + "px";
      this.resize();
    }

    add(key, time) {
      const t = this.tracks.find(x => x.key === key);
      if (!t) return false;
      t.ms.push(+new Date(time));
      t.flash = 1;
      return true;
    }

    resize() {
      const dpr = window.devicePixelRatio || 1;
      const r = this.cv.getBoundingClientRect();
      this.w = r.width; this.h = r.height;
      this.cv.width = Math.round(r.width * dpr);
      this.cv.height = Math.round(r.height * dpr);
      this.g.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.paint();
    }

    now() { return this.live && !reduced() ? Date.now() - this.skew : this.end; }

    start() {
      if (reduced()) { this.paint(); return; }
      const frame = () => { this.paint(); this.raf = requestAnimationFrame(frame); };
      this.raf = requestAnimationFrame(frame);
    }

    stop() { cancelAnimationFrame(this.raf); this.ro.disconnect(); }

    paint() {
      const g = this.g, w = this.w, h = this.h;
      if (!w) return;
      g.clearRect(0, 0, w, h);
      const x0 = this.labelW, ahead = 0.1, plotW = w - x0 - 16;
      const nowX = x0 + plotW * (1 - ahead);
      const now = this.now(), from = now - this.window;
      const xOf = t => x0 + ((t - from) / this.window) * plotW * (1 - ahead);

      // graticule
      g.strokeStyle = "rgba(57,255,159,.07)";
      g.lineWidth = 1;
      for (let i = 0; i <= 10; i++) {
        const x = x0 + (i / 10) * plotW;
        g.beginPath(); g.moveTo(x, 18); g.lineTo(x, h - 8); g.stroke();
      }
      g.fillStyle = "rgba(57,255,159,.04)";
      g.fillRect(nowX, 18, w - 16 - nowX, h - 26);
      g.font = "10px Consolas, monospace";
      g.fillStyle = "#4f7a6e";
      g.textAlign = "center";
      for (let i = 0; i <= 4; i++) {
        const frac = i / 4, t = from + frac * this.window;
        const x = x0 + frac * plotW * (1 - ahead);
        g.fillText(i === 4 ? "now" : "-" + fmtSpan(now - t), x, 12);
      }
      g.fillText("next", nowX + (w - 16 - nowX) / 2, 12);

      // sweep line
      const grad = g.createLinearGradient(nowX - 60, 0, nowX, 0);
      grad.addColorStop(0, "rgba(57,255,159,0)");
      grad.addColorStop(1, "rgba(57,255,159,.18)");
      g.fillStyle = grad;
      g.fillRect(nowX - 60, 18, 60, h - 26);
      g.strokeStyle = "rgba(57,255,159,.7)";
      g.beginPath(); g.moveTo(nowX, 18); g.lineTo(nowX, h - 8); g.stroke();

      if (!this.tracks.length) {
        g.fillStyle = "#6c8a84";
        g.font = "14px system-ui";
        g.fillText("No beacons to trace yet", (x0 + w) / 2, h / 2);
        return;
      }

      this.tracks.forEach((t, i) => {
        const yMid = 34 + i * this.rowH + this.rowH / 2 - 6;
        const color = t.allowed ? SEV.info : SEV[t.severity] || "#39ff9f";
        const hot = i === this.hover;
        if (hot) {
          g.fillStyle = "rgba(57,255,159,.05)";
          g.fillRect(0, yMid - this.rowH / 2 + 4, w, this.rowH - 4);
        }
        // label
        g.textAlign = "left";
        g.fillStyle = color;
        g.beginPath(); g.arc(18, yMid - 7, 4, 0, TAU); g.fill();
        g.font = "600 12.5px Consolas, monospace";
        g.fillStyle = hot ? "#ffffff" : "#d6ebe6";
        g.fillText(clip(t.dst + ":" + t.port, 30), 30, yMid - 3);
        g.font = "11px Consolas, monospace";
        g.fillStyle = "#6c8a84";
        g.fillText(`${t.src}  every ${fmtSpan(t.period * 1000)}  ${t.score.toFixed(2)}`, 30, yMid + 12);

        // baseline trace
        g.strokeStyle = `rgba(57,255,159,${hot ? 0.35 : 0.18})`;
        g.lineWidth = 1;
        g.beginPath(); g.moveTo(x0, yMid); g.lineTo(w - 16, yMid); g.stroke();

        // pulses with persistence: older pulses fade like phosphor
        const amp = this.rowH * 0.36;
        g.lineJoin = "round";
        let last = null;
        for (const ms of t.ms) {
          if (ms < from - 5000 || ms > now) continue;
          last = ms;
          const x = xOf(ms);
          const age = (now - ms) / this.window;
          const alpha = Math.max(0.28, 1 - age * 0.85);
          g.strokeStyle = hexA(color, alpha);
          g.shadowColor = color;
          g.shadowBlur = age < 0.15 ? 14 : 4;
          g.lineWidth = 1.8;
          g.beginPath();
          g.moveTo(x - 7, yMid);
          g.lineTo(x - 3, yMid);
          g.lineTo(x - 1, yMid - amp);
          g.lineTo(x + 2, yMid + amp * 0.45);
          g.lineTo(x + 4, yMid);
          g.lineTo(x + 8, yMid);
          g.stroke();
        }
        g.shadowBlur = 0;
        if (t.flash) {
          g.fillStyle = hexA(color, 0.25 * t.flash);
          g.beginPath(); g.arc(nowX, yMid, 6 + 16 * (1 - t.flash), 0, TAU); g.fill();
          t.flash = Math.max(0, t.flash - 0.03);
        }

        // ghost of the next expected call
        if (last != null && t.period > 0) {
          let due = last + t.period * 1000;
          while (due < now - t.period * 1000 * 0.5) due += t.period * 1000;
          const dx = x0 + ((due - from) / this.window) * plotW * (1 - ahead);
          if (dx > x0 && dx < w - 16) {
            g.setLineDash([3, 3]);
            g.strokeStyle = hexA(color, 0.55);
            g.beginPath(); g.moveTo(dx, yMid - amp); g.lineTo(dx, yMid + amp * 0.5); g.stroke();
            g.setLineDash([]);
          }
        }
      });
    }

    move(e) {
      const r = this.cv.getBoundingClientRect();
      const y = e.clientY - r.top;
      const i = Math.floor((y - 34 + 6) / this.rowH);
      const next = i >= 0 && i < this.tracks.length ? i : -1;
      this.cv.style.cursor = next >= 0 ? "pointer" : "default";
      if (next !== this.hover) {
        this.hover = next;
        this.onHover?.(next >= 0 ? this.tracks[next] : null);
        if (reduced()) this.paint();
      }
    }
  }

  function fmtSpan(ms) {
    const s = Math.round(ms / 1000);
    if (s < 60) return s + "s";
    if (s < 600 && s % 60) return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
    if (s < 3600) return Math.round(s / 60) + "m";
    return (s / 3600).toFixed(1).replace(/\.0$/, "") + "h";
  }

  function clip(s, n) { return s.length > n ? s.slice(0, n - 1) + "…" : s; }

  function hexA(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a.toFixed(3)})`;
  }

  // ---------- rhythm map ----------
  // Period on a log axis against jitter. Beacons sit in the low-jitter
  // band; browsing scatters high.
  function rhythm(el, points, { tip, onSelect } = {}) {
    el.replaceChildren();
    const [w, h] = size(el, 900, 520);
    const pad = { l: 54, r: 20, t: 16, b: 38 };
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const pMin = 5, pMax = 4 * 3600;
    const x = p => pad.l + (Math.log10(Math.min(pMax, Math.max(pMin, p)) / pMin) / Math.log10(pMax / pMin)) * iw;
    const jMax = 1;
    const y = j => pad.t + 10 + Math.min(1, j / jMax) * (ih - 10);
    const defs = svg("defs", {}, el);

    svg("rect", { x: pad.l, y: pad.t, width: iw, height: y(0.12) - pad.t, fill: gradient(defs, [[0, "#39ff9f", 0.16], [1, "#39ff9f", 0.02]]) }, el);
    svg("text", { x: pad.l + iw - 6, y: y(0) + 15, "text-anchor": "end", fill: "#39ff9f", "font-size": 11, "font-family": "Consolas, monospace", opacity: 0.8 }, el).textContent = "machine-regular band";
    for (const j of [0, 0.25, 0.5, 0.75, 1]) {
      svg("line", { x1: pad.l, x2: w - pad.r, y1: y(j), y2: y(j), class: "gridline" }, el);
      svg("text", { x: pad.l - 8, y: y(j) + 3, "text-anchor": "end", class: "axis" }, el).textContent = Math.round(j * 100) + "%";
    }
    for (const [p, label] of [[5, "5s"], [10, "10s"], [30, "30s"], [60, "1m"], [300, "5m"], [900, "15m"], [3600, "1h"], [4 * 3600, "4h"]]) {
      svg("line", { x1: x(p), x2: x(p), y1: pad.t, y2: pad.t + ih, class: "gridline" }, el);
      svg("text", { x: x(p), y: h - 18, "text-anchor": "middle", class: "axis" }, el).textContent = label;
    }
    svg("text", { x: pad.l + iw / 2, y: h - 2, "text-anchor": "middle", class: "axis" }, el).textContent = "median interval between check-ins (log)";
    const yl = svg("text", { x: 12, y: pad.t + ih / 2, "text-anchor": "middle", class: "axis", transform: `rotate(-90 12 ${pad.t + ih / 2})` }, el);
    yl.textContent = "jitter (MAD / median)";

    const maxC = Math.max(1, ...points.map(p => p.checkins));
    const sorted = [...points].sort((a, b) => a.score - b.score);
    for (const p of sorted) {
      const color = p.allowed ? "#4f6f68" : p.beacon ? SEV[p.severity] || "#39ff9f" : "#2c4a44";
      const r = 3 + 9 * Math.sqrt(p.checkins / maxC);
      const c = svg("circle", { cx: x(p.period), cy: y(p.jitter), r, fill: color, "fill-opacity": p.beacon && !p.allowed ? 0.75 : 0.45, stroke: color, "stroke-width": 1 }, el);
      if (p.beacon && !p.allowed) c.style.filter = `drop-shadow(0 0 6px ${color})`;
      c.style.cursor = "pointer";
      c.addEventListener("mousemove", ev => tip?.show(ev, `<b>${p.src} &rarr; ${p.dst}:${p.port}</b><br><span class="muted">every</span> ${fmtSpan(p.period * 1000)} &nbsp;<span class="muted">jitter</span> ${Math.round(p.jitter * 100)}% &nbsp;<span class="muted">score</span> ${p.score.toFixed(3)}${p.allowed ? " &nbsp;allowed" : ""}`));
      c.addEventListener("mouseleave", () => tip?.hide());
      c.addEventListener("click", () => onSelect?.(p));
    }
  }

  // ---------- interval histogram ----------
  function histogram(el, intervals, period, tip) {
    el.replaceChildren();
    const [w, h] = size(el, 600, 260);
    const pad = { l: 40, r: 10, t: 10, b: 30 };
    if (!intervals.length) return;
    const sorted = [...intervals].sort((a, b) => a - b);
    // Zoom to where the gaps actually fall, but never narrower than 20% of
    // the period, so a tight beacon still shows its spread.
    const lo = sorted[Math.floor(sorted.length * 0.02)], hi = sorted[Math.floor(sorted.length * 0.98)];
    const spread = Math.max(hi - lo, period * 0.2);
    const min = Math.max(0, Math.min(lo, period - spread * 0.6)), max = Math.max(hi, period + spread * 0.6);
    const bins = 36, step = (max - min) / bins || 1;
    const counts = new Array(bins).fill(0);
    for (const v of intervals) counts[Math.min(bins - 1, Math.max(0, Math.floor((v - min) / step)))]++;
    const cmax = Math.max(1, ...counts);
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b, bw = iw / bins;
    const defs = svg("defs", {}, el);
    const fill = gradient(defs, [[0, "#39ff9f"], [1, "#1f9e66", 0.4]]);
    counts.forEach((c, i) => {
      const bh = (c / cmax) * ih;
      const r = svg("rect", { x: pad.l + i * bw + 1, y: pad.t + ih - bh, width: bw - 2, height: Math.max(0, bh), rx: 2, fill, opacity: c ? 0.95 : 0 }, el);
      r.addEventListener("mousemove", ev => tip?.show(ev, `${fmtSpan((min + i * step) * 1000)} to ${fmtSpan((min + (i + 1) * step) * 1000)}<br>${c} gaps`));
      r.addEventListener("mouseleave", () => tip?.hide());
    });
    const px = pad.l + ((period - min) / (max - min)) * iw;
    svg("line", { x1: px, x2: px, y1: pad.t, y2: pad.t + ih, stroke: "#ffb020", "stroke-dasharray": "4 3" }, el);
    const right = px < pad.l + iw * 0.7;
    svg("text", { x: right ? px + bw + 8 : px - bw - 8, y: pad.t + 12, "text-anchor": right ? "start" : "end", fill: "#ffb020", "font-size": 11, "font-family": "Consolas, monospace" }, el).textContent = "median " + fmtSpan(period * 1000);
    for (let k = 0; k <= 4; k++) {
      const v = min + ((max - min) * k) / 4;
      svg("text", { x: pad.l + (k / 4) * iw, y: h - 10, "text-anchor": "middle", class: "axis" }, el).textContent = fmtSpan(v * 1000);
    }
  }

  // ---------- interval series ----------
  function series(el, intervals, period, jitter) {
    el.replaceChildren();
    const [w, h] = size(el, 600, 260);
    const pad = { l: 46, r: 10, t: 12, b: 24 };
    if (!intervals.length) return;
    const max = Math.max(period * 2, ...intervals.slice(-400)) * 1.05;
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const x = i => pad.l + (i / Math.max(1, intervals.length - 1)) * iw;
    const y = v => pad.t + ih - (Math.min(v, max) / max) * ih;
    const band = period * jitter;
    svg("rect", { x: pad.l, y: y(period + band), width: iw, height: Math.max(1, y(period - band) - y(period + band)), fill: "rgba(57,255,159,.1)" }, el);
    svg("line", { x1: pad.l, x2: w - pad.r, y1: y(period), y2: y(period), stroke: "#ffb020", "stroke-dasharray": "4 3" }, el);
    for (let k = 0; k <= 4; k++) {
      const v = (max * k) / 4;
      svg("line", { x1: pad.l, x2: w - pad.r, y1: y(v), y2: y(v), class: "gridline" }, el);
      svg("text", { x: pad.l - 8, y: y(v) + 3, "text-anchor": "end", class: "axis" }, el).textContent = fmtSpan(v * 1000);
    }
    intervals.forEach((v, i) => {
      const off = Math.abs(v - period) > 3 * Math.max(band, period * 0.02);
      svg("circle", { cx: x(i), cy: y(v), r: 2.2, fill: off ? "#ff8f3d" : "#39ff9f", opacity: 0.8 }, el);
    });
    svg("text", { x: w - pad.r, y: h - 6, "text-anchor": "end", class: "axis" }, el).textContent = `last ${intervals.length} gaps, oldest left`;
  }

  return { sparkline, traffic, ring, donut, Scope, rhythm, histogram, series, fmtSpan, SEV };
})();
