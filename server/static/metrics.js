// The charts on /metrics. The page carries what came in during each hour (traces, accounts,
// the person's turns and the model's, tokens and bytes). This adds the hours up, draws them
// in the reader's own time zone, and asks for fresh counts every minute.
(() => {
  "use strict";
  const root = document.getElementById("metrics");
  if (!root) return;
  const NS = "http://www.w3.org/2000/svg", HOUR = 3600, FONT = "11px Verdana, Geneva, sans-serif";
  const KEYS = ["traces", "users", "turns", "model_turns", "tokens", "bytes"];
  const RANGES = { "24h": [24, "in the last 24 hours"], "7d": [168, "in the last 7 days"], all: [Infinity, ""] };
  const EVERY = { 1: "hour", 3: "3 hours", 6: "6 hours", 12: "12 hours", 24: "day", 168: "week" };
  const pen = document.createElement("canvas").getContext("2d");
  pen.font = FONT;
  const wide = (s) => pen.measureText(s).width;

  // A plot has one line, or two where the page names a second count beside the first (turns).
  // Each line has its number over the plot, and a second line also has a short name at its end.
  const cards = [...root.querySelectorAll(".chart")].map((el) => {
    const figures = [...el.querySelectorAll(".figure")];
    return {
      key: el.dataset.key, keys: [el.dataset.key].concat(el.dataset.also ? [el.dataset.also] : []),
      values: figures.map((f) => f.querySelector("b")), whens: figures.map((f) => f.querySelector("span")),
      names: figures.map((f) => f.dataset.name || ""), figures,
      line: el.querySelector(".plot.line"), bars: el.querySelector(".plot.bars"), sub: el.querySelector(".sub"),
      name: el.querySelector("h2").firstChild.textContent.trim(), marks: [],
    };
  });
  const heard = root.querySelector("#heard"), picked = location.hash.slice(1);
  let data, sums, loaded, range = RANGES[picked] ? picked : "all";
  let hover = null;  // the hour the reader is pointing at, as its place in the arrays
  let view, every, groups;

  function load(d) {
    data = d;
    loaded = Date.now();
    sums = {};
    for (const k of KEYS) {
      let total = 0;
      sums[k] = d[k].map((x) => (total += x));
    }
    if (hover != null && hover >= d.traces.length) hover = null;
  }
  const upTo = (k, i) => (i < 0 ? 0 : sums[k][i]);                 // the total once hour i is over
  const endOf = (i) => Math.min(data.start + (i + 1) * HOUR, view.t1);

  // ---- words -------------------------------------------------------------------------
  const whole = (n) => n.toLocaleString("en-US");
  function size(n) {  // as the rest of the site says a size: 512 bytes, 3.4 KB, 1.2 MB
    if (n < 1000) return n + (n === 1 ? " byte" : " bytes");
    for (const unit of ["KB", "MB", "GB"]) {
      n /= 1000;
      if (n < 999.95) return n.toFixed(1) + " " + unit;
    }
    return (n / 1000).toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + " TB";
  }
  const say = (key, n) => (key === "bytes" ? size(n) : whole(n));
  const day = (t) => new Date(t * 1000).toLocaleDateString([], { month: "short", day: "numeric" });
  const month = (d, year) => d.toLocaleDateString([], year ? { month: "short", year: "numeric" } : { month: "short" });
  const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "numeric" });
  const stamp = (t) => new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

  // What an axis says beside its lines, in one style from bottom to top: 0, 20M, 40M, or
  // 6.25B, 6.30B where the steps are fine, or the numbers in full where no short form is exact.
  function axisWords(key, values) {
    const top = values[values.length - 1], bytes = key === "bytes";
    const units = bytes ? [[1e12, " TB", 3], [1e9, " GB", 3], [1e6, " MB", 3], [1e3, " KB", 3], [1, " B", 0]]
      : [[1e9, "B", 3], [1e6, "M", 3], [1e4, "K", 1]];
    const [unit, name, most] = units.find(([u]) => top >= u) || [1, "", 0];
    const div = name === "K" ? 1e3 : unit;
    const exact = (places) => values.every((v) => Math.abs(v / div * 10 ** places - Math.round(v / div * 10 ** places)) < 1e-6);
    let places = 0;
    while (places < most && !exact(places)) places++;
    if (!name || !exact(places)) return values.map(whole);
    return values.map((v) => (v ? (v / div).toFixed(places) + name : "0"));
  }

  // Round numbers for an axis that takes in lo and hi, in about n steps. Everything counted here is whole.
  function steps(lo, hi, n) {
    if (hi <= lo) hi = lo + 1;
    const raw = (hi - lo) / n, ten = 10 ** Math.floor(Math.log10(raw));
    const step = Math.max(1, Math.round(ten * (raw / ten > 5 ? 10 : raw / ten > 2 ? 5 : raw / ten > 1 ? 2 : 1)));
    const values = [];
    for (let x = Math.floor(lo / step) * step; x < hi + step; x += step) values.push(x);
    return values;
  }

  // Where the times go under a plot: on the hour, at midnight or on the first of a month, the reader's.
  const LADDER = [[1, "h"], [2, "h"], [3, "h"], [6, "h"], [12, "h"], [1, "d"], [2, "d"], [4, "d"], [7, "d"], [14, "d"], [1, "m"], [3, "m"], [12, "m"]];
  function times(t0, t1, most) {
    const span = (t1 - t0) / HOUR, long = { h: 1, d: 24, m: 730 };
    const [n, unit] = LADDER.find(([k, u]) => span / (k * long[u]) <= most) || LADDER[LADDER.length - 1];
    const out = [], d = new Date(t0 * 1000);
    let year = null;  // a month says its year the first time, and when the year turns
    d.setHours(0, 0, 0, 0);
    if (unit === "m") d.setDate(1);
    for (let i = 0; i < 9000 && d.getTime() / 1000 <= t1; i++) {
      const t = d.getTime() / 1000;
      if (t >= t0) {
        out.push([t, unit === "m" ? month(d, d.getFullYear() !== year) : unit === "h" && d.getHours() ? clock(t) : day(t)]);
        year = d.getFullYear();
      }
      if (unit === "h") d.setHours(d.getHours() + n);
      else if (unit === "d") d.setDate(d.getDate() + n);
      else d.setMonth(d.getMonth() + n);
    }
    return out;
  }

  // Hours are put together when there are more of them than a plot has room for: by 3, 6 or
  // 12 hours, by day, by week, each starting where the reader's own day does.
  function grouped(room) {
    const n = view.n - view.i0;
    const k = [1, 3, 6, 12, 24, 168].find((x) => n / x <= room) || 168;
    const out = [];
    for (let i = view.i0; i < view.n; i++) {
      const h = data.start / HOUR + i, here = h - new Date(h * 3600e3).getTimezoneOffset() / 60;
      const id = k === 1 ? i : Math.floor((here - (k === 168 ? 96 : 0)) / k);  // weeks start on a Monday
      const last = out[out.length - 1];
      if (last && last.id === id) last.b = i + 1;
      else out.push({ id, a: i, b: i + 1 });
    }
    return [k, out];
  }
  const inGroup = (key, g) => upTo(key, g.b - 1) - upTo(key, g.a - 1);

  // ---- drawing -----------------------------------------------------------------------
  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }

  // The frame every plot shares: lines across with their numbers, times along the bottom.
  function frame(box, height, left, values, words, top = 8) {
    const w = box.clientWidth, bottom = 18, right = 10;
    const pw = Math.max(40, w - left - right), ph = height - top - bottom;
    box.textContent = "";
    const svg = el("svg", { width: w, height, viewBox: `0 0 ${w} ${height}`, tabindex: 0, role: "img" }, box);
    const lo = values[0], hi = values[values.length - 1];
    const x = (t) => left + (t - view.t0) / (view.t1 - view.t0) * pw;
    const y = (v) => top + ph - (v - lo) / (hi - lo) * ph;
    values.forEach((v, i) => {
      el("line", { class: "grid", x1: left, x2: left + pw, y1: Math.round(y(v)) + .5, y2: Math.round(y(v)) + .5 }, svg);
      el("text", { x: left - 6, y: y(v), dy: ".35em", "text-anchor": "end" }, svg).textContent = words[i];
    });
    let free = -Infinity;
    for (const [t, word] of times(view.t0, view.t1, Math.max(2, Math.floor(pw / 64)))) {
      const half = wide(word) / 2, at = Math.min(Math.max(x(t), left + half), left + pw - half);
      if (at - half < free) continue;  // no room beside the one before
      el("text", { x: at, y: height - 4, "text-anchor": "middle" }, svg).textContent = word;
      free = at + half + 8;
    }
    return { svg, x, y, left, pw, top, ph };
  }

  // Pointing at a plot, or moving along it with the arrow keys, picks an hour for every plot on the page.
  const within = (i) => Math.min(view.n - 1, Math.max(view.i0, i));
  function listen(f, pick, card) {
    const at = (e) => {
      const r = f.svg.getBoundingClientRect();
      point(pick(view.t0 + (e.clientX - r.left - f.left) / f.pw * (view.t1 - view.t0)));
    };
    f.svg.addEventListener("pointermove", at);
    f.svg.addEventListener("pointerdown", at);
    f.svg.addEventListener("pointerleave", () => point(null));
    f.svg.addEventListener("blur", () => point(null));
    f.svg.addEventListener("keydown", (e) => {
      const now = hover == null ? view.n - 1 : hover;
      const to = { ArrowLeft: now - 1, ArrowRight: now + 1, Home: view.i0, End: view.n - 1 }[e.key];
      if (e.key === "Escape") point(null);
      if (to === undefined) return;
      e.preventDefault();
      point(within(to));
      const said = card.figures.map((f, j) => `${card.values[j].textContent} ${card.names[j] ? card.names[j] + " turns" : ""}`.trim());
      heard.textContent = `${card.name}: ${said.join(", ")}, ${card.whens[0].textContent}`;
    });
  }

  function drawLine(card, left, values, words) {
    const two = card.keys.length > 1;
    const f = frame(card.line, 150, left, values, words, two ? 20 : 8);  // room over the top line for its name
    f.svg.setAttribute("aria-label", `${card.name} over time. The left and right arrow keys read it hour by hour.`);
    card.keys.forEach((key, j) => {
      let path = `M${f.x(view.t0).toFixed(1)},${f.y(upTo(key, view.i0 - 1)).toFixed(1)}`;
      for (let i = view.i0; i < view.n; i++) path += `L${f.x(endOf(i)).toFixed(1)},${f.y(sums[key][i]).toFixed(1)}`;
      if (!two && values[0] === 0)  // a wash under a line by itself, and only where the axis starts at nothing
        el("path", { class: "wash", d: `${path}L${f.x(view.t1).toFixed(1)},${f.y(0)}L${f.x(view.t0).toFixed(1)},${f.y(0)}Z` }, f.svg);
      el("path", { class: j ? "curve two" : "curve", d: path }, f.svg);
    });
    if (two) {
      // Each line is named where it ends, over the line: nothing is ever drawn there, since a
      // total only rises. Two that end close together would sit on each other, so the lower one's
      // name goes under its line, or at the foot of the plot the upper one's name moves up.
      const ends = card.keys.map((key, j) => ({ j, y: f.y(sums[key][view.n - 1]) })).sort((a, b) => a.y - b.y);
      const at = ends.map((e) => e.y - 6);
      if (ends[1].y - ends[0].y < 14) {
        if (ends[1].y + 16 <= f.top + f.ph) at[1] = ends[1].y + 14;
        else at[0] = at[1] - 13;
      }
      ends.forEach((e, n) => {
        el("text", { class: "name", x: f.left + f.pw - 2, y: at[n], "text-anchor": "end" }, f.svg).textContent = card.names[e.j];
      });
    }
    const hair = el("line", { class: "hair", y1: f.top, y2: f.top + f.ph, visibility: "hidden" }, f.svg);
    const dots = card.keys.map((key, j) => el("circle", { class: j ? "dot two" : "dot", r: 4, visibility: "hidden" }, f.svg));
    card.marks.push((i) => {
      const on = i == null ? "hidden" : "visible";
      hair.setAttribute("visibility", on);
      dots.forEach((dot) => dot.setAttribute("visibility", on));
      if (i == null) return;
      const at = f.x(endOf(i));
      hair.setAttribute("x1", at);
      hair.setAttribute("x2", at);
      dots.forEach((dot, j) => {
        dot.setAttribute("cx", at);
        dot.setAttribute("cy", f.y(sums[card.keys[j]][i]));
      });
    });
    listen(f, (t) => {  // the hour that ends nearest; the one still running ends now
      const i = within(Math.round((t - data.start) / HOUR) - 1);
      return i < view.n - 1 && Math.abs(endOf(i + 1) - t) < Math.abs(endOf(i) - t) ? i + 1 : i;
    }, card);
  }

  function drawBars(card, left, values, words) {
    const f = frame(card.bars, 84, left, values, words), key = card.key, base = f.y(0);
    f.svg.setAttribute("aria-label", `New ${card.name.toLowerCase()} in each ${EVERY[every]}.`);
    const drawn = groups.map((g) => {
      const x0 = f.x(Math.max(view.t0, data.start + g.a * HOUR)), x1 = f.x(Math.min(view.t1, data.start + g.b * HOUR));
      const n = inGroup(key, g);
      if (!n) return null;
      const slot = x1 - x0, w = Math.max(1, Math.min(24, slot - (slot >= 4 ? 2 : slot >= 2 ? 1 : 0)));
      const x = x0 + (slot - w) / 2, top = Math.min(f.y(n), base - 1), r = Math.min(4, w / 2, base - top);
      return el("path", { class: "bar", d: `M${x},${base}V${top + r}Q${x},${top} ${x + r},${top}H${x + w - r}Q${x + w},${top} ${x + w},${top + r}V${base}Z` }, f.svg);
    });
    card.marks.push((i) => {
      const g = i == null ? -1 : groups.findIndex((b) => i >= b.a && i < b.b);
      drawn.forEach((bar, j) => bar && bar.classList.toggle("on", j === g));
      card.sub.textContent = `New per ${EVERY[every]}` + (g < 0 ? "" : `: ${say(key, inGroup(key, groups[g]))}`);
    });
    listen(f, (t) => within(Math.floor((t - data.start) / HOUR)), card);  // the hour under the pointer
  }

  function table() {
    const t = root.querySelector("#numbers table");
    t.textContent = "";
    const row = (cells, tag) => {
      const tr = t.insertRow();
      cells.forEach((c, i) => {
        const td = tr.appendChild(document.createElement(tag));
        td.textContent = c;
        if (i) td.className = "num";
      });
    };
    row([{ 1: "Hour", 24: "Day", 168: "Week from" }[every] || `${EVERY[every]} from`, "Traces", "New traces", "User turns", "Model turns", "Accounts", "New accounts", "Tokens", "Size"], "th");
    for (const g of [...groups].reverse()) {
      const from = data.start + g.a * HOUR, at = (k) => say(k, upTo(k, g.b - 1));
      row([every < 24 ? stamp(from) : day(from), at("traces"), whole(inGroup("traces", g)), at("turns"), at("model_turns"),
           at("users"), whole(inGroup("users", g)), at("tokens"), at("bytes")], "td");
    }
  }

  // The number over each plot: the total now, or the total at the hour being pointed at.
  function point(i) {
    hover = i;
    for (const c of cards) {
      c.keys.forEach((key, j) => {
        c.values[j].textContent = say(key, sums[key][i == null ? view.n - 1 : i]);
        const gained = sums[key][view.n - 1] - upTo(key, view.i0 - 1);
        c.whens[j].textContent = i != null ? (j ? "" : i === view.n - 1 ? "now" : stamp(endOf(i)))  // the time is said once
          : view.i0 ? `+${say(key, gained)} ${RANGES[range][1]}` : "";
      });
      c.marks.forEach((m) => m(i));
    }
  }

  function draw() {
    const n = data.traces.length, i0 = Math.max(0, n - RANGES[range][0]);
    const t0 = data.start + i0 * HOUR;
    view = { n, i0, t0, t1: Math.max(data.now, t0 + 1) };
    if (hover != null && hover < i0) hover = null;
    const plans = cards.map((c) => {
      // An axis runs from the total where the plot starts to the total now, on round numbers:
      // from nothing for all time, and from near the total a day ago for the last day, where
      // an axis from nothing would show a large total as a flat line.
      const values = steps(Math.min(...c.keys.map((k) => upTo(k, i0 - 1))), Math.max(...c.keys.map((k) => sums[k][n - 1])), 3);
      return { values, words: axisWords(c.key, values) };
    });
    // Every plot starts at the same place from the left, so the times line up down the page.
    let left = Math.max(...plans.map((p) => Math.max(...p.words.map(wide)))) + 12;
    [every, groups] = grouped(Math.floor((cards[0].line.clientWidth - left - 10) / 2));
    const tall = cards.map((c) => {
      if (!c.bars) return null;
      const values = steps(0, Math.max(1, ...groups.map((g) => inGroup(c.key, g))), 2);
      return { values, words: axisWords(c.key, values) };
    });
    left = Math.max(left, ...tall.filter(Boolean).map((p) => Math.max(...p.words.map(wide)) + 12));
    cards.forEach((c, i) => {
      c.marks = [];
      drawLine(c, left, plans[i].values, plans[i].words);
      if (c.bars) drawBars(c, left, tall[i].values, tall[i].words);
    });
    table();
    point(hover);
  }

  async function refresh() {
    if (document.visibilityState !== "visible") return;
    try {
      const r = await fetch("/metrics.json", { cache: "no-store" });
      if (!r.ok) return;
      load(await r.json());
      draw();
    } catch (e) { /* the next minute asks again */ }
  }

  load(JSON.parse(document.getElementById("metrics-data").textContent));
  for (const input of root.querySelectorAll("#range input")) {
    input.checked = input.value === range;
    input.addEventListener("change", () => {
      range = input.value;
      history.replaceState(null, "", range === "all" ? location.pathname : "#" + range);
      draw();
    });
  }
  draw();
  setInterval(refresh, 60000);
  document.addEventListener("visibilitychange", () => { if (Date.now() - loaded > 60000) refresh(); });
  let width = root.clientWidth;
  window.addEventListener("resize", () => requestAnimationFrame(() => {
    if (root.clientWidth !== width) { width = root.clientWidth; draw(); }
  }));
})();
