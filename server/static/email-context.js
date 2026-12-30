// Keep in sync with email_looks_like_code in cli/commontraces.py. No candidate
// text is required. The model is embedded in the contribute page by the server.
export function emailReviewer({ terms, weights, cutoff }) {
  const vocab = new Map(terms.map((word, i) => [word, String.fromCharCode(128 + i)]));
  const w = Int8Array.from(atob(weights), c => c.charCodeAt(0));
  if (w.length !== 4096 || !Number.isInteger(cutoff)) throw new Error("Invalid email classifier");

  function shape(line) {
    const parts = line.match(/[A-Za-z_][A-Za-z_0-9]*|[0-9]+|[ \t]+|[^\x00-\x7f]+|./gu) || [];
    return parts.map(t => {
      if (t.charCodeAt(0) > 127) return "~";
      if (/^[A-Za-z_]/.test(t)) return vocab.get(t.toLowerCase()) ?? "w";
      if (/^\d/.test(t)) return "0";
      return /^[ \t]/.test(t) ? " " : t;
    }).join("");
  }

  const reverse = s => s.split("").reverse().join("");  // shape has one UTF-16 unit per symbol
  return function looksLikeCode(left, right) {
    const l = Array.from(left.slice(-1024)).slice(-512);
    const r = Array.from(right.slice(0, 1024)).slice(0, 512);
    const before = l.slice(-64).join("").split(/[\r\n]/);
    const after = r.slice(0, 64).join("").split(/[\r\n]/);
    const a = shape(before.at(-1)).slice(-16), b = shape(after[0]).slice(0, 16);
    if (!(a + b).replace(/[ \t]/g, "") || a.endsWith(vocab.get("mailto") + ":") ||
        a.endsWith(vocab.get("mailto") + "=") || a.endsWith(vocab.get("user") + "." + vocab.get("email") + "="))
      return false;

    const active = new Set();
    function add(s) {
      let h = 2166136261;
      for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
      active.add(h & 4095);
    }

    const prev = shape(before.at(-2) || "").slice(-10), next = shape(after[1] || "").slice(0, 10);
    for (const [role, t] of [["L", reverse(a)], ["R", b], ["P", reverse(prev)], ["N", next]]) {
      for (let i = 0; i < t.length; i++) {
        const prefix = role + (i === 0 ? "0" : i < 5 ? "1" : "2");
        for (let n = 1; n <= 3 && i + n <= t.length; n++) add(prefix + t.slice(i, i + n));
      }
      if (role === "L" || role === "R")
        for (let n = 1; n <= Math.min(t.length, 6); n++) add("^" + role + t.slice(0, n));
    }
    for (let n = 1; n <= 3; n++) add("B" + a.slice(-n) + "\0" + b.slice(0, n));

    const prior = l.join("").split(/\r\n?|\n/).slice(-9).reverse();
    const following = r.join("").split(/\r\n?|\n/).slice(0, 9);
    for (const [side, lines] of [["l", prior], ["r", following]]) {
      for (const [d, line] of lines.entries()) {
        const t = side === "l" ? reverse(shape(line)) : shape(line);
        const first = d === 0 ? 16 : d === 1 ? 10 : 0;
        for (let i = first; i < t.length; i++) {
          const prefix = side + Math.min(d, 5) + (i < 16 ? "a" : i < 32 ? "b" : "c");
          for (let n = 1; n <= 3 && n <= i + 1; n++) add(prefix + t.slice(i + 1 - n, i + 1));
        }
      }
    }
    let sum = 0;
    for (const i of active) sum += w[i];
    return sum >= cutoff;
  };
}
