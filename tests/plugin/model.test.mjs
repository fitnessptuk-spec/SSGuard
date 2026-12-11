// Tests for omarchy-plugin/Model.js:  node --test tests/plugin
// Model.js is a QML JavaScript library (".pragma library"), so it is loaded
// into a fresh VM context instead of being imported as a module.
import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import vm from "node:vm"

const src = readFileSync(new URL("../../omarchy-plugin/Model.js", import.meta.url), "utf8")
  .replace(/^\.pragma library\s*$/m, "")
const M = vm.createContext({})
vm.runInContext(src, M)
// arrays/objects come from another realm, so compare through JSON
const plain = (v) => JSON.parse(JSON.stringify(v))

const NOW = 1_800_000_000

function state(over = {}) {
  return {
    schema: 1, version: "1.1.0", ts: NOW - 1, started: NOW - 100, interval: 2,
    is_root: true, learning: false, baseline_size: 12, error: null,
    stats: { conns: 3, listeners: 2, inbound: 1, alerts: 0 },
    worst_score: 2, worst_level: "INFO",
    rows: [], recent: [], ...over,
  }
}
const raw = (o) => JSON.stringify(state(o))

test("parses a valid state", () => {
  const s = M.parseState(raw())
  assert.equal(s.stats.conns, 3)
  assert.equal(s.isRoot, true)
  assert.equal(M.status(s, NOW, 0), "secure")
})

test("rejects garbage, wrong schema, arrays and oversized input", () => {
  for (const bad of ["", "{", "[]", "null", JSON.stringify({ schema: 2 }), 42, undefined]) {
    assert.equal(M.parseState(bad), null, String(bad))
  }
  assert.equal(M.parseState(" ".repeat(M.MAX_BYTES + 1)), null)
})

test("markup and control characters stay inert text", () => {
  const evil = '<img src="https://example.invalid/t">\u0000\n<b>x</b>'
  const s = M.parseState(raw({
    rows: [{ proc: evil, reasons: evil, score: 7, level: "CRITICAL", laddr: "1.2.3.4" }],
    recent: [{ kind: "ALERT", process: evil, reasons: [evil, { nested: 1 }], ts: NOW }],
  }))
  // still the literal characters (the QML renders them with Text.PlainText) …
  assert.ok(s.rows[0].proc.startsWith("<img"))
  // … but with no control characters or line breaks, and length-limited
  assert.ok(!/[\u0000-\u001f]/.test(s.rows[0].proc))
  assert.ok(s.rows[0].proc.length <= 48)
  assert.equal(s.recent[0].reasons[1], "")      // non-string reason dropped
})

test("fields are type-checked and clamped", () => {
  const s = M.parseState(raw({
    stats: { conns: -5, listeners: "x", inbound: 1e12, alerts: true },
    worst_level: "PWNED", interval: 0,
    rows: [{ lport: 99999, rport: -1, score: 1e9, dir: "sideways", level: { a: 1 } }, "row"],
  }))
  assert.deepEqual(plain(s.stats), { conns: 0, listeners: 0, inbound: 1e7, alerts: 0 })
  assert.equal(s.worstLevel, "INFO")
  assert.equal(s.interval, 0.5)
  assert.equal(s.rows[0].lport, 65535)
  assert.equal(s.rows[0].rport, 0)
  assert.equal(s.rows[0].score, 99)
  assert.equal(s.rows[0].dir, "out")
  assert.equal(s.rows[0].level, "INFO")
  assert.equal(s.rows.length, 2)                // a non-object row becomes an empty row
})

test("collections are capped", () => {
  const rows = Array.from({ length: 500 }, (_, i) => ({ score: i }))
  const recent = Array.from({ length: 500 }, (_, i) => ({ ts: i }))
  const s = M.parseState(raw({ rows, recent }))
  assert.equal(s.rows.length, M.MAX_ROWS)
  assert.equal(s.recent.length, M.MAX_EVENTS)
  assert.equal(s.recent.at(-1).ts, 499)           // keeps the newest events
})

test("stale or missing state is offline", () => {
  assert.equal(M.status(null, NOW, 0), "offline")
  assert.equal(M.status(M.parseState(raw({ ts: NOW - 60 })), NOW, 0), "offline")
  // a slow interval stretches the window
  assert.equal(M.status(M.parseState(raw({ ts: NOW - 60, interval: 30 })), NOW, 0), "secure")
})

test("status priorities", () => {
  assert.equal(M.status(M.parseState(raw({ error: "ss failed" })), NOW, 0), "error")
  assert.equal(M.status(M.parseState(raw({ worst_level: "CRITICAL" })), NOW, 0), "critical")
  assert.equal(M.status(M.parseState(raw({ worst_level: "WARN" })), NOW, 0), "warning")
  assert.equal(M.status(M.parseState(raw({ learning: true })), NOW, 0), "learning")
})

test("an unseen alert keeps the status raised after its socket is gone", () => {
  const s = M.parseState(raw({ recent: [{ kind: "ALERT", level: "CRITICAL", ts: NOW - 5 }] }))
  assert.equal(M.status(s, NOW, NOW - 10), "critical")
  assert.equal(M.unseenAlerts(s, NOW - 10).length, 1)
  // once seen, the status falls back to the live table
  assert.equal(M.status(s, NOW, NOW - 1), "secure")
  assert.equal(M.unseenAlerts(s, NOW - 1).length, 0)
})

test("pickFreshest prefers the newer daemon", () => {
  const a = M.parseState(raw({ ts: NOW - 10 }))
  const b = M.parseState(raw({ ts: NOW - 2 }))
  assert.equal(M.pickFreshest(a, b), b)
  assert.equal(M.pickFreshest(null, a), a)
  assert.equal(M.pickFreshest(a, null), a)
  assert.equal(M.pickFreshest(null, null), null)
})

test("threats: WARNING and above, riskiest first", () => {
  const s = M.parseState(raw({ rows: [{ score: 2 }, { score: 7 }, { score: 3 }, { score: 0 }] }))
  assert.deepEqual(plain(M.threats(s, 5).map((r) => r.score)), [7, 3])
})

test("endpoints and peers", () => {
  assert.equal(M.endpoint("1.2.3.4", 443), "1.2.3.4:443")
  assert.equal(M.endpoint("::1", 22), "[::1]:22")
  assert.equal(M.endpoint("*", 0), "*")
  assert.equal(M.peer({ dir: "listen", laddr: "0.0.0.0", lport: 22 }), "0.0.0.0:22")
  assert.equal(M.peer({ direction: "out", raddr: "8.8.8.8", rport: 53 }), "8.8.8.8:53")
})

test("meter fill is 0–10", () => {
  assert.equal(M.meterFill(-3), 0)
  assert.equal(M.meterFill(4), 4)
  assert.equal(M.meterFill(42), 10)
})

test("recent events are newest first", () => {
  const s = M.parseState(raw({ recent: [{ ts: 1 }, { ts: 2 }, { ts: 3 }] }))
  assert.deepEqual(plain(M.recentEvents(s, 2).map((e) => e.ts)), [3, 2])
})
