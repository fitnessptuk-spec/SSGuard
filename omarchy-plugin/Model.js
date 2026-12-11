.pragma library

// Pure logic for the SSGuard bar widget: reading and validating the daemon's
// state.json (schema 1, see the project README) and deriving the status.
//
// Everything in state.json is untrusted: process names and reasons come from
// the programs being watched, i.e. potentially from an intruder. Every field
// is type-checked, numbers are clamped, strings are stripped of control
// characters and length-limited, and collections are capped. The QML side
// additionally renders all of it with Text.PlainText.

var SCHEMA = 1
var MAX_BYTES = 2 * 1024 * 1024
var MAX_ROWS = 500
var MAX_EVENTS = 20
var MAX_TEXT = 160

var LEVEL_RANK = { "INFO": 0, "WARN": 1, "CRITICAL": 2 }
var DIRECTIONS = ["in", "out", "listen"]
var KINDS = ["NEW", "CLOSED", "NEW_LISTEN", "LISTEN_CLOSED", "ALERT"]

function text(value, max) {
  if (value === null || value === undefined) return ""
  if (typeof value !== "string" && typeof value !== "number") return ""
  var s = String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ")
  var limit = max || MAX_TEXT
  return s.length > limit ? s.slice(0, limit - 1) + "…" : s
}

function num(value, lo, hi, fallback) {
  var n = Number(value)
  if (typeof value === "boolean" || value === null || value === "" || !isFinite(n)) return fallback
  return Math.min(hi, Math.max(lo, n))
}

function level(value) {
  return Object.prototype.hasOwnProperty.call(LEVEL_RANK, value) ? value : "INFO"
}

function direction(value) {
  return DIRECTIONS.indexOf(value) >= 0 ? value : "out"
}

function kind(value) {
  return KINDS.indexOf(value) >= 0 ? value : "NEW"
}

function port(value) {
  return Math.round(num(value, 0, 65535, 0))
}

function row(r) {
  if (!r || typeof r !== "object") r = {}
  return {
    proto: r.proto === "udp" ? "udp" : "tcp",
    laddr: text(r.laddr, 64),
    lport: port(r.lport),
    raddr: text(r.raddr, 64),
    rport: port(r.rport),
    dir: direction(r.dir),
    proc: text(r.proc, 48),
    score: Math.round(num(r.score, 0, 99, 0)),
    level: level(r.level),
    whitelisted: r.whitelisted === true,
    known: r.known === true,
    reasons: text(r.reasons, 400),
    sig: text(r.sig, 120)
  }
}

function event(e) {
  if (!e || typeof e !== "object") e = {}
  var reasons = Array.isArray(e.reasons) ? e.reasons.slice(0, 5).map(function(x) { return text(x, 200) }) : []
  return {
    ts: num(e.ts, 0, 1e11, 0),
    kind: kind(e.kind),
    level: level(e.level),
    score: Math.round(num(e.score, 0, 99, 0)),
    proto: e.proto === "udp" ? "udp" : "tcp",
    laddr: text(e.laddr, 64),
    lport: port(e.lport),
    raddr: text(e.raddr, 64),
    rport: port(e.rport),
    direction: direction(e.direction),
    process: text(e.process, 48),
    reasons: reasons
  }
}

// Parse the raw file text. Returns null for anything that is not a
// schema-1 SSGuard state (missing file, partial write, garbage, too big).
function parseState(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_BYTES) return null
  var d
  try {
    d = JSON.parse(raw)
  } catch (e) {
    return null
  }
  if (!d || typeof d !== "object" || Array.isArray(d) || d.schema !== SCHEMA) return null
  var st = (d.stats && typeof d.stats === "object") ? d.stats : {}
  return {
    version: text(d.version, 20),
    ts: num(d.ts, 0, 1e11, 0),
    started: num(d.started, 0, 1e11, 0),
    interval: num(d.interval, 0.5, 3600, 2),
    isRoot: d.is_root === true,
    learning: d.learning === true,
    baselineSize: Math.round(num(d.baseline_size, 0, 1e7, 0)),
    error: d.error ? text(d.error, 200) : "",
    stats: {
      conns: Math.round(num(st.conns, 0, 1e7, 0)),
      listeners: Math.round(num(st.listeners, 0, 1e7, 0)),
      inbound: Math.round(num(st.inbound, 0, 1e7, 0)),
      alerts: Math.round(num(st.alerts, 0, 1e9, 0))
    },
    worstScore: Math.round(num(d.worst_score, 0, 99, 0)),
    worstLevel: level(d.worst_level),
    rows: Array.isArray(d.rows) ? d.rows.slice(0, MAX_ROWS).map(row) : [],
    recent: Array.isArray(d.recent) ? d.recent.slice(-MAX_EVENTS).map(event) : []
  }
}

// Two daemons may write state (the root service and a per-user instance);
// show whichever is newer.
function pickFreshest(a, b) {
  if (!a) return b || null
  if (!b) return a
  return b.ts > a.ts ? b : a
}

function isStale(state, nowSec) {
  if (!state) return true
  return nowSec - state.ts > Math.max(15, state.interval * 6)
}

function unseenAlerts(state, sinceSec) {
  if (!state) return []
  return state.recent.filter(function(e) { return e.kind === "ALERT" && e.ts > sinceSec })
}

function latestEventTs(state) {
  if (!state || state.recent.length === 0) return 0
  return state.recent.reduce(function(m, e) { return Math.max(m, e.ts) }, 0)
}

// One of: offline, error, critical, warning, learning, secure.
// Unseen alerts count even if the socket behind them is already gone.
function status(state, nowSec, sinceSec) {
  if (isStale(state, nowSec)) return "offline"
  if (state.error) return "error"
  var rank = LEVEL_RANK[state.worstLevel]
  unseenAlerts(state, sinceSec).forEach(function(e) { rank = Math.max(rank, LEVEL_RANK[e.level]) })
  if (rank >= 2) return "critical"
  if (rank >= 1) return "warning"
  if (state.learning) return "learning"
  return "secure"
}

// Sockets worth showing: WARNING and above, riskiest first (the daemon
// already sorts, but don't rely on it).
var THREAT_SCORE = 3

function threats(state, limit) {
  if (!state) return []
  return state.rows
    .filter(function(r) { return r.score >= THREAT_SCORE })
    .sort(function(a, b) { return b.score - a.score })
    .slice(0, limit || 5)
}

function recentEvents(state, limit) {
  if (!state) return []
  return state.recent.slice(-(limit || 5)).reverse()
}

// Ten threat-meter segments; a score of 10+ fills them all.
function meterFill(score) {
  return Math.max(0, Math.min(10, Math.round(score)))
}

function endpoint(addr, p) {
  var a = addr || "*"
  if (a.indexOf(":") >= 0) a = "[" + a + "]"
  return p ? a + ":" + p : a
}

// The far end of a row or event: the remote peer, or the local port for a listener.
function peer(item) {
  var dir = item.dir || item.direction
  if (dir === "listen") return endpoint(item.laddr, item.lport)
  return endpoint(item.raddr, item.rport)
}

function secondsAgo(nowSec, ts) {
  return Math.max(0, Math.round(nowSec - ts))
}

// ───────────────────────── console ─────────────────────────

// The console's views, in Tab order.
var VIEWS = ["all", "threats", "in", "listen", "out"]

function inView(r, view) {
  if (view === "threats") return r.score >= THREAT_SCORE
  if (view === "in" || view === "listen" || view === "out") return r.dir === view
  return true
}

// Case-insensitive substring match over everything a row shows.
function matches(r, query) {
  var q = String(query || "").trim().toLowerCase()
  if (q === "") return true
  var hay = [r.proc, r.proto, r.dir, endpoint(r.laddr, r.lport), endpoint(r.raddr, r.rport), r.reasons, r.level]
  return hay.join(" ").toLowerCase().indexOf(q) >= 0
}

function viewRows(state, view, query) {
  if (!state) return []
  return state.rows.filter(function(r) { return inView(r, view) && matches(r, query) })
}

// How many rows each view holds (before the text filter), for the tab labels.
function viewCounts(state) {
  var counts = {}
  VIEWS.forEach(function(v) { counts[v] = 0 })
  if (!state) return counts
  state.rows.forEach(function(r) {
    VIEWS.forEach(function(v) { if (inView(r, v)) counts[v]++ })
  })
  return counts
}

function nextView(view, delta) {
  var i = VIEWS.indexOf(view)
  if (i < 0) i = 0
  return VIEWS[(i + delta + VIEWS.length) % VIEWS.length]
}

// Keep a selection index inside a list that may have shrunk.
function clampIndex(index, count) {
  if (count <= 0) return 0
  return Math.max(0, Math.min(count - 1, index))
}

// A row's identity across refreshes, so the selection follows the socket
// rather than staying on a position whose contents change every cycle.
function rowKey(r) {
  if (!r) return ""
  return [r.proto, r.laddr, r.lport, r.raddr, r.rport, r.dir].join("|")
}

function indexOfKey(rows, key) {
  if (!key) return -1
  for (var i = 0; i < rows.length; i++) if (rowKey(rows[i]) === key) return i
  return -1
}

// Reasons arrive joined with " · "; the console lists them one per line.
function reasonList(r) {
  if (!r || !r.reasons) return []
  return r.reasons.split(" · ").filter(function(x) { return x !== "" }).slice(0, 8)
}
