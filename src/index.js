// RekanBridge Relay — Cloudflare Worker + Durable Object (SQLite-backed).
// Contract: docs/PROTOCOL.md (v1),
//          PROTOCOL-V2.md (WebSocket), PROTOCOL-V3.md §1 (v3).
// The relay only sees ciphertext; command/result payloads are end-to-end AES-256-GCM.
// The relay never decrypts ct and never logs iv/ct.
//
// v3 (additive; v2 clients without parameters behave exactly as v2):
// - WS query chan=control|bulk (default control), bin=1, ns=apac.
// - kind=bulk frames are forwarded live to the chan=bulk peer socket. Since
//   v0.3.1, bulk frames from the phone are ALSO stored as results (results
//   table, 120 s TTL same as results) so a bulk result lost on the live
//   path can be recovered via GET /v1/result and a resend of the same
//   cmd_id is answered with dedup_result. Without a bulk peer the frame
//   is no longer dropped: it is still stored. Bulk frames from the cli
//   are only forwarded, never stored as results. V2 clients never send
//   bulk -> behavior identical to v2.
// - CBOR binary envelope frames {kind,cmd_id,iv bytes,ct bytes}: forwarded
//   as the original binary frame to bin=1 peers (including resume/dedup
//   from storage; the original frame is stored), JSON text equivalent to non-bin peers.
//   Text frames are forwarded as text to all peers including bin=1
//   (the relay does not synthesize CBOR from text; v3 clients accept both).
// - ns=apac -> DO "apac:<device_id>" with locationHint "apac";
//   unknown ns values are ignored (treated as the default namespace).

const MAX_BODY = 1_500_000; // byte
const CMD_TTL_S = 60;
const RESULT_TTL_S = 120;
const MAX_QUEUE = 20;
// The protocol allows long-poll ≤25 s; 15 s is chosen because 25 s polls
// over some network paths have been observed dropping occasionally
// (RemoteDisconnected) before the response arrives. Clients re-poll, so 15 s is safe.
const LONG_POLL_MS = 15_000;
const AUTH_WINDOW_S = 120;

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function nowS() {
  return Math.floor(Date.now() / 1000);
}

// Flexible base64: accept standard and base64url, with or without padding.
function b64ToBytes(s) {
  if (typeof s !== "string") return null;
  let t = s.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  while (t.length % 4) t += "=";
  try {
    const bin = atob(t);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function bytesToB64(bytes) {
  let bin = "";
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

function bytesToHex(bytes) {
  let h = "";
  for (const b of bytes) h += b.toString(16).padStart(2, "0");
  return h;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmacHex(keyBytes, msg) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return bytesToHex(new Uint8Array(sig));
}

// ---------------------------------------------------------- namespace v3
// ns=apac (query) or X-RB-Ns: apac header -> apac DO. Other ns values
// (including unknown ones) are ignored -> default namespace (exact legacy DO).
function resolveNs(url, headers) {
  const raw = url.searchParams.get("ns") ?? headers.get("x-rb-ns") ?? "";
  return String(raw).toLowerCase() === "apac" ? "apac" : "default";
}

function deviceStub(env, deviceId, ns) {
  if (ns === "apac") {
    const id = env.DEVICE.idFromName(`apac:${deviceId}`);
    // locationHint only matters when the DO is first created.
    return env.DEVICE.get(id, { locationHint: "apac" });
  }
  return env.DEVICE.get(env.DEVICE.idFromName(deviceId));
}

// ---------------------------------------------------------- CBOR subset v3
// Minimal CBOR decoder (RFC 8949 contract subset §1.2): major types
// 0 (uint), 1 (negint), 2 (byte string), 3 (text), 4 (array), 5 (map),
// 7 simple (false/true/null/undefined/float). Tags (6), indefinite
// length (31), and truncated values are rejected. Valid envelope: one
// text-keyed map {kind text, cmd_id text, iv byte[12], ct byte[>=17]} with
// no leftover bytes. Extra keys are ignored by the relay (forwarded intact
// in the original frame to bin=1 peers; the JSON equivalent carries only
// the 4 envelope fields, same as text frames whose extra fields are not forwarded).

function cborFail() {
  throw new Error("bad_cbor");
}

function cborNeed(r, n) {
  if (r.o + n > r.b.length) cborFail();
}

function cborFloat16(bits) {
  const sign = bits & 0x8000 ? -1 : 1;
  const exp = (bits >> 10) & 0x1f;
  const frac = bits & 0x3ff;
  if (exp === 0) return sign * (frac / 1024) * Math.pow(2, -14);
  if (exp === 31) return frac ? NaN : sign * Infinity;
  return sign * (1 + frac / 1024) * Math.pow(2, exp - 15);
}

function cborValue(r, depth) {
  if (depth > 16) cborFail();
  if (++r.count > 200000) cborFail();
  cborNeed(r, 1);
  const ib = r.b[r.o++];
  const major = ib >> 5;
  const ai = ib & 31;

  if (major === 7) {
    if (ai === 20) return false;
    if (ai === 21) return true;
    if (ai === 22 || ai === 23) return null;
    if (ai === 24) {
      cborNeed(r, 1);
      r.o++; // simple value unused in the envelope; skip
      return null;
    }
    if (ai === 25) {
      cborNeed(r, 2);
      const v = cborFloat16((r.b[r.o] << 8) | r.b[r.o + 1]);
      r.o += 2;
      return v;
    }
    if (ai === 26) {
      cborNeed(r, 4);
      const v = new DataView(r.b.buffer, r.b.byteOffset + r.o, 4).getFloat32(0);
      r.o += 4;
      return v;
    }
    if (ai === 27) {
      cborNeed(r, 8);
      const v = new DataView(r.b.buffer, r.b.byteOffset + r.o, 8).getFloat64(0);
      r.o += 8;
      return v;
    }
    cborFail();
  }
  if (major === 6) cborFail(); // tag outside the subset

  let n;
  if (ai < 24) {
    n = ai;
  } else if (ai === 24) {
    cborNeed(r, 1);
    n = r.b[r.o++];
  } else if (ai === 25) {
    cborNeed(r, 2);
    n = (r.b[r.o] << 8) | r.b[r.o + 1];
    r.o += 2;
  } else if (ai === 26) {
    cborNeed(r, 4);
    n =
      r.b[r.o] * 0x1000000 +
      (r.b[r.o + 1] << 16) +
      (r.b[r.o + 2] << 8) +
      r.b[r.o + 3];
    r.o += 4;
  } else if (ai === 27) {
    cborNeed(r, 8);
    const big = new DataView(r.b.buffer, r.b.byteOffset + r.o, 8).getBigUint64(0);
    r.o += 8;
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) cborFail();
    n = Number(big);
  } else {
    cborFail(); // 28-30 reserved, 31 indefinite: outside the subset
  }

  switch (major) {
    case 0:
      return n;
    case 1:
      return -1 - n;
    case 2: {
      cborNeed(r, n);
      const out = r.b.slice(r.o, r.o + n);
      r.o += n;
      return out;
    }
    case 3: {
      cborNeed(r, n);
      const raw = r.b.subarray(r.o, r.o + n);
      r.o += n;
      try {
        return new TextDecoder("utf-8", { fatal: true }).decode(raw);
      } catch {
        cborFail();
      }
      break;
    }
    case 4: {
      if (n > r.b.length - r.o) cborFail(); // each element >= 1 byte
      const arr = [];
      for (let i = 0; i < n; i++) arr.push(cborValue(r, depth + 1));
      return arr;
    }
    case 5: {
      if (n > r.b.length - r.o) cborFail();
      const map = new Map();
      for (let i = 0; i < n; i++) {
        const k = cborValue(r, depth + 1);
        if (map.has(k)) cborFail(); // duplicate key: invalid envelope
        map.set(k, cborValue(r, depth + 1));
      }
      return map;
    }
    default:
      cborFail();
  }
}

const ENVELOPE_KINDS = new Set(["cmd", "result", "event", "bulk"]);

function decodeCborEnvelope(message) {
  const bytes = new Uint8Array(message);
  const r = { b: bytes, o: 0, count: 0 };
  const top = cborValue(r, 0);
  if (r.o !== bytes.length) cborFail(); // leftover bytes
  if (!(top instanceof Map)) cborFail();
  for (const k of top.keys()) if (typeof k !== "string") cborFail();
  const kind = top.get("kind");
  const cmdId = top.get("cmd_id");
  const iv = top.get("iv");
  const ct = top.get("ct");
  if (typeof kind !== "string" || !ENVELOPE_KINDS.has(kind)) cborFail();
  if (typeof cmdId !== "string" || !cmdId || cmdId.length > 128) cborFail();
  if (!(iv instanceof Uint8Array) || iv.length !== 12) cborFail();
  if (!(ct instanceof Uint8Array) || ct.length < 17) cborFail();
  return { kind, cmd_id: cmdId, iv, ct };
}

function frameBytesOf(frameB64) {
  if (!frameB64) return null;
  const bytes = b64ToBytes(frameB64);
  if (!bytes) return null;
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

export class DeviceRelay {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS cmds (cmd_id TEXT PRIMARY KEY, iv TEXT, ct TEXT, created_at INTEGER, frame TEXT)",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS results (cmd_id TEXT PRIMARY KEY, iv TEXT, ct TEXT, created_at INTEGER, frame TEXT)",
    );
    // V3 migration: legacy tables (v1/v2) have no frame column yet (original
    // CBOR frame as base64 so resume/dedup to bin=1 peers sends the original
    // binary frame; NULL for text/HTTP frames).
    for (const table of ["cmds", "results"]) {
      const cols = [...this.sql.exec(`PRAGMA table_info(${table})`)].map(
        (row) => row.name,
      );
      if (!cols.includes("frame"))
        this.sql.exec(`ALTER TABLE ${table} ADD COLUMN frame TEXT`);
    }
    // cmd_id dedup: clients may repeat POST /v1/cmd if the response is lost;
    // the relay must not queue the same command twice.
    // state: 'queued' (in the queue) -> 'delivered' (taken by the phone).
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS seen_cmds (cmd_id TEXT PRIMARY KEY, state TEXT, created_at INTEGER)",
    );
    this.pollWaiters = []; // [{resolve}] — phone waiting for a command
    this.resultWaiters = new Map(); // cmd_id -> [{resolve}]
  }

  getMeta(k) {
    const rows = [...this.sql.exec("SELECT v FROM meta WHERE k = ?", k)];
    return rows.length ? rows[0].v : null;
  }

  setMeta(k, v) {
    this.sql.exec(
      "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      k,
      String(v),
    );
  }

  cleanup() {
    const now = nowS();
    this.sql.exec("DELETE FROM cmds WHERE created_at < ?", now - CMD_TTL_S);
    this.sql.exec("DELETE FROM results WHERE created_at < ?", now - RESULT_TTL_S);
    this.sql.exec("DELETE FROM seen_cmds WHERE created_at < ?", now - 600);
  }

  touchLastSeen() {
    this.setMeta("last_seen", nowS());
  }

  async checkAuth(request, deviceId) {
    const verifierB64 = this.getMeta("verifier_b64");
    if (!verifierB64) return { ok: false, status: 404, error: "not_paired" };
    const verifier = b64ToBytes(verifierB64);
    if (!verifier || verifier.length !== 32)
      return { ok: false, status: 500, error: "bad_verifier" };
    const tsRaw = request.headers.get("x-rb-ts") || "";
    const auth = (request.headers.get("x-rb-auth") || "").toLowerCase();
    const ts = Number.parseInt(tsRaw, 10);
    if (!Number.isFinite(ts) || String(ts) !== tsRaw.trim())
      return { ok: false, status: 401, error: "bad_ts" };
    if (Math.abs(nowS() - ts) > AUTH_WINDOW_S)
      return { ok: false, status: 401, error: "stale_ts" };
    const expected = await hmacHex(verifier, `${deviceId}.${ts}`);
    if (!timingSafeEqual(expected, auth))
      return { ok: false, status: 401, error: "bad_auth" };
    return { ok: true };
  }

  // At-least-once delivery: a command is NOT deleted when a poll takes it,
  // but when the POST /v1/result result arrives. If a poll response is lost
  // mid-flight, the next poll returns the same command; the phone must
  // dedup by cmd_id (do not execute twice; resend the same result).
  // Commands that already have a result are not sent again.
  peekNextCmd() {
    const rows = [
      ...this.sql.exec(
        "SELECT c.cmd_id AS cmd_id, c.iv AS iv, c.ct AS ct FROM cmds c " +
          "WHERE NOT EXISTS (SELECT 1 FROM results r WHERE r.cmd_id = c.cmd_id) " +
          "ORDER BY c.created_at ASC, c.rowid ASC LIMIT 1",
      ),
    ];
    if (!rows.length) return null;
    const r = rows[0];
    this.sql.exec(
      "UPDATE seen_cmds SET state = 'delivered' WHERE cmd_id = ?",
      r.cmd_id,
    );
    return { cmd_id: r.cmd_id, iv: r.iv, ct: r.ct };
  }

  waitForCmd() {
    return new Promise((resolve) => {
      const waiter = { resolve };
      this.pollWaiters.push(waiter);
      setTimeout(() => {
        const i = this.pollWaiters.indexOf(waiter);
        if (i >= 0) this.pollWaiters.splice(i, 1);
        resolve(null);
      }, LONG_POLL_MS);
    });
  }

  notifyCmdWaiter() {
    while (this.pollWaiters.length) {
      const cmd = this.peekNextCmd();
      if (!cmd) return;
      const waiter = this.pollWaiters.shift();
      waiter.resolve(cmd);
    }
  }

  waitForResult(cmdId) {
    return new Promise((resolve) => {
      if (!this.resultWaiters.has(cmdId)) this.resultWaiters.set(cmdId, []);
      const list = this.resultWaiters.get(cmdId);
      const waiter = { resolve };
      list.push(waiter);
      setTimeout(() => {
        const i = list.indexOf(waiter);
        if (i >= 0) list.splice(i, 1);
        resolve(null);
      }, LONG_POLL_MS);
    });
  }

  notifyResultWaiters(cmdId, result) {
    const list = this.resultWaiters.get(cmdId) || [];
    this.resultWaiters.delete(cmdId);
    for (const w of list) w.resolve(result);
  }

  // Wire validation {cmd_id, iv, ct} — identical for HTTP v1 and WS v2/v3.
  validateWire(cmdId, iv, ct) {
    if (!cmdId || cmdId.length > 128) return "bad_cmd_id";
    const ivBytes = b64ToBytes(iv);
    const ctBytes = b64ToBytes(ct);
    if (!ivBytes || ivBytes.length !== 12) return "bad_iv";
    if (!ctBytes || ctBytes.length < 17) return "bad_ct";
    return null;
  }

  // All queued commands not yet expired & without a result, FIFO order.
  pendingCmds() {
    return [
      ...this.sql.exec(
        "SELECT c.cmd_id AS cmd_id, c.iv AS iv, c.ct AS ct, c.frame AS frame FROM cmds c " +
          "WHERE NOT EXISTS (SELECT 1 FROM results r WHERE r.cmd_id = c.cmd_id) " +
          "ORDER BY c.created_at ASC, c.rowid ASC",
      ),
    ].map((r) => ({ cmd_id: r.cmd_id, iv: r.iv, ct: r.ct, frame: r.frame }));
  }

  markDelivered(cmdId) {
    this.sql.exec(
      "UPDATE seen_cmds SET state = 'delivered' WHERE cmd_id = ?",
      cmdId,
    );
  }

  // ---------------------------------------------------------- WebSocket v2/v3
  // Hibernation API: connection state in serializeAttachment, no timers.
  // V3 attachment: {role, device_id, chan, bin, ns}. Legacy sockets (v2
  // attachment without chan/bin/ns) read as control/non-bin/default.

  attachmentOf(ws) {
    try {
      return ws.deserializeAttachment();
    } catch {
      return null;
    }
  }

  attChan(att) {
    return att && att.chan === "bulk" ? "bulk" : "control";
  }

  attBin(att) {
    return !!(att && att.bin);
  }

  socketsByRoleChan(role, chan) {
    return this.ctx.getWebSockets().filter((ws) => {
      const a = this.attachmentOf(ws);
      return a && a.role === role && this.attChan(a) === chan;
    });
  }

  sendJson(ws, obj) {
    try {
      ws.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  // Send an envelope to one socket: bin=1 peers receive the original binary
  // frame if it originated as binary; otherwise the JSON text equivalent
  // (iv/ct base64, byte-identical ct). Text frames forward as text to all peers.
  sendEnvelope(ws, obj, frameBytes) {
    try {
      if (frameBytes && this.attBin(this.attachmentOf(ws))) {
        ws.send(frameBytes);
      } else {
        ws.send(JSON.stringify(obj));
      }
      return true;
    } catch {
      return false;
    }
  }

  pushCmdToPhoneWs(cmd, frameBytes) {
    let sent = false;
    for (const ws of this.socketsByRoleChan("phone", "control")) {
      if (
        this.sendEnvelope(
          ws,
          { kind: "cmd", cmd_id: cmd.cmd_id, iv: cmd.iv, ct: cmd.ct },
          frameBytes,
        )
      )
        sent = true;
    }
    if (sent) this.markDelivered(cmd.cmd_id);
    return sent;
  }

  // Send a command to the phone: WS control first; if no WS phone control
  // successfully receives it, wake the HTTP v1 long-poll (v0.1.2 phone).
  deliverCmd(cmd, frameBytes) {
    if (!this.pushCmdToPhoneWs(cmd, frameBytes)) this.notifyCmdWaiter();
  }

  broadcastToCli(obj, frameBytes) {
    for (const ws of this.socketsByRoleChan("cli", "control"))
      this.sendEnvelope(ws, obj, frameBytes);
  }

  // Bulk frames (v0.3.1): forwarded live to the chan=bulk peer socket as
  // before (original binary frame to bin=1 peers, JSON text equivalent to
  // non-bin peers). Bulk frames from the phone are ALSO stored as results
  // (results table + wake the GET /v1/result long-poll) BEFORE forwarding,
  // so a bulk result lost on the live path (bulk peer dropped/absent) can
  // be recovered via HTTP and a resend of the same cmd_id is answered with
  // dedup_result from the stored result. Without a bulk peer the frame is
  // no longer dropped: stored, waiting for HTTP pickup (result TTL 120 s,
  // same as results). Bulk frames from the cli are only forwarded, never
  // stored as results. The 1,500,000-byte frame limit is already enforced
  // in webSocketMessage before reaching here.
  forwardBulk(att, obj, frameBytes, frameB64 = null) {
    if (att.role === "phone")
      this.storeResult(obj.cmd_id, obj.iv, obj.ct, frameB64);
    const peerRole = att.role === "phone" ? "cli" : "phone";
    const peers = this.socketsByRoleChan(peerRole, "bulk");
    if (!peers.length) {
      console.log(
        att.role === "phone"
          ? "rekanbridge-relay: bulk frame stored (no bulk peer)"
          : "rekanbridge-relay: bulk frame dropped (no bulk peer)",
      );
      return false;
    }
    let sent = false;
    for (const ws of peers) if (this.sendEnvelope(ws, obj, frameBytes)) sent = true;
    return sent;
  }

  // Queue a command (v1 POST /v1/cmd semantics) then send it to the phone.
  // frameB64: original CBOR frame (base64) if the command arrived as a
  // binary frame, so resume/dedup to a bin=1 phone sends the original binary frame.
  // outcome: queued | dedup_queue | dedup_result | queue_full
  enqueueAndDeliver(cmdId, iv, ct, frameB64 = null) {
    const inQueue = [
      ...this.sql.exec("SELECT iv, ct, frame FROM cmds WHERE cmd_id = ?", cmdId),
    ];
    if (inQueue.length) {
      // Already queued: not duplicated; push again to the phone (at-least-once;
      // the phone dedups execution by cmd_id).
      const frameBytes =
        frameBytesOf(inQueue[0].frame) || frameBytesOf(frameB64);
      this.deliverCmd(
        { cmd_id: cmdId, iv: inQueue[0].iv, ct: inQueue[0].ct },
        frameBytes,
      );
      return { outcome: "dedup_queue" };
    }
    const res = [
      ...this.sql.exec("SELECT iv, ct, frame FROM results WHERE cmd_id = ?", cmdId),
    ];
    if (res.length)
      return {
        outcome: "dedup_result",
        result: { iv: res[0].iv, ct: res[0].ct },
        frame: res[0].frame,
      };
    const count = [...this.sql.exec("SELECT COUNT(*) AS n FROM cmds")][0].n;
    if (count >= MAX_QUEUE) return { outcome: "queue_full" };
    this.sql.exec(
      "INSERT INTO seen_cmds (cmd_id, state, created_at) VALUES (?, 'queued', ?) " +
        "ON CONFLICT(cmd_id) DO UPDATE SET state = 'queued', created_at = excluded.created_at",
      cmdId,
      nowS(),
    );
    this.sql.exec(
      "INSERT INTO cmds (cmd_id, iv, ct, created_at, frame) VALUES (?, ?, ?, ?, ?) " +
        "ON CONFLICT(cmd_id) DO UPDATE SET iv = excluded.iv, ct = excluded.ct, created_at = excluded.created_at, frame = excluded.frame",
      cmdId,
      iv,
      ct,
      nowS(),
      frameB64,
    );
    this.deliverCmd({ cmd_id: cmdId, iv, ct }, frameBytesOf(frameB64));
    return { outcome: "queued" };
  }

  // Store a result (120 s TTL, same as v1): write the results table
  // (original CBOR frame base64 if it originated as binary, so dedup_result
  // to a bin=1 peer sends the stored frame), delete the command from the
  // queue, and wake the GET /v1/result long-poll. Used by control results
  // (storeResultAndBroadcast) and phone bulk results (forwardBulk, v0.3.1)
  // so both can be recovered via HTTP and dedup.
  storeResult(cmdId, iv, ct, frameB64 = null) {
    this.sql.exec(
      "INSERT INTO results (cmd_id, iv, ct, created_at, frame) VALUES (?, ?, ?, ?, ?) " +
        "ON CONFLICT(cmd_id) DO UPDATE SET iv = excluded.iv, ct = excluded.ct, created_at = excluded.created_at, frame = excluded.frame",
      cmdId,
      iv,
      ct,
      nowS(),
      frameB64,
    );
    this.sql.exec("DELETE FROM cmds WHERE cmd_id = ?", cmdId);
    this.notifyResultWaiters(cmdId, { iv, ct });
  }

  // Store the result, then forward it live to cli WS control.
  storeResultAndBroadcast(cmdId, iv, ct, frameB64 = null, frameBytes = null) {
    this.storeResult(cmdId, iv, ct, frameB64);
    this.broadcastToCli(
      { kind: "result", cmd_id: cmdId, iv, ct },
      frameBytes || frameBytesOf(frameB64),
    );
  }

  async handleWsUpgrade(request, url) {
    const deviceId = (url.searchParams.get("device_id") || "").toLowerCase();
    const role = url.searchParams.get("role") || "";
    if (!/^[0-9a-f]{16}$/.test(deviceId))
      return json({ ok: false, error: "bad_device_id" }, 400);
    if (role !== "phone" && role !== "cli")
      return json({ ok: false, error: "bad_role" }, 400);
    const chanRaw = url.searchParams.get("chan");
    const chan = chanRaw === null ? "control" : chanRaw.toLowerCase();
    if (chan !== "control" && chan !== "bulk")
      return json({ ok: false, error: "bad_chan" }, 400);
    const binRaw = (url.searchParams.get("bin") || "").toLowerCase();
    const bin = binRaw === "1" || binRaw === "true";
    const ns = resolveNs(url, request.headers);
    // HMAC auth same as HTTP; failure -> 401 before upgrade.
    const auth = await this.checkAuth(request, deviceId);
    if (!auth.ok) return json({ ok: false, error: auth.error }, auth.status);
    if ((request.headers.get("upgrade") || "").toLowerCase() !== "websocket")
      return json({ ok: false, error: "upgrade_required" }, 426);

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server, [role]);
    server.serializeAttachment({ role, device_id: deviceId, chan, bin, ns });

    if (role === "phone") {
      this.touchLastSeen();
      // One active phone per (ns, device, chan): the new one closes the old
      // one on the same chan (4000). Phone bulk does not close control.
      for (const other of this.ctx.getWebSockets()) {
        if (other === server) continue;
        const a = this.attachmentOf(other);
        if (a && a.role === "phone" && this.attChan(a) === chan) {
          try {
            other.close(4000, "replaced");
          } catch {}
        }
      }
    }

    const pending = this.pendingCmds();
    // hello.pending = number of commands that will be pushed to this socket:
    // only phone control receives resume; bulk sockets get pending 0.
    const hello = {
      kind: "hello",
      pending: chan === "control" ? pending.length : 0,
    };
    // V3 fields are only added when the client requests v3 features, so the
    // hello for v2 clients is exactly as before.
    if (chan !== "control" || bin || ns === "apac") {
      hello.chan = chan;
      hello.ns = ns;
      hello.bin = bin;
    }
    this.sendJson(server, hello);
    if (role === "phone" && chan === "control") {
      // Resume: push all unexpired commands, FIFO order.
      // Commands originating as binary frames are pushed as the original
      // binary frame to a bin=1 phone; otherwise JSON text.
      for (const cmd of pending) {
        this.markDelivered(cmd.cmd_id);
        this.sendEnvelope(
          server,
          { kind: "cmd", cmd_id: cmd.cmd_id, iv: cmd.iv, ct: cmd.ct },
          frameBytesOf(cmd.frame),
        );
      }
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    this.cleanup();
    const att = this.attachmentOf(ws);
    if (!att) {
      try {
        ws.close(1011, "no attachment");
      } catch {}
      return;
    }
    const chan = this.attChan(att);
    let kind, cmdId, iv, ct;
    let frameBytes = null;
    let frameB64 = null;

    if (typeof message === "string") {
      if (new TextEncoder().encode(message).length > MAX_BODY) {
        try {
          ws.close(1009, "message too big");
        } catch {}
        return;
      }
      let msg;
      try {
        msg = JSON.parse(message);
      } catch {
        this.sendJson(ws, { kind: "error", error: "bad_json" });
        return;
      }
      kind = String(msg.kind || "");
      cmdId = String(msg.cmd_id || "");
      iv = String(msg.iv || "");
      ct = String(msg.ct || "");
      const werr = this.validateWire(cmdId, iv, ct);
      if (werr) {
        this.sendJson(ws, { kind: "error", cmd_id: cmdId, error: werr });
        return;
      }
    } else {
      // Binary frame: must be a valid CBOR envelope; otherwise close 1007.
      if (message.byteLength > MAX_BODY) {
        try {
          ws.close(1009, "message too big");
        } catch {}
        return;
      }
      let env;
      try {
        env = decodeCborEnvelope(message);
      } catch {
        try {
          ws.close(1007, "bad cbor envelope");
        } catch {}
        return;
      }
      kind = env.kind;
      cmdId = env.cmd_id;
      iv = bytesToB64(env.iv);
      ct = bytesToB64(env.ct);
      frameBytes = message;
      frameB64 = bytesToB64(new Uint8Array(message));
    }

    // The bulk channel only carries bulk frames; bulk frames are only valid on bulk.
    if (kind === "bulk") {
      if (chan !== "bulk") {
        this.sendJson(ws, { kind: "error", cmd_id: cmdId, error: "bad_kind" });
        return;
      }
      if (att.role === "phone") this.touchLastSeen();
      this.forwardBulk(
        att,
        { kind: "bulk", cmd_id: cmdId, iv, ct },
        frameBytes,
        frameB64,
      );
      return;
    }
    if (chan === "bulk") {
      this.sendJson(ws, { kind: "error", cmd_id: cmdId, error: "bad_kind" });
      return;
    }

    if (att.role === "phone") {
      this.touchLastSeen();
      if (kind === "result") {
        this.storeResultAndBroadcast(cmdId, iv, ct, frameB64, frameBytes);
      } else if (kind === "event") {
        // Best-effort live events: forwarded to the cli, not stored.
        this.broadcastToCli({ kind: "event", cmd_id: cmdId, iv, ct }, frameBytes);
      } else {
        this.sendJson(ws, { kind: "error", cmd_id: cmdId, error: "bad_kind" });
      }
    } else if (att.role === "cli") {
      if (kind === "cmd") {
        const r = this.enqueueAndDeliver(cmdId, iv, ct, frameB64);
        if (r.outcome === "queue_full") {
          this.sendJson(ws, { kind: "error", cmd_id: cmdId, error: "queue_full" });
        } else if (r.outcome === "dedup_result") {
          // same cmd_id already has a result: return the stored result
          // (original binary frame if the result came from a binary frame & cli bin=1).
          this.sendEnvelope(
            ws,
            {
              kind: "result",
              cmd_id: cmdId,
              iv: r.result.iv,
              ct: r.result.ct,
            },
            frameBytesOf(r.frame),
          );
        }
        // queued/dedup_queue: no ack (per the contract §1 message table).
      } else {
        this.sendJson(ws, { kind: "error", cmd_id: cmdId, error: "bad_kind" });
      }
    }
  }

  async webSocketClose(ws, code, reason, wasClean) {
    try {
      ws.close(code, reason);
    } catch {}
  }

  async webSocketError(ws, error) {
    try {
      ws.close(1011, "error");
    } catch {}
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    this.cleanup();

    if (path === "/v1/ws" && method === "GET") {
      return this.handleWsUpgrade(request, url);
    }

    // /v1/pair (v1) and its alias /v1/register (name in contract v3 §1.3):
    // identical semantics, including same-verifier re-registration in ns=apac.
    if ((path === "/v1/pair" || path === "/v1/register") && method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: "bad_json" }, 400);
      }
      const deviceId = String(body.device_id || "");
      const verifierB64 = String(body.verifier_b64 || "");
      const verifier = b64ToBytes(verifierB64);
      if (!/^[0-9a-f]{16}$/.test(deviceId))
        return json({ ok: false, error: "bad_device_id" }, 400);
      if (!verifier || verifier.length !== 32)
        return json({ ok: false, error: "bad_verifier" }, 400);
      const existing = this.getMeta("verifier_b64");
      if (existing) {
        const existingBytes = b64ToBytes(existing);
        const same =
          existingBytes &&
          bytesToHex(existingBytes) === bytesToHex(verifier);
        if (!same) {
          // Changing the verifier requires valid auth from the old verifier.
          const auth = await this.checkAuth(request, deviceId);
          if (!auth.ok)
            return json({ ok: false, error: "already_paired" }, 409);
        }
      }
      this.setMeta("verifier_b64", verifierB64);
      this.setMeta("paired_at", nowS());
      return json({ ok: true });
    }

    // All other endpoints require device_id + HMAC auth.
    let deviceId = url.searchParams.get("device_id") || "";
    let body = null;
    if (method === "POST") {
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: "bad_json" }, 400);
      }
      deviceId = String(body.device_id || deviceId || "");
    }
    if (!/^[0-9a-f]{16}$/.test(deviceId))
      return json({ ok: false, error: "bad_device_id" }, 400);

    const auth = await this.checkAuth(request, deviceId);
    if (!auth.ok) return json({ ok: false, error: auth.error }, auth.status);

    if (path === "/v1/cmd" && method === "POST") {
      const cmdId = String(body.cmd_id || "");
      const iv = String(body.iv || "");
      const ct = String(body.ct || "");
      const werr = this.validateWire(cmdId, iv, ct);
      if (werr) return json({ ok: false, error: werr }, 400);
      // Dedup (clients may retry if the response is lost): cmd_id still queued
      // -> not duplicated; already has a result -> not queued again; existed
      // before but expired without a result -> re-queue (CLI recovery path;
      // the phone dedups execution by cmd_id).
      // Delivery: phone WS control if present, otherwise HTTP v1 long-poll.
      const r = this.enqueueAndDeliver(cmdId, iv, ct);
      if (r.outcome === "queue_full")
        return json({ ok: false, error: "queue_full" }, 429);
      if (r.outcome === "dedup_queue" || r.outcome === "dedup_result")
        return json({ ok: true, dedup: true });
      return json({ ok: true });
    }

    if (path === "/v1/poll" && method === "GET") {
      this.touchLastSeen();
      let cmd = this.peekNextCmd();
      if (!cmd) cmd = await this.waitForCmd();
      this.touchLastSeen();
      return json({ cmd });
    }

    if (path === "/v1/result" && method === "POST") {
      this.touchLastSeen();
      const cmdId = String(body.cmd_id || "");
      const iv = String(body.iv || "");
      const ct = String(body.ct || "");
      const werr = this.validateWire(cmdId, iv, ct);
      if (werr) return json({ ok: false, error: werr }, 400);
      // Store the result + delete the command from the queue + wake the
      // GET /v1/result long-poll + forward live to cli WS control (if any).
      this.storeResultAndBroadcast(cmdId, iv, ct);
      return json({ ok: true });
    }

    if (path === "/v1/result" && method === "GET") {
      const cmdId = url.searchParams.get("cmd_id") || "";
      if (!cmdId) return json({ ok: false, error: "bad_cmd_id" }, 400);
      const getResult = () => {
        const rows = [
          ...this.sql.exec(
            "SELECT iv, ct FROM results WHERE cmd_id = ?",
            cmdId,
          ),
        ];
        return rows.length ? { iv: rows[0].iv, ct: rows[0].ct } : null;
      };
      let result = getResult();
      if (!result) result = await this.waitForResult(cmdId);
      if (!result) result = getResult();
      return json({ result });
    }

    if (path === "/v1/status" && method === "GET") {
      const paired = !!this.getMeta("verifier_b64");
      const lastSeenRaw = this.getMeta("last_seen");
      const pending = [
        ...this.sql.exec("SELECT COUNT(*) AS n FROM cmds"),
      ][0].n;
      return json({
        paired,
        last_seen: lastSeenRaw ? Number(lastSeenRaw) : null,
        pending_cmds: pending,
        ns: resolveNs(url, request.headers),
      });
    }

    return json({ ok: false, error: "not_found" }, 404);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/" && request.method === "GET") {
      return json({ ok: true, service: "rekanbridge-relay", version: 3 });
    }

    // WebSocket v2/v3: forward as-is to the DO (auth + upgrade in the DO);
    // the 101 response must not pass through the body/Range handling below.
    // ns selects the DO (apac:<device_id> + locationHint, or the legacy DO).
    if (path === "/v1/ws") {
      if (request.method !== "GET")
        return json({ ok: false, error: "not_found" }, 404);
      const deviceId = (url.searchParams.get("device_id") || "").toLowerCase();
      if (!/^[0-9a-f]{16}$/.test(deviceId))
        return json({ ok: false, error: "bad_device_id" }, 400);
      const stub = deviceStub(env, deviceId, resolveNs(url, request.headers));
      return stub.fetch(request);
    }

    const routes = {
      "POST /v1/pair": true,
      "POST /v1/register": true,
      "POST /v1/cmd": true,
      "GET /v1/poll": true,
      "POST /v1/result": true,
      "GET /v1/result": true,
      "GET /v1/status": true,
    };
    if (!routes[`${request.method} ${path}`]) {
      return json({ ok: false, error: "not_found" }, 404);
    }

    // Body size limit 1,500,000 bytes.
    const clen = Number(request.headers.get("content-length") || 0);
    if (clen > MAX_BODY)
      return json({ ok: false, error: "body_too_large" }, 413);

    let deviceId = url.searchParams.get("device_id") || "";
    let bodyText = null;
    if (request.method === "POST") {
      bodyText = await request.text();
      if (bodyText.length > MAX_BODY)
        return json({ ok: false, error: "body_too_large" }, 413);
      try {
        const parsed = JSON.parse(bodyText);
        deviceId = String(parsed.device_id || "");
      } catch {
        return json({ ok: false, error: "bad_json" }, 400);
      }
    }
    deviceId = deviceId.toLowerCase();
    if (!/^[0-9a-f]{16}$/.test(deviceId))
      return json({ ok: false, error: "bad_device_id" }, 400);

    const stub = deviceStub(env, deviceId, resolveNs(url, request.headers));
    const inner = new Request(`https://do${path}${url.search}`, {
      method: request.method,
      headers: request.headers,
      body: bodyText,
    });
    const resp = await stub.fetch(inner);

    // Range support (bytes=a-b) so clients can resume a response download
    // cut off mid-stream (observed on some network paths: responses over
    // ~16 KB occasionally truncated). Endpoint semantics unchanged.
    const range = request.headers.get("range") || "";
    const m = /^bytes=(\d+)-(\d*)$/.exec(range.trim());
    const buf = new Uint8Array(await resp.arrayBuffer());
    const headers = new Headers(resp.headers);
    headers.set("accept-ranges", "bytes");
    if (m && resp.status === 200) {
      const start = Number(m[1]);
      const end = m[2] ? Math.min(Number(m[2]), buf.length - 1) : buf.length - 1;
      if (start < buf.length && end >= start) {
        const slice = buf.slice(start, end + 1);
        headers.set("content-range", `bytes ${start}-${end}/${buf.length}`);
        headers.set("content-length", String(slice.length));
        return new Response(slice, { status: 206, headers });
      }
      headers.set("content-range", `bytes */${buf.length}`);
      return new Response(null, { status: 416, headers });
    }
    headers.set("content-length", String(buf.length));
    return new Response(buf, { status: resp.status, headers });
  },
};
