#!/usr/bin/env python3
"""RekanBridge v3 relay test (PROTOCOL-V3 §1) against a deployed relay.

Covers: dual control/bulk channels, CBOR binary frames (binary to bin=1,
text to non-bin, identical ct, malformed CBOR -> 1007), APAC namespace
(register + WS + HTTP, queue isolation, unknown ns -> default),
binary results stored via HTTP, binary resume/dedup, frame limit 1009,
and v0.3.1 bulk recovery (phone bulk stored: without a peer it can still
be fetched via GET /v1/result, with a peer it stays live + stored, cmd
dedup after stored bulk answers dedup_result, cli bulk is not stored).
WS control latency measurements v3 vs v2 + CBOR vs JSON bytes are written
to MEASURE-RELAY-V3.txt.

- Random simulation device; pairing only to .pairing-sim.json.
- Crypto from cli/rb.py; the CBOR subset codec is written in this file.

Requires RB_RELAY to be set to your relay URL (no default relay).
Run: cli/.venv/bin/python relay/test_v3_relay.py
"""

import asyncio
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
CLI_DIR = os.path.join(BASE, "cli")
PAIRING_SIM = os.path.join(BASE, ".pairing-sim.json")
PAIRING_PROD = os.path.join(BASE, ".pairing.json")
UKUR_PATH = os.path.join(HERE, "MEASURE-RELAY-V3.txt")
RELAY = os.environ.get("RB_RELAY", "").rstrip("/")
if not RELAY:
    sys.exit("error: set RB_RELAY to your relay URL (e.g. RB_RELAY=https://rekanbridge-relay.<your-subdomain>.workers.dev)")

os.environ["RB_PAIRING_FILE"] = PAIRING_SIM
sys.path.insert(0, CLI_DIR)
import rb as rbmod  # noqa: E402

assert rbmod.PAIRING_PATH == PAIRING_SIM, f"wrong pairing path: {rbmod.PAIRING_PATH}"

import websockets  # noqa: E402
from websockets.exceptions import ConnectionClosed, InvalidStatus  # noqa: E402

results = []
ukur_lines = []


def log(s=""):
    print(s, flush=True)


def ulog(s=""):
    ukur_lines.append(s)
    log(s)


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    log(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return bool(cond)


# ---------------------------------------------------------------- CBOR subset

def _head(major, n):
    mt = major << 5
    if n < 24:
        return bytes([mt | n])
    if n < 256:
        return bytes([mt | 24, n])
    if n < 65536:
        return bytes([mt | 25, n >> 8, n & 0xFF])
    return bytes([mt | 26, (n >> 24) & 0xFF, (n >> 16) & 0xFF,
                  (n >> 8) & 0xFF, n & 0xFF])


def cbor_enc(v):
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(cbor_enc(x) for x in v)
    if isinstance(v, dict):
        out = _head(5, len(v))
        for k, val in v.items():
            out += cbor_enc(k) + cbor_enc(val)
        return out
    raise TypeError(f"cannot encode {type(v)}")


def _cbor_val(b, o):
    ib = b[o]
    o += 1
    major, ai = ib >> 5, ib & 31
    if major == 7:
        if ai == 20:
            return False, o
        if ai == 21:
            return True, o
        if ai in (22, 23):
            return None, o
        if ai == 24:
            return None, o + 1
        if ai == 25:
            return None, o + 2
        if ai == 26:
            return None, o + 4
        if ai == 27:
            return None, o + 8
        raise ValueError("unknown simple value")
    if ai < 24:
        n = ai
    elif ai == 24:
        n = b[o]; o += 1
    elif ai == 25:
        n = (b[o] << 8) | b[o + 1]; o += 2
    elif ai == 26:
        n = int.from_bytes(b[o:o + 4], "big"); o += 4
    elif ai == 27:
        n = int.from_bytes(b[o:o + 8], "big"); o += 8
    else:
        raise ValueError("indefinite length/reserved")
    if major == 0:
        return n, o
    if major == 1:
        return -1 - n, o
    if major == 2:
        return bytes(b[o:o + n]), o + n
    if major == 3:
        return b[o:o + n].decode("utf-8"), o + n
    if major == 4:
        arr = []
        for _ in range(n):
            v, o = _cbor_val(b, o)
            arr.append(v)
        return arr, o
    if major == 5:
        m = {}
        for _ in range(n):
            k, o = _cbor_val(b, o)
            v, o = _cbor_val(b, o)
            m[k] = v
        return m, o
    raise ValueError(f"major {major} outside the subset")


def cbor_dec(b):
    v, o = _cbor_val(b, 0)
    assert o == len(b), "leftover CBOR bytes"
    return v


def cbor_envelope(kind, cmd_id, wire):
    """wire {iv,ct} base64 -> frame CBOR bytes."""
    return cbor_enc({
        "kind": kind, "cmd_id": cmd_id,
        "iv": rbmod.b64d(wire["iv"]), "ct": rbmod.b64d(wire["ct"]),
    })


def envelope_of(raw):
    """Incoming frame (JSON str or CBOR bytes) -> dict {kind,cmd_id,iv,ct} b64."""
    if isinstance(raw, (bytes, bytearray)):
        m = cbor_dec(bytes(raw))
        return {"kind": m["kind"], "cmd_id": m["cmd_id"],
                "iv": rbmod.b64e(m["iv"]), "ct": rbmod.b64e(m["ct"])}
    return json.loads(raw)


# ---------------------------------------------------------------- helpers

def make_sim_device():
    device_id = os.urandom(8).hex()
    token = os.urandom(32)
    _enc, verifier = rbmod.derive_keys(device_id, token)
    st, body = rbmod.http_json(
        "POST", f"{RELAY}/v1/pair", None, None,
        {"device_id": device_id, "verifier_b64": rbmod.b64e(verifier)},
    )
    assert st == 200, f"pair failed: {st} {body}"
    token_b64url = rbmod.b64e(token).replace("+", "-").replace("/", "_").rstrip("=")
    rbmod.save_pairing(device_id, token_b64url, RELAY)
    p = rbmod.load_pairing()
    assert p["device_id"] == device_id
    return p


def raw_http(method, url, verifier=None, device_id=None, body=None, extra=None):
    """Raw HTTP with extra headers + transport retries."""
    import http.client as _hc

    data = json.dumps(body).encode() if body is not None else None
    last = None
    for i in range(5):
        headers = {"User-Agent": "RekanBridge/1.0", "Content-Type": "application/json"}
        if verifier is not None:
            headers.update(rbmod.auth_headers(verifier, device_id))
        if extra:
            headers.update(extra)
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                OSError, _hc.HTTPException) as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise last


def make_cmd(p, cmd_type="status", args=None, cmd_id=None):
    cmd_id = cmd_id or uuid.uuid4().hex
    payload = {"id": cmd_id, "ts": int(time.time()), "type": cmd_type, "args": args or {}}
    return cmd_id, payload, rbmod.encrypt_payload(p["enc_key"], payload)


def make_result(p, cmd_id, data=None):
    plain = {"id": cmd_id, "ok": True, "data": data or {"session_active": True}}
    return rbmod.encrypt_payload(p["enc_key"], plain)


def make_bulk(p, cmd_id, blob_len=2000):
    plain = {"id": cmd_id, "ok": True, "data": {"blob": "x" * blob_len}}
    return rbmod.encrypt_payload(p["enc_key"], plain)


def ws_url(p, role, chan=None, bin_=False, ns=None):
    base = p["relay_url"].replace("https://", "wss://").replace("http://", "ws://")
    q = {"device_id": p["device_id"], "role": role}
    if chan is not None:
        q["chan"] = chan
    if bin_:
        q["bin"] = "1"
    if ns is not None:
        q["ns"] = ns
    return f"{base}/v1/ws?{urllib.parse.urlencode(q)}"


async def ws_connect(p, role, chan=None, bin_=False, ns=None):
    headers = {"User-Agent": "RekanBridge/1.0",
               **rbmod.auth_headers(p["verifier"], p["device_id"])}
    return await websockets.connect(
        ws_url(p, role, chan, bin_, ns), additional_headers=headers, max_size=None
    )


async def recv_raw(ws, timeout=15):
    return await asyncio.wait_for(ws.recv(), timeout)


async def recv_env(ws, timeout=15):
    return envelope_of(await recv_raw(ws, timeout))


async def recv_json(ws, timeout=15):
    return json.loads(await recv_raw(ws, timeout))


async def expect_no_msg(ws, dur=1.2):
    try:
        return await asyncio.wait_for(ws.recv(), dur)
    except (asyncio.TimeoutError, TimeoutError):
        return None


def http_get_result(p, cmd_id, ns=None, use_header=False):
    q = {"device_id": p["device_id"], "cmd_id": cmd_id}
    if ns and not use_header:
        q["ns"] = ns
    url = f"{RELAY}/v1/result?{urllib.parse.urlencode(q)}"
    if use_header:
        return raw_http("GET", url, p["verifier"], p["device_id"],
                        extra={"X-RB-Ns": ns})
    return rbmod.http_json("GET", url, p["verifier"], p["device_id"])


def http_status(p, ns=None, use_header=False):
    q = {"device_id": p["device_id"]}
    if ns and not use_header:
        q["ns"] = ns
    url = f"{RELAY}/v1/status?{urllib.parse.urlencode(q)}"
    if use_header:
        return raw_http("GET", url, p["verifier"], p["device_id"],
                        extra={"X-RB-Ns": ns})
    return rbmod.http_json("GET", url, p["verifier"], p["device_id"])


# ---------------------------------------------------------------- namespace

def run_ns_register_tests(p):
    st, b = rbmod.http_json(
        "POST", f"{RELAY}/v1/pair?ns=apac", None, None,
        {"device_id": p["device_id"], "verifier_b64": rbmod.b64e(p["verifier"])},
    )
    check("register ns=apac (POST /v1/pair?ns=apac) same verifier ok",
          st == 200 and b.get("ok") is True, f"HTTP {st} {b}")
    st, b = rbmod.http_json(
        "POST", f"{RELAY}/v1/register?ns=apac", None, None,
        {"device_id": p["device_id"], "verifier_b64": rbmod.b64e(p["verifier"])},
    )
    check("alias POST /v1/register?ns=apac same verifier ok",
          st == 200 and b.get("ok") is True, f"HTTP {st} {b}")
    st, b = rbmod.http_json(
        "POST", f"{RELAY}/v1/register?ns=apac", None, None,
        {"device_id": p["device_id"], "verifier_b64": rbmod.b64e(b"\x07" * 32)},
    )
    check("change verifier in apac without old auth -> 409 already_paired",
          st == 409 and b.get("error") == "already_paired", f"HTTP {st} {b}")
    st, b = http_status(p)
    check("default status ns=default", st == 200 and b.get("ns") == "default", str(b))
    st, b = http_status(p, ns="apac")
    check("status ?ns=apac ns=apac paired", st == 200 and b.get("ns") == "apac"
          and b.get("paired") is True, str(b))
    st, b = http_status(p, ns="apac", use_header=True)
    check("status header X-RB-Ns: apac ns=apac", st == 200 and b.get("ns") == "apac",
          str(b))
    st, b = http_status(p, ns="xyz-unknown")
    check("unknown ns ignored -> default (decision: ignore)",
          st == 200 and b.get("ns") == "default" and b.get("paired") is True, str(b))


# ---------------------------------------------------------------- channels

async def run_channel_tests(p):
    phone_c = await ws_connect(p, "phone")
    hello = await recv_json(phone_c)
    check("v2 hello without parameters is exactly v2 (no v3 fields)",
          hello == {"kind": "hello", "pending": 0}, str(hello))
    cli_c = await ws_connect(p, "cli")
    await recv_json(cli_c)
    phone_b = await ws_connect(p, "phone", chan="bulk")
    hello_b = await recv_json(phone_b)
    check("hello phone bulk: chan=bulk pending=0",
          hello_b.get("chan") == "bulk" and hello_b.get("pending") == 0, str(hello_b))
    cli_b = await ws_connect(p, "cli", chan="bulk")
    await recv_json(cli_b)

    # phone bulk does not close phone control: control cmd still arrives
    cmd_id, _pl, wire = make_cmd(p, "status")
    await cli_c.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
    got = await recv_env(phone_c)
    check("phone bulk does not close phone control (control cmd arrives)",
          got.get("cmd_id") == cmd_id)
    leaked = await expect_no_msg(phone_b)
    check("control cmd does not leak to phone bulk", leaked is None,
          f"leaked: {str(leaked)[:120]}")
    await phone_c.send(json.dumps({"kind": "result", "cmd_id": cmd_id,
                                   **make_result(p, cmd_id)}))
    m = await recv_env(cli_c)
    check("control result received by cli control", m.get("cmd_id") == cmd_id)
    leaked = await expect_no_msg(cli_b)
    check("control result does not leak to cli bulk", leaked is None,
          f"leaked: {str(leaked)[:120]}")

    # bulk phone -> cli bulk
    bulk_id = "bulk-" + uuid.uuid4().hex[:8]
    bw = make_bulk(p, bulk_id)
    await phone_b.send(json.dumps({"kind": "bulk", "cmd_id": bulk_id, **bw}))
    m = await recv_env(cli_b)
    ok = m.get("kind") == "bulk" and m.get("cmd_id") == bulk_id
    if ok:
        ok = len(rbmod.decrypt_payload(p["enc_key"], m)["data"]["blob"]) == 2000
    check("bulk phone->cli bulk received & decrypts correctly", ok)
    leaked = await expect_no_msg(cli_c)
    check("bulk does not leak to cli control", leaked is None,
          f"leaked: {str(leaked)[:120]}")
    st, body = await asyncio.to_thread(http_get_result, p, bulk_id)
    stored = body.get("result") if st == 200 else None
    check("bulk with peer still forwarded live + stored (GET result same)",
          bool(stored) and stored["iv"] == bw["iv"] and stored["ct"] == bw["ct"])

    # bulk cli -> phone bulk
    bulk_id2 = "bulk-" + uuid.uuid4().hex[:8]
    await cli_b.send(json.dumps({"kind": "bulk", "cmd_id": bulk_id2,
                                 **make_bulk(p, bulk_id2, 500)}))
    m = await recv_env(phone_b)
    check("bulk cli->phone bulk received", m.get("cmd_id") == bulk_id2)
    leaked = await expect_no_msg(phone_c)
    check("cli bulk does not leak to phone control", leaked is None,
          f"leaked: {str(leaked)[:120]}")
    st, body = await asyncio.to_thread(http_get_result, p, bulk_id2)
    check("cli bulk not stored as a result (GET result -> null)",
          st == 200 and body.get("result") is None)

    # bulk frame on control socket -> error; cmd on bulk socket -> error
    await phone_c.send(json.dumps({"kind": "bulk", "cmd_id": "wrong-chan",
                                   **make_bulk(p, "wrong-chan", 10)}))
    m = await recv_json(phone_c)
    check("bulk frame on control socket rejected bad_kind",
          m.get("kind") == "error" and m.get("error") == "bad_kind", str(m))
    _cid, _pl, w = make_cmd(p, "status")
    await cli_b.send(json.dumps({"kind": "cmd", "cmd_id": _cid, **w}))
    m = await recv_json(cli_b)
    check("cmd frame on bulk socket rejected bad_kind",
          m.get("kind") == "error" and m.get("error") == "bad_kind", str(m))

    # per-chan replaced: second phone bulk closes only the first bulk
    phone_b2 = await ws_connect(p, "phone", chan="bulk")
    await recv_json(phone_b2)
    try:
        await asyncio.wait_for(phone_b.recv(), 10)
        check("second phone bulk closes first bulk 4000", False, "still alive")
    except ConnectionClosed as e:
        check("second phone bulk closes first bulk 4000", e.code == 4000,
              f"code={e.code}")
    phone_b = phone_b2
    cmd_id, _pl, wire = make_cmd(p, "status")
    await cli_c.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
    got = await recv_env(phone_c)
    check("phone control stays alive after bulk replaced",
          got.get("cmd_id") == cmd_id)
    await phone_c.send(json.dumps({"kind": "result", "cmd_id": cmd_id,
                                   **make_result(p, cmd_id)}))
    await recv_env(cli_c)

    # second phone control closes only the first control; bulk stays alive
    phone_c2 = await ws_connect(p, "phone")
    await recv_json(phone_c2)
    try:
        await asyncio.wait_for(phone_c.recv(), 10)
        check("second phone control closes first control 4000", False, "still alive")
    except ConnectionClosed as e:
        check("second phone control closes first control 4000", e.code == 4000,
              f"code={e.code}")
    phone_c = phone_c2
    bulk_id3 = "bulk-" + uuid.uuid4().hex[:8]
    await phone_b.send(json.dumps({"kind": "bulk", "cmd_id": bulk_id3,
                                   **make_bulk(p, bulk_id3, 100)}))
    m = await recv_env(cli_b)
    check("phone bulk stays alive after control replaced",
          m.get("cmd_id") == bulk_id3)

    # bulk without a peer (v0.3.1): not dropped — stored and can be
    # recovered via GET /v1/result; the sender stays alive
    await cli_b.close()
    await asyncio.sleep(0.5)
    bulk_id4 = "bulk-" + uuid.uuid4().hex[:8]
    bw4 = make_bulk(p, bulk_id4, 100)
    await phone_b.send(json.dumps({"kind": "bulk", "cmd_id": bulk_id4, **bw4}))
    await asyncio.sleep(0.5)
    st, body = await asyncio.to_thread(http_get_result, p, bulk_id4)
    stored = body.get("result") if st == 200 else None
    ok = bool(stored) and stored["iv"] == bw4["iv"] and stored["ct"] == bw4["ct"]
    if ok:
        ok = len(rbmod.decrypt_payload(p["enc_key"], stored)["data"]["blob"]) == 100
    check("bulk without a bulk peer stored & fetchable via GET /v1/result", ok)
    cli_b = await ws_connect(p, "cli", chan="bulk")
    await recv_json(cli_b)
    bulk_id5 = "bulk-" + uuid.uuid4().hex[:8]
    bw5 = make_bulk(p, bulk_id5, 100)
    await phone_b.send(json.dumps({"kind": "bulk", "cmd_id": bulk_id5, **bw5}))
    m = await recv_env(cli_b)
    check("next bulk arrives live after the peer returns",
          m.get("cmd_id") == bulk_id5)
    st, body = await asyncio.to_thread(http_get_result, p, bulk_id5)
    stored = body.get("result") if st == 200 else None
    check("bulk with peer stored (GET result same)",
          bool(stored) and stored["iv"] == bw5["iv"] and stored["ct"] == bw5["ct"])

    # invalid chan -> 400
    try:
        await ws_connect(p, "phone", chan="xyz")
        check("invalid chan rejected 400 bad_chan", False, "connection accepted!")
    except InvalidStatus as e:
        check("invalid chan rejected 400 bad_chan", e.response.status_code == 400,
              f"HTTP {e.response.status_code}")

    for ws in (phone_c, cli_c, phone_b, cli_b):
        try:
            await ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------- CBOR binary

async def run_binary_tests(p):
    phone_bin = await ws_connect(p, "phone", bin_=True)
    hello = await recv_json(phone_bin)
    check("hello bin=1 contains bin=true chan=control",
          hello.get("bin") is True and hello.get("chan") == "control", str(hello))
    cli_bin = await ws_connect(p, "cli", bin_=True)
    await recv_json(cli_bin)
    cli_txt = await ws_connect(p, "cli")
    await recv_json(cli_txt)

    # cli bin -> phone bin: original binary frame, identical ct
    cmd_id, _pl, wire = make_cmd(p, "status")
    frame = cbor_envelope("cmd", cmd_id, wire)
    await cli_bin.send(frame)
    raw = await recv_raw(phone_bin)
    ok = isinstance(raw, (bytes, bytearray))
    detail = f"type={type(raw).__name__}"
    if ok:
        m = cbor_dec(bytes(raw))
        ok = (m["kind"] == "cmd" and m["cmd_id"] == cmd_id
              and m["ct"] == rbmod.b64d(wire["ct"])
              and m["iv"] == rbmod.b64d(wire["iv"])
              and bytes(raw) == frame)
        if ok:
            ok = rbmod.decrypt_payload(
                p["enc_key"], envelope_of(raw)).get("type") == "status"
    check("CBOR cmd cli bin -> phone bin: original binary frame, identical ct", ok, detail)

    # phone bin result -> cli bin binary; non-bin cli text equivalent
    res = make_result(p, cmd_id, {"battery": 88})
    res_frame = cbor_envelope("result", cmd_id, res)
    await phone_bin.send(res_frame)
    raw_bin = await recv_raw(cli_bin)
    raw_txt = await recv_raw(cli_txt)
    ok = isinstance(raw_bin, (bytes, bytearray)) and bytes(raw_bin) == res_frame
    check("CBOR result phone bin -> cli bin: original binary frame", ok,
          f"type={type(raw_bin).__name__}")
    ok = isinstance(raw_txt, str)
    if ok:
        m = json.loads(raw_txt)
        ok = (m.get("kind") == "result" and m.get("iv") == res["iv"]
              and m.get("ct") == res["ct"])
    check("CBOR result -> non-bin cli: JSON text equivalent, identical ct b64", ok)
    st, body = await asyncio.to_thread(http_get_result, p, cmd_id)
    stored = body.get("result") if st == 200 else None
    check("binary result stored & fetched via HTTP GET result",
          bool(stored) and stored["iv"] == res["iv"] and stored["ct"] == res["ct"])

    # binary dedup_result: resend same cmd_id -> original binary result
    await cli_bin.send(cbor_envelope("cmd", cmd_id, wire))
    raw = await recv_raw(cli_bin)
    check("dedup_result to cli bin: original-result binary frame",
          isinstance(raw, (bytes, bytearray)) and bytes(raw) == res_frame,
          f"type={type(raw).__name__}")

    # cli bin -> non-bin phone: JSON text
    await phone_bin.close()
    await asyncio.sleep(0.3)
    phone_txt = await ws_connect(p, "phone")
    await recv_json(phone_txt)
    cmd_id2, _pl, wire2 = make_cmd(p, "status")
    await cli_bin.send(cbor_envelope("cmd", cmd_id2, wire2))
    raw = await recv_raw(phone_txt)
    ok = isinstance(raw, str)
    if ok:
        m = json.loads(raw)
        ok = m.get("ct") == wire2["ct"] and m.get("iv") == wire2["iv"]
    check("CBOR cmd -> non-bin phone: JSON text equivalent, identical ct", ok)
    await phone_txt.send(json.dumps({"kind": "result", "cmd_id": cmd_id2,
                                     **make_result(p, cmd_id2)}))
    m = await recv_env(cli_bin)
    check("non-bin phone text result -> cli bin accepted (text forwarded as text)",
          m.get("cmd_id") == cmd_id2)
    await recv_env(cli_txt)

    # cli text -> phone bin: text (text->bin forwarding decision = text)
    await phone_txt.close()
    await asyncio.sleep(0.3)
    phone_bin = await ws_connect(p, "phone", bin_=True)
    await recv_json(phone_bin)
    cmd_id3, _pl, wire3 = make_cmd(p, "status")
    await cli_txt.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id3, **wire3}))
    raw = await recv_raw(phone_bin)
    ok = isinstance(raw, str)
    if ok:
        ok = json.loads(raw).get("ct") == wire3["ct"]
    check("text cmd -> phone bin=1 forwarded as text (relay decision)", ok,
          f"type={type(raw).__name__}")
    await phone_bin.send(json.dumps({"kind": "result", "cmd_id": cmd_id3,
                                     **make_result(p, cmd_id3)}))
    await recv_env(cli_bin)
    await recv_env(cli_txt)

    # binary resume: phone offline, binary cmd queued, phone bin reconnects
    await phone_bin.close()
    await asyncio.sleep(0.5)
    cmd_id4, _pl, wire4 = make_cmd(p, "snap", {"full": True})
    frame4 = cbor_envelope("cmd", cmd_id4, wire4)
    await cli_bin.send(frame4)
    await asyncio.sleep(0.5)
    phone_bin = await ws_connect(p, "phone", bin_=True)
    hello = await recv_json(phone_bin)
    raw = await recv_raw(phone_bin)
    ok = (hello.get("pending") == 1 and isinstance(raw, (bytes, bytearray))
          and bytes(raw) == frame4)
    check("resume to phone bin: original binary frame from the queue", ok,
          f"hello={hello} type={type(raw).__name__}")
    await phone_bin.send(cbor_envelope("result", cmd_id4, make_result(p, cmd_id4)))
    await recv_env(cli_bin)
    await recv_env(cli_txt)

    # binary bulk: phone bulk bin -> cli bulk bin (identical bytes) & non-bin (text)
    phone_bb = await ws_connect(p, "phone", chan="bulk", bin_=True)
    await recv_json(phone_bb)
    cli_bb = await ws_connect(p, "cli", chan="bulk", bin_=True)
    await recv_json(cli_bb)
    cli_bt = await ws_connect(p, "cli", chan="bulk")
    await recv_json(cli_bt)
    bulk_id = "bulk-bin-" + uuid.uuid4().hex[:8]
    bw = make_bulk(p, bulk_id, 3000)
    bframe = cbor_envelope("bulk", bulk_id, bw)
    await phone_bb.send(bframe)
    raw_bin = await recv_raw(cli_bb)
    raw_txt = await recv_raw(cli_bt)
    check("CBOR bulk -> cli bulk bin: byte-for-byte identical binary frame",
          isinstance(raw_bin, (bytes, bytearray)) and bytes(raw_bin) == bframe)
    ok = isinstance(raw_txt, str) and json.loads(raw_txt).get("ct") == bw["ct"]
    check("CBOR bulk -> non-bin cli bulk: JSON text, identical ct", ok)
    leaked = await expect_no_msg(cli_bin)
    check("binary bulk does not leak to cli control", leaked is None,
          f"leaked: {str(leaked)[:120]}")
    st, body = await asyncio.to_thread(http_get_result, p, bulk_id)
    stored = body.get("result") if st == 200 else None
    check("CBOR bulk stored & fetched via HTTP GET result",
          bool(stored) and stored["iv"] == bw["iv"] and stored["ct"] == bw["ct"])

    # malformed CBOR -> 1007 (three forms)
    for name, payload in [
        ("garbage 0xff", b"\xff\xff\xff"),
        ("truncated", bframe[:12]),
        ("wrong-length iv", cbor_enc({"kind": "cmd", "cmd_id": "x",
                                       "iv": b"\x00" * 11,
                                       "ct": rbmod.b64d(wire["ct"])})),
    ]:
        ws = await ws_connect(p, "cli", bin_=True)
        await recv_json(ws)
        try:
            await ws.send(payload)
            await asyncio.wait_for(ws.recv(), 10)
            check(f"malformed CBOR ({name}) -> close 1007", False, "connection still alive")
        except ConnectionClosed as e:
            check(f"malformed CBOR ({name}) -> close 1007", e.code == 1007,
                  f"code={e.code}")

    # huge binary frame on the bulk channel -> 1009
    try:
        await phone_bb.send(b"\x5a" + b"A" * 1_600_000)
        await asyncio.wait_for(phone_bb.recv(), 10)
        check("binary frame >1,500,000 bytes (bulk) closed 1009", False,
              "connection still alive")
    except ConnectionClosed as e:
        check("binary frame >1,500,000 bytes (bulk) closed 1009", e.code == 1009,
              f"code={e.code}")

    for ws in (phone_bin, cli_bin, cli_txt, cli_bb, cli_bt):
        try:
            await ws.close()
        except Exception:
            pass


# ------------------------------------------------- v0.3.1 bulk recovery

async def run_bulk_recovery_tests(p):
    """Stored phone bulk results: HTTP recovery + dedup_result.

    Real flow: cli sends cmd (control) -> phone answers bulk (bulk).
    After the bulk is stored, resending the same cmd_id must be answered
    with dedup_result (the stored bulk result) without forwarding the cmd
    to the phone again; a waiting GET /v1/result long-poll must wake up
    from the bulk store.
    """
    phone_c = await ws_connect(p, "phone")
    await recv_json(phone_c)
    phone_b = await ws_connect(p, "phone", chan="bulk")
    await recv_json(phone_b)
    cli_c = await ws_connect(p, "cli")
    await recv_json(cli_c)
    cli_b = await ws_connect(p, "cli", chan="bulk")
    await recv_json(cli_b)

    cmd_id, _pl, wire = make_cmd(p, "screenshot", {"bulk": True})
    await cli_c.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
    got = await recv_env(phone_c)
    check("bulk recovery: screenshot cmd reaches phone control",
          got.get("cmd_id") == cmd_id)

    # The GET result long-poll starts waiting BEFORE the bulk arrives.
    waiter = asyncio.ensure_future(
        asyncio.to_thread(http_get_result, p, cmd_id))
    await asyncio.sleep(0.5)
    bw = make_bulk(p, cmd_id, 4000)
    t0 = time.time()
    await phone_b.send(json.dumps({"kind": "bulk", "cmd_id": cmd_id, **bw}))
    m = await recv_env(cli_b)
    check("bulk recovery: bulk received live at cli bulk",
          m.get("kind") == "bulk" and m.get("ct") == bw["ct"])
    st, body = await asyncio.wait_for(waiter, 20)
    stored = body.get("result") if st == 200 else None
    check("bulk recovery: GET result long-poll wakes from stored bulk",
          bool(stored) and stored["ct"] == bw["ct"] and time.time() - t0 < 10,
          f"HTTP {st} dt={time.time() - t0:.1f}")

    # Resend of the same cmd_id (WS): dedup_result, phone does not
    # receive the cmd again.
    await cli_c.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
    m = await recv_env(cli_c)
    ok = (m.get("kind") == "result" and m.get("cmd_id") == cmd_id
          and m.get("iv") == bw["iv"] and m.get("ct") == bw["ct"])
    if ok:
        ok = len(rbmod.decrypt_payload(p["enc_key"], m)["data"]["blob"]) == 4000
    check("cmd dedup after stored bulk answers dedup_result (WS)", ok,
          str(m)[:160])
    leaked = await expect_no_msg(phone_c)
    check("dedup_result: cmd not re-forwarded to the phone", leaked is None,
          f"leaked: {str(leaked)[:120]}")

    # Resend via HTTP: dedup:true, bulk result stays intact.
    st, b = await asyncio.to_thread(
        rbmod.http_json, "POST", f"{RELAY}/v1/cmd",
        p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_id, **wire},
    )
    check("cmd dedup after stored bulk: POST /v1/cmd -> dedup:true",
          st == 200 and b.get("dedup") is True, f"HTTP {st} {b}")
    st, body = await asyncio.to_thread(http_get_result, p, cmd_id)
    stored = body.get("result") if st == 200 else None
    check("stored bulk result intact after HTTP dedup",
          bool(stored) and stored["ct"] == bw["ct"])

    # Stored CBOR bulk: dedup_result to cli bin returns the
    # same bulk iv/ct (stored frame).
    cli_bin = await ws_connect(p, "cli", bin_=True)
    await recv_json(cli_bin)
    phone_bb = await ws_connect(p, "phone", chan="bulk", bin_=True)
    await recv_json(phone_bb)
    cmd_id2, _pl, wire2 = make_cmd(p, "ocr", {"bulk": True})
    await cli_bin.send(cbor_envelope("cmd", cmd_id2, wire2))
    got = await recv_env(phone_c)
    check("CBOR bulk recovery: cmd reaches the phone", got.get("cmd_id") == cmd_id2)
    bw2 = make_bulk(p, cmd_id2, 1500)
    await phone_bb.send(cbor_envelope("bulk", cmd_id2, bw2))
    await recv_env(cli_b)
    await cli_bin.send(cbor_envelope("cmd", cmd_id2, wire2))
    m = await recv_env(cli_bin)
    check("CBOR bulk dedup_result to cli bin: same bulk iv/ct",
          m.get("cmd_id") == cmd_id2 and m.get("iv") == bw2["iv"]
          and m.get("ct") == bw2["ct"], str(m)[:160])

    for ws in (phone_c, phone_b, cli_c, cli_b, cli_bin, phone_bb):
        try:
            await ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------- APAC round-trip

async def run_apac_tests(p):
    phone_a = await ws_connect(p, "phone", ns="apac", bin_=True)
    hello = await recv_json(phone_a)
    check("hello WS ns=apac: ns=apac", hello.get("ns") == "apac", str(hello))
    cli_a = await ws_connect(p, "cli", ns="apac", bin_=True)
    await recv_json(cli_a)

    cmd_id, _pl, wire = make_cmd(p, "status")
    await cli_a.send(cbor_envelope("cmd", cmd_id, wire))
    m = await recv_env(phone_a)
    check("WS apac: CBOR cmd reaches phone apac", m.get("cmd_id") == cmd_id)
    res = make_result(p, cmd_id, {"battery": 42})
    await phone_a.send(cbor_envelope("result", cmd_id, res))
    m = await recv_env(cli_a)
    ok = m.get("cmd_id") == cmd_id
    if ok:
        ok = rbmod.decrypt_payload(p["enc_key"], m)["data"]["battery"] == 42
    check("WS apac: result returns & decrypts correctly", ok)

    # HTTP ns=apac (query) -> pushed to WS phone apac
    cmd_id2, _pl, wire2 = make_cmd(p, "status")
    st, _b = await asyncio.to_thread(
        rbmod.http_json, "POST", f"{RELAY}/v1/cmd?ns=apac",
        p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_id2, **wire2},
    )
    m = await recv_env(phone_a)
    check("HTTP POST cmd ?ns=apac pushed to WS phone apac",
          st == 200 and m.get("cmd_id") == cmd_id2)
    res2 = make_result(p, cmd_id2, {"battery": 43})
    await phone_a.send(cbor_envelope("result", cmd_id2, res2))
    await recv_env(cli_a)
    st, body = await asyncio.to_thread(
        http_get_result, p, cmd_id2, "apac", True)
    stored = body.get("result") if st == 200 else None
    check("GET result with X-RB-Ns apac header fetches the apac result",
          bool(stored) and stored["ct"] == res2["ct"], f"HTTP {st}")

    # isolation: default cmd does not reach phone apac
    phone_d = await ws_connect(p, "phone")
    await recv_json(phone_d)
    cli_d = await ws_connect(p, "cli")
    await recv_json(cli_d)
    cmd_id3, _pl, wire3 = make_cmd(p, "status")
    await cli_d.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id3, **wire3}))
    m = await recv_env(phone_d)
    leaked = await expect_no_msg(phone_a)
    check("ns isolation: default cmd to default phone, not to phone apac",
          m.get("cmd_id") == cmd_id3 and leaked is None,
          f"leaked to apac: {str(leaked)[:120]}")
    await phone_d.send(json.dumps({"kind": "result", "cmd_id": cmd_id3,
                                   **make_result(p, cmd_id3)}))
    await recv_env(cli_d)

    # separate queue per ns
    await phone_a.close()
    await asyncio.sleep(0.5)
    cmd_id4, _pl, wire4 = make_cmd(p, "status")
    st, _b = await asyncio.to_thread(
        rbmod.http_json, "POST", f"{RELAY}/v1/cmd?ns=apac",
        p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_id4, **wire4},
    )
    _st, ba = await asyncio.to_thread(http_status, p, "apac")
    _st, bd = await asyncio.to_thread(http_status, p)
    check("separate queues: pending apac=1, default=0",
          ba.get("pending_cmds") == 1 and bd.get("pending_cmds") == 0,
          f"apac={ba.get('pending_cmds')} default={bd.get('pending_cmds')}")
    phone_a = await ws_connect(p, "phone", ns="apac")
    hello = await recv_json(phone_a)
    m = await recv_env(phone_a)
    check("apac resume: queued apac cmd sent when phone apac reconnects",
          hello.get("pending") == 1 and m.get("cmd_id") == cmd_id4)
    await phone_a.send(json.dumps({"kind": "result", "cmd_id": cmd_id4,
                                   **make_result(p, cmd_id4)}))
    await recv_env(cli_a)

    for ws in (phone_a, cli_a, phone_d, cli_d):
        try:
            await ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------- measurement

async def latency_run(p, mode, rounds=25):
    """mode: v2 (text, no parameters) | v3 (bin=1 CBOR) | v3-apac."""
    if mode == "v2":
        phone = await ws_connect(p, "phone")
        cli = await ws_connect(p, "cli")
    elif mode == "v3-apac":
        phone = await ws_connect(p, "phone", bin_=True, ns="apac")
        cli = await ws_connect(p, "cli", bin_=True, ns="apac")
    else:
        phone = await ws_connect(p, "phone", bin_=True)
        cli = await ws_connect(p, "cli", bin_=True)
    await recv_json(phone)
    await recv_json(cli)
    stop = asyncio.Event()

    async def phone_loop():
        try:
            while not stop.is_set():
                raw = await phone.recv()
                env = envelope_of(raw)
                if env.get("kind") == "cmd":
                    plain = rbmod.decrypt_payload(p["enc_key"], env)
                    wire = make_result(p, plain["id"],
                                       {"session_active": True, "battery": 80})
                    if mode == "v2":
                        await phone.send(json.dumps(
                            {"kind": "result", "cmd_id": plain["id"], **wire}))
                    else:
                        await phone.send(cbor_envelope("result", plain["id"], wire))
        except ConnectionClosed:
            pass

    task = asyncio.create_task(phone_loop())
    times = []
    try:
        for _ in range(rounds):
            cmd_id, _pl, wire = make_cmd(p, "status")
            t0 = time.perf_counter()
            if mode == "v2":
                await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
            else:
                await cli.send(cbor_envelope("cmd", cmd_id, wire))
            while True:
                m = await recv_env(cli, timeout=20)
                if m.get("kind") == "result" and m.get("cmd_id") == cmd_id:
                    break
            times.append((time.perf_counter() - t0) * 1000)
    finally:
        stop.set()
        task.cancel()
        await phone.close()
        await cli.close()
    return times


def stats_line(name, times):
    med = statistics.median(times)
    srt = sorted(times)
    p90 = srt[int(len(srt) * 0.9)]
    ulog(f"  {name}: n={len(times)} median={med:.1f} ms "
         f"min={min(times):.1f} p90={p90:.1f} max={max(times):.1f}")
    ulog(f"    all (ms): {[round(t) for t in times]}")
    return med


async def run_measurements(p):
    ulog("\n--- WS control cmd->result latency measurement (25 rounds) ---")
    t_v2 = await latency_run(p, "v2", 25)
    med_v2 = stats_line("v2 text (no parameters, v0.2.0 client path)", t_v2)
    t_v3 = await latency_run(p, "v3", 25)
    med_v3 = stats_line("v3 CBOR binary (bin=1, chan=control)", t_v3)
    t_apac = await latency_run(p, "v3-apac", 25)
    med_apac = stats_line("v3 CBOR binary ns=apac (info)", t_apac)
    ulog(f"  Median ratio v3/v2: {med_v3/med_v2:.2f}x "
         f"(v2 {med_v2:.1f} ms, v3 {med_v3:.1f} ms, v3-apac {med_apac:.1f} ms)")
    check("latency measurement >=20 rounds v2 & v3", len(t_v2) >= 20 and len(t_v3) >= 20)

    ulog("\n--- CBOR vs JSON frame bytes (same envelope) ---")
    ulog("  cmd_id 32 hex, iv 12 bytes; ct = random bytes of the ct column length.")
    rows = []
    for ct_len in (100, 1024, 10000, 100000):
        ct = os.urandom(ct_len)
        iv = os.urandom(12)
        cid = "a" * 32
        js = json.dumps({"kind": "result", "cmd_id": cid,
                         "iv": rbmod.b64e(iv), "ct": rbmod.b64e(ct)},
                        separators=(",", ":")).encode()
        cb = cbor_enc({"kind": "result", "cmd_id": cid, "iv": iv, "ct": ct})
        saving = (1 - len(cb) / len(js)) * 100
        rows.append((ct_len, len(js), len(cb), saving))
        ulog(f"  ct={ct_len:>7} B: JSON={len(js):>7} B  CBOR={len(cb):>7} B  "
             f"saved={len(js)-len(cb):>6} B ({saving:.1f}%)")
    row1k = [r for r in rows if r[0] == 1024][0]
    check("CBOR smaller than JSON for a 1KB-ct envelope",
          row1k[2] < row1k[1], f"JSON={row1k[1]} CBOR={row1k[2]}")
    ulog("  Note: JSON overhead is dominated by base64 (+33% on iv/ct);")
    ulog("  CBOR carries iv/ct as raw byte strings.")


# ---------------------------------------------------------------- main

async def amain(p):
    await run_channel_tests(p)
    await run_binary_tests(p)
    await run_bulk_recovery_tests(p)
    await run_apac_tests(p)
    await run_measurements(p)


def main():
    log("=" * 72)
    log("REKANBRIDGE v3 RELAY TEST (PROTOCOL-V3 §1)")
    log(f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}")
    log(f"Relay: {RELAY}")
    log("=" * 72)
    ulog("REKANBRIDGE v3 RELAY MEASUREMENT — raw simulation measurement numbers")
    ulog(f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}")
    ulog(f"Relay: {RELAY} (isolated simulation device, not a real phone)")

    prod_before = None
    if os.path.exists(PAIRING_PROD):
        st = os.stat(PAIRING_PROD)
        prod_before = (st.st_mtime_ns, st.st_size)

    req = urllib.request.Request(RELAY + "/", headers={"User-Agent": "RekanBridge/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read().decode()
    log(f"GET / -> {body}")
    check("health ok version 3", '"ok":true' in body and '"version":3' in body)

    p = make_sim_device()
    log(f"Simulation device: {p['device_id']} (pairing {PAIRING_SIM})")
    check("simulation pairing saved chmod 600",
          os.path.exists(PAIRING_SIM)
          and oct(os.stat(PAIRING_SIM).st_mode & 0o777) == "0o600")

    run_ns_register_tests(p)
    asyncio.run(amain(p))

    prod_after = None
    if os.path.exists(PAIRING_PROD):
        st = os.stat(PAIRING_PROD)
        prod_after = (st.st_mtime_ns, st.st_size)
    check("isolation: production .pairing.json unchanged", prod_before == prod_after)

    log("\n--- Summary ---")
    n_pass = sum(1 for _n, ok in results if ok)
    for name, ok in results:
        log(f"  {'PASS' if ok else 'FAIL'}  {name}")
    log(f"\nTotal: {n_pass}/{len(results)} passed")
    with open(UKUR_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(ukur_lines) + "\n")
    log(f"Measurement numbers: {UKUR_PATH}")
    sys.exit(0 if n_pass == len(results) else 1)


if __name__ == "__main__":
    main()
