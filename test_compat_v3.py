#!/usr/bin/env python3
"""V1/v2 compatibility test against a deployed RekanBridge v3 relay.

Equivalent to the v1 compatibility path (run_simulation.py) + v2 WS for the
relay: HTTP cmd/poll/result, v2 text WS, bad auth rejected, FIFO resume,
replaced 4000, frame 1009, dedup, full queue, pairing isolation.

- Random simulation device; pairing only to .pairing-sim.json (production untouched).
- Crypto imported from cli/rb.py (not rewritten).

Requires RB_RELAY to be set to your relay URL (no default relay).
Run: cli/.venv/bin/python relay/test_compat_v3.py
"""

import asyncio
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
CLI_DIR = os.path.join(BASE, "cli")
PAIRING_SIM = os.path.join(BASE, ".pairing-sim.json")
PAIRING_PROD = os.path.join(BASE, ".pairing.json")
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


def log(s=""):
    print(s, flush=True)


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    log(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return bool(cond)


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


def make_cmd(p, cmd_type="status", args=None, cmd_id=None):
    cmd_id = cmd_id or uuid.uuid4().hex
    payload = {"id": cmd_id, "ts": int(time.time()), "type": cmd_type, "args": args or {}}
    return cmd_id, payload, rbmod.encrypt_payload(p["enc_key"], payload)


def make_result(p, cmd_id, data=None):
    plain = {"id": cmd_id, "ok": True, "data": data or {"session_active": True}}
    return rbmod.encrypt_payload(p["enc_key"], plain)


def make_event(p, cmd_id, i=0):
    plain = {"id": cmd_id, "event": "step", "i": i, "do": "open", "ok": True, "ms": 12}
    return rbmod.encrypt_payload(p["enc_key"], plain)


def ws_url(p, role, device_id=None):
    base = p["relay_url"].replace("https://", "wss://").replace("http://", "ws://")
    q = urllib.parse.urlencode({"device_id": device_id or p["device_id"], "role": role})
    return f"{base}/v1/ws?{q}"


async def ws_connect(p, role, headers=None, device_id=None):
    if headers is None:
        headers = rbmod.auth_headers(p["verifier"], device_id or p["device_id"])
    headers = {"User-Agent": "RekanBridge/1.0", **headers}
    return await websockets.connect(
        ws_url(p, role, device_id), additional_headers=headers, max_size=None
    )


async def recv_json(ws, timeout=15):
    raw = await asyncio.wait_for(ws.recv(), timeout)
    return json.loads(raw)


def http_get_result(p, cmd_id):
    q = urllib.parse.urlencode({"device_id": p["device_id"], "cmd_id": cmd_id})
    return rbmod.http_json("GET", f"{RELAY}/v1/result?{q}", p["verifier"], p["device_id"])


def http_poll(p):
    q = urllib.parse.urlencode({"device_id": p["device_id"]})
    return rbmod.http_json("GET", f"{RELAY}/v1/poll?{q}", p["verifier"], p["device_id"])


def http_status(p):
    q = urllib.parse.urlencode({"device_id": p["device_id"]})
    return rbmod.http_json("GET", f"{RELAY}/v1/status?{q}", p["verifier"], p["device_id"])


def http_post_cmd(p, cmd_id, wire):
    return rbmod.http_json(
        "POST", f"{RELAY}/v1/cmd", p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_id, **wire},
    )


def http_post_result(p, cmd_id, wire):
    return rbmod.http_json(
        "POST", f"{RELAY}/v1/result", p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_id, **wire},
    )


def raw_call(build_req, tries=5):
    """Raw request with transport retries (wobbly VM network path)."""
    import http.client as _hc

    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(build_req(), timeout=30) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                OSError, _hc.HTTPException) as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise last


# ---------------------------------------------------------------- HTTP v1

def run_http_tests(p):
    st, body = http_status(p)
    check("status: paired=True pending=0",
          st == 200 and body.get("paired") is True and body.get("pending_cmds") == 0,
          str(body))

    # cmd -> poll -> result -> GET result
    cmd_id, _pl, wire = make_cmd(p, "status")
    st, body = http_post_cmd(p, cmd_id, wire)
    check("POST /v1/cmd accepted", st == 200 and body.get("ok") is True)
    st, body = http_poll(p)
    cmd = (body.get("cmd") or {}) if st == 200 else {}
    ok = cmd.get("cmd_id") == cmd_id
    if ok:
        ok = rbmod.decrypt_payload(p["enc_key"], cmd).get("type") == "status"
    check("GET /v1/poll takes the cmd & it decrypts correctly", ok)
    res = make_result(p, cmd_id, {"session_active": True, "battery": 66})
    st, _b = http_post_result(p, cmd_id, res)
    check("POST /v1/result accepted", st == 200)
    st, body = http_get_result(p, cmd_id)
    got = body.get("result") if st == 200 else None
    ok = bool(got) and got["iv"] == res["iv"] and got["ct"] == res["ct"]
    if ok:
        ok = rbmod.decrypt_payload(p["enc_key"], got)["data"]["battery"] == 66
    check("GET /v1/result returns the same result & it decrypts correctly", ok)

    # dedup: same cmd twice while queued -> dedup, not duplicated
    cmd_id2, _pl, wire2 = make_cmd(p, "status")
    st1, _b1 = http_post_cmd(p, cmd_id2, wire2)
    st2, b2 = http_post_cmd(p, cmd_id2, wire2)
    st3, b3 = http_status(p)
    check("queue dedup: POST same cmd_id -> dedup:true, queue stays 1",
          st1 == 200 and st2 == 200 and b2.get("dedup") is True
          and b3.get("pending_cmds") == 1,
          f"st2={st2} b2={b2} pending={b3.get('pending_cmds')}")
    st, body = http_poll(p)
    res2 = make_result(p, cmd_id2, {"battery": 50})
    http_post_result(p, cmd_id2, res2)
    # repost after a result exists -> dedup_result, result unchanged
    _pl2 = {"id": cmd_id2, "ts": int(time.time()), "type": "status", "args": {}}
    wire2b = rbmod.encrypt_payload(p["enc_key"], _pl2)
    st, b = http_post_cmd(p, cmd_id2, wire2b)
    stg, bg = http_get_result(p, cmd_id2)
    got = bg.get("result") if stg == 200 else None
    check("result dedup: repost after result -> dedup:true, old result intact",
          st == 200 and b.get("dedup") is True and bool(got)
          and got["ct"] == res2["ct"])

    # wire validation
    st, b = rbmod.http_json(
        "POST", f"{RELAY}/v1/cmd", p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": "badiv1",
         "iv": rbmod.b64e(b"\x00" * 5), "ct": wire["ct"]},
    )
    check("POST cmd bad iv -> 400 bad_iv", st == 400 and b.get("error") == "bad_iv",
          f"HTTP {st} {b}")
    q = urllib.parse.urlencode({"device_id": p["device_id"]})
    st, b = rbmod.http_json("GET", f"{RELAY}/v1/result?{q}", p["verifier"], p["device_id"])
    check("GET result without cmd_id -> 400 bad_cmd_id",
          st == 400 and b.get("error") == "bad_cmd_id", f"HTTP {st} {b}")

    # auth
    st, b = rbmod.http_json("GET", f"{RELAY}/v1/status?{q}", b"\x00" * 32, p["device_id"])
    check("bad-HMAC auth -> 401 bad_auth", st == 401 and b.get("error") == "bad_auth",
          f"HTTP {st} {b}")
    # stale ts: manual headers
    def build_stale():
        return urllib.request.Request(
            f"{RELAY}/v1/status?{q}", method="GET",
            headers={"User-Agent": "RekanBridge/1.0",
                     **rbmod.auth_headers(p["verifier"], p["device_id"],
                                          ts=int(time.time()) - 1000)},
        )
    st, b = raw_call(build_stale)
    check("stale-ts auth -> 401 stale_ts", st == 401 and b.get("error") == "stale_ts",
          f"HTTP {st} {b}")
    q2 = urllib.parse.urlencode({"device_id": "bbbbbbbbbbbbbbbb"})
    fake_v = rbmod.hkdf_sha256(b"bbbbbbbbbbbbbbbb", b"\x02" * 32,
                                b"rekanbridge-v1-relay-verifier", 32)
    st, b = rbmod.http_json("GET", f"{RELAY}/v1/status?{q2}", fake_v, "bbbbbbbbbbbbbbbb")
    check("unpaired device -> 404 not_paired",
          st == 404 and b.get("error") == "not_paired", f"HTTP {st} {b}")

    # huge body -> 413
    big = (b'{"device_id":"' + p["device_id"].encode()
           + b'","cmd_id":"x","iv":"AAAA","ct":"' + b"A" * 1_600_000 + b'"}')
    def build_big():
        return urllib.request.Request(
            f"{RELAY}/v1/cmd", data=big, method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "RekanBridge/1.0",
                     **rbmod.auth_headers(p["verifier"], p["device_id"])},
        )
    st, b = raw_call(build_big)
    check("body >1.500.000 byte -> 413 body_too_large",
          st == 413 and b.get("error") == "body_too_large", f"HTTP {st} {b}")

    # full queue + FIFO (second device)
    dev2 = os.urandom(8).hex()
    tok2 = os.urandom(32)
    enc2, ver2 = rbmod.derive_keys(dev2, tok2)
    st, _b = rbmod.http_json(
        "POST", f"{RELAY}/v1/pair", None, None,
        {"device_id": dev2, "verifier_b64": rbmod.b64e(ver2)},
    )
    assert st == 200
    p2 = {"device_id": dev2, "verifier": ver2, "enc_key": enc2, "relay_url": RELAY}
    accepted = 0
    last_st, last_b = None, {}
    for i in range(21):
        _cid, _pl, w = make_cmd(p2, "status", cmd_id=f"queue-{i}")
        last_st, last_b = http_post_cmd(p2, f"queue-{i}", w)
        if last_st == 200:
            accepted += 1
    check("queue max 20 -> 21st rejected 429 queue_full",
          accepted == 20 and last_st == 429 and last_b.get("error") == "queue_full",
          f"accepted={accepted} last HTTP {last_st} {last_b}")
    st, b = http_status(p2)
    check("status device2 pending_cmds=20", st == 200 and b.get("pending_cmds") == 20)
    st, b = http_poll(p2)
    first = (b.get("cmd") or {}).get("cmd_id")
    check("FIFO poll takes queue-0 first", first == "queue-0", f"got {first}")
    http_post_result(p2, "queue-0", make_result(p2, "queue-0"))
    st, b = http_poll(p2)
    second = (b.get("cmd") or {}).get("cmd_id")
    check("next poll takes queue-1 (FIFO after result)",
          second == "queue-1", f"got {second}")


# ---------------------------------------------------------------- WS v2

async def run_ws_tests(p):
    bad = rbmod.auth_headers(b"\x00" * 32, p["device_id"])
    try:
        await ws_connect(p, "phone", headers=bad)
        check("bad-HMAC WS auth rejected 401", False, "connection accepted!")
    except InvalidStatus as e:
        check("bad-HMAC WS auth rejected 401", e.response.status_code == 401,
              f"HTTP {e.response.status_code}")
    try:
        await ws_connect(p, "spectator")
        check("invalid WS role rejected 400", False, "connection accepted!")
    except InvalidStatus as e:
        check("invalid WS role rejected 400", e.response.status_code == 400,
              f"HTTP {e.response.status_code}")
    try:
        await ws_connect(p, "phone", device_id="xyz")
        check("invalid WS device_id rejected 400", False, "connection accepted!")
    except InvalidStatus as e:
        check("invalid WS device_id rejected 400", e.response.status_code == 400,
              f"HTTP {e.response.status_code}")

    phone = await ws_connect(p, "phone")
    hello = await recv_json(phone)
    check("phone connect -> hello pending=0 (no v3 fields)",
          hello.get("kind") == "hello" and hello.get("pending") == 0
          and "chan" not in hello, str(hello))
    cli = await ws_connect(p, "cli")
    hello = await recv_json(cli)
    check("cli connect -> hello pending=0",
          hello.get("kind") == "hello" and hello.get("pending") == 0, str(hello))

    cmd_id, _pl, wire = make_cmd(p, "status")
    await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
    got = await recv_json(phone)
    ok = got.get("kind") == "cmd" and got.get("cmd_id") == cmd_id
    if ok:
        ok = rbmod.decrypt_payload(p["enc_key"], got).get("type") == "status"
    check("cli WS cmd forwarded to phone & decrypts correctly", ok)

    ev = make_event(p, cmd_id)
    await phone.send(json.dumps({"kind": "event", "cmd_id": cmd_id, **ev}))
    res = make_result(p, cmd_id, {"battery": 77})
    await phone.send(json.dumps({"kind": "result", "cmd_id": cmd_id, **res}))
    m1 = await recv_json(cli)
    m2 = await recv_json(cli)
    check("phone event forwarded to cli",
          m1.get("kind") == "event"
          and rbmod.decrypt_payload(p["enc_key"], m1).get("event") == "step")
    ok = m2.get("kind") == "result"
    if ok:
        ok = rbmod.decrypt_payload(p["enc_key"], m2)["data"]["battery"] == 77
    check("phone result forwarded to cli & decrypts correctly", ok)
    st, body = await asyncio.to_thread(http_get_result, p, cmd_id)
    stored = body.get("result") if st == 200 else None
    check("WS result stored (GET /v1/result same)",
          bool(stored) and stored["ct"] == res["ct"])

    ev_id = "event-only-" + uuid.uuid4().hex[:8]
    await phone.send(json.dumps({"kind": "event", "cmd_id": ev_id,
                                 **make_event(p, ev_id, i=1)}))
    m = await recv_json(cli)
    check("event without result forwarded live", m.get("kind") == "event")
    st, body = await asyncio.to_thread(http_get_result, p, ev_id)
    check("event not stored (GET result -> null)",
          st == 200 and body.get("result") is None)

    cmd_id2, _pl, wire2 = make_cmd(p, "status")
    st, _b = await asyncio.to_thread(http_post_cmd, p, cmd_id2, wire2)
    got = await recv_json(phone)
    check("HTTP POST /v1/cmd pushed to WS phone",
          st == 200 and got.get("cmd_id") == cmd_id2)
    await phone.send(json.dumps({"kind": "result", "cmd_id": cmd_id2,
                                 **make_result(p, cmd_id2)}))
    m = await recv_json(cli)
    check("result for HTTP cmd forwarded to cli WS", m.get("kind") == "result")

    # resume FIFO
    await phone.close()
    await asyncio.sleep(0.5)
    cmd_a, _p, wire_a = make_cmd(p, "status")
    await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_a, **wire_a}))
    cmd_b, _p, wire_b = make_cmd(p, "snap", {"full": True})
    st, _b = await asyncio.to_thread(http_post_cmd, p, cmd_b, wire_b)
    check("cmds queued while phone offline (cli WS + HTTP)", st == 200)
    await asyncio.sleep(0.5)
    phone = await ws_connect(p, "phone")
    hello = await recv_json(phone)
    check("reconnect phone -> hello pending=2",
          hello.get("kind") == "hello" and hello.get("pending") == 2, str(hello))
    g1 = await recv_json(phone)
    g2 = await recv_json(phone)
    check("FIFO resume after reconnect",
          g1.get("cmd_id") == cmd_a and g2.get("cmd_id") == cmd_b,
          f"{g1.get('cmd_id')} then {g2.get('cmd_id')}")
    for cid in (cmd_a, cmd_b):
        await phone.send(json.dumps({"kind": "result", "cmd_id": cid,
                                     **make_result(p, cid)}))
    got_ids = set()
    for _ in range(2):
        got_ids.add((await recv_json(cli)).get("cmd_id"))
    check("resume result received by cli", got_ids == {cmd_a, cmd_b})

    # replaced 4000
    phone2 = await ws_connect(p, "phone")
    hello2 = await recv_json(phone2)
    try:
        await asyncio.wait_for(phone.recv(), 10)
        check("second phone closes first phone with code 4000", False, "still alive")
    except ConnectionClosed as e:
        check("second phone closes first phone with code 4000", e.code == 4000,
              f"code={e.code}")
    check("second phone receives hello", hello2.get("kind") == "hello")
    phone = phone2

    # huge frame -> 1009
    big = json.dumps({"kind": "event", "cmd_id": "big", "iv": "AAAA",
                      "ct": "A" * 1_600_000})
    try:
        await phone.send(big)
        await asyncio.wait_for(phone.recv(), 10)
        check("frame >1,500,000 bytes closed 1009", False, "connection still alive")
    except ConnectionClosed as e:
        check("frame >1,500,000 bytes closed 1009", e.code == 1009, f"code={e.code}")

    # cross-transport: cli WS cmd taken by HTTP poll; HTTP result to cli WS
    cmd_c, _p, wire_c = make_cmd(p, "status")
    await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_c, **wire_c}))
    await asyncio.sleep(0.3)
    st, body = await asyncio.to_thread(http_poll, p)
    polled = (body.get("cmd") or {}) if st == 200 else {}
    check("cli WS cmd taken by HTTP GET /v1/poll", polled.get("cmd_id") == cmd_c)
    st, _b = await asyncio.to_thread(
        http_post_result, p, cmd_c, make_result(p, cmd_c))
    m = await recv_json(cli)
    check("HTTP POST result forwarded to cli WS",
          st == 200 and m.get("kind") == "result" and m.get("cmd_id") == cmd_c)
    await cli.close()


def main():
    log("=" * 72)
    log("V1/V2 COMPATIBILITY TEST AGAINST THE V3 RELAY")
    log(f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}")
    log(f"Relay: {RELAY}")
    log("=" * 72)

    prod_before = None
    if os.path.exists(PAIRING_PROD):
        st = os.stat(PAIRING_PROD)
        prod_before = (st.st_mtime_ns, st.st_size)

    req = urllib.request.Request(RELAY + "/", headers={"User-Agent": "RekanBridge/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read().decode()
    log(f"GET / -> {body}")
    check("health ok (relay v3)", '"rekanbridge-relay"' in body and '"ok":true' in body)

    p = make_sim_device()
    log(f"Simulation device: {p['device_id']} (pairing {PAIRING_SIM})")
    check("simulation pairing saved chmod 600",
          os.path.exists(PAIRING_SIM)
          and oct(os.stat(PAIRING_SIM).st_mode & 0o777) == "0o600")

    run_http_tests(p)
    asyncio.run(run_ws_tests(p))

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
    sys.exit(0 if n_pass == len(results) else 1)


if __name__ == "__main__":
    main()
