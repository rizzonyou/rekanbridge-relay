#!/usr/bin/env python3
"""RekanBridge v2 Phase A relay test: hibernating WebSocket + v1 compatibility.

- Random simulation device; pairing only to .pairing-sim.json (production untouched).
- Crypto imported from cli/rb.py (not rewritten).
- Evidence written to ../docs/WS-RELAY-TEST-EVIDENCE.txt; non-zero exit on any FAIL.

Requires RB_RELAY to be set to your relay URL (no default relay).
Run: cli/.venv/bin/python relay/test_ws_relay.py
"""

import asyncio
import json
import os
import statistics
import sys
import threading
import time
import urllib.parse
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
CLI_DIR = os.path.join(BASE, "cli")
PAIRING_SIM = os.path.join(BASE, ".pairing-sim.json")
PAIRING_PROD = os.path.join(BASE, ".pairing.json")
LOG_PATH = os.path.join(BASE, "docs", "WS-RELAY-TEST-EVIDENCE.txt")
RELAY = os.environ.get("RB_RELAY", "").rstrip("/")
if not RELAY:
    sys.exit("error: set RB_RELAY to your relay URL (e.g. RB_RELAY=https://rekanbridge-relay.<your-subdomain>.workers.dev)")

os.environ["RB_PAIRING_FILE"] = PAIRING_SIM
sys.path.insert(0, CLI_DIR)
import rb as rbmod  # noqa: E402

assert rbmod.PAIRING_PATH == PAIRING_SIM, f"wrong pairing path: {rbmod.PAIRING_PATH}"

import websockets  # noqa: E402
from websockets.exceptions import ConnectionClosed, InvalidStatus  # noqa: E402

log_lines = []
results = []


def log(s=""):
    print(s, flush=True)
    log_lines.append(s)


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    log(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return bool(cond)


# ---------------------------------------------------------------- pairing sim

def make_sim_device():
    device_id = os.urandom(8).hex()
    token = os.urandom(32)
    enc_key, verifier = rbmod.derive_keys(device_id, token)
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


def ws_url(p, role):
    base = p["relay_url"].replace("https://", "wss://").replace("http://", "ws://")
    q = urllib.parse.urlencode({"device_id": p["device_id"], "role": role})
    return f"{base}/v1/ws?{q}"


async def ws_connect(p, role, headers=None, **kw):
    if headers is None:
        headers = rbmod.auth_headers(p["verifier"], p["device_id"])
    headers = {"User-Agent": "RekanBridge/1.0", **headers}
    return await websockets.connect(
        ws_url(p, role), additional_headers=headers, max_size=None, **kw
    )


async def recv_json(ws, timeout=15):
    raw = await asyncio.wait_for(ws.recv(), timeout)
    return json.loads(raw)


def make_cmd(p, cmd_type="status", args=None, cmd_id=None):
    cmd_id = cmd_id or uuid.uuid4().hex
    payload = {"id": cmd_id, "ts": int(time.time()), "type": cmd_type, "args": args or {}}
    wire = rbmod.encrypt_payload(p["enc_key"], payload)
    return cmd_id, payload, wire


def make_result(p, cmd_id, data=None, ok=True):
    plain = {"id": cmd_id, "ok": ok, "data": data or {"session_active": True}}
    return rbmod.encrypt_payload(p["enc_key"], plain)


def make_event(p, cmd_id, i=0):
    plain = {"id": cmd_id, "event": "step", "i": i, "do": "open", "ok": True, "ms": 12}
    return rbmod.encrypt_payload(p["enc_key"], plain)


def http_get_result(p, cmd_id):
    q = urllib.parse.urlencode({"device_id": p["device_id"], "cmd_id": cmd_id})
    st, body = rbmod.http_json("GET", f"{RELAY}/v1/result?{q}", p["verifier"], p["device_id"])
    return st, body


# ---------------------------------------------------------------- WS tests

async def run_ws_tests(p):
    # --- bad & stale auth rejected 401 before upgrade
    bad = rbmod.auth_headers(b"\x00" * 32, p["device_id"])
    try:
        await ws_connect(p, "phone", headers=bad)
        check("bad-HMAC WS auth rejected", False, "connection accepted!")
    except InvalidStatus as e:
        check("bad-HMAC WS auth rejected 401", e.response.status_code == 401,
              f"HTTP {e.response.status_code}")

    stale = rbmod.auth_headers(p["verifier"], p["device_id"], ts=int(time.time()) - 1000)
    try:
        await ws_connect(p, "cli", headers=stale)
        check("stale-ts WS auth rejected", False, "connection accepted!")
    except InvalidStatus as e:
        check("stale-ts WS auth rejected 401", e.response.status_code == 401,
              f"HTTP {e.response.status_code}")

    # --- phone + cli connect, hello
    phone = await ws_connect(p, "phone")
    hello = await recv_json(phone)
    check("phone connect -> hello pending=0",
          hello.get("kind") == "hello" and hello.get("pending") == 0, str(hello))

    cli = await ws_connect(p, "cli")
    hello = await recv_json(cli)
    check("cli connect -> hello pending=0",
          hello.get("kind") == "hello" and hello.get("pending") == 0, str(hello))

    # --- cmd via WS cli -> phone -> event+result -> cli
    cmd_id, payload, wire = make_cmd(p, "status")
    await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
    got = await recv_json(phone)
    ok_cmd = got.get("kind") == "cmd" and got.get("cmd_id") == cmd_id
    if ok_cmd:
        plain = rbmod.decrypt_payload(p["enc_key"], got)
        ok_cmd = plain.get("id") == cmd_id and plain.get("type") == "status"
    check("cli WS cmd forwarded to phone & decrypts correctly", ok_cmd)

    ev = make_event(p, cmd_id, i=0)
    await phone.send(json.dumps({"kind": "event", "cmd_id": cmd_id, **ev}))
    res = make_result(p, cmd_id, {"session_active": True, "battery": 77})
    await phone.send(json.dumps({"kind": "result", "cmd_id": cmd_id, **res}))

    m1 = await recv_json(cli)
    m2 = await recv_json(cli)
    ok_ev = m1.get("kind") == "event" and m1.get("cmd_id") == cmd_id
    if ok_ev:
        ok_ev = rbmod.decrypt_payload(p["enc_key"], m1).get("event") == "step"
    check("phone event forwarded to cli", ok_ev)
    ok_res = m2.get("kind") == "result" and m2.get("cmd_id") == cmd_id
    if ok_res:
        plain = rbmod.decrypt_payload(p["enc_key"], m2)
        ok_res = plain.get("ok") is True and plain["data"]["battery"] == 77
    check("phone result forwarded to cli & decrypts correctly", ok_res)

    # WS results are stored for GET /v1/result
    st, body = await asyncio.to_thread(http_get_result, p, cmd_id)
    stored = body.get("result") if st == 200 else None
    ok_stored = bool(stored) and stored["iv"] == res["iv"] and stored["ct"] == res["ct"]
    check("WS result stored (GET /v1/result returns the same)", ok_stored)

    # --- events are not stored
    ev_only_id = "event-only-" + uuid.uuid4().hex[:8]
    ev2 = make_event(p, ev_only_id, i=1)
    await phone.send(json.dumps({"kind": "event", "cmd_id": ev_only_id, **ev2}))
    m = await recv_json(cli)
    check("event without result still forwarded live", m.get("kind") == "event")
    t0 = time.time()
    st, body = await asyncio.to_thread(http_get_result, p, ev_only_id)
    check("event not stored (GET result -> null after long-poll)",
          st == 200 and body.get("result") is None,
          f"waiting {time.time()-t0:.1f} s")

    # --- POST /v1/cmd (HTTP v1) -> pushed to WS phone
    cmd_id2, _pl, wire2 = make_cmd(p, "status")
    st, body = await asyncio.to_thread(
        rbmod.http_json, "POST", f"{RELAY}/v1/cmd", p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_id2, **wire2},
    )
    got = await recv_json(phone)
    check("HTTP POST /v1/cmd pushed to WS phone",
          st == 200 and got.get("kind") == "cmd" and got.get("cmd_id") == cmd_id2)
    res2 = make_result(p, cmd_id2)
    await phone.send(json.dumps({"kind": "result", "cmd_id": cmd_id2, **res2}))
    m = await recv_json(cli)
    check("result for HTTP cmd forwarded to cli WS", m.get("kind") == "result")

    # --- resume: phone offline, cmds queued via cli WS + HTTP, phone reconnects
    await phone.close()
    await asyncio.sleep(0.5)
    cmd_a, _p, wire_a = make_cmd(p, "status")
    await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_a, **wire_a}))
    cmd_b, _p, wire_b = make_cmd(p, "snap", {"full": True})
    st, _b = await asyncio.to_thread(
        rbmod.http_json, "POST", f"{RELAY}/v1/cmd", p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_b, **wire_b},
    )
    check("cmds queued while phone offline (cli WS + HTTP)", st == 200)
    await asyncio.sleep(0.5)

    phone = await ws_connect(p, "phone")
    hello = await recv_json(phone)
    check("reconnect phone -> hello pending=2",
          hello.get("kind") == "hello" and hello.get("pending") == 2, str(hello))
    g1 = await recv_json(phone)
    g2 = await recv_json(phone)
    check("resume: queued commands sent FIFO after reconnect",
          g1.get("cmd_id") == cmd_a and g2.get("cmd_id") == cmd_b,
          f"{g1.get('cmd_id')} then {g2.get('cmd_id')}")
    for cid in (cmd_a, cmd_b):
        r = make_result(p, cid)
        await phone.send(json.dumps({"kind": "result", "cmd_id": cid, **r}))
    got_ids = set()
    for _ in range(2):
        m = await recv_json(cli)
        got_ids.add(m.get("cmd_id"))
    check("resume result received by cli", got_ids == {cmd_a, cmd_b})

    # --- second phone connection closes the first (4000)
    phone2 = await ws_connect(p, "phone")
    hello2 = await recv_json(phone2)
    try:
        await asyncio.wait_for(phone.recv(), 10)
        check("second phone closes first phone", False, "first phone still alive")
    except ConnectionClosed as e:
        check("second phone closes first phone with code 4000",
              e.code == 4000, f"code={e.code} reason={e.reason!r}")
    check("second phone receives hello", hello2.get("kind") == "hello")
    phone = phone2

    # --- frame > 1,500,000 bytes closed 1009
    big = json.dumps({"kind": "event", "cmd_id": "big", "iv": "AAAA", "ct": "A" * 1_600_000})
    try:
        await phone.send(big)
        await asyncio.wait_for(phone.recv(), 10)
        check("frame >1,500,000 bytes closed 1009", False, "connection still alive")
    except ConnectionClosed as e:
        check("frame >1,500,000 bytes closed 1009", e.code == 1009,
              f"code={e.code} reason={e.reason!r}")
    except Exception as e:  # the runtime may cut a huge frame before the handler
        check("frame >1,500,000 bytes closed 1009", False, f"other exception: {e!r}")

    # --- cli WS cmd while phone WS is dead -> taken by HTTP long-poll (cross-transport)
    cmd_c, _p, wire_c = make_cmd(p, "status")
    await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_c, **wire_c}))
    await asyncio.sleep(0.3)
    q = urllib.parse.urlencode({"device_id": p["device_id"]})
    st, body = await asyncio.to_thread(
        rbmod.http_json, "GET", f"{RELAY}/v1/poll?{q}", p["verifier"], p["device_id"]
    )
    polled = (body.get("cmd") or {}) if st == 200 else {}
    check("cli WS cmd taken by HTTP GET /v1/poll (v1 phone still works)",
          polled.get("cmd_id") == cmd_c)
    # result via HTTP POST -> forwarded to cli WS
    res_c = make_result(p, cmd_c)
    st, _b = await asyncio.to_thread(
        rbmod.http_json, "POST", f"{RELAY}/v1/result", p["verifier"], p["device_id"],
        {"device_id": p["device_id"], "cmd_id": cmd_c, **res_c},
    )
    m = await recv_json(cli)
    check("HTTP POST result forwarded to cli WS",
          st == 200 and m.get("kind") == "result" and m.get("cmd_id") == cmd_c)

    await cli.close()
    return


# ---------------------------------------------------------------- latency

SNAP_DATA = {
    "package": "com.example.fakeapp", "seq": 1,
    "refs": [
        {"r": f"e{i}", "k": "btn", "t": f"Button {i}", "d": "", "id": f"btn{i}",
         "b": [10, 100 + i * 60, 350, 150 + i * 60], "f": "click"}
        for i in range(10)
    ],
    "delta": {"add": [], "del": [], "mod": []},
}


def phone_reply(p, cmd_plain):
    if cmd_plain.get("type") == "snap":
        data = SNAP_DATA
    else:
        data = {"session_active": True, "screen_on": True, "battery": 80,
                "a11y_on": True, "fg_package": "com.example.fakeapp"}
    return rbmod.encrypt_payload(p["enc_key"], {"id": cmd_plain["id"], "ok": True, "data": data})


async def latency_ws(p, rounds=25):
    phone = await ws_connect(p, "phone")
    cli = await ws_connect(p, "cli")
    await recv_json(phone)
    await recv_json(cli)
    stop = asyncio.Event()

    async def phone_loop():
        try:
            while not stop.is_set():
                raw = await phone.recv()
                msg = json.loads(raw)
                if msg.get("kind") == "cmd":
                    plain = rbmod.decrypt_payload(p["enc_key"], msg)
                    wire = phone_reply(p, plain)
                    await phone.send(json.dumps(
                        {"kind": "result", "cmd_id": plain["id"], **wire}))
        except ConnectionClosed:
            pass

    task = asyncio.create_task(phone_loop())
    times = []
    try:
        for i in range(rounds):
            ctype = "snap" if i % 2 else "status"
            cmd_id, _pl, wire = make_cmd(p, ctype, {"full": True} if ctype == "snap" else {})
            t0 = time.perf_counter()
            await cli.send(json.dumps({"kind": "cmd", "cmd_id": cmd_id, **wire}))
            while True:
                m = await recv_json(cli, timeout=20)
                if m.get("kind") == "result" and m.get("cmd_id") == cmd_id:
                    break
            times.append((time.perf_counter() - t0) * 1000)
    finally:
        stop.set()
        task.cancel()
        await phone.close()
        await cli.close()
    return times


def latency_http(p, rounds=25):
    stop = threading.Event()

    def phone_loop():
        q = urllib.parse.urlencode({"device_id": p["device_id"]})
        while not stop.is_set():
            try:
                st, body = rbmod.http_json(
                    "GET", f"{RELAY}/v1/poll?{q}", p["verifier"], p["device_id"], retries=1
                )
            except rbmod.RBError:
                time.sleep(0.5)
                continue
            cmd = body.get("cmd") if st == 200 else None
            if not cmd:
                continue
            plain = rbmod.decrypt_payload(p["enc_key"], cmd)
            wire = phone_reply(p, plain)
            try:
                rbmod.http_json(
                    "POST", f"{RELAY}/v1/result", p["verifier"], p["device_id"],
                    {"device_id": p["device_id"], "cmd_id": plain["id"], **wire},
                )
            except rbmod.RBError:
                pass

    th = threading.Thread(target=phone_loop, daemon=True)
    th.start()
    time.sleep(1.0)  # let the first poll wait at the relay
    times = []
    try:
        for i in range(rounds):
            ctype = "snap" if i % 2 else "status"
            cmd_id, _pl, wire = make_cmd(p, ctype, {"full": True} if ctype == "snap" else {})
            q = urllib.parse.urlencode({"device_id": p["device_id"], "cmd_id": cmd_id})
            body_cmd = {"device_id": p["device_id"], "cmd_id": cmd_id, **wire}
            t0 = time.perf_counter()
            # The VM->Cloudflare path has been observed occasionally dropping
            # connections (RemoteDisconnected); use rb.http_json built-in retries and
            # repost the same cmd_id like rb.send_command. The median is
            # immune to one or two rounds hitting a retry.
            for attempt in range(5):
                try:
                    st, _b = rbmod.http_json(
                        "POST", f"{RELAY}/v1/cmd", p["verifier"], p["device_id"], body_cmd,
                    )
                    break
                except rbmod.RBError:
                    if attempt == 4:
                        raise
                    time.sleep(1.0)
            assert st == 200, f"POST cmd HTTP {st}"
            deadline = time.time() + 90
            next_repost = time.time() + 10
            while True:
                if time.time() > deadline:
                    raise TimeoutError(f"round {i} ({cmd_id}) 90 s timeout")
                if time.time() >= next_repost:
                    try:
                        rbmod.http_json(
                            "POST", f"{RELAY}/v1/cmd", p["verifier"], p["device_id"], body_cmd,
                        )
                    except rbmod.RBError:
                        pass
                    next_repost = time.time() + 10
                try:
                    st, body = rbmod.http_json(
                        "GET", f"{RELAY}/v1/result?{q}", p["verifier"], p["device_id"], retries=1
                    )
                except rbmod.RBError:
                    # Transient transport hiccup: the result stays stored at
                    # the relay; repeat the long-poll (rb.send_command pattern).
                    time.sleep(0.5)
                    continue
                assert st == 200, f"GET result HTTP {st}"
                if body.get("result"):
                    break
            times.append((time.perf_counter() - t0) * 1000)
    finally:
        stop.set()
        th.join(timeout=20)
    return times


class KAClient:
    """Keep-alive HTTP client (one persistent connection) for fair measurement.

    rb.http_json (urllib) opens a new TCP+TLS connection per request and
    sleeps 1.5-3 s between retries; on a VM path that occasionally drops
    connections, its median is dominated by connection churn, not by the
    long-poll design. This client reuses the connection (like the Android
    HTTP stack) and retries immediately without sleeping. Crypto/auth
    still come from rb.py.
    """

    def __init__(self, p):
        import http.client
        import ssl

        self._hc = http.client
        self._ssl = ssl
        self.p = p
        self.host = urllib.parse.urlparse(RELAY).netloc
        self.conn = None
        self.retries = 0
        # VM egress goes through an HTTP proxy (https_proxy env); urllib & websockets
        # use it automatically; http.client needs a manual CONNECT tunnel.
        self.proxy = urllib.parse.urlparse(
            os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
        )

    def _connect(self):
        # Local relay (wrangler dev, RB_RELAY=http://127.0.0.1:8787):
        # plain HTTP without TLS/proxy. HTTPS relay: the exact old path.
        parsed = urllib.parse.urlparse(RELAY)
        if parsed.scheme == "http":
            return self._hc.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=25)
        ctx = self._ssl.create_default_context()
        if self.proxy.hostname:
            conn = self._hc.HTTPSConnection(
                self.proxy.hostname, self.proxy.port or 3128,
                timeout=25, context=ctx,
            )
            headers = {}
            if self.proxy.username:
                import base64

                cred = f"{self.proxy.username}:{self.proxy.password or ''}"
                headers["Proxy-Authorization"] = (
                    "Basic " + base64.b64encode(cred.encode()).decode()
                )
            conn.set_tunnel(self.host, 443, headers=headers)
            return conn
        return self._hc.HTTPSConnection(self.host, timeout=25, context=ctx)

    def request(self, method, path, body=None):
        last = None
        for _attempt in range(3):
            try:
                if self.conn is None:
                    self.conn = self._connect()
                headers = {
                    "User-Agent": "RekanBridge/1.0",
                    **rbmod.auth_headers(self.p["verifier"], self.p["device_id"]),
                }
                data = None
                if body is not None:
                    data = json.dumps(body).encode()
                    headers["Content-Type"] = "application/json"
                self.conn.request(method, path, body=data, headers=headers)
                resp = self.conn.getresponse()
                raw = resp.read()
                return resp.status, json.loads(raw.decode())
            except (self._hc.HTTPException, OSError) as e:
                last = e
                self.retries += 1
                try:
                    if self.conn:
                        self.conn.close()
                except Exception:
                    pass
                self.conn = None
        raise last


def latency_http_keepalive(p, rounds=25):
    stop = threading.Event()
    phone = KAClient(p)
    cli = KAClient(p)

    def phone_loop():
        q = urllib.parse.urlencode({"device_id": p["device_id"]})
        while not stop.is_set():
            try:
                st, body = phone.request("GET", f"/v1/poll?{q}")
            except Exception:
                time.sleep(0.3)
                continue
            cmd = body.get("cmd") if st == 200 else None
            if not cmd:
                continue
            plain = rbmod.decrypt_payload(p["enc_key"], cmd)
            wire = phone_reply(p, plain)
            try:
                phone.request("POST", "/v1/result",
                              {"device_id": p["device_id"], "cmd_id": plain["id"], **wire})
            except Exception:
                pass

    th = threading.Thread(target=phone_loop, daemon=True)
    th.start()
    time.sleep(1.0)
    times = []
    try:
        for i in range(rounds):
            ctype = "snap" if i % 2 else "status"
            cmd_id, _pl, wire = make_cmd(p, ctype, {"full": True} if ctype == "snap" else {})
            q = urllib.parse.urlencode({"device_id": p["device_id"], "cmd_id": cmd_id})
            t0 = time.perf_counter()
            st, _b = cli.request("POST", "/v1/cmd",
                                 {"device_id": p["device_id"], "cmd_id": cmd_id, **wire})
            assert st == 200, f"POST cmd HTTP {st}"
            deadline = time.time() + 90
            while True:
                if time.time() > deadline:
                    raise TimeoutError(f"round {i} timeout")
                st, body = cli.request("GET", f"/v1/result?{q}")
                assert st == 200, f"GET result HTTP {st}"
                if body.get("result"):
                    break
            times.append((time.perf_counter() - t0) * 1000)
    finally:
        stop.set()
        th.join(timeout=20)
    return times, phone.retries + cli.retries


def stats_line(name, times):
    med = statistics.median(times)
    log(f"  {name}: n={len(times)} median={med:.1f} ms "
        f"min={min(times):.1f} p90={sorted(times)[int(len(times)*0.9)]:.1f} max={max(times):.1f}")
    log(f"    all (ms): {[round(t) for t in times]}")
    return med


# ---------------------------------------------------------------- main

async def amain(p):
    await run_ws_tests(p)
    log("\n--- cmd->result latency (25 alternating status/snap rounds) ---")
    ws_times = await latency_ws(p, 25)
    med_ws = stats_line("WS", ws_times)
    ka_times, ka_retries = await asyncio.to_thread(latency_http_keepalive, p, 25)
    med_ka = stats_line("HTTP long-poll keep-alive", ka_times)
    log(f"    connection retries during keep-alive measurement: {ka_retries}")
    check("WS median latency < HTTP long-poll (keep-alive) median", med_ws < med_ka,
          f"WS {med_ws:.1f} ms vs HTTP keep-alive {med_ka:.1f} ms "
          f"({med_ka/med_ws:.1f}x)" if med_ws else "")
    http_times = await asyncio.to_thread(latency_http, p, 25)
    med_http = stats_line("rb.py urllib HTTP long-poll (info)", http_times)
    log("    Note: the urllib path opens a new connection per request + sleeps "
        "between retries; these numbers reflect the rb.py experience from this VM, "
        "not the limits of the long-poll design.")
    return med_ws, med_ka


def main():
    log("=" * 72)
    log("REKANBRIDGE v2 PHASE A WS RELAY TEST EVIDENCE")
    log(f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}")
    log(f"Relay: {RELAY}")
    log("=" * 72)

    prod_before = None
    if os.path.exists(PAIRING_PROD):
        st = os.stat(PAIRING_PROD)
        prod_before = (st.st_mtime_ns, st.st_size)

    import urllib.request
    req = urllib.request.Request(RELAY + "/", headers={"User-Agent": "RekanBridge/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read().decode()
    log(f"GET / -> {body}")
    check("health ok", '"rekanbridge-relay"' in body and '"ok":true' in body)

    p = make_sim_device()
    log(f"Simulation device: {p['device_id']} (pairing {PAIRING_SIM})")
    check("simulation pairing saved in .pairing-sim.json",
          os.path.exists(PAIRING_SIM) and oct(os.stat(PAIRING_SIM).st_mode & 0o777) == "0o600")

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

    with open(LOG_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")
    log(f"Evidence log: {LOG_PATH}")
    sys.exit(0 if n_pass == len(results) else 1)


if __name__ == "__main__":
    main()
