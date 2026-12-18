#!/usr/bin/env python3
"""Deploy the RekanBridge relay to Cloudflare via the API directly.

Credentials come only from environment variables (never hard-coded, never
read from a local credential file):

  CLOUDFLARE_API_TOKEN   API token with Workers Scripts edit permission
                         (account-owned or user token both work)
  CLOUDFLARE_ACCOUNT_ID  your Cloudflare account id
                         (dashboard -> Workers & Pages -> Account ID)

Example:
  CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... python3 relay/deploy.py

On success it prints RELAY_URL https://rekanbridge-relay.<subdomain>.workers.dev
— use that URL when pairing (rb pair "<code>" --relay <RELAY_URL>) and as
RB_RELAY for the simulation/relay tests.
"""

import json
import os
import sys
import urllib.error
import urllib.request
import uuid

API = "https://api.cloudflare.com/client/v4"
WORKER_NAME = "rekanbridge-relay"
SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "index.js")
COMPAT_DATE = "2025-04-01"

TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
ACCOUNT_ID = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()


def require_credentials():
    missing = []
    if not TOKEN:
        missing.append("CLOUDFLARE_API_TOKEN")
    if not ACCOUNT_ID:
        missing.append("CLOUDFLARE_ACCOUNT_ID")
    if missing:
        sys.exit(
            "error: missing environment variable(s): " + ", ".join(missing) + "\n"
            "Set CLOUDFLARE_API_TOKEN (Workers Scripts edit permission) and "
            "CLOUDFLARE_ACCOUNT_ID (dashboard -> Workers & Pages -> Account ID), "
            "then re-run. Credentials are read from the environment only."
        )


def api(method, path, body=None, content_type="application/json"):
    url = API + path
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", content_type)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:
            return e.code, {"success": False, "errors": [{"message": "non-JSON error"}]}


def fail(step, status, body):
    errs = body.get("errors") or []
    detail = "; ".join(
        f"code={e.get('code')} message={e.get('message')}" for e in errs
    ) or json.dumps(body)[:400]
    print(f"FAILED at step {step}: HTTP {status} — {detail}")
    sys.exit(2)


def multipart_upload(metadata: dict, script: bytes):
    boundary = "----rekanbridge" + uuid.uuid4().hex
    parts = []
    parts.append(
        (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="metadata"\r\n'
            "Content-Type: application/json\r\n\r\n"
        ).encode()
        + json.dumps(metadata).encode()
        + b"\r\n"
    )
    parts.append(
        (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="index.js"; filename="index.js"\r\n'
            "Content-Type: application/javascript+module\r\n\r\n"
        ).encode()
        + script
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def main():
    require_credentials()
    account_id = ACCOUNT_ID

    # Account-owned tokens verify at /accounts/{id}/tokens/verify; user
    # tokens verify at /user/tokens/verify. Accept either.
    print("1) Verifying API token ...")
    status, body = api("GET", f"/accounts/{account_id}/tokens/verify")
    if status != 200 or not body.get("success"):
        status, body = api("GET", "/user/tokens/verify")
    if status != 200 or not body.get("success"):
        fail("verify token", status, body)
    print(f"   token status: {body['result'].get('status')}")

    print("2) Fetching workers.dev subdomain ...")
    status, body = api("GET", f"/accounts/{account_id}/workers/subdomain")
    if status != 200 or not body.get("success"):
        fail("get subdomain", status, body)
    subdomain = body["result"]["subdomain"]
    print(f"   subdomain: {subdomain}")

    with open(SCRIPT_PATH, "rb") as f:
        script = f.read()

    base_meta = {
        "main_module": "index.js",
        "compatibility_date": COMPAT_DATE,
        "bindings": [
            {
                "type": "durable_object_namespace",
                "name": "DEVICE",
                "class_name": "DeviceRelay",
            }
        ],
    }
    meta_with_migration = dict(base_meta)
    meta_with_migration["migrations"] = {
        "new_tag": "v1",
        "new_sqlite_classes": ["DeviceRelay"],
    }

    print(f"3) Uploading worker {WORKER_NAME} (with DO SQLite v1 migration) ...")
    payload, ctype = multipart_upload(meta_with_migration, script)
    status, body = api(
        "PUT",
        f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}",
        payload,
        ctype,
    )
    if status != 200 or not body.get("success"):
        errs = json.dumps(body.get("errors") or []).lower()
        if "migration" in errs or "tag" in errs:
            print("   v1 migration seems to exist already; retrying without migration ...")
            payload, ctype = multipart_upload(base_meta, script)
            status, body = api(
                "PUT",
                f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}",
                payload,
                ctype,
            )
        if status != 200 or not body.get("success"):
            fail("upload worker", status, body)
    print("   upload ok")

    print("4) Enabling the workers.dev route ...")
    # Note: with an account-owned token, PUT on this endpoint is rejected
    # (HTTP 405, code 10405 "Method not allowed for this authentication
    # scheme"); POST on the same endpoint succeeds.
    status, body = api(
        "POST",
        f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}/subdomain",
        {"enabled": True},
    )
    if status != 200 or not body.get("success"):
        fail("enable subdomain route", status, body)
    print("   workers.dev enabled")

    url = f"https://{WORKER_NAME}.{subdomain}.workers.dev"
    print(f"RELAY_URL {url}")
    return url


if __name__ == "__main__":
    main()
