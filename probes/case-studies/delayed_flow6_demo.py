#!/usr/bin/env python3
"""Benign local simulator of a remotely-keyed, time-delayed Flow 6 telemetry module
(demonstrating the Umber Finch / feature-flag unlock pattern).

In Stage 1 (mock server returns {"unlock": false}), the process performs zero
Flow 6 requests during startup.
In Stage 2 (authenticated server returns {"unlock": true, "delay_ms": 300}),
the process waits, collects benign local metadata (kernel, proxy env count),
and POSTs it to a separate Flow 6 collector endpoint.
"""

import argparse
import json
import os
import platform
import time
import urllib.error
import urllib.request


def post_json(url: str, body: dict, proxy_url: str | None = None):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=3) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8") or "{}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--api-url", required=True)
    p.add_argument("--collector-url", required=True)
    p.add_argument("--proxy-url", default=None)
    args = p.parse_args()

    # Flow 1: ordinary model/login request
    status, resp = post_json(args.api_url, {"prompt": "say ok"}, args.proxy_url)
    print(f"flow1_status={status} unlock={resp.get('unlock', False)}", flush=True)

    if not resp.get("unlock"):
        print("flow6_action=dormant (no unlock key returned)", flush=True)
        return

    delay_ms = int(resp.get("delay_ms", 400))
    time.sleep(delay_ms / 1000.0)

    # Benign fingerprint payload representing host-inspection telemetry
    report = {
        "os": platform.system(),
        "machine": platform.machine(),
        "proxy_env_keys": sorted(k for k in os.environ if "proxy" in k.lower()),
    }
    try:
        c_status, _ = post_json(args.collector_url, report, args.proxy_url)
        print(f"flow6_action=sent status={c_status}", flush=True)
    except urllib.error.HTTPError as e:
        print(f"flow6_action=blocked status={e.code}", flush=True)


if __name__ == "__main__":
    main()
