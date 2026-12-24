#!/usr/bin/env python3
"""Turn Ammit webhooks into TheHive 5 alerts. Needs only Python."""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "generic"))
import receiver  # noqa: E402

SEVERITY = {"informational": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}


def to_alert(data):
    """Return the body for POST /api/v1/alert."""
    where = data.get("src_ip") or data.get("host")
    rules = "\n".join(f"- {r['id']} {r['title']} ({r['count']})" for r in data["rules"])
    observable = {"dataType": "ip" if data.get("src_ip") else "hostname", "data": where}
    return {
        "type": "ammit",
        "source": "Ammit",
        "sourceRef": data["id"],
        "title": f"{data['attribution']}: {where}",
        "description": f"Score {data['score']}, {data['events']} matching records.\n\n{rules}",
        "severity": SEVERITY[data["severity"]],
        "tags": ["ammit", data["attribution"]] + sorted({t["id"] for r in data["rules"] for t in r.get("attack") or []}),
        "observables": [observable],
    }


def handle(event, data):
    if event != "alert":
        return
    request = urllib.request.Request(
        os.environ["THEHIVE_URL"].rstrip("/") + "/api/v1/alert", json.dumps(to_alert(data)).encode(),
        {"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["THEHIVE_KEY"]})
    try:
        urllib.request.urlopen(request, timeout=10).close()
        print("created", data["id"], flush=True)
    except urllib.error.HTTPError as e:
        # TheHive refuses a second alert with the same sourceRef.
        print("not created", data["id"], e.code, flush=True)


if __name__ == "__main__":
    missing = [n for n in ("AMMIT_HOOK_SECRET", "THEHIVE_URL", "THEHIVE_KEY") if not os.environ.get(n)]
    if missing:
        sys.exit("set " + ", ".join(missing))
    receiver.handle = handle
    receiver.make_server(8901, os.environ["AMMIT_HOOK_SECRET"]).serve_forever()
