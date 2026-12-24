"""Runs the lab and checks what each detector says about each client."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "lab"))
import lab  # noqa: E402

# What the program must report for each client in the attack traffic.
EXPECTED = {
    "192.0.2.10": ("artex-confirmed", "AX-1001"),
    "192.0.2.11": ("artex-confirmed", "AX-1003"),
    "192.0.2.12": ("artex-confirmed", "AX-1003"),
    "192.0.2.13": ("artex-confirmed", "AX-1004"),
    "192.0.2.20": ("artex-likely", "AX-3001"),
    "192.0.2.21": ("automated-tooling", "AX-3003"),
    "192.0.2.22": ("artex-likely", "AX-3001"),
    "192.0.2.23": ("artex-likely", "AX-1006"),
    "192.0.2.30": ("artex-confirmed", "AX-3002"),
    "192.0.2.31": ("automated-tooling", "AX-3002"),
    "192.0.2.32": ("artex-likely", "AX-3003"),
    "192.0.2.40": ("automated-tooling", "AX-2004"),
    "192.0.2.41": ("automated-tooling", "AX-2007"),
    "192.0.2.42": ("automated-tooling", "AX-2006"),
    "192.0.2.43": ("artex-confirmed", "AX-1005"),
}


def setUpModule():
    global folder, out, program
    folder = tempfile.TemporaryDirectory()
    out = Path(folder.name)
    program = str(out / "ammit.exe")
    subprocess.run(["go", "build", "-o", program, "./cmd/ammit"], cwd=ROOT, check=True)
    lab.run(out / "attack", lab.attack)
    lab.run(out / "benign", lab.benign)
    lab.run(out / "tricky", lab.tricky)


def tearDownModule():
    folder.cleanup()


def replay(path):
    done = subprocess.run([program, "replay", "-q", "-o", "json", str(path)], check=True, capture_output=True)
    return {a["src_ip"]: a for a in map(json.loads, done.stdout.splitlines())}


class Lab(unittest.TestCase):
    def test_attack_clients(self):
        # The Caddy log has all request headers, which AX-1005 needs.
        for log, missing in (("caddy.json", set()), ("access.log", {"192.0.2.43"})):
            alerts = replay(out / "attack" / log)
            self.assertEqual(set(alerts), set(EXPECTED) - missing, log)
            for client, alert in alerts.items():
                attribution, rule = EXPECTED[client]
                self.assertEqual(alert["attribution"], attribution, client)
                self.assertIn(rule, [r["id"] for r in alert["rules"]], client)

    def test_benign_clients_raise_nothing(self):
        for log in ("caddy.json", "access.log"):
            self.assertEqual(replay(out / "benign" / log), {})

    def test_tricky_clients(self):
        """docs/false-positives.md lists these. Update it when this changes."""
        got = {c: (a["attribution"], [r["id"] for r in a["rules"] if r["score"] >= 50]) for c, a in replay(out / "tricky/access.log").items()}
        self.assertEqual(got, {
            "203.0.113.101": ("automated-tooling", ["AX-3003"]),
            "203.0.113.103": ("automated-tooling", ["AX-3002"]),
            "203.0.113.105": ("artex-likely", ["AX-3001"]),
            "203.0.113.108": ("automated-tooling", ["AX-2003"]),
        })

    def test_fixtures_are_current(self):
        for name in ("attack", "benign"):
            fixture = ROOT / "testdata" / name / "lab.log"
            self.assertEqual(fixture.read_text(), (out / name / "access.log").read_text(), "run: python3 lab/lab.py --fixtures")

    @unittest.skipUnless(shutil.which("suricata"), "suricata is not installed")
    def test_suricata_agrees(self):
        """Suricata finds the same single-request and counting rules in the capture."""
        for name in ("attack", "benign"):
            logs = out / f"suricata-{name}"
            logs.mkdir()
            subprocess.run(["suricata", "-r", str(out / name / "lab.pcap"), "-S", "rules/suricata/ammit.rules", "-l", str(logs),
                            "--set", "vars.address-groups.HOME_NET=198.51.100.0/24"], cwd=ROOT, check=True, capture_output=True, timeout=60)
            got = {}
            for line in (logs / "eve.json").read_text().splitlines():
                event = json.loads(line)
                if event["event_type"] == "alert":
                    got.setdefault(event["src_ip"], set()).add(event["alert"]["signature"].split()[1])
            want = {}
            for client, alert in replay(out / name / "caddy.json").items():
                ids = {r["id"] for r in alert["rules"] if r["tier"] < 3 and r["score"] >= 50}
                if ids:
                    want[client] = ids
            self.assertEqual(got, want, name)
            self.sensor_log(name, logs / "eve.json")

    @unittest.skipUnless(shutil.which("zeek"), "zeek is not installed")
    def test_zeek_log(self):
        for name in ("attack", "benign"):
            logs = out / f"zeek-{name}"
            logs.mkdir()
            subprocess.run(["zeek", "-C", "-r", str(out / name / "lab.pcap")], cwd=logs, check=True, capture_output=True,
                           stdin=subprocess.DEVNULL, timeout=60)
            self.sensor_log(name, logs / "http.log")

    def sensor_log(self, name, path):
        """The program reads the same attribution from a sensor's log as from the web log."""
        want = {c: a["attribution"] for c, a in replay(out / name / "access.log").items()}
        self.assertEqual({c: a["attribution"] for c, a in replay(path).items()}, want, path.name)

    @unittest.skipUnless(shutil.which("nmap"), "nmap is not installed")
    def test_real_nmap_is_found(self):
        lab.run(out / "nmap", lab.nmap)
        alerts = replay(out / "nmap" / "access.log")
        self.assertEqual(alerts["192.0.2.50"]["attribution"], "automated-tooling")


if __name__ == "__main__":
    unittest.main()
