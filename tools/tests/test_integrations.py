"""Tests for the deploy files and the adapters. None starts a service."""

import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(ROOT / "integrations/generic"), str(ROOT / "integrations/thehive")]
import ammit_thehive  # noqa: E402
import receiver  # noqa: E402


def setUpModule():
    global folder, program
    folder = tempfile.TemporaryDirectory()
    program = str(Path(folder.name) / "ammit.exe")
    subprocess.run(["go", "build", "-o", program, "./cmd/ammit"], cwd=ROOT, check=True)


def tearDownModule():
    folder.cleanup()


def sample_alerts():
    out = subprocess.run([program, "replay", "-q", "-o", "json", "testdata/attack/combined.log"], cwd=ROOT, check=True, capture_output=True)
    return [json.loads(line) for line in out.stdout.splitlines()]


class Receiver(unittest.TestCase):
    def test_round_trip(self):
        """ammit run -> signed webhook -> example receiver."""
        got, arrived = [], threading.Event()
        original = receiver.handle
        receiver.handle = lambda event, data: (got.append((event, data)), arrived.set())
        server = receiver.make_server(0, "s3cret")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = Path(folder.name) / "c.yaml"
        config.write_text(f"""version: 1
sources: [{{name: web, path: {json.dumps(str(ROOT / "testdata/attack/caddy.json"))}}}]
notify: {{webhooks: [{{name: hook, url: "http://127.0.0.1:{server.server_address[1]}/", secret: "env:HOOK"}}]}}
""")
        run = subprocess.Popen([program, "run", "-from-start", "-c", str(config)], env=os.environ | {"HOOK": "s3cret"},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(arrived.wait(15), "no webhook arrived")
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            with self.assertRaises(urllib.error.HTTPError) as refused:
                urllib.request.urlopen(urllib.request.Request(url, b"{}", {"X-Ammit-Signature": "t=1,v1=00"}))
            self.assertEqual(refused.exception.code, 401)
            refused.exception.close()
        finally:
            run.terminate()
            run.wait(15)
            server.shutdown()
            server.server_close()
            receiver.handle = original
        self.assertEqual((got[0][0], got[0][1]["attribution"]), ("alert", "artex-confirmed"))

    def test_old_signature_is_refused(self):
        import hashlib
        import hmac
        header = "t=1000,v1=" + hmac.new(b"k", b"1000.x", hashlib.sha256).hexdigest()
        self.assertTrue(receiver.is_genuine("k", header, b"x", now=1100))
        self.assertFalse(receiver.is_genuine("k", header, b"x", now=2000))
        for wrong in ("", "t=1000", "nonsense", "t=x,v1=y"):
            self.assertFalse(receiver.is_genuine("k", wrong, b"x", now=1100))


class Adapters(unittest.TestCase):
    def test_thehive(self):
        for data in sample_alerts():
            body = ammit_thehive.to_alert(data)
            self.assertEqual(body["sourceRef"], data["id"])
            self.assertIn(body["severity"], (1, 2, 3, 4))
            self.assertEqual(body["observables"], [{"dataType": "ip", "data": data["src_ip"]}])

    def test_wazuh_rules(self):
        rules = ET.parse(ROOT / "integrations/wazuh/ammit_rules.xml").getroot().findall("rule")
        self.assertEqual([r.get("id") for r in rules], ["100750", "100751", "100752", "100753"])
        fields = set(re.findall(r"\$\((\w+)\)", " ".join(r.findtext("description") for r in rules)))
        self.assertLessEqual(fields - {"host"}, set(sample_alerts()[0]))


class Deploy(unittest.TestCase):
    def test_launchd(self):
        with open(ROOT / "deploy/launchd/ammit.plist", "rb") as f:
            self.assertEqual(plistlib.load(f)["ProgramArguments"][1:3], ["run", "-c"])

    def test_kubernetes_config_is_valid(self):
        text = (ROOT / "deploy/kubernetes/ammit.yaml").read_text()
        block = re.search(r"ammit\.yaml: \|\n((?:    .*\n)+)", text).group(1)
        path = Path(folder.name) / "k8s.yaml"
        path.write_text(re.sub(r"(?m)^    ", "", block))
        out = subprocess.run([program, "check-config", str(path)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_example_config_is_valid(self):
        path = Path(folder.name) / "example.yaml"
        subprocess.run([program, "init", str(path)], check=True, capture_output=True)
        subprocess.run([program, "check-config", str(path)], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
