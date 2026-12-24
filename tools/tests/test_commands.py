"""Runs the ammit commands that the documentation shows, on sample logs."""

import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
# Ends any program that uses the network, even on loopback.
OFFLINE = "(version 1)(allow default)(deny network* (with send-signal SIGKILL))"
# These use the network or search the whole disk. They have their own tests.
SKIP = re.compile(r"ammit scan (net|host)|docker ")


def documented():
    pages = [p for p in ROOT.rglob("*.md") if not {".local", ".git"} & set(p.relative_to(ROOT).parts)]
    for page in sorted(pages):
        for block in re.findall(r"(?ms)^ *```sh\n(.*?)\n *```", page.read_text()):
            for line in block.replace("\\\n", " ").splitlines():
                if re.search(r"(^|[\s/])ammit (replay|run|init|check-config|rules|version|scan)", line) and not SKIP.search(line):
                    yield page.relative_to(ROOT), line.strip()


class Commands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.folder.name)
        (cls.dir / "bin").mkdir()
        subprocess.run(["go", "build", "-o", str(cls.dir / "bin/ammit"), "./cmd/ammit"], cwd=ROOT, check=True)
        shutil.copytree(ROOT / "testdata", cls.dir / "testdata")
        for name in ("attack", "benign", "tricky"):
            (cls.dir / "lab/out" / name).mkdir(parents=True)
            shutil.copy(ROOT / "testdata/attack/lab.log", cls.dir / "lab/out" / name / "access.log")
        logs = cls.dir / "logs"
        logs.mkdir()
        for name in ("access.log", "access.log.1"):
            shutil.copy(ROOT / "testdata/attack/lab.log", logs / name)
        for name in (logs / "access.log.2.gz", cls.dir / "old.gz"):
            with open(name, "wb") as f:
                subprocess.run(["gzip", "-c", str(logs / "access.log")], stdout=f, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def command(self, line):
        """Point the paths at the temporary folder and drop sudo."""
        line = line.replace("sudo ", "").replace("/var/log/nginx", f"{self.dir}/logs").replace("/var/log/ammit", str(self.dir))
        line = re.sub(r"/etc/ammit/|/usr/local/etc/", f"{self.dir}/", line)
        return re.sub(r"(^|\s)(\./bin/|/usr/local/bin/)?ammit ", rf"\1{self.dir}/bin/ammit ", line)

    @unittest.skipIf(shutil.which("sh") is None, "needs a shell")
    def test_documented_commands(self):
        commands = list(dict.fromkeys(documented()))
        self.assertGreater(len(commands), 15)
        prefix = ["sandbox-exec", "-p", OFFLINE] if shutil.which("sandbox-exec") else []
        config = self.dir / "ammit.yaml"
        for page, line in commands:
            with self.subTest(page=str(page), command=line):
                config.unlink(missing_ok=True)
                if " init" not in line:
                    config.write_text(f"version: 1\nsources: [{{name: web, path: '{self.dir}/logs/access.log'}}]\n")
                # exec, so that a signal reaches the program and not the shell.
                shell = self.command(line)
                live = "ammit run" in shell
                p = subprocess.Popen(prefix + ["sh", "-c", ("exec " if live else "") + shell], cwd=self.dir,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if live:
                    time.sleep(1)
                    p.terminate()
                _, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, err.decode())

    @unittest.skipUnless(shutil.which("sandbox-exec"), "needs the macOS sandbox")
    def test_sandbox_catches_the_network(self):
        """Without this, the offline check above would prove nothing."""
        done = subprocess.run(["sandbox-exec", "-p", OFFLINE, str(self.dir / "bin/ammit"), "scan", "net", "127.0.0.1"], capture_output=True)
        self.assertEqual(done.returncode, -9)


if __name__ == "__main__":
    unittest.main()
