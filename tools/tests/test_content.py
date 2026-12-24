"""Tests for the generated detection content. They need Go and nothing else."""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools import build_content as bc
from tools import import_artex_wordlist as wordlist

ROOT = bc.ROOT


def setUpModule():
    global export, files, rules, host, workdir, program
    workdir = tempfile.TemporaryDirectory()
    program = Path(workdir.name) / "ammit.exe"
    subprocess.run(["go", "build", "-o", str(program), "./cmd/ammit"], cwd=ROOT, check=True)
    export = bc.load_rules(str(program))
    files = bc.build(export)
    rules = {r["id"]: r for r in export["rules"] if r.get("match")}
    host = {h["id"]: h for h in export["host"]}


def tearDownModule():
    workdir.cleanup()


def requests():
    """The sample attack log as (client, Sigma web server fields), undecoded."""
    line = re.compile(r'^(\S+) \S+ \S+ \[[^]]*\] "(\S+) (\S+)[^"]*" \d+ \S+ "([^"]*)" "([^"]*)"')
    for text in (ROOT / "testdata/attack/combined.log").read_text().splitlines():
        client, method, uri, referer, agent = line.match(text).groups()
        stem, _, query = uri.partition("?")
        yield client, {"cs-method": method, "cs-uri-stem": stem, "cs-uri-query": query, "cs-referer": referer, "cs-user-agent": agent}


def selection_matches(selection, request):
    """Evaluate the part of Sigma that the generator uses."""
    for key, values in selection.items():
        field, *modifiers = key.split("|")
        text = request[field]
        if "re" in modifiers:
            ok = any(re.search(v, text, re.I if "i" in modifiers else 0) for v in values)
        else:
            text = text.lower()
            test = {"": text.__eq__, "startswith": text.startswith, "contains": text.__contains__}["".join(modifiers)]
            ok = any(test(re.sub(r"\\([\\*?])", r"\1", v).lower()) for v in values)
        if not ok:
            return False
    return True


class Generated(unittest.TestCase):
    def test_committed_files_are_current(self):
        for name, text in files.items():
            path = ROOT / name
            self.assertTrue(path.is_file() and path.read_text(encoding="utf-8") == text, f"{name} is out of date; run: make content")

    def test_ids_are_unique(self):
        ids = re.findall(r"^id: (.+)$", "\n".join(t for n, t in files.items() if "sigma" in n), re.M)
        self.assertEqual(len(ids), len(set(ids)))
        sids = re.findall(r"sid:(\d+)", files["rules/suricata/ammit.rules"])
        self.assertEqual(len(sids), len(set(sids)))

    def test_what_is_left_out(self):
        # Sigma has no web server field for other request headers, or for SSH banners.
        self.assertEqual({i for i in rules if f"rules/sigma/{i.lower()}.yml" not in files}, {"AX-1005", "AX-2011"})
        suricata = files["rules/suricata/ammit.rules"]
        self.assertEqual({i for i in rules if i not in suricata}, {"AX-1008", "AX-1009", "AX-2008", "AX-2009", "AX-2010", "AX-2011"})
        stix = files["rules/stix/ammit.json"]
        self.assertEqual({i for i in rules if rules[i]["tier"] == 1 and i not in stix}, {"AX-1006"})


class Sigma(unittest.TestCase):
    def test_single_request_rules_on_sample_log(self):
        hits = {}
        for client, request in requests():
            for rule_id, rule in rules.items():
                docs = bc.sigma_rule(rule)
                if not docs or len(docs) > 1 or docs[0]["logsource"]["category"] != "webserver":
                    continue
                parts = {k: selection_matches(v, request) for k, v in docs[0]["detection"].items() if k != "condition"}
                condition = docs[0]["detection"]["condition"]
                if condition == "1 of anywhere_*":
                    hit = any(parts.values())
                else:
                    hit = eval(condition, {}, parts)  # only "and", "not" and the names above
                if hit:
                    hits.setdefault(client, set()).add(rule_id)
        # The same single-request rules the program itself reports for this log.
        out = subprocess.run([str(program), "replay", "-q", "-min-score", "1", "-o", "json", "testdata/attack/combined.log"],
                             cwd=ROOT, check=True, capture_output=True)
        want = {}
        for line in out.stdout.splitlines():
            alert = json.loads(line)
            ids = {r["id"] for r in alert["rules"] if r["id"] in rules and not rules[r["id"]].get("aggregate")} - {"AX-1005"}
            if ids:
                want[alert["src_ip"]] = ids
        self.assertEqual(hits, want)

    def test_version_exclusion(self):
        detection = bc.sigma_rule(rules["AX-1002"])[0]["detection"]
        for agent, want in {"norma/0.4": False, "norma/0.45": True, "norma/1": True, "normal/1": False}.items():
            request = {"cs-user-agent": agent}
            self.assertEqual(selection_matches(detection["selection"], request) and not selection_matches(detection["selection1"], request), want, agent)
        pattern = re.search(r'1002 .*pcre:"/(.*?)/";', files["rules/suricata/ammit.rules"]).group(1)
        self.assertTrue(re.search(pattern, "norma/0.45") and not re.search(pattern, "norma/0.4"))


class Suricata(unittest.TestCase):
    @unittest.skipUnless(shutil.which("suricata"), "suricata is not installed")
    def test_loads(self):
        out = subprocess.run(["suricata", "-T", "-S", "rules/suricata/ammit.rules", "-l", workdir.name], cwd=ROOT, capture_output=True, text=True)
        log = out.stdout + out.stderr
        self.assertEqual(out.returncode, 0, log)
        self.assertNotRegex(log, r"(?m)^[EW]: detect")


class Yara(unittest.TestCase):
    def test_strings(self):
        """The strings sit in a program with the ARTEX module path, and not in ammit itself."""
        src = Path(workdir.name) / "module"
        (src / "cmd/x").mkdir(parents=True)
        (src / "go.mod").write_text(f"module {host['AX-5001']['values'][0]}\n\ngo 1.21\n")
        (src / "cmd/x/main.go").write_text("package main\n\nfunc main() {}\n")
        subprocess.run(["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", "x.exe", "./cmd/x"], cwd=src, check=True)
        built, ours = (src / "x.exe").read_bytes(), program.read_bytes()
        for value in bc.yara_strings(host).values():
            self.assertIn(value.encode(), built)
            self.assertNotIn(value.encode(), ours)


class Stix(unittest.TestCase):
    def test_references_resolve(self):
        objects = json.loads(files["rules/stix/ammit.json"])["objects"]
        ids = {o["id"] for o in objects}
        self.assertEqual(len(ids), len(objects))
        for o in objects:
            self.assertTrue(o["id"].startswith(o["type"] + "--"))
            for key, value in o.items():
                if key.endswith("_ref"):
                    self.assertIn(value, ids)
            if o["type"] == "indicator":
                self.assertRegex(o["pattern"], r"^\(?\[.+\](\) WITHIN \d+ SECONDS)?$")


class Wordlist(unittest.TestCase):
    def test_imported_rule_works(self):
        paths = wordlist.read_paths("# note\nswagger.json\n/a\n/a\n/b: c\n\n/d\n")
        self.assertEqual(paths, ["/swagger.json", "/a", "/b: c", "/d"])
        folder = Path(workdir.name) / "local"
        folder.mkdir()
        (folder / "w.yaml").write_text(wordlist.make_rule(paths, 3))
        config = Path(workdir.name) / "c.yaml"
        config.write_text(f"version: 1\ndetection:\n  rules_dir: {json.dumps(str(folder))}\n")
        log = "".join(f'192.0.2.1 - - [23/Dec/2026:10:00:0{i} +0000] "GET {p} HTTP/1.1" 404 0 "-" "x"\n' for i, p in enumerate(["/a", "/d", "/swagger.json"]))
        out = subprocess.run([str(program), "replay", "-q", "-c", str(config), "-"], input=log, capture_output=True, text=True)
        self.assertIn("LOCAL-1006", out.stdout, out.stderr)


if __name__ == "__main__":
    unittest.main()
