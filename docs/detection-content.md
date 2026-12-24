# Using the rules in other tools

The rules can be used without running Ammit. The same detections are in `rules/` as files that
common security tools load directly.

| File | For | Contains |
|---|---|---|
| `rules/sigma/*.yml` | Any SIEM, through a Sigma converter | Web server rules, one process rule and one file rule |
| `rules/suricata/ammit.rules` | Suricata 7 or newer | HTTP rules, numbers 1410010 to 1420079 |
| `rules/yara/artex.yar` | YARA scanners and EDR | The ARTEX program, also when renamed |
| `rules/stix/ammit.json` | Threat intelligence platforms | STIX 2.1 bundle of the ARTEX-specific signs |
| `ammit rules -o json` | Your own scripts | Every rule and host sign as JSON |

## Differences from Ammit

- **Scores.** Other tools have no Ammit score. A rule that only adds weight here, such as the one for
  curl, is `informational` in Sigma and left out of Suricata.
- **Undecoded logs.** Web server logs keep `%20` as written. The Sigma rules for query and path payloads use
  patterns that allow for that.
- **Behaviour rules** (AX-3001 to AX-3004) exist only in the program.
- **AX-1005** needs a request header that Sigma's web server fields do not include. It is not in Sigma.
- **AX-1006** counts different paths. Suricata can only count requests, so there one client asking for the same
  path five times is enough. STIX cannot express it, so it is not in the bundle.
- **HTTPS.** Suricata sees HTTP requests only where traffic is not encrypted, for example behind your load
  balancer.

## Suricata

Check that the installed version accepts the file:

```sh
suricata -T -S rules/suricata/ammit.rules
```

Then add it to `rule-files` in `suricata.yaml`. The rules look at
traffic going to `HOME_NET`.

## The full ARTEX wordlist

AX-1006 knows ten distinctive paths. If you have an ARTEX checkout, you can make a local rule from its whole
API wordlist:

```sh
python3 tools/import_artex_wordlist.py /path/to/ARTEX
```

It writes `rules/local/artex-wordlist.yaml`. Set `detection.rules_dir: rules/local` in your config to use it.
Git ignores that folder, because the list is under ARTEX's AGPL-3.0 licence. Do not publish it with this
project.

## Changing a rule

Edit the files in `rules/indicators/` or `rules/host/`, never the generated ones, then run:

```sh
make content
make check
```

`make check` fails when a generated file is out of date.
