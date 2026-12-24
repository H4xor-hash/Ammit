# Architecture

This page describes how Ammit works internally.

```text
 files (tail) ─┐
 syslog ───────┼─> parse ─> detect ─> alert ─┬─> standard output
 API events ───┘   (one     (rules,          ├─> store ─> REST API
                   Event)   sessions)        ├─> notify ─> webhooks, syslog
                                             └─> respond ─> firewall or webhook (off by default)

 host scan, net scan ─> report ─> standard output, REST API, webhooks
```

`ammit replay` uses only the middle: read, parse, detect, print. `ammit run` adds the rest. The rules, the config
example and the API description are built into the one program file, so there is nothing else to install.

## From log line to alert

1. **Parse.** Every log format becomes the same `Event`: time, client, request, and what else the log has. If
   the direct client is one of `trusted_proxies`, the client is taken from the forwarding header. The values of
   `Cookie` and `Authorization` headers are dropped here.
2. **Match.** Each event is compared with every rule. Tier 1 and 2 rules look at one request, or count several.
   Tier 3 rules follow what a client does over time.
3. **Group.** Hits are collected in a session for each client address, or for each computer with process logs. A
   session ends after `detection.session_gap` without a hit.
4. **Score.** The scores of the different rules are added, up to 100. A rule counts once, however often it matches. At
   `detection.min_score` the session becomes an alert.
5. **Attribute.** The alert takes the strongest attribution among its rules. A mix of tier 2 and tier 3 rules can
   raise it to `artex-likely`. [Detection coverage](detection-coverage.md) has the details.

`replay` prints a session when it ends. `run` sends the alert at once, and again with the same `id` when more rules
match.

## Design decisions

- **One language for the program, and one dependency** (a YAML parser), to keep it easy to audit. Python is used only for
  development tools and example adapters.
- **One source for the rules.** Sigma, Suricata, YARA and STIX files are generated from it, and tests fail if they are out
  of date.
- **Attribution is separate from severity.** That an attack is serious does not show that ARTEX sent it.
- **Bounded memory.** The number of clients, paths, samples, alerts and queued messages all have limits. Beyond
  them the oldest is dropped. [Limitations](limitations.md#sessions) says what that means.
- **Log contents are untrusted.** Control characters are escaped in every output, and samples are shortened.
- **Isolated failures.** A webhook that does not answer delays neither detection nor other webhooks.

The packages are listed in [development](development.md#code-layout).
