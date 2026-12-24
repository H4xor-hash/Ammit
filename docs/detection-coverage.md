# Detection coverage

Ammit adds up the scores of the different rules a client matched. At 50 the client becomes an alert.
The alert takes the strongest attribution among those rules.

"ARTEX source" means the rule was derived from
reading the ARTEX code at commit `16d3a3f`. "General knowledge" means it describes a well-known tool that
ARTEX bundles.

## Tier 1: specific to ARTEX

| Rule | Detects | Attribution | Score | Confidence | ATT&CK | Basis | Can also match |
|---|---|---|---|---|---|---|---|
| AX-1001 | ARTEX WebFetch User-Agent | `artex-confirmed` | 100 | high | T1594 | ARTEX source: `Norma tool/webfetch.go:236` | Another application built on the same Norma agent library. |
| AX-1002 | Norma agent library User-Agent, other version | `artex-likely` | 70 | medium | T1594 | ARTEX source: `Norma tool/webfetch.go:236` | Any application built on the Norma agent library. |
| AX-1003 | ARTEX bundled recon script User-Agent | `artex-confirmed` | 100 | high | T1595.003 | ARTEX source: `skills/api-recon/scripts/harvest_static.py:23, spider_mpa.py:22` | Someone running those scripts outside ARTEX. |
| AX-1004 | ARTEX assessment label | `artex-confirmed` | 100 | high | T1595 | ARTEX source: `config/task_user_agents.go:15,65` | None known. |
| AX-1005 | ARTEX replay nonce header | `artex-confirmed` | 100 | high | T1190 | ARTEX source: `traffic/rewrite_flow.go:428-463` | None known. |
| AX-1006 | Distinctive ARTEX API paths | `artex-likely` | 70 | medium | T1595.003 | ARTEX source: `skills/api-recon/wordlists/api.txt` | A client of an API that really serves these paths. Disable the rule there. |
| AX-1007 | Both spellings of enrolment probed | `artex-likely` | 60 | medium | T1595.003 | ARTEX source: `skills/api-recon/wordlists/api.txt` | Another scanner whose wordlist holds both spellings. |
| AX-1008 | ARTEX command helper started | `artex-confirmed` | 100 | high | T1059 | ARTEX source: `server/execpriv.go:30-32` | Security research on ARTEX. |
| AX-1009 | ARTEX proxy marker in a command | `artex-confirmed` | 100 | high | T1090.001 | ARTEX source: `egress/pace.go:20-31` | Security research on ARTEX. |

Paths are compared without regard to case, doubled slashes, `.` and `..` parts or a slash at the end.

AX-1008 and AX-1009 need [process logs](configuration.md#process-logs) from the computer ARTEX runs on.

## Tier 2: tools ARTEX bundles

These show automated tooling, not ARTEX. Rules that score 10 or 20 match plenty of legitimate software and
only add weight to other findings.

| Rule | Detects | Attribution | Score | Confidence | ATT&CK | Basis | Can also match |
|---|---|---|---|---|---|---|---|
| AX-2001 | ffuf User-Agent | `automated-tooling` | 60 | high | T1595.003 | General knowledge | Your own security testing. |
| AX-2002 | sqlmap User-Agent | `automated-tooling` | 70 | high | T1190 | General knowledge | Your own security testing. |
| AX-2003 | SQL injection probe in query | `automated-tooling` | 50 | medium | T1190 | General knowledge | Search boxes on sites about SQL; other scanners. |
| AX-2004 | Nmap scripting engine User-Agent | `automated-tooling` | 60 | high | T1595.002 | General knowledge | Your own network inventory scans. |
| AX-2005 | Nmap probe path | `automated-tooling` | 60 | high | T1595.002 | General knowledge | Your own network inventory scans. |
| AX-2006 | Hydra User-Agent | `automated-tooling` | 70 | medium | T1110 | General knowledge | Your own security testing. |
| AX-2007 | Out-of-band callback domain in request | `automated-tooling` | 70 | medium | T1190 | General knowledge | Your own security testing. |
| AX-2008 | Go HTTP client | `automated-tooling` | 10 | low | none | ARTEX source: `server/target_fingerprint.go` | Health checks, monitoring and most Go services. |
| AX-2009 | Script or command-line client | `automated-tooling` | 10 | low | none | General knowledge | Scripts, package managers and integrations. |
| AX-2010 | Headless Chrome | `automated-tooling` | 20 | low | none | General knowledge | Synthetic monitoring, link previews and PDF renderers. |
| AX-2011 | Paramiko SSH client | `automated-tooling` | 20 | low | none | General knowledge | Automation such as Ansible, backup scripts and file transfer tools. |

## Tier 3: behaviour over time

These look at what one client does, not at its User-Agent, so they still work when the operator edits it.

| Rule | Detects | Attribution | Score | Confidence | ATT&CK | Basis | Can also match |
|---|---|---|---|---|---|---|---|
| AX-3001 | HEAD to `/login`, `/signup`, `/app`, `/docs` in that order | `artex-likely` | 70 | medium | T1595 | ARTEX source: `server/target_fingerprint.go` | A link checker that asks for these four paths in this order, also with others between them. |
| AX-3002 | Four or more kinds of tool from one address in 30 minutes | `automated-tooling` | 50 | medium | T1595 | ARTEX source: `Dockerfile` | Many people or servers behind one address, such as an office or a cloud gateway. |
| AX-3003 | A page, then 15 or more scripts with no styles, images or Referer | `automated-tooling` | 50 | medium | T1594 | ARTEX source: `harvest_static.py` | Other script harvesters. Visitors with cached styles on a site that turns Referer off. |
| AX-3004 | 2, 5 or 20 requests a second held for two minutes | `automated-tooling` | 10 | low | none | ARTEX source: `egress/egress.go` | Polling clients and load tests. |

With `ammit run`, a client's alert appears once its score reaches 50 and is updated as more rules match.

A client that matches a tier 2 rule and two different tier 3 rules scoring 50 or more is raised to
`artex-likely`: that mix fits how ARTEX works, though another agent could show it too.

## Not covered yet

- TLS and HTTP/2 fingerprints. JA3 and JA4 are read where a log has them, and your own rules can use them. No
  built-in rule does yet.
- SSH password guessing, and host events other than started processes.
- Pages fetched without their assets. Search engines do the same, so it says too little.

Signs of an ARTEX install on a computer have their own table in [host scanning](host-scanning.md).
