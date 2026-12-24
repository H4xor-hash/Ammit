# False positives

A false positive is an alert about a visitor who did nothing wrong. How many you get depends on your site, so
measure it on your own logs before you rely on the alerts:

```sh
ammit replay -stats /var/log/nginx/access.log
```

This prints numbers instead of alerts, and no visitor's address:

```text
Clients  50

ALERTS AT SCORE 50  CLIENTS  SHARE
artex-confirmed     0        0.00%
artex-likely        0        0.00%
automated-tooling   0        0.00%

RULE     MATCHED  SHARE  IN ALERTS  TITLE
AX-2008  2        4.00%  0          Go HTTP client
AX-2009  2        4.00%  0          Script or command-line client
AX-2010  1        2.00%  0          Headless Chrome
```

MATCHED counts clients that matched the rule at all, IN ALERTS those whose total was high enough for an alert. A public
site is scanned every day, so `automated-tooling` alerts are often right. Run it again without `-stats` to see who they are.

## Reduce them

| Cause | Change in the [config file](configuration.md) |
|---|---|
| Your own scanner or monitor | Add its address to `detection.ignore_sources` |
| Every client is your load balancer | Set `trusted_proxies` |
| One rule is wrong for your site | Add it to `detection.disabled_rules` |
| Too many alerts about ordinary tools | Raise `notify.min_attribution` to `artex-likely` |

`replay -min-score 70 -stats` shows what a higher threshold would do.

## Measurements

### Public log

The log is `apache_logs` from [Elastic's examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/apache_logs):
10,000 requests to one small site, from 17 to 20 May 2015. Its SHA-256 is
`f15c31e905f86c7b4b6ab44aee74d0a2086dce89f010187d983edea7ef0364ef`.

| Result | Clients | Share of 1,753 |
|---|---|---|
| `artex-confirmed` alerts | 0 | 0.00% |
| `artex-likely` alerts | 0 | 0.00% |
| `automated-tooling` alerts | 0 | 0.00% |
| Matched AX-2009, script or command-line client, which is too weak to raise an alert alone | 7 | 0.40% |
| Matched any other rule | 0 | 0.00% |

Results on other sites will differ. This is one small site, years before ARTEX existed, and few sites then loaded as many
scripts as they do now. The log does not say which clients were harmless. The log has no request headers, so it says nothing about AX-1005, and
nothing about the rules for process and SSH logs.

The log also contains scanners: 34 clients asked for WordPress login or admin pages the site does not have, with one or two
such requests each. No rule covers this, so they raised no alert.

### Lab traffic

These visitors are simulated by the [lab](lab.md).

| Traffic | Clients | Alerts |
|---|---|---|
| Ordinary visitors | 50 | 0 |
| Legitimate visitors chosen because they come close to a rule | 13 | 4 |

The second row is a list of hard cases, not a share to expect. These four raise an alert:

| Visitor | Attribution | Rule |
|---|---|---|
| Returns with cached styles to a site that turns Referer off, and loads 15 or more scripts | `automated-tooling` | AX-3003 |
| Office or cloud gateway where four kinds of script share one address | `automated-tooling` | AX-3002 |
| Pastes an SQL injection example into a search box | `automated-tooling` | AX-2003 |
| Link checker that sends HEAD to `/login`, `/signup`, `/app` and `/docs` in that order | `artex-likely` | AX-3001 |

These nine do not: a first visit to the same script-heavy site, an office with three kinds of script, a client that polls twice a
second, someone searching for SQL terms, a school site with both spellings of enrolment, a user of a certificate API with
similar paths, browser-based monitoring, a metrics collector, and a search for the word "norma".

None of these 63 was called `artex-confirmed`.
