# Test data

All logs in this folder are synthetic. They follow the request shapes in
[docs/signal-research.md](../docs/signal-research.md). Every address is from the ranges reserved for documentation.

| File | What it holds |
|---|---|
| `attack/combined.log` | Three clients: default ARTEX User-Agents, wordlist paths behind a browser User-Agent, and generic tools |
| `attack/caddy.json` | A leaked replay header in a Caddy log, next to a record that is not a request |
| `attack/lab.log` | Fifteen clients from the [lab](../docs/lab.md), each showing one behaviour. Made by `lab/lab.py` |
| `benign/lab.log` | Ordinary lab visitors, including an office, crawlers and monitors. Made by `lab/lab.py`. Must raise no alert |
| `benign/combined.log` | Ordinary browsing, health checks and one headless-browser job. Must raise no alert |

The benign files guard against regressions. They do not show the false-positive rate of a real site.
To measure that, run `ammit replay -stats` on its logs.
