# Running Ammit as a service

| Platform | Files |
|---|---|
| Linux service | [systemd](systemd/) |
| Container | [docker](docker/) |
| Kubernetes | [kubernetes](kubernetes/) |
| macOS | [launchd](launchd/) |
| Windows | [windows](windows/) |

**Status: under development.**

Each setup runs `ammit run -c` with your own config file. Run that command by hand first, since its messages tell you most
about a wrong path or setting.

The program needs to read the logs and nothing more. Give it more rights only for [blocking](../docs/response-actions.md),
which needs root or administrator.
