# Finding ARTEX on computers

`ammit scan` has two parts. Use `scan host` on each computer you want to check, because an ARTEX
install listens only on its own machine by default. Use `scan net` to find consoles that someone opened
to the network.

## Check this computer

```sh
ammit scan host
```

The output starts with a verdict, then lists what was found and which checks could run:

```text
ARTEX is probably on build-01
  [PROBABLE] AX-5004  ARTEX source code
      /srv/tools/artex
      go.mod names the ARTEX module
Checks:
  ok       processes: 212 processes
  skipped  containers (docker): docker is not installed
  ok       files: 18230 folders
```

| Verdict | Meaning |
|---|---|
| `confirmed` | Something only ARTEX leaves behind was found |
| `probable` | It fits ARTEX and little else |
| `weak` | A name or trace that needs something else beside it |
| `none` | Nothing was found by the checks that ran. Read the check list before relying on it |

Run it as root or administrator to see other users' processes and folders. Without that it still works, and
marks the parts it could not see as `partial`.

| Option | Use |
|---|---|
| `-path DIR` | Search this folder instead of the default ones. Repeat it for more folders |
| `-timeout 10m` | Stop the file search after this time and report what was found so far |
| `-o FORMAT` | `text`, `json`, `ocsf` or `ecs` |

The default folders are the home folders, the usual places for installed software and the temporary
folders. Symbolic links are not followed, folders deeper than ten levels are not entered, and files kept
only in a cloud drive are not downloaded.

On macOS the system may ask whether your terminal may read Desktop, Documents or Downloads. If you
refuse, the scan goes on without them.

## Check addresses on your network

```sh
ammit scan net 192.0.2.0/28 console.example:8080 https://tools.example
```

A target is an address, a range of up to 4,096 addresses, a host name, `host:port` or a URL. Port 8787, the
ARTEX default, is used where you name none; change it with `-port`. Only plain GET requests are sent, and
never a login. TLS certificates are not checked, since nothing secret is sent. Add `-all` to list the
addresses where nothing was found too. Scan only systems you are responsible for.

## What it looks for

These come from reading the ARTEX source at commit
`16d3a3f`. The values are in `rules/host/host.yaml`.

| ID | Finding | Level | Where |
|---|---|---|---|
| AX-5001 | ARTEX program file, also when renamed | confirmed | Files |
| AX-5002 | File with an ARTEX name | weak | Files |
| AX-5003 | ARTEX traffic store | confirmed | Files |
| AX-5004 | ARTEX source code | probable | Files |
| AX-5005 | ARTEX configuration file | probable | Files |
| AX-5006 | ARTEX skills folder | probable | Files |
| AX-5007 | ARTEX key files | weak | Files |
| AX-5008 | ARTEX temporary folder | weak | Files |
| AX-5009 | ARTEX service definition | probable | systemd, Linux |
| AX-5010 | ARTEX browser extension | probable | Chrome, Edge, Brave, Chromium, files |
| AX-5011 | ARTEX process | confirmed | Processes |
| AX-5012 | Process with an ARTEX name | weak | Processes |
| AX-5013 | ARTEX console | confirmed | Port 8787, `scan net` |
| AX-5014 | Web server that answers like the ARTEX API | probable | Port 8787, `scan net` |
| AX-5015 | go-mitmproxy listener | weak | Port 8788, `scan net` |
| AX-5016 | ARTEX container image | confirmed | Docker, Podman |
| AX-5017 | Container or image with an ARTEX name | probable | Docker, Podman |
| AX-5018 | Container or volume with an ARTEX name | weak | Docker, Podman |
| AX-5019 | ARTEX egress firewall | probable | iptables, Linux as root |

## What it does not touch

The scan changes nothing. It reports that a key, token or password setting is there, and never its value. Key
files and the proxy's private key are not opened. Process arguments and environment variables are compared in
memory and not shown, because they can hold passwords.

## What it misses

- A console or proxy moved to another port on this computer. Name it with `scan net 127.0.0.1:PORT`.
- A database on another server. PostgreSQL is not queried.
- Files inside a container image or a stopped container. Running containers on Linux are covered through
  their processes. For an unpacked image, use `-path`.
- A program packed with UPX, which hides the module path. Its name can still match.
- Firefox extensions, and anything a fork renamed beyond these signs.

## Run it on a schedule

With cron, once a night, adding findings to a file your log shipper watches:

```text
15 3 * * * /usr/local/bin/ammit scan host -o ecs >> /var/log/ammit/scan.ndjson
```

`ecs` and `ocsf` write nothing when nothing was found. `json` always writes one report, so you can also
notice a computer that stopped reporting. The report `id` stays the same while the findings do.
