# Getting started

## 1. Build

Install [Go](https://go.dev/dl/) 1.25 or newer, then:

```sh
git clone https://github.com/H4xor-hash/Ammit.git
cd Ammit
make build
./bin/ammit version
```

Without `make`, or on Windows:

```sh
go build -o bin/ ./cmd/ammit
```

To install the latest release into Go's `bin` folder without cloning:

```sh
go install github.com/H4xor-hash/Ammit/cmd/ammit@latest
```

The result is one file with nothing to install beside it. To build for another machine, set the target:

```sh
GOOS=linux GOARCH=arm64 go build -o ammit-linux-arm64 ./cmd/ammit
```

`make dist` builds Linux, macOS and Windows for amd64 and arm64 into `dist/`, with their SHA-256 sums.
The [releases](https://github.com/H4xor-hash/Ammit/releases) page has these files ready to download.

The commands below write `ammit`. Use `./bin/ammit`, or copy the file to a folder on your `PATH`.

## 2. Try the sample logs

```sh
ammit replay testdata/attack/combined.log
ammit replay testdata/benign/combined.log
```

The first raises three alerts, one for each attribution level. The second raises none.

## 3. Check your own logs

```sh
ammit replay /var/log/nginx/access.log
ammit replay /var/log/nginx/access.log.*.gz
gzip -dc old.gz | ammit replay -
```

Alerts go to standard output. The summary goes to standard error, so redirecting alerts to a file stays
clean. The exit code is 0 when the logs were read, whether or not there were alerts, 1 when something
failed, and 2 when the command was wrong.

## 4. Watch a log continuously

```sh
ammit run /var/log/nginx/access.log
```

This prints an alert as soon as there is one, and follows the log when it is rotated. It starts with new entries; add
`-from-start` to check the old ones as well. Stop it with Ctrl+C.

A client's alert is printed again, with the same details and more, when further rules match.

## 5. Check a computer

```sh
ammit scan host
```

See [host scanning](host-scanning.md) for the verdicts and for checking addresses on your network.

## 6. Save your settings

Use a config file when you have several logs, or need to change a default:

```sh
ammit init
ammit check-config ammit.yaml
ammit replay -c ammit.yaml
```

`init` writes a commented `ammit.yaml` and never overwrites one. Edit the log paths before the last
command.

The same file works for `ammit run -c ammit.yaml`. There it can also switch on a [REST API](api.md),
[webhooks and syslog](soar-integration.md). To keep it running after you log out, see [deploy](../deploy/README.md).

## Troubleshooting

| Symptom | Solution |
|---|---|
| `unrecognized JSON log` | Map your fields with [format `json`](configuration.md#your-own-json-format) |
| `Could not read N lines` | The first bad line is named. A few are normal; many mean the wrong format, so set it with `-f` |
| Every alert is about your load balancer | Set [`trusted_proxies`](configuration.md#behind-a-proxy-or-load-balancer) |
| Alerts about your own scanner | Add its address to `detection.ignore_sources` |
