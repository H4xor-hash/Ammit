# Lab

The lab creates traffic to test the rules with. It starts a small web server on this computer, sends it
requests from imitated clients, and writes what a real server and sensor would record.

```sh
python3 lab/lab.py
ammit replay lab/out/attack/access.log
ammit replay lab/out/benign/access.log
ammit replay lab/out/tricky/access.log
```

It needs Python 3.9 or newer and nothing else. The first log raises an alert for every client except one, which
only the Caddy log can show. The second raises none. The third holds legitimate visitors that
come close to a rule, and four of them do raise an alert. [False positives](false-positives.md) says which.

| File in each folder of `lab/out` | Holds |
|---|---|
| `access.log` | Combined format, as nginx and Apache write it |
| `caddy.json` | The same requests with all their headers |
| `lab.pcap` | The same requests as packets, for Suricata and Zeek |

Add `--nmap` to scan the server with a real nmap as well. The result goes to `lab/out/nmap`.

## How the traffic is made

- **The clients are scripts.** They send the request shapes described in [How to recognize ARTEX](signal-research.md),
  which come from the ARTEX source.
- **The requests are real HTTP** over a socket on 127.0.0.1. Nothing leaves the computer.
- **Times and client addresses are synthetic**, so hours of traffic take a second and each run gives the same
  files. The addresses are from the ranges reserved for documentation.
- **The packets around the requests are synthetic.** Capturing loopback needs administrator rights, so the
  lab writes the capture itself. There is no TLS in it.
- **The benign visitors are scripts too.** They include difficult cases, such as an office behind one address
  and a developer using curl. They do not show the false-positive rate of a real site.

`make check` runs the lab and compares the results with what each client should trigger. Where Suricata is
installed, its alerts must match the program's.

`python3 lab/lab.py --fixtures` refreshes `testdata/*/lab.log` after a change to the clients.
