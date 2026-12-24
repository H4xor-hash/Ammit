# Response actions

Ammit can block a client address for a limited time. Blocking is off by default. Once enabled, it starts as a dry run
that only records what would be blocked.

> Start with a dry run, and try real blocking on a machine where a mistake does no harm. List your own addresses in
> `never_block` first.

## Enable blocking

1. Allow blocking, as a dry run:

   ```yaml
   version: 1
   state_dir: /var/lib/ammit
   api: {enabled: true}
   response:
     enabled: true
     never_block: [10.0.0.0/8, 192.0.2.10]
   ```

2. Run `ammit run -c ammit.yaml`, ask for a block through the [API](api.md), and look at the result:

   ```sh
   curl -H "Authorization: Bearer $TOKEN" -d '{"ip": "198.51.100.7", "duration": "10m"}' \
     http://127.0.0.1:8750/api/v1/actions
   ```

3. When the dry run shows the expected result, set `dry_run: false` and run it as root or administrator.

4. Optionally, enable automatic blocking:

   ```yaml
   version: 1
   response:
     enabled: true
     dry_run: false
     automatic:
       enabled: true
       min_attribution: artex-confirmed
   ```

## Risks of automatic blocking

A client address may belong to many people, such as an office or a mobile network. Anyone can also send ARTEX's
User-Agent on purpose to get the address they share blocked. If your logs come from behind a proxy, check that
`trusted_proxies` is right, or you will block the proxy.

## Safeguards

- Every block ends by itself, after `duration` (1 hour) or the time asked for, never longer than `max_duration`
  (24 hours).
- These are never blocked: this computer's own addresses, loopback, link-local and multicast addresses,
  `never_block`, `trusted_proxies` and `detection.ignore_sources`. Add your own management addresses.
- Only single addresses can be blocked, not ranges.
- When the program stops normally, it removes all its blocks. It takes at most ten seconds for that. Blocks that are
  still left then, or after a crash, end after the next start once their time is over, provided `state_dir` is set.
- At most 1,000 addresses are blocked automatically at a time, so that a client with many addresses cannot fill your
  firewall.
- Each block, refusal and removal is in the audit trail: `GET /api/v1/audit`.

## Supported firewalls

| System | Uses | Location of the rules | Remove all rules manually |
|---|---|---|---|
| Linux with nftables | `nft` | Table `inet ammit` | `nft delete table inet ammit` |
| Linux with iptables only | `iptables`, `ip6tables` | Rules in table `raw` with the comment `ammit` | Delete those rules |
| macOS | `pfctl` | Anchor `com.apple/ammit`. It also switches pf on | `pfctl -a com.apple/ammit -F all` |
| Windows | `netsh advfirewall` | Rules named `ammit ADDRESS` | Delete those rules |

Your other firewall rules are not touched, and none of these is set up before the first real block. A block that you
remove by hand comes back only if it is asked for again.

## Block through a webhook

The computer that reads the logs is often not the one that should block. Name a webhook instead, for example one
that updates your firewall, WAF or CDN:

```yaml
version: 1
response:
  enabled: true
  dry_run: false
  webhooks:
    - name: edge
      url: https://automation.example/block
      secret: env:AMMIT_HOOK_SECRET
```

Ask for it with `"via": "edge"`, or set `automatic.via: edge`. It receives this, and the same with
`"action": "unblock"` when the time is over:

```json
{"action": "block", "ip": "198.51.100.7", "expires": "2026-12-23T11:00:00Z", "action_id": "...", "alert_id": "...", "reason": "..."}
```

It is signed like every other [webhook](soar-integration.md#check-the-signature). A failed removal is tried again, at
first after a second and later every five minutes, until it works. A failed automatic block is tried again while the client
goes on, about once a minute. If your webhook answers too late, the block counts as failed although it may be in place, so let
your side end it at `expires` as well.
