# Linux service

```sh
sudo install -m 755 bin/ammit /usr/local/bin/ammit
sudo install -d /etc/ammit
sudo /usr/local/bin/ammit init /etc/ammit/ammit.yaml
sudo install -m 644 deploy/systemd/ammit.service /etc/systemd/system/
```

Edit `/etc/ammit/ammit.yaml`: set the log paths, and `state_dir: /var/lib/ammit`. Then:

```sh
sudo systemctl enable --now ammit
journalctl -u ammit -f
```

Alerts appear in the journal. The service runs as a user of its own that can read what the group `adm` can. If your logs
belong to another group, change `SupplementaryGroups`.

This unit cannot block addresses or scan the host properly, because it has no special rights. For
blocking, add `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` and the same to `CapabilityBoundingSet` with `systemctl edit ammit`.
Run `ammit scan host` from root's crontab instead of using `scan.host_every`.
