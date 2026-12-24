# macOS service

```sh
sudo install -m 755 bin/ammit /usr/local/bin/ammit
sudo mkdir -p /usr/local/etc
sudo /usr/local/bin/ammit init /usr/local/etc/ammit.yaml
sudo install -m 644 deploy/launchd/ammit.plist /Library/LaunchDaemons/ammit.plist
```

Edit the config, then start it:

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/ammit.plist
```

It runs as root and writes to `/var/log/ammit.log`. Stop it with `sudo launchctl bootout system/ammit`.
