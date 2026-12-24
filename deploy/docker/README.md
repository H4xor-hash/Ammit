# Container

```sh
docker build -f deploy/docker/Dockerfile -t ammit .
docker run --rm -v /var/log/nginx:/logs:ro ammit replay /logs/access.log
```

[compose.yaml](compose.yaml) keeps it running. The image holds only the program and runs as user 65532, who must be able to read
the logs. If the group `adm` owns them, add `group_add: ["4"]` to the service, with the number from `getent group adm`.

`scan host` inside a container sees the container, not the host. Run it on the host.
