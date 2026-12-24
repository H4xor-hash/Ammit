# Kubernetes

1. Build the [image](../docker/), push it to your registry, and put its name in [ammit.yaml](ammit.yaml).
2. Make the API token, then apply the file:

   ```sh
   kubectl create namespace ammit
   kubectl -n ammit create secret generic ammit --from-literal=api-token="$(openssl rand -hex 24)"
   kubectl apply -f deploy/kubernetes/ammit.yaml
   ```

3. Send ingress logs to `ammit.ammit.svc:5514`. For the nginx ingress controller, set `enable-syslog: "true"`,
   `syslog-host` and `syslog-port` in its ConfigMap. Its log format must begin like nginx's combined format, as the default does.

The API speaks plain HTTP inside the cluster. Limit who can reach it with a NetworkPolicy, or set `tls_cert` and `tls_key`.

To look for ARTEX itself on the nodes, run `ammit scan host` on each node as root. It sees the processes of all
containers there.
