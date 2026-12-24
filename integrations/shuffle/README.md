# Shuffle

1. In a workflow, add a **Webhook** trigger, start it and copy its address.
2. Put the address in the Ammit config:

   ```yaml
   version: 1
   sources: [{name: web, path: /var/log/nginx/access.log}]
   notify:
     min_attribution: artex-likely
     webhooks:
       - name: shuffle
         url: https://shuffle.example/api/v1/hooks/webhook_ID
         format: json
   ```

3. The alert arrives as the execution argument. Use `$exec.src_ip`, `$exec.attribution`, `$exec.score` and `$exec.id` in the
   next steps.
4. To answer, add an **HTTP** step that calls the Ammit [API](../../docs/api.md), for example
   `POST /api/v1/alerts/$exec.id/ack`, or `POST /api/v1/actions` with `{"ip": "$exec.src_ip", "alert_id": "$exec.id"}`.

The same alert can arrive again with the same `id` when more rules match.
