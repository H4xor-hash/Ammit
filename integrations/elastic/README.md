# Elastic

Write alerts in Elastic Common Schema to a file:

```sh
ammit run -o ecs /var/log/nginx/access.log >> /var/log/ammit/alerts.ndjson
```

and let Filebeat ship it with [filebeat.yml](filebeat.yml). With Elastic Agent, add a **Custom Logs (Filestream)**
integration for the same path and use the same `ndjson` parser.

Useful fields: `event.id`, `event.risk_score`, `source.ip`, `rule.id`, `threat.technique.id` and `ammit.attribution`. The `event.id` stays
the same when an alert grows, and the settings use it as the document id, so the newest version replaces the older one.
