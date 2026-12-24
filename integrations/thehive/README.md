# TheHive 5

[ammit_thehive.py](ammit_thehive.py) receives Ammit webhooks and creates an alert in TheHive for each. A
later version of the same Ammit alert is not created twice, because the id is used as `sourceRef`.

```sh
export AMMIT_HOOK_SECRET=choose-a-long-secret
export THEHIVE_URL=https://thehive.example
export THEHIVE_KEY=api-key-of-a-user-that-may-create-alerts
python3 integrations/thehive/ammit_thehive.py
```

Point `notify.webhooks` at `http://127.0.0.1:8901/` with `format: json` and the same secret.
