# Generic webhook receiver

[receiver.py](receiver.py) accepts Ammit webhooks, checks their signature and prints one line for each. It
needs only Python. Use it to try the connection, then replace `handle` with what you want to happen.

```sh
export AMMIT_HOOK_SECRET=choose-a-long-secret
python3 integrations/generic/receiver.py
```

Then set `notify.webhooks` to `http://127.0.0.1:8900/` with `secret: env:AMMIT_HOOK_SECRET`.
