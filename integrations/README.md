# Integrations

Start with [integration](../docs/soar-integration.md), which covers webhooks, syslog, files and the API. These notes
add what is particular to one product.

**Status: under development.**

| Product | How |
|---|---|
| [Any webhook receiver](generic/) | Example receiver in Python |
| [Wazuh](wazuh/) | Agent reads the alert file; rules included |
| [Elastic](elastic/) | Elastic Agent or Filebeat reads the alert file |
| [TheHive](thehive/) | Script that turns a webhook into a TheHive 5 alert |
| [Shuffle](shuffle/) | Webhook trigger |
| [Splunk, Sentinel, XSOAR](siem-mappings.md) | Field mappings |
