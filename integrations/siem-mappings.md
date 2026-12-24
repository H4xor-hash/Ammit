# Splunk, Microsoft Sentinel and Cortex XSOAR

**Status: under development.** The mappings follow each product's documentation and are a starting point.

## Connection

| Product | Method | Setting |
|---|---|---|
| Splunk | Forwarder reads the alert file with source type `_json` | `ammit run -o json ... >> alerts.ndjson` |
| Microsoft Sentinel | Azure Monitor Agent with the CEF connector | `notify.syslog` with `format: cef` to the collector |
| Cortex XSOAR | A generic webhook integration, or fetch from the [API](../docs/api.md) | `notify.webhooks` with `format: json` |

Splunk's HTTP Event Collector wants its own envelope around each event, so do not point a webhook at
`/services/collector/event`. The address `/services/collector/raw` takes plain JSON. Set `header: Authorization` and a
`header_value` that holds `Splunk TOKEN`.

## Fields

| Meaning | `json` | Splunk CIM | Sentinel, CommonSecurityLog | XSOAR incident |
|---|---|---|---|---|
| Identifier | `id` | `signature_id` | `ExtID` | `dbotMirrorId` |
| Client | `src_ip` | `src` | `SourceIP` | `sourceip` |
| Computer | `host` | `dest` | `DestinationHostName` | `hostnames` |
| Attribution | `attribution` | `signature` | `DeviceCustomString1` | `type`, through a classifier |
| Rules | `rules{}.id` | none | `DeviceCustomString2` | `labels` |
| Score | `score` | `risk_score` | `DeviceCustomNumber1` | `rawJSON` |
| Severity | `severity` | `severity` | `LogSeverity` | `severity` |
