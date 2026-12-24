# Wazuh

1. Write alerts as JSON on the computer that has the Wazuh agent. The [systemd unit](../../deploy/systemd/) can do it,
   or:

   ```sh
   ammit run -o json /var/log/nginx/access.log >> /var/log/ammit/alerts.ndjson
   ```

2. Let the agent read the file. In its `ossec.conf`:

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/ammit/alerts.ndjson</location>
   </localfile>
   ```

3. Copy [ammit_rules.xml](ammit_rules.xml) to `/var/ossec/etc/rules/` on the Wazuh manager and restart it.

Wazuh's own JSON decoder reads the fields, so no decoder is needed. The rule numbers 100750 to 100753 are in the range for
local rules; change them if you already use them.
