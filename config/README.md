# Configuration Snippets

Only the parts I added or changed. Everything else is the Wazuh default.

## Wazuh server: `/var/ossec/etc/ossec.conf`

Archive all events (inside `<global>`):

```xml
<logall>yes</logall>
<logall_json>yes</logall_json>
```

I also enabled archives in `filebeat.yml` and created the `wazuh-archives-4.x` index pattern in the dashboard.

Block brute force for 10 minutes, and never block the management computer:

```xml
<!-- inside <global> -->
<white_list>192.168.145.1</white_list>

<active-response>
  <disabled>no</disabled>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5712,5763</rules_id>
  <timeout>600</timeout>
</active-response>
```

## Windows agent: `ossec.conf`

Collect Sysmon events:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Real-time file integrity monitoring (inside `<syscheck>`):

```xml
<directories realtime="yes">C:\companydata</directories>
```

## Linux agent: `/var/ossec/etc/ossec.conf`

Real-time file integrity monitoring (inside `<syscheck>`):

```xml
<directories realtime="yes">/opt/company-data</directories>
<directories realtime="yes">/etc/sudoers.d,/root/.ssh,/home/*/.ssh</directories>
```

The agent expands `/home/*/.ssh` when it starts, so restart it after adding a user.
`/etc/sudoers` itself is covered by the default scan of `/etc`, which runs every 12 hours and not in real time.

Read logins from `auth.log`. With the journal alone, agent 4.14.8 loses the first login of every new user
([issue 39621](https://github.com/wazuh/wazuh/issues/39621)). The filter keeps the same line from being counted twice:

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
  <filter field="SYSLOG_FACILITY" ignore_if_missing="yes">^(?!(4|10)$)</filter>
</localfile>
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>
```
