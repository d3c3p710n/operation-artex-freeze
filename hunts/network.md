# Network

Investigate connection fan-out from one source. Distinguish a sweep across many hosts from repeated attempts against one host before pivoting to a service log.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

<a name="n1"></a>

## N1 · One source attempts connections across many ports or hosts

Splunk · Zeek connections · Victim side

In five minutes, one source contacts at least 100 different destination ports or 50 different internal host addresses.

**Required telemetry**

Map the Zeek connection index and sourcetype. Supply id.orig_h, id.resp_h, id.resp_p and local_resp. Configure the sensor’s local network ranges so that local_resp identifies your receiving addresses.

```spl
index=zeek sourcetype="zeek:conn"
| rename id.orig_h AS client id.resp_h AS server id.resp_p AS server_port
| where in(lower(tostring(local_resp)),"true","t","1")
| bin _time span=5m
| stats dc(server) AS hosts dc(server_port) AS ports count AS connections BY _time client
| where hosts >= 50 OR ports >= 100
| table _time client hosts ports connections
```

**Investigate a match**

Identify the monitored network segment and compare the source with inventory and scanner schedules. Inspect connection outcomes and subsequent service logs for the affected destinations.

**Interpretation**

Discovery, health checks and a shared egress address can produce high fan-out. The counts include attempted connections.

Adapted from Victim-side detection pack, N1.
