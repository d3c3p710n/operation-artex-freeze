# ARTEX execution host

This hunt requires process visibility on the system running ARTEX. It belongs in the investigation when your organization monitors that host or container.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

<a name="h1"></a>

## H1 · A process runs beneath an ARTEX wrapper

Splunk CIM · Endpoint · Execution host

A monitored host records a process whose immediate parent is named artex-exec-wrap or artex-runner. This lead depends on visibility into the system running the framework.

**Required telemetry**

Process creation events in accelerated Endpoint.Processes with container or host process ancestry, parent and child image names, and host identity.

```spl
| tstats summariesonly=true count AS starts min(_time) AS first_seen max(_time) AS last_seen
    FROM datamodel=Endpoint.Processes
    WHERE Processes.parent_process_name IN ("artex-exec-wrap", "artex-runner")
    BY Processes.dest Processes.parent_process_name Processes.process_name
| rename Processes.dest AS host_name Processes.parent_process_name AS parent Processes.process_name AS child
| convert ctime(first_seen) ctime(last_seen)
| table host_name parent child starts first_seen last_seen
```

**Investigate a match**

Identify the host or container owner. Check the parent executable’s path and hash and compare the run to the approved testing inventory and time window.

**Interpretation**

Approved testing can produce identical ancestry and unrelated programs can reuse these names. Observing this relationship requires telemetry from the runner host.

Adapted from Components and detection pack, H1.
