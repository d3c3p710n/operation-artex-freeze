# Additional cloud leads

These four searches develop leads from the victim-side pack. They use Microsoft Graph, Entra, Key Vault or CloudTrail records and depend on the telemetry collected in your tenant.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

- [F1 · One application produces a burst of Microsoft Graph requests](#f1)
- [F2 · One service principal signs in to many resources](#f2)
- [F3 · A single source reads many secret names from a vault](#f3)
- [F4 · A recently observed access key queries CloudWatch Logs](#f4)

<a name="f1"></a>

## F1 · One application produces a burst of Microsoft Graph requests

Splunk · Microsoft Graph activity · Victim side

At least 300 distinct Microsoft Graph request IDs appear for one application in one tenant in five minutes.

**Required telemetry**

Use a Splunk index containing MicrosoftGraphActivityLogs records. Adjust the index and table discriminator, and preserve AadTenantId, AppId, RequestId and event time from the Microsoft export.

```spl
index=azure Type=MicrosoftGraphActivityLogs RequestId=*
| bin _time span=5m
| stats dc(RequestId) AS requests BY _time AadTenantId AppId
| where requests >= 300
| table _time AadTenantId AppId requests
```

**Investigate a match**

Compare the volume with the same application’s usual hours and endpoints. Review permissions, source addresses and response codes for the same tenant and interval.

**Interpretation**

The threshold is a starting value. Sync connectors, inventory and batch jobs can generate sustained high volumes.

Adapted from Victim-side detection pack, cloud follow-up · Microsoft Graph request bursts.

<a name="f2"></a>

## F2 · One service principal signs in to many resources

Splunk · Entra service principal sign-ins · Victim side

A service principal has successful sign-in records for at least five distinct resource identities in 15 minutes.

**Required telemetry**

Use AADServicePrincipalSignInLogs exported to Splunk. Map AADTenantId, ServicePrincipalId, ResourceIdentity and ResultType. The search accepts the normalized Success string or the numeric success code 0.

```spl
index=azure Type=AADServicePrincipalSignInLogs ResourceIdentity=*
| where in(lower(tostring(ResultType)),"success","0")
| bin _time span=15m
| stats dc(ResourceIdentity) AS resources values(ResourceIdentity) AS resource_ids BY _time AADTenantId ServicePrincipalId
| where resources >= 5
| table _time AADTenantId ServicePrincipalId resources resource_ids
```

**Investigate a match**

Resolve the resource IDs against the application’s authorized integrations and compare with role changes and resource-side audit events.

**Interpretation**

One identity can legitimately access several APIs. Establishing which data was accessed requires resource-side records.

Adapted from Victim-side detection pack, cloud follow-up · one app requesting tokens for many resources.

<a name="f3"></a>

## F3 · A single source reads many secret names from a vault

Splunk · Azure Key Vault audit · Victim side

A caller address receives successful SecretGet responses for at least ten distinct secret names in one vault in five minutes.

**Required telemetry**

Use AZKVAuditLogs exported to Splunk with OperationName, ResultType, CallerIpAddress, _ResourceId and RequestUri. The search counts names extracted from request metadata and returns only the count.

```spl
index=azure Type=AZKVAuditLogs OperationName="SecretGet" ResultType="Success"
| rex field=RequestUri "(?i)/secrets/(?<secret_name>[^/?#]+)"
| rename _ResourceId AS vault
| bin _time span=5m
| stats dc(secret_name) AS secret_names BY _time vault CallerIpAddress
| where secret_names >= 10
| table _time vault CallerIpAddress secret_names
```

**Investigate a match**

Review the requesting principal in the vault audit records. Compare the names and scope with scheduled application starts and rotation workflows.

**Interpretation**

Workloads sharing an egress address appear together. A large deployment can retrieve many secrets legitimately.

Adapted from Victim-side detection pack, cloud follow-up · bulk Key Vault secret reads.

<a name="f4"></a>

## F4 · A recently observed access key queries CloudWatch Logs

Splunk · AWS CloudTrail · Victim side

In the 168 hours ending at the selected investigation time, CloudTrail first records a key during the final 24 hours and records a CloudWatch Logs search by that key.

**Required telemetry**

Set a finite end time at the end of the incident and a start at least 168 hours earlier. The saved search defaults to the last 168 hours. Map the index and sourcetype to CloudTrail for all recorded services, including Logs API calls, with recipientAccountId and userIdentity.accessKeyId.

```spl
index=aws sourcetype="aws:cloudtrail" userIdentity.accessKeyId=*
| addinfo
| where info_min_time <= info_max_time-604800 AND _time >= info_max_time-604800 AND _time < info_max_time
| rename userIdentity.accessKeyId AS key_id
| eval query_time=if(eventSource="logs.amazonaws.com" AND in(eventName,"StartQuery","FilterLogEvents"),_time,null())
| stats min(_time) AS first_seen max(query_time) AS last_query max(info_max_time) AS range_end BY recipientAccountId key_id
| where first_seen >= range_end-86400 AND isnotnull(last_query)
| eval key_suffix=substr(key_id,-4), result="Newly observed key"
| appendpipe [stats count | addinfo
    | where NOT match(tostring(info_max_time),"^[0-9]+([.][0-9]+)?$") OR info_max_time-info_min_time < 604800
    | eval result="Select a finite end time and at least 168 hours of CloudTrail history"]
| convert ctime(first_seen) ctime(last_query)
| table result recipientAccountId key_suffix first_seen last_query
```

**Investigate a match**

Use the account, times and suffix to recover the original event, caller session, operation outcome and log groups. Compare with expected observability workflows.

**Interpretation**

First observed is relative to the available CloudTrail history. Temporary role credentials rotate frequently, and a search request may fail.

The saved-search export sets its earliest search time to `-168h` and its latest time to `now`.

Adapted from Victim-side detection pack, cloud follow-up · CloudWatch searches from a newly seen access key.
