# Cloud

Start with the operation that the service recorded. CloudTrail dry-run evidence and Cognito sign-up events describe different actions and require different audit fields.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

- [C1 · A cloud identity checks many operations in dry-run mode](#c1)
- [C2 · Cognito sign-ups show test identifiers or trigger failures](#c2)

<a name="c1"></a>

## C1 · A cloud identity checks many operations in dry-run mode

Splunk · AWS CloudTrail · Victim side

CloudTrail records dry-run evidence for at least ten distinct API operation names from the same principal and source in five minutes.

**Required telemetry**

Map the AWS CloudTrail index and sourcetype, recipient account, principal ARN, source address and event name. This search uses the dryRun request flag or a DryRunOperation response.

```spl
index=aws sourcetype="aws:cloudtrail" (errorCode="*DryRunOperation" OR requestParameters.dryRun=true)
| rename userIdentity.arn AS principal
| bin _time span=5m
| stats dc(eventName) AS operations values(eventName) AS names BY _time recipientAccountId principal sourceIPAddress
| where operations >= 10
| table _time recipientAccountId principal sourceIPAddress operations names
```

**Investigate a match**

Compare the principal and API mix with policy testing or deployment activity. Review its role session and subsequent operations for a successful change.

**Interpretation**

Infrastructure automation commonly checks permissions. The evidence recorded for dry runs varies by AWS service.

Adapted from Victim-side detection pack, C1.

<a name="c2"></a>

## C2 · Cognito sign-ups show test identifiers or trigger failures

Splunk · Cognito sign-up audit · Victim side

A sign-up carries an ARTEX-labelled identifier under the reserved .invalid suffix, or an error names the pre-sign-up trigger.

**Required telemetry**

Map index=identity and the example sourcetype to your sign-up audit stream. It needs app_client and either signup_email or error_reason. Use an authorized application-side extraction if CloudTrail redacts these values. The output contains only aggregate counts.

```spl
index=identity sourcetype="cognito:signup" app_client=*
| eval marked=if(like(lower(coalesce(signup_email,"")),"%artex%.invalid"),1,0)
| eval trigger_error=if(match(lower(coalesce(error_reason,"")),"pre[-_ ]?sign[-_ ]?up"),1,0)
| where marked=1 OR trigger_error=1
| bin _time span=15m
| stats count AS events sum(marked) AS marked_signups sum(trigger_error) AS trigger_errors BY _time app_client
| table _time app_client events marked_signups trigger_errors
```

**Investigate a match**

Use request IDs to review the affected app client’s sign-up and trigger logs. Check whether registration completed, and compare with planned QA or changes to the trigger.

**Interpretation**

A trigger failure can indicate an ordinary validation problem. QA automation and approved testing can submit the same identifiers.

Adapted from Victim-side detection pack, C2.
