# Identity

Start with the authentication outcome. A source may touch many accounts, but the sequence of events for one account determines whether it ever signed in.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

- [I1 · Failed sign-ins follow a regular cadence across accounts](#i1)
- [I2 · Sign-in failures surge or spread across accounts](#i2)
- [I3 · A previously failing account signs in during a broad failure burst](#i3)
- [I4 · Workload identities show unusual breadth or credential changes](#i4)
- [I5 · One account obtains RC4 tickets for several services](#i5)
- [I6 · A directory access audit names replication rights](#i6)
- [I7 · One caller appears in LAPS access audits for multiple objects](#i7)
- [I8 · One source reaches multiple remote-management listeners](#i8)

<a name="i1"></a>

## I1 · Failed sign-ins follow a regular cadence across accounts

Splunk · Identity events · Victim side

Across at least twenty minutes of a half-hour window, one client produces hundreds of closely spaced sign-in failures against multiple accounts on one application.

**Required telemetry**

Map index=auth to sign-in events with normalized action, src, app and user. Use one event per attempt, event timestamps accurate to at least a second, and a bounded search range.

```spl
index=auth action=failure src=* app=* user=*
| eval window_start=floor(_time/1800)*1800
| sort 0 src app window_start _time
| streamstats current=f last(_time) AS previous by src app window_start
| eval gap=_time-previous
| stats count AS attempts dc(user) AS accounts range(_time) AS duration median(gap) AS median_gap stdev(gap) AS gap_sd by window_start src app
| where attempts >= 300 AND accounts >= 5 AND duration >= 1200 AND median_gap > 0 AND median_gap <= 2 AND gap_sd < 1.5
| rename window_start AS _time
| table _time src app attempts accounts duration median_gap gap_sd
```

**Investigate a match**

Inspect the original sign-in events for common failure reasons and repeated timestamps from batching. Compare the account set and client with known integrations and approved assessments.

**Interpretation**

Retries from misconfigured clients or scheduled jobs can be regular. Coarse timestamps, shared egress and fixed time-window boundaries can hide a genuine burst.

Adapted from Victim-side detection pack, I1.

<a name="i2"></a>

## I2 · Sign-in failures surge or spread across accounts

Splunk CIM · Authentication · Victim side

The volume branch finds a source with over 500 failures at one destination in a minute, or over 1,000 failures summed across destination-minute buckets that each exceed 300. The account-spread branch finds ten or more accounts failing from one source against one application in ten minutes. Either branch can return a result.

**Required telemetry**

SSO, VPN or directory events in accelerated Authentication with src and action mapped to normalized failure events. The volume branch needs dest. The account-spread branch needs app and user. Choose a bounded incident window.

```spl
| tstats summariesonly=true count AS minute_failures
    FROM datamodel=Authentication.Authentication WHERE Authentication.action="failure"
    BY Authentication.src Authentication.dest _time span=1m
| where minute_failures > 300
| stats sum(minute_failures) AS failures max(minute_failures) AS peak_per_minute dc(Authentication.dest) AS destinations min(_time) AS first_bucket max(_time) AS last_bucket BY Authentication.src
| where failures > 1000 OR peak_per_minute > 500
| rename Authentication.src AS client
| eval finding="High failure volume"
| append [| tstats summariesonly=true count AS failures dc(Authentication.user) AS accounts
    FROM datamodel=Authentication.Authentication WHERE Authentication.action="failure"
    BY Authentication.src Authentication.app _time span=10m
    | where accounts >= 10
    | rename Authentication.src AS client Authentication.app AS application _time AS first_bucket
    | eval finding="Failures across accounts"]
| convert ctime(first_bucket) ctime(last_bucket)
| table finding client first_bucket last_bucket application accounts destinations failures peak_per_minute
```

**Investigate a match**

Inspect the affected accounts and failure reasons. For any subsequent success, verify the account, device, MFA result and event order against the identity provider’s logs.

**Interpretation**

Shared egress, an identity-provider outage or stale credentials can trigger either branch. On large searches, check the job for truncation of the appended account-spread results. Review successful sign-ins separately to assess account access.

Adapted from Victim-side detection pack, I2.

<a name="i3"></a>

## I3 · A previously failing account signs in during a broad failure burst

Splunk · Identity events · Victim side

A ten-minute client and application window contains failures for at least ten accounts. The hunt returns accounts with a success after their own last failure in that window.

**Required telemetry**

Map index=auth to sign-in logs with normalized success and failure actions, reliable event timestamps and consistent client, application and account identifiers.

```spl
index=auth action IN ("success","failure") src=* app=* user=*
| eval window_start=floor(_time/600)*600, failed_at=if(action="failure",_time,null()), succeeded_at=if(action="success",_time,null())
| stats count(failed_at) AS failures max(failed_at) AS last_failure max(succeeded_at) AS last_success by window_start src app user
| eval failed_user=if(failures>0,user,null())
| eventstats dc(failed_user) AS affected_accounts by window_start src app
| where affected_accounts >= 10 AND failures > 0 AND last_success > last_failure
| convert ctime(last_failure) ctime(last_success)
| rename window_start AS _time
| table _time app src user affected_accounts failures last_failure last_success
```

**Investigate a match**

Verify the success with the identity provider. Review MFA, device identity, session issuance and subsequent application access for the returned account.

**Interpretation**

A person correcting a mistyped password behind shared egress can coincide with other users’ failures. Attempts and successes that straddle a bucket boundary need a separate timeline.

Adapted from Victim-side detection pack, I3.

<a name="i4"></a>

## I4 · Workload identities show unusual breadth or credential changes

Splunk · Microsoft Entra · Victim side

The hunt summarizes successful service-principal sign-ins to several resources or from several addresses. It also surfaces audited credential additions to application or service-principal objects.

**Required telemetry**

Map index=azure_ad to your normalized Entra exports. The query expects sign-in principal/resource IDs and a result of success. For audit events, map the affected target object ID and type separately from the initiator and set change_type=credential_added from a verified successful credential diff.

```spl
index=azure_ad (category="ServicePrincipalSignInLogs" OR category="AuditLogs") result="success"
| eval activity=case(category="ServicePrincipalSignInLogs","workload sign-in", change_type="credential_added" AND (target_type="Application" OR target_type="ServicePrincipal"),"credential added")
| where isnotnull(activity)
| eval object_id=if(activity="workload sign-in",service_principal_id,target_object_id)
| bin _time span=1h
| stats count AS events dc(resource_id) AS resources dc(src) AS source_addresses by _time tenant_id activity object_id
| where activity="credential added" OR resources >= 5 OR source_addresses >= 3
| table _time tenant_id activity object_id resources source_addresses events
```

**Investigate a match**

Compare sign-in sources and resources with the workload’s historical pattern. For a credential addition, verify the initiator, target object, change approval and the first subsequent use of the new credential.

**Interpretation**

Deployment automation, key rotation and multi-region apps regularly trigger these checks. Resolve application and service-principal object IDs within their tenant before correlating events.

Adapted from Victim-side detection pack, I4.

<a name="i5"></a>

## I5 · One account obtains RC4 tickets for several services

Splunk · Windows Security · Victim side

A requesting account and client receive RC4-encrypted Kerberos service tickets for at least five different service names within ten minutes.

**Required telemetry**

Map index=wineventlog to domain controller Security event 4769. Verify the requesting account, source address, service name, status and issued ticket encryption type against the original XML.

```spl
index=wineventlog EventCode=4769
| eval requester=coalesce(TargetUserName,Account_Name), client=coalesce(IpAddress,src_ip), service=coalesce(ServiceName,Service_Name), encryption=lower(coalesce(TicketEncryptionType,Ticket_Encryption_Type)), result=lower(coalesce(Status,Failure_Code))
| where in(encryption,"0x17","23") AND in(result,"0x0","0","0x00000000") AND lower(service)!="krbtgt"
| bin _time span=10m
| stats count AS tickets dc(service) AS service_names values(service) AS services by _time requester client
| where service_names >= 5
| table _time requester client service_names tickets services
```

**Investigate a match**

Check whether these services normally negotiate RC4 and whether the requesting device and account usually access them. Review the requester’s nearby authentication and endpoint activity.

**Interpretation**

Legacy service accounts and scheduled workloads can produce RC4 tickets. Event 4769 records ticket issuance. It cannot establish that someone recovered a credential.

Adapted from Victim-side detection pack, I5.

<a name="i6"></a>

## I6 · A directory access audit names replication rights

Splunk · Windows Security · Victim side

A domain controller audits a request involving the Control Access bit and selected directory replication rights. Compare the caller with the authorized replication principals and check the audit outcome.

**Required telemetry**

Map index=wineventlog to DC event 4662. Directory Service Access auditing and an appropriate SACL must cover the directory object. Preserve the subject security ID, DC, properties and access mask.

```spl
index=wineventlog EventCode=4662
| eval caller=coalesce(SubjectUserSid,SubjectUserName,Account_Name), dc_host=coalesce(Computer,host), rights=lower(mvjoin(Properties," "))
| eval mask_text=lower(trim(tostring(coalesce(AccessMask,Access_Mask))))
| eval access_mask=case(match(mask_text,"^0x[0-9a-f]+$"),tonumber(substr(mask_text,3),16),match(mask_text,"^[0-9]+$"),tonumber(mask_text,10))
| where floor(access_mask/256)%2=1 AND match(rights,"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c")
| bin _time span=10m
| stats count AS events by _time dc_host caller
```

**Investigate a match**

Check the audit success or failure in the original event and resolve the subject SID against your DC and sync-service inventories. Use the subject logon ID and matching DC logons to investigate the calling system.

**Interpretation**

Replication and directory synchronization are routine for approved principals. The right in event 4662 does not identify which account secrets, if any, were returned.

Adapted from Victim-side detection pack, I6.

<a name="i7"></a>

## I7 · One caller appears in LAPS access audits for multiple objects

Splunk · Windows Security · Victim side

Directory audit events reference LAPS password attributes on at least five distinct objects for one caller in fifteen minutes.

**Required telemetry**

Map index=wineventlog to event 4662 on your DCs and configure Directory Service Access auditing plus the relevant SACL. Normalize property GUIDs to schema names in Properties and retain the target object identifier.

```spl
index=wineventlog EventCode=4662
| eval caller=coalesce(SubjectUserSid,SubjectUserName,Account_Name), target=coalesce(ObjectName,Object_Name), props=lower(mvjoin(Properties," "))
| eval mask_text=lower(trim(tostring(coalesce(AccessMask,Access_Mask))))
| eval access_mask=case(match(mask_text,"^0x[0-9a-f]+$"),tonumber(substr(mask_text,3),16),match(mask_text,"^[0-9]+$"),tonumber(mask_text,10))
| where (floor(access_mask/16)%2=1 OR floor(access_mask/256)%2=1) AND match(props,"(^|[^a-z0-9-])(ms-mcs-admpwd|mslaps-password|mslaps-encryptedpassword)([^a-z0-9-]|$)")
| bin _time span=15m
| stats dc(target) AS objects count AS audit_events by _time caller
| where objects >= 5
| table _time caller objects audit_events
```

**Investigate a match**

Use the audit outcome and original access mask to distinguish attempts from successful reads. Resolve target objects to computer accounts, check delegated permissions and compare with help-desk tickets.

**Interpretation**

Approved support and recovery activity may touch several machines. Verify attribute-name normalization and the presence of audit events before interpreting low counts.

Adapted from Victim-side detection pack, I7.

<a name="i8"></a>

## I8 · One source reaches multiple remote-management listeners

Splunk CIM · Network Traffic · Victim side

One source generates allowed flows to at least ten distinct destinations on the common WinRM listener ports within ten minutes.

**Required telemetry**

Accelerated Network_Traffic.All_Traffic with src, dest, dest_port and a normalized allowed action. Verify internal east-west traffic is visible and identify approved administration sources.

```spl
| tstats summariesonly=true count AS flows dc(All_Traffic.dest) AS destinations
    FROM datamodel=Network_Traffic.All_Traffic
    WHERE All_Traffic.action="allowed" All_Traffic.dest_port IN (5985,5986)
    BY All_Traffic.src _time span=10m
| rename All_Traffic.src AS client
| where destinations >= 10
| table _time client destinations flows
```

**Investigate a match**

Resolve the initiating asset, then inspect authentication and remote-management logs on the receiving systems for a common identity and an actual session.

**Interpretation**

Configuration managers, monitoring systems and patch orchestration often fan out across hosts. A network flow alone establishes neither the application protocol nor successful authentication.

Adapted from Victim-side detection pack, I8.
