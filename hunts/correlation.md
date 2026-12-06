# Cross-source correlation

Bring web and authentication evidence together on a shared source. Use the timestamps and the original events to test whether the two bursts belong to one sequence.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

<a name="cap"></a>

## CAP · A burst of web errors precedes failures across accounts

Splunk CIM · Web and Authentication · Victim side

The source of a burst of missing or forbidden web paths also appears in a multi-account sign-in failure burst within the next hour.

**Required telemetry**

Both accelerated Web and Authentication models must report the same client address and aligned timestamps. The search builds the two candidate sets directly. Select a bounded time range that includes activity leading up to the identity event.

```spl
| tstats summariesonly=true count AS responses dc(Web.uri_path) AS paths max(_time) AS last_request
    FROM datamodel=Web.Web WHERE Web.status IN (403,404)
    BY Web.src Web.dest _time span=5m
| where responses >= 60 AND paths >= 40
| rename Web.src AS client Web.dest AS web_app
| append [| tstats summariesonly=true dc(Authentication.user) AS accounts min(_time) AS first_failure
    FROM datamodel=Authentication.Authentication WHERE Authentication.action="failure"
    BY Authentication.src Authentication.app _time span=5m
    | where accounts >= 10 | rename Authentication.src AS client Authentication.app AS identity_app]
| eval observed=coalesce(last_request,first_failure)
| sort 0 client observed
| streamstats current=false last(last_request) AS prior_web last(web_app) AS prior_app BY client
| eval gap_seconds=first_failure-prior_web
| where gap_seconds >= 0 AND gap_seconds < 3600
| convert ctime(prior_web) ctime(first_failure)
| table client prior_app prior_web identity_app first_failure gap_seconds accounts
```

**Investigate a match**

Check proxy attribution, request IDs, affected accounts and any authentication successes. Identify relevant backend servers and consult independent endpoint evidence before inferring host execution.

**Interpretation**

A shared client address can join unrelated users. Separate five-minute bins can split a burst, and Splunk subsearch result or time limits can truncate candidates on busy deployments.

Adapted from Victim-side detection pack, section 6 capstone.
