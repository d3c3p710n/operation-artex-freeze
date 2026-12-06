# Web and perimeter

Start with the requests that reached an application. Recover the original client and inspect paths, response codes and the event that made the gateway raise an alert.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

- [W1 · A web client identifies itself as ARTEX](#w1)
- [W2 · One client presents several User-Agents](#w2)
- [W3 · One client requests several application reference files](#w3)
- [W4 · A placeholder-like 404 accompanies a request burst](#w4)
- [W5 · A burst of requests for missing or forbidden paths](#w5)
- [W6 · The web firewall repeatedly flags injection or traversal attempts](#w6)
- [W7 · A gateway records a named ARTEX marker or unsigned-token attempt](#w7)

<a name="w1"></a>

## W1 · A web client identifies itself as ARTEX

Splunk CIM · Web · Victim side

An inbound request carries one of three ARTEX-named User-Agent prefixes listed in the victim-side pack. The result shows which application received the request and when.

**Required telemetry**

Proxy or WAF request logs mapped to the accelerated Web model. Preserve the original User-Agent, the client address and the receiving application. Select the incident time window before grouping request records.

```spl
| tstats summariesonly=true count AS requests min(_time) AS first_seen max(_time) AS last_seen
    FROM datamodel=Web.Web
    BY Web.dest Web.src Web.http_user_agent
| rename Web.dest AS application Web.src AS client Web.http_user_agent AS user_agent
| where like(lower(user_agent), "artex-audit/%") OR like(lower(user_agent), "artex-verify/%") OR like(lower(user_agent), "artex-pentest/%")
| convert ctime(first_seen) ctime(last_seen)
| table application client user_agent requests first_seen last_seen
```

**Investigate a match**

Find the matching requests in the original access logs. Compare the application, time and source with authorized assessment records, then inspect the response status and any subsequent authenticated activity.

**Interpretation**

Clients choose their own User-Agent. A matching string is a lead about the request, and an approved assessment can produce the same value.

Adapted from Victim-side detection pack, W1.

<a name="w2"></a>

## W2 · One client presents several User-Agents

Splunk CIM · Web · Victim side

In a one-minute interval, a client sends at least 20 requests to one application and presents at least four distinct User-Agent strings.

**Required telemetry**

Accelerated Web model with src, dest and http_user_agent. Confirm that src identifies the client after trusted proxy processing.

```spl
| tstats summariesonly=true count AS requests dc(Web.http_user_agent) AS user_agents
    FROM datamodel=Web.Web BY Web.src Web.dest _time span=1m
| rename Web.src AS client Web.dest AS application
| where requests >= 20 AND user_agents >= 4
| table _time application client requests user_agents
```

**Investigate a match**

Inspect the strings and request order. Compare the paths, cookies or request identifiers in the underlying logs to see whether one session changed clients or several users shared a source.

**Interpretation**

This counts distinct strings, including version changes within a browser family. Corporate proxies, synthetic monitoring and shared egress can all produce a match.

Adapted from Victim-side detection pack, W2.

<a name="w3"></a>

## W3 · One client requests several application reference files

Splunk CIM · Web · Victim side

In ten minutes a client requests at least four distinct paths associated with source maps, API documentation or application configuration on the same service.

**Required telemetry**

Accelerated Web.Web with client address, application destination and URI path. Confirm that the edge retains file extensions and the application-relative path.

```spl
| tstats summariesonly=true count AS requests FROM datamodel=Web.Web
    BY Web.src Web.dest Web.uri_path _time span=10m
| rename Web.src AS client Web.dest AS application Web.uri_path AS path
| where match(path, "(?i)([.]js[.]map$|/(swagger|openapi|api-docs)([./-]|$)|/(config[.]json|env[.]js)$)")
| stats sum(requests) AS requests dc(path) AS reference_paths by _time client application
| where reference_paths >= 4
| table _time application client reference_paths requests
```

**Investigate a match**

Review the request sequence and response statuses. Check which files were actually served, whether the client is an expected API consumer and which application routes it accessed afterward.

**Interpretation**

Browser developer tools, API clients and release checks also retrieve these files. A recorded request alone leaves content exposure unresolved.

Adapted from Victim-side detection pack, W3.

<a name="w4"></a>

## W4 · A placeholder-like 404 accompanies a request burst

Splunk CIM · Web · Victim side

A client produces a placeholder-like 404 and more than 200 requests to the same application within a five-minute interval.

**Required telemetry**

Accelerated Web.Web with client, destination, URI path and HTTP status on each request. Grouping by these fields requires them to be populated.

```spl
| tstats summariesonly=true count AS hits FROM datamodel=Web.Web
    BY Web.src Web.dest Web.uri_path Web.status _time span=5m
| rename Web.src AS client Web.dest AS application Web.uri_path AS path Web.status AS status
| eval placeholder_hits=if(tonumber(status)=404 AND match(path,"(?i)(nonexistent|^/[a-z0-9_-]{16,}/?$)"),hits,0)
| stats sum(hits) AS requests sum(placeholder_hits) AS placeholder_404s by _time client application
| where requests > 200 AND placeholder_404s > 0
| table _time application client requests placeholder_404s
```

**Investigate a match**

Check the raw timestamps for the first 404 and the surrounding requests. Ask the application owner whether opaque resource paths and frequent failed lookups are normal for this route.

**Interpretation**

The time bucket establishes proximity only. Cache misses on generated resource names and synthetic availability tests can produce the same result.

Adapted from Victim-side detection pack, W4.

<a name="w5"></a>

## W5 · A burst of requests for missing or forbidden paths

Splunk CIM · Web · Victim side

Within five minutes, one client receives at least 60 forbidden or missing responses across at least 40 distinct paths on one application. These starting thresholds narrow the review to broad path discovery.

**Required telemetry**

Accelerated Web model with client address, destination, HTTP status and URI path. Check that the proxy records the response code seen by the client.

```spl
| tstats summariesonly=true count AS responses dc(Web.uri_path) AS paths
    FROM datamodel=Web.Web WHERE Web.status IN (403, 404)
    BY Web.src Web.dest _time span=5m
| rename Web.src AS client Web.dest AS application
| where paths >= 40 AND responses >= 60
| table _time application client paths responses
```

**Investigate a match**

Look at the requested path sequence and nearby successful responses from the same client. Compare the interval with releases, crawler traffic and approved application scans.

**Interpretation**

A broken asset manifest or site migration can create a burst of legitimate 404s. This search only measures the two selected response codes.

Adapted from Victim-side detection pack, W5.

<a name="w6"></a>

## W6 · The web firewall repeatedly flags injection or traversal attempts

Splunk CIM · Intrusion Detection · Victim side

A WAF or web-facing IDS raises at least six matching injection, traversal or unsafe-upload detections for a source and destination in ten minutes.

**Required telemetry**

Web-security rule events in the accelerated Intrusion_Detection.IDS_Attacks dataset. Match your vendor’s signature titles to the English categories used here and verify src and dest.

```spl
| tstats summariesonly=true count AS alerts FROM datamodel=Intrusion_Detection.IDS_Attacks
    BY IDS_Attacks.src IDS_Attacks.dest IDS_Attacks.signature _time span=10m
| rename IDS_Attacks.src AS client IDS_Attacks.dest AS application IDS_Attacks.signature AS rule
| where match(rule, "(?i)(sql.?injection|template.?injection|external.?entity|path.?traversal|directory.?traversal|malicious.?file.?upload)")
| stats sum(alerts) AS alerts values(rule) AS rules by _time client application
| where alerts >= 6
| table _time application client alerts rules
```

**Investigate a match**

Inspect the vendor rule IDs, policy mode, disposition and request identifiers. Correlate allowed requests with application errors or subsequent endpoint activity on the serving host.

**Interpretation**

Rule names vary by vendor. A single request may trigger several rules and inflate the alert count. Approved security tests can also trigger these categories.

Adapted from Victim-side detection pack, W6.

<a name="w7"></a>

## W7 · A gateway records a named ARTEX marker or unsigned-token attempt

Splunk · WAF or identity gateway · Victim side

A gateway records the named request header, a rule that recognized the response marker, or an unsigned JWT algorithm on an authentication route. The result identifies which observation triggered the hunt.

**Required telemetry**

Map index=waf, src and dest to your logs. This search expects separate request header names, a response_marker field from a content-inspection rule, and jwt_alg plus route_type from a trusted gateway parser. Each branch uses its own fields.

```spl
index=waf src=* dest=*
| eval header_hit=if(isnotnull(mvfind(request_header_names, "(?i)^x-artx-key$")),1,0), response_hit=if(response_marker="ARTX-AGENT",1,0), token_hit=if(lower(jwt_alg)="none" AND route_type="authentication",1,0)
| where header_hit=1 OR response_hit=1 OR token_hit=1
| bin _time span=10m
| stats sum(header_hit) AS named_headers sum(response_hit) AS response_markers sum(token_hit) AS unsigned_tokens by _time src dest
```

**Investigate a match**

Check the originating rule and request ID. For unsigned-token events, inspect the authentication decision and subsequent session activity. Use redacted metadata when exchanging evidence.

**Interpretation**

These candidate markers vary across clients. Testing and unrelated software can set headers or submit unsigned tokens. Token acceptance requires a separate check in the identity logs.

Adapted from Victim-side detection pack, W7.
