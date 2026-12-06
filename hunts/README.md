# Hunt index

Select the telemetry you have, choose a bounded time window, and verify a known event before interpreting an empty result. Each hunt includes its SPL, required fields, triage steps and interpretation limits.

The 29 manual searches cover 23 numbered victim-side hunts, one cross-source correlation, four cloud follow-ups and one execution-host hunt. All schedules are disabled in the export.

[Download the search configuration](../splunk/artex-manual-searches.conf) · [Collection overview](../README.md)

## Web and perimeter

- [W1 · A web client identifies itself as ARTEX](web.md#w1)
- [W2 · One client presents several User-Agents](web.md#w2)
- [W3 · One client requests several application reference files](web.md#w3)
- [W4 · A placeholder-like 404 accompanies a request burst](web.md#w4)
- [W5 · A burst of requests for missing or forbidden paths](web.md#w5)
- [W6 · The web firewall repeatedly flags injection or traversal attempts](web.md#w6)
- [W7 · A gateway records a named ARTEX marker or unsigned-token attempt](web.md#w7)

## Identity

- [I1 · Failed sign-ins follow a regular cadence across accounts](identity.md#i1)
- [I2 · Sign-in failures surge or spread across accounts](identity.md#i2)
- [I3 · A previously failing account signs in during a broad failure burst](identity.md#i3)
- [I4 · Workload identities show unusual breadth or credential changes](identity.md#i4)
- [I5 · One account obtains RC4 tickets for several services](identity.md#i5)
- [I6 · A directory access audit names replication rights](identity.md#i6)
- [I7 · One caller appears in LAPS access audits for multiple objects](identity.md#i7)
- [I8 · One source reaches multiple remote-management listeners](identity.md#i8)

## Endpoint

- [E1 · A web or database service starts a shell or utility](endpoint.md#e1)
- [E2 · A server creates a script in a web root](endpoint.md#e2)
- [E3 · A database service creates a shell process](endpoint.md#e3)
- [E4 · Server web traffic reaches a tunnel, webhook or literal IP](endpoint.md#e4)
- [E5 · A local file or new account carries an ARTEX marker](endpoint.md#e5)

## Network

- [N1 · One source attempts connections across many ports or hosts](network.md#n1)

## Cloud

- [C1 · A cloud identity checks many operations in dry-run mode](cloud.md#c1)
- [C2 · Cognito sign-ups show test identifiers or trigger failures](cloud.md#c2)

## Cross-source correlation

- [CAP · A burst of web errors precedes failures across accounts](correlation.md#cap)

## Additional cloud leads

- [F1 · One application produces a burst of Microsoft Graph requests](cloud-followups.md#f1)
- [F2 · One service principal signs in to many resources](cloud-followups.md#f2)
- [F3 · A single source reads many secret names from a vault](cloud-followups.md#f3)
- [F4 · A recently observed access key queries CloudWatch Logs](cloud-followups.md#f4)

## ARTEX execution host

- [H1 · A process runs beneath an ARTEX wrapper](execution-host.md#h1)
