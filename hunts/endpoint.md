# Endpoint

Follow the activity onto the receiving host. Process ancestry, file creation and outbound requests can tie an unusual web request to a specific service or account.

[Hunt index](README.md) · [Manual search configuration](../splunk/artex-manual-searches.conf)

- [E1 · A web or database service starts a shell or utility](#e1)
- [E2 · A server creates a script in a web root](#e2)
- [E3 · A database service creates a shell process](#e3)
- [E4 · Server web traffic reaches a tunnel, webhook or literal IP](#e4)
- [E5 · A local file or new account carries an ARTEX marker](#e5)

<a name="e1"></a>

## E1 · A web or database service starts a shell or utility

Splunk CIM · Endpoint · Victim side

A web, application or database service directly starts a shell, downloader, interpreter or discovery utility. The parent-child pair and its timestamp provide a pivot from an unusual request to the receiving server.

**Required telemetry**

Process creation events in accelerated Endpoint.Processes with the server name and parent and child base image names. Scope the search to monitored application and database servers, especially for general-purpose Java and Node.js parents.

```spl
| tstats summariesonly=true count AS starts
    FROM datamodel=Endpoint.Processes
    WHERE Processes.parent_process_name IN ("w3wp.exe", "php-fpm", "php", "httpd", "apache2", "nginx", "java", "java.exe", "tomcat", "catalina.sh", "node", "node.exe", "mysqld", "mysqld.exe", "sqlservr.exe")
      AND Processes.process_name IN ("sh", "bash", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe", "curl", "curl.exe", "wget", "wget.exe", "python", "python.exe", "python3", "python3.exe", "whoami", "whoami.exe", "id", "net.exe", "net1.exe", "nltest.exe")
    BY Processes.dest Processes.parent_process_name Processes.process_name _time span=5m
| rename Processes.dest AS server Processes.parent_process_name AS parent Processes.process_name AS child
| table _time server parent child starts
```

**Investigate a match**

Open the EDR process tree to inspect the service identity, command line and child activity. Match the server and timestamp to request logs and ask the application owner about scheduled jobs.

**Interpretation**

Application jobs, backups and deployment tools can legitimately launch these children. This search sees the immediate parent. Use the full process tree to investigate launches through an intermediate process.

Adapted from Victim-side detection pack, E1.

<a name="e2"></a>

## E2 · A server creates a script in a web root

Splunk CIM · Endpoint · Victim side

A file-creation event places a server-side script or deployable Java archive under a common web directory.

**Required telemetry**

File creation events in accelerated Endpoint.Filesystem with action, dest, file_name and file_path. Compare the directory list with the actual deployment roots of your web applications.

```spl
| tstats summariesonly=true count AS creations min(_time) AS first_seen
    FROM datamodel=Endpoint.Filesystem WHERE Filesystem.action="created"
    BY Filesystem.dest Filesystem.file_path Filesystem.file_name
| rename Filesystem.dest AS server Filesystem.file_path AS path Filesystem.file_name AS filename
| eval normalized=lower(replace(path, "\\\\", "/"))
| where match(normalized, "/(wwwroot|htdocs|webapps|public_html|www)/") AND match(lower(filename), "[.](php|phtml|jsp|jspx|aspx|ashx|war)$")
| convert ctime(first_seen)
| table first_seen server path filename creations
```

**Investigate a match**

Inspect the file hash, creating process and deployment record. Check whether the service handles that file type and whether a request subsequently reached the new path.

**Interpretation**

A routine deployment creates many of these files. File creation alone leaves the file’s contents and execution status unresolved.

Adapted from Victim-side detection pack, E2.

<a name="e3"></a>

## E3 · A database service creates a shell process

Splunk CIM · Endpoint · Victim side

A SQL Server or MySQL service appears as the immediate parent of a shell on a monitored database host.

**Required telemetry**

Accelerated Endpoint.Processes with dest, parent_process_name and process_name. Parent and child should be base image names from a process-creation event.

```spl
| tstats summariesonly=true count AS launches min(_time) AS first_seen max(_time) AS last_seen
    FROM datamodel=Endpoint.Processes
    WHERE Processes.parent_process_name IN ("sqlservr.exe","mysqld","mysqld.exe")
      AND Processes.process_name IN ("cmd.exe","powershell.exe","pwsh.exe","sh","bash","dash")
    BY Processes.dest Processes.parent_process_name Processes.process_name
| rename Processes.dest AS server Processes.parent_process_name AS database_process Processes.process_name AS child
| convert ctime(first_seen) ctime(last_seen)
| table server database_process child launches first_seen last_seen
```

**Investigate a match**

Review the process tree, service identity and database audit trail. On SQL Server, look for configuration changes and identify the database principal that requested the operation.

**Interpretation**

Maintenance and backup jobs can launch a shell. Identifying the database feature and original caller requires matching audit records.

Adapted from Victim-side detection pack, E3.

<a name="e4"></a>

## E4 · Server web traffic reaches a tunnel, webhook or literal IP

Splunk · Egress proxy · Victim side

An application server makes an outbound web request to a destination classified as a tunnel or webhook, or uses a literal IP in the HTTP authority.

**Required telemetry**

Set the example proxy index and sourcetype to server-only outbound requests. Map src and dest_host to the originating server and the original authority hostname, with port and IPv6 brackets removed. Map your proxy’s category to tunnel or webhook for the category branch.

```spl
index=proxy sourcetype="server:egress" src=* dest_host=*
| eval authority=lower(dest_host), category=lower(coalesce(service_category,"unknown"))
| where in(category,"tunnel","webhook") OR cidrmatch("0.0.0.0/0",authority) OR cidrmatch("::/0",authority)
| stats count AS requests min(_time) AS first_seen max(_time) AS last_seen BY src authority category
| convert ctime(first_seen) ctime(last_seen)
| table src authority category requests first_seen last_seen
```

**Investigate a match**

Check destination ownership against application configuration and outbound policy. Pivot to connection timing, transfer size and the originating process using your existing logs.

**Interpretation**

Monitoring agents, approved integrations and internal services use these destinations. A proxy field holding a resolved IP for every hostname will make the literal-IP test meaningless.

Adapted from Victim-side detection pack, E4.

<a name="e5"></a>

## E5 · A local file or new account carries an ARTEX marker

Splunk · Endpoint and Windows audit · Victim side

An endpoint records a candidate filename or path from the pack, or Windows records the creation of an account bearing one of its probe names.

**Required telemetry**

Accelerated Endpoint.Filesystem creation events and, for the account branch, Windows Security 4720 events with TargetUserName and host. Adjust index=wineventlog to your Windows audit index.

```spl
| tstats summariesonly=true count AS matches min(_time) AS first_seen
    FROM datamodel=Endpoint.Filesystem WHERE Filesystem.action="created"
    BY Filesystem.dest Filesystem.file_name Filesystem.file_path
| rename Filesystem.dest AS system Filesystem.file_name AS name Filesystem.file_path AS path
| where like(lower(name),"artex-probe-%") OR like(lower(path),"%artx5v%")
| eval artifact="file"
| append [search index=wineventlog EventCode=4720 TargetUserName=*
    | eval name=lower(TargetUserName)
    | where name="artexprobe" OR like(name,"artex-probe-%")
    | stats count AS matches min(_time) AS first_seen BY host name
    | rename host AS system | eval artifact="account"]
| convert ctime(first_seen)
| table first_seen system artifact name path matches
```

**Investigate a match**

Verify the exact path or account in the original record. Identify the creating process or account administrator and compare the time against an approved test.

**Interpretation**

These names are leads. Local lab fixtures, reused names and unrelated matching path fragments can produce the same result.

Adapted from Victim-side detection pack, E5.
