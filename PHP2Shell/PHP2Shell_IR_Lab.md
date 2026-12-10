# The Uninvited Guest - Investigating a Corporate PHP Web Server Compromise

**Intermediate · Approximately 40 minutes · Linux analysis VM**

## Lab Objective

When a web team reports suspicious traffic, how do we decide whether it’s a security incident? In this lab, we’ll follow a short packet capture into Apache and PHP logs, then check what ran on the Linux server. We’ll use those records to build a timeline and hand off what we know, what we suspect, and what the next analyst should investigate.

Northstar Freight is fictional. This lab uses an adapted copy of the public A01 honeypot evidence from 0x4D31’s *Honeypot Datasets & Reports*. The archive includes the pinned source revision and describes the publisher’s substitutions and classroom redactions in `PROVENANCE.md`. [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/)

## Downloading the Evidence

In the Linux analysis VM, open a terminal:

![Screenshot](images/Screenshot1.png)

Run the download command using the direct link provided with the lab. Unzip the archive. 

```bash
cd ~/Downloads
curl -fL "https://data.bhislabs.com/PHP2Shell_Evidence.zip" -o PHP2Shell_Evidence.zip
unzip PHP2Shell_Evidence.zip
```

Open **Downloads** in the file manager and open the extracted `PHP2Shell_Evidence` folder. 

![Screenshot](images/Screenshot2.png)

Now that we have the evidence on our analysis VM, we're ready to begin investigating the suspicious activity reported by Northstar Freight's web operations team.

## LAB 1 - A Concerning Report

### Lab 1 Objective

Northstar Freight’s web operations team has flagged unusual activity involving an Internet-facing Linux server running Apache and PHP. We’re taking the handoff as analysts in the security operations center, or SOC. 

Our job is to work out whether the activity affected the server and what response the evidence justifies.

The team has made a packet capture, web logs and host telemetry available for review. Each gives us a different view of the same incident window. Let’s start with the network traffic so we know which exchange to look for in the logs.

### Investigate the Network Capture

In the terminal, under **~/Downloads/PHP2Shell_Evidence** open the .pcap file using wireshark:

```bash
cd ~/Downloads/PHP2Shell_Evidence
wireshark traffic.pcap
```

![Screenshot](images/Screenshot3.png)

A packet capture records the traffic visible to the sensor during a particular period. Before we follow a request, let’s see how much of the activity the capture covers. 

Set **View > Time Display Format > UTC Date and Time of Day**, and open **Statistics > Capture File Properties**. Scroll down to the *Statistics* section.

![Screenshot](images/Screenshot4.png)


![Screenshot](images/Screenshot5.png)

We have **4,800 packets** over **9.064425 seconds**. To mark the edges of that window, close the dialog and apply the filter `frame.number == 1 || frame.number == 4800`. 

![Screenshot](images/Screenshot6.png)

The two records bracket **15:35:32.793130 to 15:35:41.857555 UTC on 24 October 2026**. Keep those bounds in mind when we compare the capture with the host logs later.

Who was communicating with Northstar Freight’s web server? Clear the filter and open **Statistics > Endpoints > IPv4**. Leave name resolution off so the addresses remain easy to match across sources.

![Screenshot](images/Screenshot7.png)

We see two addresses. To tell which one is serving HTTP, close the dialog and apply `tcp.dstport == 80`. The matching packets run from the client, `203.0.113.10`, to the server, `192.0.2.11`. 

![Screenshot](images/Screenshot8.png)

Now that we know the peers, let’s see which exchange deserves a closer look. Clear the filter, open **Statistics > Conversations > TCP**. This groups packets into exchanges between address-and-port pairs, giving us a way to compare six conversations at a glance.

![Screenshot](images/Screenshot9.png)

One exchange stands out. Client port **38108** accounts for about **35 MB** of recorded traffic, mostly sent to the server. That figure includes traffic in both directions and protocol overhead. A large transfer is a useful lead, so let’s see what HTTP can tell us about the exchange.

To compare the first visible HTTP packets with the log timestamps later, we need the time each message starts. Close the dialog, select any TCP packet, right-click **Transmission Control Protocol** in the Packet Details pane, and under Protocol Preferences, uncheck Allow subdissector to reassemble TCP streams. 

![Screenshot](images/Screenshot10.png)

Apply the following filter to see the request and response starts together.

```wireshark
http.request.method || http.response.code
```

![Screenshot](images/Screenshot11.png)

Six POSTs and four HTTP 200 response starts are visible. On port **38108**, frame **362** begins the POST at **15:35:34.205332 UTC**. Frame **3491** begins the response at **15:35:36.614875 UTC**. Keep those times for our next pivot. A status of 200 tells us how HTTP reported the response. We still need evidence of what the application did, and the outcome of requests without a visible response stays open.

What can we tell about how the client sent the data? To compare two requests, apply:

```wireshark
frame.number == 362 || frame.number == 4000
```

Select frame **362**, and expand **Hypertext Transfer Protocol** in Packet Details. Look for `Content-Type` and `Transfer-Encoding`, then select frame **4000** and compare its headers.

![Screenshot](images/Screenshot12.png)

![Screenshot](images/Screenshot13.png)

Both requests advertise `multipart/form-data`, a format commonly used for forms and uploads. Frame 362 sends data in chunks that carry their own lengths. Frame 4000 declares a single `Content-Length` of **279,369 bytes**. Across the six POSTs, two are chunked and four declare a content length.

Did the server handle these requests as we’d expect? The shorter response in frame **354** gives us a place to start. 

Apply `frame.number == 354` and expand **Hypertext Transfer Protocol** and **Line-based text data**.


```wireshark
frame.number == 354
```

![Screenshot](images/Screenshot14.png)

The response is `200 OK` with a 149-byte `text/html` body, yet that body contains a PHP memory exhaustion message. We have a concrete reason to check what Northstar Freight’s application logged. The start-line view shows the 38108 status, but its oversized header spans many packets and some fields are unavailable in this view. The server-side records are our next stop.

>[!TIP]
>If your HTTP rows differ from the screenshot, recheck the TCP preference and confirm that the display filter matches the one above.

## LAB 2 - Behind the Request

### Recap of Lab 1

We’ve found six POSTs, a high-volume exchange on port 38108, and a PHP error inside a response marked 200. We still need to learn what the service made of the high-volume request. Apache’s access log gives us a way to match what the network saw with what the server recorded.

### Investigate Apache Access Logs

Open `web.jsonl` in the text editor:

![Screenshot](images/Screenshot15.png)

Use **Find** *(Ctrl+f)* for `38108`. JSON Lines, or JSONL, stores one record per line. 

Match the client address and port in `peerIp` and `peerPort` with the network view, and check that `localPort` is **80**. You should see a `POST` over `HTTP/1.1` with status **200**. Apache records it at **15:35:34.205642 UTC**, 310 microseconds after the POST start in frame 362. The matching addresses, ports, method and close timing let us connect the two records.

![Screenshot](images/Screenshot16.png)

### Investigate Abnormal Application Behaviour

Now we can ask what made this exchange unusual from the application’s point of view. In that same record, find `respBytes`, `setCookie` and `setCookieRedaction`.

![Screenshot](images/Screenshot17.png)

Apache records **1,599 response bytes**. Separately, `setCookieRedaction` records **1,662,470 encoded bytes** and **819,200 decoded bytes** for the redacted `PHPSESSID` value. A session cookie normally carries a small identifier that lets a site recognize requests from the same session. A value this large is consistent with memory disclosure, where a server unintentionally returns data held in memory. The body size and cookie lengths measure different parts of the response.


### Investigate PHP Runtime Logs

What was PHP doing around that response? 

The PHP runtime log records warnings and fatal errors from the software that handles PHP requests. Open `php-error.log` and find the three warnings at **15:35:36 UTC**.

![Screenshot](images/Screenshot18.png)

![Screenshot](images/Screenshot19.png)

PHP reports that the session ID is too long or contains disallowed characters, followed by failures to read and write session data. The 38108 response starts in the same recorded second. That puts the warnings in the right window for our investigation, though the log’s whole-second timestamps leave their exact order relative to the response unresolved.

The surrounding fatal errors show that PHP hit its **134,217,728-byte** memory limit (128 MiB) at **15:35:33**, **15:35:37** and **15:35:40 UTC**. The first entry reports the same failed 4,096-byte allocation we saw in frame 354. **Between the packet and the log, we now know that PHP struggled to handle requests during this window**.

### Understanding PHP2Shell

Why does this pattern matter? PHP2Shell is the name for two PHP runtime vulnerabilities that can allow remote code execution without authentication. In this context, that means a remote party can cause code of their choosing to run with privileges available to the web service. **CVE-2026-109618** involves invalid request state after PHP runs out of memory. **CVE-2026-109619** involves a worker trying to use memory after PHP has freed it. The initial upstream fixes were **8.2.35**, **8.3.36**, **8.4.27** and **8.5.12** for the respective release branches.  [PHP security advisory](https://www.php.net/archive/2026.php#2026-10-21-5) · [CVE-2026-109618](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w) · [CVE-2026-109619](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)

The cookie anomaly and runtime errors give us grounds to investigate PHP2Shell. To establish whether anyone ran code on Northstar Freight’s server, we need evidence from the host itself.

## LAB 3 - An Unexpected Footprint

### Recap of Lab 2

We matched the high-volume POST to an Apache access record and found signs consistent with memory disclosure. PHP also reported problems during the same window. We still need to answer the question behind the handoff. Did the web service run anything unexpected?

### Understanding Tetragon Telemetry

The web logs tell us about requests. Tetragon lets us look at what Linux observed on the host. It monitors selected activity in the kernel, the part of Linux that manages processes and other system resources.

Open `tetragon.jsonl` in the editor and search for `"process_exec"` to find records of programs starting. Each record includes the program and the parent process associated with its launch.

![Screenshot](images/Screenshot20.png)

![Screenshot](images/Screenshot21.png)

### Investigate Process Execution Events

To see what launched each program, we’ll compare the child and parent records. Run this from the evidence directory. It selects the two execution events and shows their timestamps, executable paths, process IDs and execution identities, along with the user ID of each child.

```bash
cd ~/Downloads/PHP2Shell_Evidence

jq -c 'select(.process_exec) |
  {time,
   process: (.process_exec.process | {binary,pid,uid,exec_id,parent_exec_id}),
   parent: (.process_exec.parent | {binary,pid,exec_id})}' tetragon.jsonl
```

![Screenshot](images/Screenshot22.png)

In the editor, we can make the same comparison with word wrap enabled. Use **Find** for `"process_exec"`, then find the `process` and `parent` objects in each matching record. Compare the child’s `parent_exec_id` with the parent’s `exec_id`, and read `binary`, `pid` and `uid` in the child object. Command arguments are masked in the classroom evidence.

![Screenshot](images/Screenshot23.png)

At **15:35:38.673197428 UTC**, Apache PID **394576** is the parent of `/bin/sh`, PID **395770**. The shell’s `parent_exec_id` matches Apache’s execution identity, **e01**. In the next record, the shell’s identity **e04** is the parent of `/usr/bin/id`, PID **395771**. That utility reports user and group identity when run. The event shows that it ran, and its output is outside this slice.

A PID is a process number that Linux can reuse. Execution identities let us link particular process instances, even when comparing records from different moments. The UID identifies the user account a process runs under. Here, both the shell and `id` ran as **UID 33**, in the web service’s context. An Apache worker launching a shell and then an identity utility is significant on its own. Can we tie the worker to the traffic we’ve been investigating?

### Confirm the Compromise

A `tcp_close` event records a connection closing, including the peer and the process associated with the close. Use this selection in the terminal to put the peer address, port and worker execution identity side by side.

```bash
cd ~/Downloads/PHP2Shell_Evidence

jq -c 'select(.process_kprobe.function_name == "tcp_close") |
  {time, worker: .process_kprobe.process.exec_id,
   peer: (.process_kprobe.args[0].sock_arg | {daddr,dport})}' tetragon.jsonl
```

![Screenshot](images/Screenshot24.png)

In the editor, search for `"tcp_close"` and compare the three matching records. Read `process.exec_id` for the worker and `daddr` and `dport` inside `sock_arg` for the client address and port.

![Screenshot](images/Screenshot25.png)

The three closes all point to **e01**, the same Apache worker that launched the shell. The peer address and ports **54952**, **38108** and **38122** match earlier access records. Apache logs those requests under PID **31**, while Tetragon records the worker in a different PID view. Matching the peer and timing across sources, then matching execution IDs within Tetragon, is what connects these observations.

We’ve linked the worker to earlier client traffic. Now let’s compare the shell timestamp with the request just before it. 

Return to Wireshark and apply `tcp.port == 38126 && (http.request.method || http.response.code)`.

![Screenshot](images/Screenshot26.png)

Frame **4164** begins the POST at **15:35:38.310291 UTC**, about **363 ms** before the shell starts and after the last socket close we matched to the worker. That makes this POST our strongest candidate. We have no matching access entry or socket-close event for port 38126 in the selected records, so the timing supports an association without establishing which request caused execution.

We can now establish that Apache launched a shell in the web service’s context. The unexpected lineage and its timing give us grounds to treat the server as compromised. The exact mechanism and individual CVE remain unresolved. Our next question is what this means for Northstar Freight.

## LAB 4 - Assessing the Damage

### Recap of Lab 3

We’ve established execution under the web service’s UID and identified the most plausible associated request. That is enough to start incident response. To judge the impact and decide what to collect next, let’s place those events alongside the Apache and PHP diagnostics.

### Reconstruct the Incident Timeline

We’ve seen what ran. Did Apache record a disruption at about the same time? Open `apache-error.log` in the editor and look for the two `AH00051` notices.

![Screenshot](images/Screenshot27.png)

Apache records workers **31** and **34** exiting with segmentation fault, signal **11**. To see how those exits fit with the network and process evidence, put the records on one timeline. The packet times show microseconds and the process records show nanoseconds. The PHP warnings only show whole seconds, and the Apache exit messages omit a timezone. We’ll align their wall times with UTC for this comparison and label that assumption in our notes.

| Time (UTC unless noted) | Evidence | What it establishes |
|---|---|---|
| 15:35:34.205332 and 15:35:34.205642 | PCAP frame 362 and Apache access JSON | POST on 38108 and matching access record with oversized cookie metadata. |
| 15:35:36, whole second | PHP runtime log and PCAP frame 3491 at 15:35:36.614875 | Three PHP startup warnings and the HTTP 200 start fall within the same recorded second. Their exact order is unresolved. |
| 15:35:38.310291 | PCAP frame 4164 | The POST on 38126 begins. Its relationship to the shell is inferred. |
| 15:35:38.673197428 and 15:35:38.674720187 | Tetragon execution events | Apache starts the shell, then the shell starts the identity utility under UID 33. |
| 15:35:39.379473, Apache wall time | Apache error log | Child PID 31 exits on signal 11. |
| 15:35:42.383931, Apache wall time | Apache error log | Child PID 34 exits on signal 11. On the UTC alignment, this is after the capture ends at 15:35:41.857555. |

### Observable Impact

The timeline gives us two direct findings. Execution under the web service’s UID was observed, and two workers exited abnormally. The second exit falls outside the capture window on our UTC alignment. Apache also mentions a possible core dump. We’d need host storage or core-dump records to confirm one, and service monitoring to assess whether the worker failures caused downtime.

One remaining host event is worth checking before we assess impact. Find `security_file_permission` in `tetragon.jsonl`: 

![Screenshot](images/Screenshot28.png)

At **15:35:38.676212687 UTC**, the kernel recorded a permission check associated with `/usr/bin/id`, execution identity **e05**. Establishing a write or lasting change would take separate filesystem evidence.

The cookie length and runtime context still support suspected memory disclosure. With this short HTTP capture and the selected host events, we have no basis to determine what data may have been exposed or whether the incident involved persistence, privilege escalation, lateral movement or exfiltration.

### Containment and Remediation

Containment limits further harm while we find out how far the incident went. For Northstar Freight, we’d isolate the affected host from public traffic, keep a controlled channel for responders, and preserve the captures, logs and host state before rebuilding. Wider network records, process history and filesystem and identity records would help us look for follow-on activity. We’d also check other exposed servers for the same symptoms and unusual process ancestry.

Remediation addresses the cause and restores a system we can trust. Review the credentials, tokens and sessions available to the service, then decide which to rotate or invalidate based on the scope. Verify the installed PHP package against the vendor advisory, apply the appropriate update and recover from a trusted image and verified application files. Before restoring public access, test the service in isolation and monitor for fresh PHP errors, anomalous traffic and unexpected child processes. [PHP security advisory](https://www.php.net/archive/2026.php#2026-10-21-5)

### Final Incident Assessment

> **SOC handoff - Northstar Freight web service.** Apache spawned a shell and that shell ran an identity utility under UID 33. Treat the host as compromised. The POST on client port 38126 is the strongest candidate associated with the execution, based on timing and the worker’s earlier connections. The 38108 exchange shows signs consistent with memory disclosure of unknown contents, and Apache logged two worker crashes. Exact CVE attribution and broader impact remain open. Isolate the service, preserve host evidence, and obtain wider network, process and filesystem records to scope the incident and guide recovery.
