# Knock Until It Breaks - Investigating a Crashing Web Service

**Difficulty: Intermediate · Environment: Linux analysis VM**

## Lab Objective

When a web service keeps crashing, is it a bug or an attack? In this lab, we’ll work from two short logs. We’ll look for patterns in the web traffic, build a theory about what caused them, and test it against what the server recorded. We’ll finish with a timeline and a handoff that separate what we know from what we suspect.

Corvina Supply is fictional. This lab uses laboratory telemetry created by Raven Tait and published by Splunk Attack Data. The records are unchanged, and the archive describes the source in `PROVENANCE.md`. [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)

## Lab Setup

We only need to do this once. In the Linux analysis VM, open a terminal and install **lnav**, a log viewer that runs in the terminal. It can filter logs, count activity over time, and place several logs on one timeline.

![Screenshot](images/Screenshot1.png)

```bash
cd ~/Downloads
curl -fL 'https://github.com/tstack/lnav/releases/download/v0.14.1/lnav-0.14.1-linux-musl-x86_64.zip' -o lnav.zip
unzip lnav.zip
sudo install lnav-0.14.1/lnav /usr/local/bin/
lnav -V
```

The last command should show `lnav 0.14.1`.

![Screenshot](images/Screenshot2.png)

Download the evidence using the direct link provided with the lab, then unzip it.

```bash
cd ~/Downloads
curl -fL 'https://github.com/PadeanuVlad1501/lab_script_repo/raw/refs/heads/main/IR/Node2Shell/Web_Service_Evidence.zip' -o Web_Service_Evidence.zip
unzip Web_Service_Evidence.zip
```

![Screenshot](images/Screenshot3.png)

Let’s confirm that our copy is intact. The archive includes a SHA-256 hash for each file, and every file should report `OK`.

```bash
cd ~/Downloads/Web_Service_Evidence
sha256sum -c SHA256SUMS
```

The last step teaches lnav how to read our two logs.

```bash
lnav -i lab_formats.json
```

![Screenshot](images/Screenshot4.png)

We’re ready to begin. Keep this terminal open, because we’ll start the analysis here.

## LAB 1 - Two Thousand Requests

### Lab 1 Objective

Corvina Supply runs a small Node.js service that receives product data from its partners. On **27 October 2026**, shortly before **18:00 UTC**, the operations team noticed that it kept crashing and restarting. No recent change explains it, so they’ve asked the security operations center, or SOC, to take a look.

We’re taking the handoff as analysts. A crash can come from a software bug, a partner’s broken integration, or someone trying to break in. Before we look at the server, let’s see what the traffic can tell us. **Does it look like normal use?**

### Open the Web Log

Our web records come from **Zeek**, a tool that watches network traffic and writes one record for each web request. It tells us what was requested, how much data was sent, and how the server answered. It doesn’t include the content of the request, so we’ll have to learn what we can from its size, timing and result. [Zeek HTTP log documentation](https://docs.zeek.org/en/master/logs/http.html)

Open the log in lnav:

```bash
cd ~/Downloads/Web_Service_Evidence
TZ=UTC lnav http.log
```

lnav opens at the end of the log. Press `g` to jump to the start.

![Screenshot](images/Screenshot5.png)

Each line is one request. From left to right, we see the time, the type of request, what it asked for, the server’s answer, and how many bytes were sent. The first line shows a request for `/health` that received `200`, which means success. Many services have a page like this, so that other systems can check whether they’re running.

These keys are all we need for now:

| Key | What it does |
|---|---|
| Arrow keys, Page Up, Page Down | Move through the log |
| `g` and `G` | Jump to the start or the end |
| `;` | Ask a question with SQL |
| `:` | Type a command, such as a filter, and press Enter |
| `i` | Switch between the log and a count of events over time |
| `Ctrl+X` | Run the SQL query you pasted |
| `q` | Go back, or leave lnav |

>[!IMPORTANT]
>Always start lnav with `TZ=UTC` in this lab. Without it, lnav may show our two logs on different clocks.

### Set the Scope

How many requests do we have, and what period do they cover? lnav can treat a log as a table and answer questions about it in SQL.

Press `;`, paste this query, and press **Ctrl+X** to run it. The result appears on the last line of the screen.

>[!TIP]
>Use **Ctrl+X** for every SQL query in this lab. The copy button can add an empty line at the end, and then Enter only starts another line. For short commands that start with `:`, type them yourself and press **Enter**.
>
>Queries only see the lines that your filters let through. If a query finds no rows or lines are missing, press `q` to return to the log, type `:reset-session`, and press **Enter** to clear every filter.

```sql
SELECT count(*) AS total, min(log_time) AS first, max(log_time) AS last FROM zeek_http
```

![Screenshot](images/Screenshot6.png)

![Screenshot](images/Screenshot7.png)

We have **1,994 requests** between **17:08:07 and 17:58:20 UTC**. Who sent them? Press `;` again, paste the next query, and press **Ctrl+X**:

```sql
SELECT "id.orig_h", "id.resp_h", "id.resp_p", count(*) AS total FROM zeek_http GROUP BY 1, 2, 3
```

![Screenshot](images/Screenshot8.png)

The field `id.orig_h` is the sender and `id.resp_h` is the receiver. All 1,994 requests went from **172.17.0.1** to our service at **172.17.0.2**, port **3000**.

Before we call that address our suspect, look at its range. Docker often uses `172.17.0.0/16` for its containers, and `172.17.0.1` is usually the machine that hosts them. Requests from elsewhere can appear to come from that address. We can say where Zeek saw the requests come from, but **not who sent them**.

### Separate the Requests

With only one source address, we need another way to tell the requests apart. What did they ask for, and how did the server answer?

```sql
SELECT method, uri, status_code, count(*) AS total FROM zeek_http GROUP BY 1, 2, 3
```

![Screenshot](images/Screenshot9.png)

| Request | Answer | Count |
|---|---|---:|
| `GET /health` | `200` | 1,921 |
| `POST /api/v1/import` | `400`, the server rejected the request | 13 |
| `POST /api/v1/import` | `NULL`, no answer recorded | 60 |

Every health check succeeded. **Not one of the 73 imports did.** The server rejected 13 of them, and for the other 60, Zeek didn’t record an answer at all.

That’s an important difference. A rejected request means the service was running well enough to refuse it. A missing answer could mean that the service stopped before it could reply, but it could also be a gap in the capture. We’ll need the server’s own records to tell which.

### Follow the Activity Over Time

A partner’s scheduled upload would usually follow a regular timetable. Is that what we have? Press `q` to return to the log. To keep only the imports, type `:filter-in POST` and press **Enter**.

![Screenshot](images/Screenshot10.png)

Now press `i` to count the events over time, and press `z` once to zoom in until each row covers one minute.

![Screenshot](images/Screenshot11.png)

The imports come in bursts. There are 8 at **17:08**, then none for about 40 minutes. They return at **17:49** and **17:54**, and from **17:56 to 17:58** we see 42 more. The breaks get shorter, and the activity ends around the time the team noticed the crashes.

Someone, or something, kept coming back to a request that never worked.

### Question the Health Checks

It would be easy to ignore the 1,921 health checks, since they all succeeded. Monitoring tools send requests like these all the time, often every few seconds. Do ours look like that?

Press `i` to return to the log. To remove the filter, type `:delete-filter POST` and press **Enter**.

![Screenshot](images/Screenshot12.png)

Then jump to the start of the busiest minute. Type `:goto 2026-10-27 17:57:00` and press **Enter**.

![Screenshot](images/Screenshot13.png)

Compare the times on the left. The health checks arrive about **50 milliseconds apart**, close to 20 every second. That isn’t ordinary monitoring, and no person clicks that fast. We’re looking at a script.

Now find the import at **17:57:01.076**. The health checks stop. The next one appears at **17:57:02.061**, almost a full second later, and then they return at full speed.

![Screenshot](images/Screenshot14.png)

Why would a script ask “are you running?” 20 times a second? One possible reason is that it had just sent something that stopped the service, and it was **waiting for it to come back**.

### Form a Theory

Let’s put together what we’ve seen and consider what could explain it.

| What we saw | Broken integration | Deliberate activity |
|---|---|---|
| 73 imports, none successful | Possible | Possible |
| Bursts with shorter and shorter breaks | Possible, if it retries | Possible, if someone is adjusting an attack |
| About 20 health checks a second | Unusual | Fits a script that watches for a restart |

Both explanations are still open, and that’s fine. A useful theory is one that we can test. A broken integration would usually **send the same data again**. Someone looking for a way in would **change something and watch what happens**.

In the next lab, we’ll compare the import requests with each other and find out which of the two we have. Press `q` to leave lnav.

### Try It Yourself

Two of the 1,994 requests don’t match the others. Write a query that groups the requests by `host` and `user_agent` to find them, then display their times. When were they sent, and what does the `host` value suggest about where they were sent from?

## LAB 2 - The Script Behind the Traffic

### Recap of Lab 1

Corvina Supply’s product import service kept crashing shortly before 18:00 UTC on 27 October 2026. In the web log, we found 1,994 requests from a single address. Of these, **73 were imports, and none succeeded**. The server rejected 13 with a `400`, and 60 have no recorded answer. Between them, a script asked `/health` about 20 times a second, as if it was waiting for the service to come back.

### Lab 2 Objective

We ended with two explanations. A broken integration would usually send the same data again. Someone looking for a way in would change something and watch what happens. **Which one do our imports look like?**

### Compare the Imports

Zeek didn’t record what the imports contained, but it did record how much was sent. If they all carried the same data, they would all be the same size. Open the web log:

```bash
cd ~/Downloads/Web_Service_Evidence
lnav -i lab_formats.json
TZ=UTC lnav http.log
```

>[!TIP]
>The second line loads our log formats again, in case the VM was reset since the last lab. If a query ever fails with `no such table: zeek_http`, leave lnav, run that line, and open the log again.

Press `;`, paste this query, and press **Ctrl+X** to group the imports by size and answer.

```sql
SELECT request_body_len, status_code, count(*) AS total FROM zeek_http WHERE method = 'POST' GROUP BY 1, 2
```

![Screenshot](images/Screenshot15.png)

| Size in bytes | Answer | Imports |
|---:|---|---:|
| 2,685,188 | `NULL`, no answer | 1 |
| 23,068,949 | `NULL`, no answer | 13 |
| 23,069,983 | `NULL`, no answer | 46 |
| 23,069,983 | `400`, rejected | 13 |

There are four rows but only three sizes, because 23,069,983 appears twice, once for each kind of answer. Two of the sizes are about **23 MB** and differ by only 1,034 bytes. The third was used once. Every rejected request has the same size, **23,069,983 bytes**. Let’s call that one the main request, and the slightly smaller one the variant.

So the data did change. When did the sender decide to change it?

### Watch the Sender React

Press `q` to return to the log. Type `:filter-in POST` and press **Enter** to keep only the imports, then press `g` to go to the start.

![Screenshot](images/Screenshot16.png)

Look at the import at **17:08:10.568**. The server rejects it with a `400`. The next import arrives 0.8 seconds later, and it’s the **variant**. After that, the sender goes back to the main request.

Is that a coincidence? We can check every import at once. In SQL, `lead()` reads a value from the next row, so this query shows what the sender did after each answer.

```sql
SELECT status_code, next_size, count(*) AS total FROM (SELECT status_code, lead(request_body_len) OVER (ORDER BY log_time) AS next_size FROM zeek_http WHERE method = 'POST') GROUP BY 1, 2
```

![Screenshot](images/Screenshot17.png)

| After this answer | The next import was | Times |
|---|---|---:|
| `NULL`, no answer | Nothing, this was the last import | 1 |
| `NULL`, no answer | The variant, 23,068,949 bytes | 1 |
| `NULL`, no answer | The main request, 23,069,983 bytes | 58 |
| `400`, rejected | 2,685,188 bytes | 1 |
| `400`, rejected | The variant, 23,068,949 bytes | 12 |

The pattern is very clear. After a rejection, the sender **changed the request all 13 times**. When there was no answer, it went back to the main request 58 times out of 59.

This script isn’t just repeating an upload. **It reads the server’s answer and chooses what to send next.**

### Update the Theory

A broken integration has no obvious reason to behave like this. It might retry, but we wouldn’t expect it to send something different within a second of every rejection, 13 times out of 13. Our evidence now points toward **deliberate testing of the service**.

“Deliberate” doesn’t have to mean “malicious”. A developer’s test tool or an approved security test could look the same in this log. We’ll keep that possibility open and ask the team about it.

A good theory also makes predictions. If the sender was trying to break the service, the server’s own log should show the following:

| Prediction | What would prove us wrong |
|---|---|
| The service crashes shortly after an import with no answer | The service keeps running normally |
| The service doesn’t crash after a `400` | Crashes follow rejected imports too |
| A new process starts after a crash | The same process answers before and after |

In the next lab, we’ll open the server’s log and test all three. Before you leave, press `q` to return to the log, type `:reset-session` to clear the filter, press **Enter**, and press `q` again.

### Try It Yourself

One import has a size that appears only once, 2,685,188 bytes. Find out when it was sent and what the server answered to the import just before it. Does it follow the same rule as the others?

## LAB 3 - From Crash to Command

### Recap of Lab 2

We compared the 73 imports and found a script that reacts to the server. After each `400`, it changed the request. When there was no answer, it almost always returned to the main request of 23,069,983 bytes. That looks like deliberate testing, so we predicted that the service crashes after unanswered imports, that it doesn’t crash after rejected ones, and that a new process starts after a crash.

### Lab 3 Objective

So far, we’ve only seen the service from the outside. Now we’ll look at what happened inside. **Did the imports crash the service, and did they do anything else?**

### Read the Server’s Log

Our second log, `audit.log`, comes from **Linux Audit**, which records security-related activity on the system. This time, we’ll open both logs together. lnav places them on one timeline.

```bash
cd ~/Downloads/Web_Service_Evidence
lnav -i lab_formats.json
TZ=UTC lnav http.log audit.log
```

The Audit log is small, so let’s view all of it as a table. Press `;`, paste the query, and press **Ctrl+X**.

```sql
SELECT log_time, audit_type, pid, ppid, comm, sig FROM linux_audit
```

![Screenshot](images/Screenshot18.png)

We have seven records of two types.

- **`ANOM_ABEND`** means that a program ended abnormally. The value `sig=11` is a **segmentation fault**, which happens when a program tries to use memory it isn’t allowed to use. Here, the program is Node.js, and it crashed **four times**.
- **`SYSCALL`** records in this log show a program being started. There are three, `node`, `id`, and `node` again.

The first record is from **17:58:09**, but the imports began at 17:08. We can only test our predictions on the last 12 seconds of activity. We’ll have to say that in our report.

### Put Both Logs on One Timeline

Press `q` to return to the log. Type each of these commands and press **Enter**:

1. `:filter-in POST|type=` keeps the imports and the Audit records, and hides the health checks.

![Screenshot](images/Screenshot19.png)

![Screenshot](images/Screenshot20.png)

2. `:goto 2026-10-27 17:58:09` jumps to the first crash.

![Screenshot](images/Screenshot21.png)

>[!TIP]
>The bar at the bottom should say **1921** lines not shown. If it says 1928, the Audit records are hidden too. Type `:reset-session`, press **Enter**, and type the filter again by hand.

Now we can see both sides of the activity. Let’s match each import with what happened next.

| Import | Request | Answer | What the server recorded | Delay |
|---|---|---|---|---:|
| 17:58:09.224 | Main | None | Crash, PID 125461 | 0.72 s |
| 17:58:13.277 | Main | `400` | Nothing | |
| 17:58:14.122 | Variant | None | Crash, PID 125470 | 0.49 s |
| 17:58:14.934 | Main | `400` | Nothing | |
| 17:58:15.745 | Variant | None | Crash, PID 125479 | 0.50 s |
| 17:58:16.628 | Main | None | Crash, PID 125492 | 0.72 s |
| 17:58:20.687 | Main | None | **`/usr/bin/id` runs, PID 125501** | **0.72 s** |

Our predictions hold for this window. The first four unanswered imports each led to a crash in less than a second, and the two rejected ones didn’t. Each crash has a new process ID, so the service had been restarted in between.

The delays tell us even more. After the main request, the crash comes at about **0.72 seconds**. After the variant, it comes at about **0.5 seconds**. Such regular timing makes it hard to believe that the crashes and the imports are unrelated.

### The Import That Didn’t Crash

Look at the last import, at **17:58:20.687**. It’s the main request again, so we’d expect a crash about 0.72 seconds later. Something does happen after 0.72 seconds, but **it isn’t a crash**. The server runs `/usr/bin/id`.

`id` is a small Linux command that shows which user account is being used. It’s harmless, but it’s also one of the first things people run to check that they can execute commands on a system. A product import has no obvious reason to run it.

Now follow **PID 125501**. At 17:58:17 it starts as `node`, our web service. At 17:58:21, the same process runs `id`. On Linux, a process can replace its program with another one and keep its number. So `id` wasn’t started next to the web service. **The web service itself turned into `id`.**

That also explains the last record. Once `id` took its place, the service was gone, and a new `node` process, PID **125509**, started 6 milliseconds later.

### Decide What We Can Claim

A program ran inside the web service that shouldn’t have been there. That moves us from a service that crashes to **suspected remote code execution**, where someone on the network can make a server run commands of their choice.

How strong is the link between the last import and `id`? The size, the timing and the process all fit. What we don’t have is the content of the import, so we can’t show the instruction itself. We’ll call the link **very likely**, but not proven.

What could the command do? Let’s check which permissions the process had. Press `;`, paste this query, and press **Ctrl+X**.

```sql
SELECT log_time, pid, uid, comm, extra FROM linux_audit WHERE pid = 125501
```

![Screenshot](images/Screenshot22.png)

Both rows have the same process ID, first as `node` and then as `id`. The `uid` is **1000**, an ordinary account and not root. The `extra` column contains `docker-default`, a security profile that Docker applies to containers. That’s good news, because the command ran **with limited permissions, inside a container**.

In the last lab, we’ll put everything together and decide what the team should do. Before you leave, press `q` to return to the log, type `:reset-session` to clear the filter, press **Enter**, and press `q` again.

### Try It Yourself

Look at the `ppid` column in the table of Audit records. What do the three program starts have in common, and what could that tell us about how the service comes back after a crash?

## LAB 4 - Assessing the Incident

### Recap of Lab 3

We placed the web log and the Audit log on one timeline. In the last 12 seconds, four unanswered imports were each followed by a Node.js crash. The fifth was different. After the same 0.72 seconds, the web service process, PID **125501**, ran `/usr/bin/id`. It had the permissions of an ordinary account, inside a container.

### Lab 4 Objective

We know enough to act, but not enough to explain everything. **What happened, how sure are we, and what should the team do next?**

### Reconstruct the Timeline

Before we write the timeline, let’s see all the activity in one view. Open both logs:

```bash
cd ~/Downloads/Web_Service_Evidence
lnav -i lab_formats.json
TZ=UTC lnav http.log audit.log
```

Press `i` to count the events over time, then `z` once so that each row covers one minute.

![Screenshot](images/Screenshot23.png)

The bursts from Lab 1 are here, and now the last row, **17:58**, also shows **4 errors**. Those are the four crashes. Let’s add the details. All times are UTC on **27 October 2026**.

| Time | What happened | Where we saw it |
|---|---|---|
| 17:08:08 | The first import arrives. The first burst has 8. | Zeek |
| 17:49 to 17:54 | Two more bursts, 23 imports in total | Zeek |
| 17:56 to 17:58 | The last and largest wave, 42 imports | Zeek |
| 17:58:09 to 17:58:17 | Node.js crashes four times, each time after an unanswered import | Zeek and Audit |
| 17:58:17.485 | The service starts again as PID 125501 | Audit |
| 17:58:20.687 | The last import arrives | Zeek |
| 17:58:21.405 | PID 125501 runs `/usr/bin/id` | Audit |
| 17:58:21.411 | A new `node` process starts, PID 125509 | Audit |

From the first import to the command, it took about **50 minutes and 72 more attempts**. The sender kept trying, and left a trail that could have been noticed much earlier.

### Separate Facts from Assumptions

How much of the activity can we really see? Press `i` to return to the log, then press `;`, paste this query, and press **Ctrl+X** to compare what the two logs cover.

```sql
SELECT 'web' AS source, count(*) AS records, min(log_time) AS first, max(log_time) AS last FROM zeek_http UNION SELECT 'audit', count(*), min(log_time), max(log_time) FROM linux_audit
```

![Screenshot](images/Screenshot24.png)

The web log covers **50 minutes**, but the Audit log covers only the **last 12 seconds**. For most of the activity, we know what was sent but not what it did to the server. That limits what we can claim.

| We know | We suspect | We don’t know |
|---|---|---|
| The sender changed its request after every `400`. | It was a script built to break the service. | Who was behind it, and where it really came from. |
| Node.js crashed four times after unanswered imports. | The earlier unanswered imports caused crashes too. | What happened on the server before 17:58:09. |
| The web service process ran `id`. | The last import made it do so. | What the import contained. |
| It ran with ordinary permissions. | It was a test before a larger attack. | What happened after 17:58:21. |

### Challenge the Conclusion

Before we report an incident, let’s try to prove ourselves wrong. Which answers would change our conclusion?

| Question for the team | If the answer is yes |
|---|---|
| Was a security test planned for that day? | The activity may be authorized. We still need to fix the weakness. |
| Does the import service ever run `id` itself? | The command may be normal, and the crashes need another explanation. |
| Did other imports of this size succeed on other days? | Large uploads may be normal, and the content matters more than the size. |

None of these is a reason to wait. Until we have the answers, we treat it as a real incident.

### What Was Really Behind It?

Our evidence comes from a laboratory test, so we can compare our conclusion with the publisher’s. Splunk describes it as code execution through Brotli in Node.js, using **Node2Shell**. Brotli is a compression format, and Node.js includes a decoder for it. On 21 October 2026, the Node.js project fixed a flaw in that decoder, **CVE-2026-111497**. Specially prepared compressed data can corrupt the memory of the process, which can lead to a crash or to code execution. [Splunk Attack Data](https://research.splunk.com/attack_data/93609358-b616-40f2-98dd-2b44bfe30f7c/) · [Node.js security release](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases)

That fits what we saw, many crashes and then a command. We couldn’t have named the flaw from our logs, because they don’t show the content of the imports or the Node.js version. In a real case, the version is the first thing we’d check.

### Contain and Recover

- **Contain.** Block access to `/api/v1/import` and isolate the container. Don’t delete it, because its files would be lost.
- **Preserve.** Save a copy of the container, the full Audit and proxy logs, and any network capture that includes the content of the imports.
- **Recover.** Update Node.js to **22.23.4, 24.22.1, 26.12.1** or a later release in the same line. Rebuild the container from a trusted image, and change any passwords or keys the service could read.
- **Improve.** Set an alert for repeated crashes and for commands started by the web service. Either one would have revealed this activity.

### Final Incident Assessment

Our last task is the handoff, a short message that gives the next analyst everything they need to continue.

**Try it yourself first.** Before reading our version, write your own in four or five sentences. Say what happened, how sure you are, what’s missing, and what should happen next. Then compare the two.

> **SOC handoff - Corvina Supply, product import service.** On 27 October 2026, between 17:08 and 17:58 UTC, a script sent 73 import requests to the Node.js service at 172.17.0.2:3000. None succeeded, and the script changed its request each time the server rejected one. In the last 12 seconds, Node.js crashed four times after unanswered imports. At 17:58:21.405, 0.72 seconds after the final import, the service process (PID 125501) ran `/usr/bin/id` with ordinary permissions inside a container. We’re treating this as suspected remote code execution, very likely caused by the final import. The source address, 172.17.0.1, may belong to the Docker host, so the original sender is unknown. We have no server records from before 17:58:09 or after 17:58:21, and no copy of the import content. Block the import endpoint, isolate and preserve the container, find the original source in the proxy logs, and check the Node.js version against the October 2026 security release.

We started with a service that kept crashing. By questioning what looked like noise, testing a theory against a second source, and noticing the one request that broke the pattern, we found out that the crashes were only the beginning.
