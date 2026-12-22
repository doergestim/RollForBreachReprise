# A Question of Privilege - Investigating Suspicious Linux Endpoint Activity

**Difficulty: Beginner · Environment: Linux analysis VM**

## Lab Objective

When someone reports a strange process on a Linux machine, how do we find out what really happened? In this lab, we’ll start with a short export of endpoint activity, narrow it down to the programs that ran, and work out who started them and with what privileges. We’ll finish with a timeline and a handoff that separate what we know from what we suspect.

Meridian Industrial Systems is fictional. This lab uses modified classroom copies of experimental telemetry credited to Raven Tait and published by Splunk Attack Data. The archive describes the source in `PROVENANCE.md` and the classroom changes in `CHANGES.md`. [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)

## Downloading the Evidence

In the Linux analysis VM, open a terminal:

![Screenshot](images/Screenshot1.png)

Run the download command using the direct link provided with the lab.

```bash
cd ~/Downloads
curl -fL 'https://github.com/PadeanuVlad1501/lab_script_repo/raw/refs/heads/main/IR/VGhost/Linux_Endpoint_Evidence.zip' -o Linux_Endpoint_Evidence.zip
```

![Screenshot](images/Screenshot2.png)

Unzip the archive.

```bash
unzip Linux_Endpoint_Evidence.zip
```

![Screenshot](images/Screenshot3.png)

Before we read any evidence, let’s confirm that our copy is intact. The archive includes a list of SHA-256 hashes, which act like fingerprints for the files. If a file changed or was damaged during the download, its fingerprint would no longer match.

```bash
cd ~/Downloads/Linux_Endpoint_Evidence
sha256sum -c SHA256SUMS
```

![Screenshot](images/Screenshot4.png)

Every file should report `OK`. We’re ready to begin investigating the activity reported by Meridian’s operations team. Keep this terminal open, because we’ll start the analysis here.

## LAB 1 - An Unusual Shell

### Lab 1 Objective

Meridian Industrial Systems’ endpoint operations team has contacted the security operations center, or SOC. While checking a Linux endpoint, they noticed a shell running from the `/tmp` folder on **19 October 2026**, shortly before **15:00 UTC**. Nobody on the team recognizes it.

We’re taking the handoff as analysts. The team has exported the activity recorded around that time, and our first job is to answer a simple question. **What ran on this endpoint?**

### Understanding Sysmon Telemetry

Sysmon for Linux is a monitoring tool that runs in the background and records what happens on a machine, such as programs starting and stopping, files being created or deleted, and network connections. Each action becomes one record, called an **event**. [Sysmon for Linux](https://github.com/microsoft/SysmonForLinux)

In many SOCs, these events are sent to a SIEM, a platform that collects logs from many machines and lets analysts search them. Here we have a small export from one machine, so we’ll search it directly in the terminal. The approach is the same in both places. We start with everything, filter out the noise, and look closely at what remains.

Our export is `sysmon.jsonl`. JSON Lines, or JSONL, stores one record per line. Let’s see what a single event looks like. The `head` command takes the first line, and `jq`, a tool for reading JSON, displays it in a readable layout.

In the terminal:

```bash
head -n 1 sysmon.jsonl | jq
```

![Screenshot](images/Screenshot5.png)

There’s a lot here, but we only need a few fields to get started. The `System` section describes the record itself, and `EventData` describes the activity.

| Field | What it tells us | In this event |
|---|---|---|
| `EventID` | The type of activity | `5`, a program ended |
| `SystemTime` | The event’s time in UTC, used throughout this lab | `14:54:23` |
| `Computer` | The machine it came from | `endpoint-01` |
| `ProcessId` | The number Linux gave the running program | `3813` |
| `Image` | The program’s location on disk | `/usr/lib/cargo/bin/coreutils/chmod` |
| `User` | The account Sysmon associates with it | `root` |

We can now read this event as a sentence. On `endpoint-01`, a program called `chmod` ended at 14:54:23 UTC. That’s one event. How many more do we have?

### Size Up the Evidence

Before we search for anything, let’s see how much activity the export covers. The first command counts the events. The second lists their times in order and keeps only the first and the last.

```bash
wc -l sysmon.jsonl
jq -r '.System.TimeCreated.SystemTime' sysmon.jsonl | sort | sed -n '1p;$p'
```

![Screenshot](images/Screenshot6.png)

We have **96 events** between **14:54:23 and 14:54:47 UTC**, a window of about 24 seconds. Keep that in mind. Anything that happened before or after it is invisible to us in this file.

What kind of activity fills those 24 seconds? Let’s count the events by type.

```bash
jq '.System.EventID' sysmon.jsonl | sort -n | uniq -c
```

![Screenshot](images/Screenshot7.png)

The number on the left is the count, and the number on the right is the Event ID.

| Event ID | Activity | Count |
|---|---|---:|
| 1 | A program started | 10 |
| 3 | A network connection | 2 |
| 5 | A program ended | 67 |
| 11 | A file was created | 3 |
| 23 | A file was deleted | 14 |

Most of the export, 67 of 96 events, only tells us that programs ended. Our question is about what ran, so **Event ID 1** is the best place to start. It takes us from 96 events to 10. [Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

### Find Out What Ran

Let’s list those ten events. This command keeps only Event ID 1, shows four fields from each event, and sorts the result by time.

```bash
jq -r 'select(.System.EventID == 1) |
  [.System.TimeCreated.SystemTime, .EventData.ProcessId,
   .EventData.User, .EventData.Image] | @tsv' sysmon.jsonl | sort
```

>[!TIP]
>Most `jq` commands in this lab follow the same pattern. `select(...)` chooses which events to keep, the list in square brackets chooses which fields to show, and `@tsv` prints them in columns. To ask a different question, change the filter or the fields.

Take a moment to read the list from top to bottom. The columns show the time, the process ID, the user, and the program. Does anything look out of place?

Some of these names may be new, so let’s put them into groups.

| Programs | What they are |
|---|---|
| `uname`, `whoami` | Small built-in commands. `uname` shows system information and `whoami` shows the current user. |
| `utility` | A program in the user’s own folder, `/home/user-01/work`. We don’t know what it does. |
| `dash` | A standard Linux shell, a program that runs commands. |
| `gcc-15`, `cc1`, `as`, `collect2`, `ld.bfd` | Parts of the GCC compiler, which turns source code into a program. |
| `/tmp/sh` | Something named like a shell, running from a temporary folder. |

![Screenshot](images/Screenshot8.png)

There it is. `/tmp/sh` started at **14:54:28 UTC**, which matches what the operations team reported.

>[!TIP]
>Events recorded a few milliseconds apart may appear slightly out of order. When we need to know which program started another, we’ll use the process relationships instead of the row order.

### Why /tmp/sh Stands Out

Shells are normal on Linux, so why does this one matter? The answer is its location. System shells normally live in folders such as `/usr/bin`, where only an administrator can add or change programs. The `/tmp` folder is for temporary files, and by default **any user can write to it**. That makes it a convenient place to drop a program, and an unusual place to run a shell from.

The events around it deserve attention too. **A compiler ran about a second earlier**. Around seven seconds after the shell started, someone or something ran `whoami`, a command that answers the question “which user am I?”. Administrators use it every day, and so do attackers who want to check what access they have gained.

*None of this proves an attack yet*. A developer could compile code, use `/tmp` and run `whoami` for good reasons. What we have is a lead that’s worth following.

Before we move on, look at the list once more and note two details:

- **Process ID 3945 appears twice**, first for `utility` and later for `/tmp/sh`.
- **Every row shows the same user**, `user-01`, which looks like an ordinary account.

We now know what ran. We don’t yet know how these programs are connected, or whether that user name tells us the whole story. In the next lab, we’ll follow the process IDs to find out what started the shell.

### Try It Yourself

Which files were deleted during this window? Change the last command so that it keeps **Event ID 23**, and replace `.EventData.User` with `.EventData.TargetFilename`. You should get 14 rows. Which two programs deleted files from `/tmp`?

## LAB 2 - Following the Process Trail

### Recap of Lab 1

Meridian’s operations team reported a strange shell running from `/tmp`. We filtered 96 Sysmon events down to the ten programs that started, and found `/tmp/sh` among them. We also noticed that process ID **3945** appears twice, once for a program called `utility` and once for `/tmp/sh`.

### Lab 2 Objective

A list tells us what ran, but not how it’s connected. In this lab, we’ll answer the next question. **Where did `/tmp/sh` come from?**

### Understanding Parent and Child Processes

When a program runs, Linux creates a **process** and gives it a number, the process ID (**PID**). A process is normally started by another one. We call the one that starts it the **parent**, and the new one the **child**. The parent’s number is the **PPID**, short for parent process ID.

If you type `whoami` in a terminal, your shell is the parent and `whoami` is the child. Analysts connect these pairs into a **process tree**. It’s one of the most useful views in an investigation, because it shows how each program came to run.

### Build the Process Tree

Sysmon saves the parent’s details in every process start event. Let’s list each program next to its parent.

```bash
cd ~/Downloads/Linux_Endpoint_Evidence

jq -r 'select(.System.EventID == 1) |
  [.EventData.ProcessId, .EventData.Image,
   .EventData.ParentProcessId, .EventData.ParentImage] | @tsv' sysmon.jsonl | sort -n
```

![Screenshot](images/Screenshot9.png)

The first two columns show the child, and the last two show its parent. To build the tree, pick a row, take the parent’s number, and look for that number in the first column. For example, `gcc-15` has the parent **3953**, which is `dash`. In turn, `dash` has the parent **3945**, which is `utility`.

Follow every row and we get this:

```text
bash (3786)
├── uname (3944)
└── utility (3945)
    ├── dash (3953)
    │   └── gcc-15 (3954)
    │       ├── cc1 (3955)
    │       ├── as (3956)
    │       └── collect2 (3957)
    │           └── ld.bfd (3958)
    │
    └── the same process, 3945, now runs /tmp/sh
        └── whoami (3964)
```

At the top is `bash`, PID **3786**, a normal shell. It started `utility`, and everything suspicious happened under that one process.

>[!TIP]
>The parent name for `ld.bfd` is only a dash (`-`), because Sysmon didn’t record it. The parent number, 3957, is still there, and it leads us to `collect2`. Gaps like this are common in real logs.

### One Process, Two Programs

How can one process be both `utility` and `/tmp/sh`? On Linux, a running process can replace its current program with another one. The process keeps its number, but from that moment it runs different code. This is called an **exec**, and it’s a normal part of how Linux works. [Linux execve manual](https://man7.org/linux/man-pages/man2/execve.2.html)

Let’s see what this process started in each role. We’ll ask for every child of PID 3945, together with the command that was used.

```bash
jq -r 'select(.EventData.ParentProcessId == 3945) |
  [.System.TimeCreated.SystemTime, .EventData.ParentImage,
   .EventData.CommandLine] | @tsv' sysmon.jsonl | sort
```

![Screenshot](images/Screenshot10.png)

Two rows, two roles. As `utility`, the process asked a shell to run the `gcc` compiler. As `/tmp/sh`, it ran `whoami`.

A program that starts a compiler while it runs is unusual for an everyday tool, so `utility` deserves a closer look. The words `[REDACTED]` mark details removed for this lab, which means we can’t tell what was compiled.

### Take a Closer Look at /tmp/sh

Is `/tmp/sh` a malicious program? A **hash** can help. It’s a fingerprint calculated from a file’s contents, so two files with the same SHA-256 hash almost certainly have the same contents. Let’s compare `/tmp/sh` with `dash`, the standard shell we saw in the list.

```bash
jq -r 'select(.System.EventID == 1) |
  select(.EventData.Image == "/tmp/sh" or .EventData.Image == "/usr/bin/dash") |
  [.EventData.Image, .EventData.Hashes] | @tsv' sysmon.jsonl
```

![Screenshot](images/Screenshot11.png)

The hashes match. The contents of `/tmp/sh` are the same as those of the standard system shell. That’s an important lesson for an analyst. If we had only searched for the hash in a malware database, we’d have been looking up an ordinary shell. **The file is normal. Where it is and how it’s used are not.**

Who put it there? File creation is **Event ID 11**, so let’s check.

```bash
jq -r 'select(.System.EventID == 11) |
  [.EventData.Image, .EventData.TargetFilename] | @tsv' sysmon.jsonl
```

![Screenshot](images/Screenshot12.png)

The three files in the result were created by Sysmon itself. There’s no record of `/tmp/sh` being created. It may have happened before our 24-second window, or Sysmon may not have been set up to record it. We write this down as an open question.

We now know that `/tmp/sh` ran inside the same process as `utility`, and that it’s a copy of a normal shell. So why would anyone need a second copy of a shell they already have? In the next lab, we’ll check what this one was allowed to do.

### Try It Yourself

Which programs did the compiler start? Take the command that listed the children of PID 3945 and change it to show the children of `gcc-15`. Replace `.EventData.CommandLine` with `.EventData.Image` to keep the output short. You should get three rows. Do they match our process tree?

## LAB 3 - Checking the Privileges

### Recap of Lab 2

We built a process tree and saw that `bash` started `utility`, which ran a compiler. The same process, PID **3945**, then switched to `/tmp/sh` and started `whoami`. The hash showed that `/tmp/sh` has the same contents as the standard shell, so the file alone doesn’t explain why it was used.

### Lab 3 Objective

Sysmon shows the user `user-01` for all of these programs. That sounds like ordinary activity from an ordinary account. In this lab, we’ll check it against a second source and ask, **what privileges did the shell really have?**

### Understanding Linux Audit

Linux Audit is a logging system built into Linux. It records security-related actions, including the identity a process used when it performed them. It watched the same machine as Sysmon, but it keeps different details.

Our second file, `audit.log`, contains 13 records. Let’s read the first one.

```bash
cd ~/Downloads/Linux_Endpoint_Evidence
head -n 1 audit.log
```

Each record is a line of `name=value` pairs. We only need a few of them. [Red Hat Linux Audit guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/security_hardening/understanding-audit-log-files_auditing-the-system)

![Screenshot](images/Screenshot13.png)

| Field | What it tells us | In this record |
|---|---|---|
| `msg=audit(...)` | The time, followed by the record’s own number | `1792421666.267:12284` |
| `pid` | The process ID, the same number Sysmon uses | `3945` |
| `uid` | The user the process belongs to | `1000` |
| `euid` | The user whose permissions it’s using | `1000` |
| `exe` | The program that is running | `/home/user-01/work/utility` |

This is our process, **3945**, starting `utility`. Both sources recorded the same event.

### Understanding UID and EUID

Linux identifies users by number. Ordinary accounts often start at **1000**, and here 1000 matches `user-01`. The number **0** always belongs to **root**, the administrator account that can control almost everything on the system.

Each process carries more than one of these numbers. Two of them matter to us:

- **UID** answers “who are you?”
- **EUID**, the effective user ID, answers “whose permissions are you using right now?”

Most of the time, the two numbers are the same. When Linux decides what a process may do, the EUID is usually the one that counts. [Linux process credentials manual](https://man7.org/linux/man-pages/man7/credentials.7.html)

### Compare Before and After

Let’s follow process 3945 through the Audit log. The first `grep` finds its records, the second keeps only the fields we need, and `paste` puts them side by side.

```bash
grep ' pid=3945 ' audit.log | grep -oE ' (uid|euid|exe)=[^ ]+' | paste - - -
```

![Screenshot](images/Screenshot14.png)

Read the rows from top to bottom, in time order.

| Program | UID | EUID | What it means |
|---|---:|---:|---|
| `utility` starts | 1000 | 1000 | An ordinary user with ordinary permissions |
| `utility` again, during a failed network request | 1000 | 1000 | Still ordinary |
| `/tmp/sh` starts | 1000 | **0** | The same user, now with **root permissions** |

This is the key finding of our investigation. The process began with the permissions of `user-01`, and by the time it ran `/tmp/sh`, it had the permissions of root. Gaining more permissions than you started with is **privilege escalation**.

Why didn’t Sysmon show this? Its `User` field still says `user-01`, which agrees with the UID. It told us who the process belonged to. We needed Audit to see whose permissions it was using. That’s why analysts compare sources before reaching a conclusion.

### Search for Other Elevated Programs

Did anything else run this way? This time we won’t search for a process we already know. We’ll search for the pattern itself, an ordinary UID together with a root EUID.

```bash
grep ' uid=1000 ' audit.log | grep ' euid=0 ' | grep -oE ' (pid|uid|euid|exe)=[^ ]+' | paste - - - -
```

![Screenshot](images/Screenshot15.png)

We get two results, `/tmp/sh` and `whoami`, PID **3964**. In Lab 2, we saw that `whoami` was started by this shell. So the shell didn’t only have root permissions. **It passed them on to the next program.** The log doesn’t include what `whoami` displayed, but with an EUID of 0 we would expect the answer to be `root`.

>[!TIP]
>Audit writes time as the number of seconds since 1 January 1970. To read the time when `/tmp/sh` started, run `date -u -d @1792421668.011`. The result is 14:54:28 UTC, the same second we saw in Sysmon.

### How Could This Happen?

A process using root permissions isn’t always an attack. Administrators use `sudo` every day to run commands as root. Linux also has a feature called **SUID**, a special permission on a program file. When a file owned by root has it, anyone who runs that file gets root’s permissions while it runs. The `passwd` command is a common example, because changing your password means updating a protected system file.

SUID could explain what we see. If someone with root access copied a shell to `/tmp` and gave it this permission, running it would produce exactly this pattern, UID 1000 with EUID 0. It would also answer our question from Lab 2. A second copy of the shell is useful if that copy opens as root.

The logs don’t show the permissions of the file. On the real machine, a responder could check them with `ls -l /tmp/sh`, and an `s` in the owner’s permissions would support the idea. Even then, we’d still need to find out how someone gained the root access needed to set it up.

We’ve confirmed that an ordinary user’s process ended up running a shell with root permissions. In the last lab, we’ll check for related activity, build the timeline, and decide what to tell the team.

### Try It Yourself

Our last search looked for an ordinary UID with a root EUID. Change it to find programs where **both** numbers are 0. You should get three rows. Are any of these process IDs in our process tree? We’ll come back to them in the next lab.

## LAB 4 - Assessing the Incident

### Recap of Lab 3

We compared Sysmon with Linux Audit and found what the user name was hiding. PID **3945** ran `utility` with the permissions of an ordinary user, then ran `/tmp/sh` with the permissions of root. The shell passed those permissions on to `whoami`. How the process gained them is still unknown.

### Lab 4 Objective

We have our main finding. Before we report it, we need to check whether other activity on the machine is connected, and be honest about what we can’t prove. **What happened, and what should the team do next?**

### Check the Network Activity

A root shell that connects to another machine would be a serious sign. In Lab 1, we counted two network events, **Event ID 3**. Let’s see which programs made them.

```bash
cd ~/Downloads/Linux_Endpoint_Evidence

jq -r 'select(.System.EventID == 3) |
  [.System.TimeCreated.SystemTime, .EventData.ProcessId, .EventData.Image,
   .EventData.Protocol, .EventData.DestinationPort] | @tsv' sysmon.jsonl
```

![Screenshot](images/Screenshot16.png)

Both events belong to PID **3726**, which is `pwsh`, the program name for PowerShell. The second one is a connection to port **443**, the port normally used for encrypted web traffic. It happened about three seconds after our shell started, so it’s tempting to connect the two.

But look at the process ID. **3726 doesn’t appear anywhere in our process tree.** Did PowerShell do anything else? Let’s ask Audit for its children.

```bash
grep ' ppid=3726 ' audit.log | grep -oE ' (pid|uid|euid|tty|comm)=[^ ]+' | paste - - - - -
```

![Screenshot](images/Screenshot17.png)

PowerShell started three commands, twice `which` and once `killall`, all as root. The `tty` field shows the terminal they ran in, `pts1`. Now let’s check the terminal of our shell.

```bash
grep ' pid=3945 ' audit.log | grep -oE ' (tty|comm)=[^ ]+' | paste - -
```

![Screenshot](images/Screenshot18.png)

Our process ran in a different terminal, `pts2`. Different process, different parent, different terminal. The full Audit records do show that both belong to the same login session (`ses=2`), but many unrelated programs can share a session. We have no direct link between PowerShell and our shell, and no proof that it’s harmless either, so we’ll report it separately as something to follow up.

>[!TIP]
>Two things that happen close together aren’t necessarily related. Look for a direct link, such as a parent process, before you add an event to your story.

### Reconstruct the Timeline

A timeline puts our findings in order, so that someone who wasn’t part of the investigation can follow them. All times are UTC on **19 October 2026**.

| Time | What happened | Where we saw it |
|---|---|---|
| 14:54:26 | `bash` starts `utility` as PID 3945, with ordinary permissions | Sysmon and Audit |
| 14:54:26 to 14:54:27 | `utility` starts a shell that runs the GCC compiler | Sysmon and Audit |
| 14:54:28 | PID 3945 switches to `/tmp/sh`, now with root permissions | Sysmon and Audit |
| 14:54:34 | `/tmp/sh` starts `whoami`, also with root permissions | Sysmon and Audit |

The change from an ordinary user to a root shell took **less than two seconds**.

### Separate Facts from Assumptions

A good report makes it clear how sure we are about each statement. Let’s sort what we have.

| We know | We suspect | We don’t know |
|---|---|---|
| PID 3945 went from ordinary to root permissions. | The change wasn’t authorized. | How the process gained root permissions. |
| `/tmp/sh` has the same contents as the standard shell. | `/tmp/sh` may be a SUID copy. | Who created it, and when. |
| The root shell started `whoami`. | `utility` played a part in the change. | What `utility` does and what was compiled. |
| PowerShell was active at the same time. | | Whether PowerShell is related. |

We also have no evidence of stolen data, changed files, or a way for someone to return later. Our logs cover less than half a minute, so **not seeing something doesn’t mean it didn’t happen**.

### What Was Really Behind It?

Our evidence comes from a controlled experiment, so we can compare our conclusion with the publisher’s. Splunk describes it as privilege escalation using **CVE-2026-74580**, a Linux kernel vulnerability known as **VGhost** that can let a local user become root. That could also be the source of the root access our SUID idea needed. [Splunk Attack Data](https://research.splunk.com/attack_data/7d3f4821-b6c5-4e8a-9d2f-1a5e6c8b0f34/) · [Ubuntu security notice](https://ubuntu.com/security/CVE-2026-74580)

We couldn’t have named it from our logs alone. They show the **result**, a process that became root, but not the **method**. In a real case, we’d check whether the kernel version was vulnerable before suggesting this as a cause.

### Contain and Recover

An unexplained root shell is enough to act on, even with questions still open.

- **Contain.** Isolate the machine from the network, but keep it powered on so we don’t lose information about running processes.
- **Preserve.** Save the full logs, plus `utility` and `/tmp/sh` with their file permissions.
- **Recover.** If the activity wasn’t authorized, rebuild the machine from a trusted source, install the latest updates, and change any passwords or keys stored on it.

### Final Incident Assessment

Our last task is the handoff, a short message that gives the next analyst everything they need to continue.

**Try it yourself first.** Before reading our version, write your own in three or four sentences. Say what happened, how sure you are, and what should happen next. Then compare the two.

> **SOC handoff - Meridian Industrial Systems, endpoint-01.** On 19 October 2026 at 14:54:28 UTC, a process belonging to `user-01` (PID 3945) ran a shell from `/tmp/sh` with root permissions. The same process had ordinary permissions two seconds earlier, while running `/home/user-01/work/utility`. The shell then started `whoami` as root. Sysmon and Linux Audit both support this sequence. We’re treating it as a suspected unauthorized privilege escalation. The method is unknown. PowerShell activity under PID 3726 happened at the same time, with no confirmed link. Isolate the machine, preserve `utility`, `/tmp/sh` and the full logs, contact the account owner, and check the kernel version for known vulnerabilities.

We started with a report about one strange shell. By filtering the noise, following the processes, and checking a second source, we turned it into a finding the team can act on.
