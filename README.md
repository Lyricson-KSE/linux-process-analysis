# Linux Process Analysis and Live Forensics

*A hands-on SOC investigation of Linux processes, persistence mechanisms, system services, scheduled tasks, autostart configurations, and application artefacts to identify malicious activity, reconstruct execution chains, and support incident response.*

## Contents

- [Executive Summary](#executive-summary)
- [Incident Scenario and Scope](#incident-scenario-and-scope)
- [Investigation Methodology](#investigation-methodology)
- [Process Analysis](#process-analysis)
- [Persistence Analysis](#persistence-analysis)
- [Service Analysis](#service-analysis)
- [Autostart Script Analysis](#autostart-script-analysis)
- [Application Artefact Analysis](#application-artefact-analysis)
- [Conclusion](#conclusion)
> [!NOTE]
> This investigation was completed in a controlled TryHackMe environment. Lab flags, plaintext passwords, password hashes, and authentication material have been removed from the published evidence.

## Executive Summary

This project documents a live forensic investigation of a compromised Linux endpoint from a Security Operations Center perspective. The investigation correlated process activity, cron execution, systemd services, autostart configurations, and application artefacts to reconstruct malicious execution and persistence. Analysis identified a bind shell launched through cron under Janice's account, a Netcat listener on TCP port 4444, a malicious systemd service designed to maintain a privileged backdoor account, and an autostart entry configured to issue a suspicious outbound POST request referencing a users SSH private key path. Process ancestry, file descriptors, network sockets, service logs, cron activity, and user artefacts were correlated to validate the findings and determine their security significance. Although the Netcat listener was active, the collected evidence did not confirm a successful remote connection. The investigation demonstrates practical Linux live forensics, evidence correlation, persistence analysis, incident triage, and SOC investigative reasoning.

## Incident Scenario and Scope

A Linux workstation within a controlled TryHackMe environment was treated as a potentially compromised endpoint after suspicious process and persistence activity was identified. Acting as the SOC analyst, I examined process execution, parent and child relationships, scheduled tasks, systemd services, autostart configurations, and application artefacts to determine how suspicious activity was launched, maintained, and reflected across the host.

The investigation focused on live host evidence available within the lab, including process listings, open files, cron configuration, service metadata and logs, user autostart entries, shell related artefacts, and Firefox profile data. The assessment did not include memory forensics, packet capture, malware reverse engineering, or external threat intelligence enrichment, so conclusions were based on correlation of the available endpoint evidence.

## Investigation Methodology

The investigation followed an evidence driven SOC workflow focused on identifying suspicious execution, tracing process ancestry, locating persistence mechanisms, and correlating host artefacts across multiple Linux data sources. Each finding was validated through supporting process, service, scheduled task, filesystem, or application evidence where available.

| Tool or source | Investigative purpose |
| --- | --- |
| `ps` | Enumerate running processes and examine ownership, PIDs, PPIDs, and commands |
| `pstree` | Reconstruct process ancestry and parent child relationships |
| `lsof` | Correlate processes with open files, FIFOs, file descriptors, and sockets |
| `crontab` | Examine user and system scheduled tasks for persistence |
| `pspy` | Observe short lived processes and cron initiated execution |
| `systemctl` | Enumerate and investigate systemd services |
| `journalctl` | Review service execution and related system logs |
| `find` | Locate user configuration files and application artefacts |
| `dpkg` | Enumerate packages installed through the Debian package manager |
| Dumpzilla | Extract and analyse Firefox history, downloads, and related browser artefacts |

## Investigation and Findings

The investigation focused on three primary areas: active process behaviour, persistence mechanisms, and application artefacts. Rather than treating individual commands as isolated evidence, findings were correlated across process ancestry, open resources, scheduled execution, service configurations, logs, and user artefacts to reconstruct suspicious activity and assess its security significance.

## Process Analysis

A process is a running instance of a program or command. Each process is assigned a unique Process ID (PID), while its Parent Process ID (PPID) identifies the process responsible for launching it. These relationships form an execution hierarchy that allows investigators to trace how commands, scripts, and applications were started.

From a SOC perspective, process enumeration provides valuable live evidence of system activity. Examining process ownership, command lines, execution paths, and parent and child relationships can reveal suspicious shells, malicious scripts, unusual execution chains, and persistence activity. Because process information is volatile and may disappear when a process terminates, it should be collected early and correlated with other host evidence before making a final assessment.

### Activity 1: Process Enumeration and Triage

#### Step 1: Establishing the Current Terminal Baseline

The `ps` command provides a point in time snapshot of running processes. Without additional options, it displays processes associated with the current terminal session. I used this initial view to confirm the active shell context and establish a baseline before expanding the investigation to Janice's processes and the wider process hierarchy.

**Command Executed:**

```bash
ps
```

**Command Breakdown:**

The output reports each process's PID, associated terminal (`TTY`), cumulative CPU time (`TIME`), and command name (`CMD`).
![alt text](image.png)

*Figure 1 ' Using `ps` to capture processes associated with the current terminal session.*

**Observation:**

The output displayed three processes on terminal `pts/0`: `sudo` with PID `2419`, `bash` with PID `2423`, and `ps` with PID `2439`. The `sudo` and `bash` entries are consistent with the elevated shell indicated by the root prompt, while `ps` represents the temporary process created to collect the information. All three processes showed negligible CPU usage.

**SOC Analysis:**

No suspicious activity was evident in this limited snapshot. Because the basic `ps` command only displays processes associated with the current terminal and omits parent process identifiers and other sessions, broader process enumeration was required before assessing host activity.

#### Step 2: Enumerating Janice's Processes

After establishing the current terminal baseline, I filtered the process list by Janice's account to identify processes executing within her user context.

**Command Executed:**

```bash
ps -u janice
```

**Command Breakdown:**

The `-u` option restricts the output to processes owned by the specified user. In this case, specifying `janice` limits the results to processes executing under Janice's account.
![alt text](images/image-2.png)

*Figure 2 ' Filtering the process list to identify processes executing under Janice's account.*

**Observation:**

The output identified five processes owned by Janice: `sh` with PID `1367`, the unusually named `abzkd83o4jakxld` process with PID `1368`, `cat` with PID `1373`, a second `sh` process with PID `1374`, and `nc` with PID `1375`. Each entry displayed a question mark (`?`) in the `TTY` column, indicating that the processes were not associated with a controlling terminal.

**SOC Analysis:**

The simultaneous presence of shell processes, `cat`, Netcat (`nc`), and an unusually named process warranted further investigation. Although these programs may be legitimate individually, their combination may indicate command execution, data redirection, or network communication. The absence of a controlling terminal may be consistent with background, automated, or remote execution, but it is not proof of malicious activity.

The output does not include parent process identifiers or complete command lines, so it cannot confirm whether these processes are related or malicious. Process hierarchy analysis is required to establish their execution chain and purpose.

#### Step 3: Examining Janice's Process Hierarchy with `ps -eFH`

After identifying several processes under Janice's account, I generated a detailed hierarchical process listing and filtered the results by her username. This reduced unrelated system activity while retaining the process identifiers, parent process identifiers, command details, and indentation needed to examine relationships within Janice's process chain.

**Command Executed:**

```bash
ps -eFH | grep janice
```

**Command Breakdown:**

- `ps` displays information about running processes.
- `-e` includes processes from all users and sessions.
- `-F` enables an extended listing with fields such as the UID, PID, PPID, resource information, and command data.
- `-H` displays process relationships using hierarchical indentation.
- `|` passes the output from `ps` to the next command.
- `grep janice` retains lines containing the text `janice`.

The filter improves readability, but it may exclude parent processes that do not contain Janice's username. It may also capture the `grep janice` command itself because its command line contains the search term. Complete ancestry therefore requires further validation with `pstree` or direct PID based inspection.
![alt text](images/image-3.png)

*Figure 3 ' Filtering the hierarchical process listing to examine the PIDs, PPIDs, and commands associated with Janice's processes.*

**Observation:**

The filtered hierarchy showed PID `1367` executing `/bin/sh -c /home/janice/abzkd83o4jakxld.sh`, which launched PID `1368` through Bash. PID `1368` then spawned three child processes:

- `cat /tmp/f` as PID `1373`
- `/bin/sh -i` as PID `1374`
- `nc -l 0.0.0.0 4444` as PID `1375`

The `grep` process with PID `3141` was created by the filtering command and was not part of the suspicious activity. The upstream parent of PID `1367` was not visible because its entry did not match the `janice` filter.

**SOC Analysis:**

The shared PPID of `1368` confirms that `cat`, the interactive shell, and Netcat are direct children of the same process rather than unrelated processes. Their command lines are strongly consistent with a bind shell pattern: `cat` references `/tmp/f`, `/bin/sh` runs interactively, and Netcat is configured to listen on all interfaces through TCP port `4444`.

This execution chain could provide an unauthorised remote user with command line access under Janice's account. Further validation is required to confirm that `/tmp/f` is a named pipe, verify the listening socket, and identify the upstream process that launched the script.

#### Step 4: Validating the `/tmp/f` Named Pipe

The process hierarchy showed `cat` reading from `/tmp/f` while an interactive shell and Netcat listener operated within the same execution chain. This pattern suggested that `/tmp/f` might be a named pipe used to redirect commands and output between the shell and the network process. I examined its filesystem metadata to validate the file type.

**Command Executed:**

```bash
ls -l /tmp/f
```

**Command Breakdown:**

The `ls` command lists the specified filesystem object, while the `-l` option displays detailed metadata, including its type, permissions, ownership, size, modification time, and path. In the permissions field, a leading `p` identifies the object as a named pipe, also known as a First In, First Out (`FIFO`) file.
![alt text](images/image-4.png)

*Figure 4 ' Examining the filesystem metadata of `/tmp/f` to determine whether it is a named pipe.*

**Observation:**

The output showed `/tmp/f` with permissions `prw-rw-r--`, where the leading `p` confirms that the object is a named pipe. The FIFO was owned by the `janice` user and assigned to the `janice` group. It had a reported size of zero bytes and a modification time of August 9 at 11:05.

A zero byte size is normal for a FIFO because it transfers data between processes rather than storing content like a regular file.

**SOC Analysis:**

The filesystem evidence confirms that `/tmp/f` is the named pipe referenced by the `cat` process identified in the previous step. When correlated with `/bin/sh -i` and `nc -l 0.0.0.0 4444`, the FIFO strongly supports the presence of a bind shell execution chain that redirects commands and output between an interactive shell and the Netcat listener.

The next step is to examine Netcat's open resources and verify its relationship with the FIFO and TCP port `4444`.

#### Step 5: Examining Netcat's Open Resources with `lsof`

After confirming that `/tmp/f` was a named pipe, I examined Netcat PID `1375` to correlate the process with its open FIFO resource and network socket.

**Command Executed:**

```bash
lsof -p 1375
```

**Command Breakdown:**

The `lsof` utility lists files and other system resources opened by running processes. The `-p 1375` option restricts the results to the Netcat process identified during process enumeration.
![alt text](images/image-5.png)

*Figure 5 ' Examining the open files, FIFOs, and network socket associated with Netcat PID `1375`.*

**Observation:**

PID `1375`, owned by the `janice` user, read from a FIFO, wrote to `/tmp/f`, and maintained an IPv4 TCP socket listening on all available interfaces through port `4444`.

**SOC Analysis:**

The file descriptor and socket evidence confirms Netcat's role in the suspected bind shell execution chain. The `LISTEN` state confirms that the system was awaiting inbound connections at the time of collection, but it does not prove that a remote connection occurred.

The process ancestry must still be examined to determine how the listener and its associated shell processes were launched.

#### Step 6: Tracing Process Ancestry with `pstree`

After confirming the Netcat listener and its connection to `/tmp/f`, I examined the ancestry of PID `1368` to identify the process responsible for launching the suspected bind shell chain.

**Command Executed:**

```bash
pstree -p -s 1368
```

**Command Breakdown:**

The `pstree` utility displays process relationships in a tree structure. The `-p` option includes process identifiers, while `-s` displays the sequence of parent processes leading to the selected PID.

![alt text](images/image-6.png)

*Figure 6 ' Tracing the ancestry of PID `1368` to identify the origin of the suspected bind shell process.*

**Observation:**

The process tree traced PID `1368` through `sh` PID `1367`, `cron` PID `1364`, `cron` PID `726`, and ultimately `systemd` PID `1`. PID `1368` spawned `cat` PID `1373`, Netcat PID `1375`, and `sh` PID `1374`.

**SOC Analysis:**

The ancestry confirms that the bind shell components formed a single execution chain launched through `cron`, strongly indicating scheduled execution. However, `pstree` does not display the complete commands or the associated cron schedule. These details must be validated through full process listings and cron configuration analysis.

#### Step 7: Validating Complete Process Commands

After tracing the ancestry with `pstree`, I examined the relevant PIDs in full format to confirm their ownership, parent relationships, and command details.

**Command Executed:**

```bash
ps -f 1364 1367 1368 1375
```

**Command Breakdown:**

The `-f` option displays a full format process listing with fields including the UID, PID, PPID, start time, terminal, accumulated CPU time, and command information. The supplied PIDs restrict the output to selected processes within the suspected execution chain.

![alt text](images/image-7.png)

*Figure 7 ' Displaying complete command details for the cron, shell, script, and Netcat processes.*

**Observation:**

The `CRON` process, PID `1364`, was owned by `root` and launched Janice's shell process, PID `1367`. The shell executed `/home/janice/abzkd83o4jakxld.sh`. Bash PID `1368` then ran the same script and spawned Netcat PID `1375`, which listened on `0.0.0.0:4444`.

**SOC Analysis:**

The full command data confirms that the Netcat listener originated from Janice's script through a process chain initiated by `cron`. This establishes the execution path but does not reveal the script's complete behaviour or cron schedule. The script contents must therefore be examined next.

#### Step 8: Analysing the Bind Shell Script

After confirming the script's execution path, I examined its contents to determine the behaviour responsible for the FIFO, interactive shell, and Netcat listener.

**Command Executed:**

```bash
cat /home/janice/abzkd83o4jakxld.sh
```

**Command Breakdown:**

The `cat` command displays the contents of the specified script for direct analysis.

![alt text](images/image-8.png)

*Figure 8 ' Examining the script responsible for the FIFO, interactive shell, and Netcat listener.*

**Observation:**

The script creates a lock file to prevent multiple instances, removes and recreates `/tmp/f` as a FIFO, and launches an interactive shell connected to Netcat on `0.0.0.0:4444`. Standard error is redirected into the same data stream, while Netcat output is written back through `/tmp/f`.

**SOC Analysis:**

The script confirms the bind shell configuration identified through process and socket analysis. It enables remote command execution under Janice's account, while the lock file causes overlapping executions to exit, preventing duplicate listeners. The available evidence confirms the malicious execution chain, although it does not prove that a remote connection was successfully established.

### Process Investigation Summary

Process analysis reconstructed a single execution chain from `systemd` PID `1`, through `cron` PIDs `726` and `1364`, to Janice's shell PID `1367` and the script process PID `1368`. The script spawned `cat` PID `1373`, an interactive shell as PID `1374`, and Netcat PID `1375`.

Filesystem and `lsof` evidence confirmed that `/tmp/f` was a FIFO connected to Netcat, while TCP port `4444` was active in the `LISTEN` state. Script analysis confirmed that these components formed a bind shell.

### Analyst Disposition

The process chain was classified as confirmed malicious and high risk because it exposed an interactive shell through a network listener under Janice's account. No evidence of a successfully established remote connection was identified in the collected evidence, so external access through the listener could not be confirmed.

The cron ancestry indicates scheduled execution, but the configured schedule and persistence details require validation through cron analysis.

### Key Findings

| Evidence | Assessment |
| --- | --- |
| Process ancestry | `systemd` PID `1` â†’ `cron` PID `726` â†’ `cron` PID `1364` â†’ `sh` PID `1367` â†’ script PID `1368` |
| Suspicious script | `/home/janice/abzkd83o4jakxld.sh` |
| Named pipe | `/tmp/f`, owned by `janice` and used for interprocess communication |
| Network listener | Netcat PID `1375` listening on all interfaces through TCP port `4444` |
| Connection status | `LISTEN` confirmed; no evidence of a successful remote session was identified |

## Persistence Analysis

Persistence mechanisms allow commands or malicious components to execute automatically after initial access. On Linux systems, common persistence locations include cron jobs, `systemd` services, and user autostart configurations. This investigation examines each mechanism and correlates its configuration with the malicious activity identified during process analysis.

### Activity 1: Cron Job Analysis

Cron jobs are commands executed automatically at configured times or intervals by the cron daemon. System scheduled tasks may be defined in `/etc/crontab` and related cron directories, while individual user crontabs are commonly stored under `/var/spool/cron/crontabs`.

A standard cron entry contains five scheduling fields followed by the command to execute. System crontabs include an additional field specifying the execution account. Attackers may create or modify these entries to relaunch malicious scripts, maintain access, or execute payloads with elevated privileges.

I examined the system and user cron configurations to identify suspicious scheduled commands and correlate them with the bind shell discovered during process analysis.

#### Step 1: Examining the System Crontab

I examined the system crontab to identify commands scheduled to execute automatically and determine whether any entries provided privileged persistence.

**Command Executed:**

```bash
cat /etc/crontab
```

**Command Breakdown:**

The `cat` command displays the contents of `/etc/crontab`, including each configured schedule, execution account, and command.
![alt text](images/image-9.png)

*Figure 9 ' Reviewing the system crontab to identify scheduled commands executing with root privileges.*

**Observation:**

The system crontab contained standard periodic maintenance entries and one custom job:

```text
*/5 * * * * root /var/tmp/backup
```

The entry executes `/var/tmp/backup` as `root` every five minutes.

**SOC Analysis:**

A custom file executing repeatedly as `root` from `/var/tmp` represents a high risk persistence indicator. The schedule provides frequent privileged execution, but the cron entry alone does not establish whether the referenced file is malicious. The contents and metadata of `/var/tmp/backup` must be examined next.

#### Step 2: Analysing the Cron Script Executed as Root

After identifying `/var/tmp/backup` in the system crontab, I examined the script to determine what cron was configured to execute with root privileges.

**Command Executed:**

```bash
cat /var/tmp/backup
```

**Command Breakdown:**

The `cat` command displays the contents of the referenced cron script for direct analysis.

![alt text](images/image-10.png)

*Figure 10 ' Examining the script scheduled to execute as root every five minutes.*

**Observation:**

The script creates a compressed archive of `/var/www/html` and, if the backup succeeds, uses `curl` to retrieve `install-xmrig.sh` from `h4x0rcr7pt.thm`. The downloaded response is piped directly into `sh` for execution.

**SOC Analysis:**

The cron configuration is designed to download and execute remote code as `root` every five minutes. The direct `curl` to shell execution and the XMRig related filename strongly suggest an attempt to deploy XMRig cryptocurrency mining software.

However, the retrieved payload was not examined, and successful download or execution was not confirmed by this evidence alone. The domain and script path should be preserved as indicators for further investigation.

#### Step 3: Investigating Additional System Cron Jobs

Because cron persistence may also be stored in dedicated system cron directories, I examined those locations for additional suspicious scheduled scripts. I then inspected the identified `beacon` script to determine its behaviour.

**Commands Executed:**

```bash
ls -l /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly
cat /etc/cron.hourly/beacon
```

**Command Breakdown:**

The `ls -l` command displays permissions, ownership, size, and modification times for files stored in the system cron directories. The `cat` command displays the contents of `/etc/cron.hourly/beacon` for direct analysis.
![alt text](images/image-11.png)

*Figure 11 ' Enumerating system cron directories and identifying the nonstandard `beacon` entry.*

![alt text](images/image-12.png)

*Figure 12 ' Examining the outbound request configured within the hourly `beacon` script.*

**Observation:**

The `beacon` file was an executable owned by `root` and located in `/etc/cron.hourly`. Its contents used `curl` to request the following URL:

```text
http://c2.intelligent-software.thm:8310/beacon
```

The system crontab was configured to execute eligible files in `/etc/cron.hourly` as `root` at minute `17` of every hour.

**SOC Analysis:**

The scheduled outbound request is strongly consistent with periodic command and control beaconing. The hostname `c2.intelligent-software.thm`, TCP port `8310`, and `/beacon` path should be preserved as network indicators.

The script confirms scheduled communication, but it does not prove that the destination was reachable, that a response was received, or that remote commands were executed.

#### Step 4: Enumerating and Inspecting Janice's Crontab

I enumerated the stored user crontabs and examined Janice's configuration to validate the cron process identified during process analysis.

**Commands Executed:**

```bash
ls -la /var/spool/cron/crontabs/
crontab -l -u janice
```

**Command Breakdown:**

The `ls -la` command displays a detailed listing of the stored user crontabs, including hidden entries, permissions, ownership, sizes, and modification times. The `crontab` command displays Janice's scheduled tasks, with `-l` listing the entries and `-u janice` selecting her account.

![alt text](images/image-13.png)

*Figure 13 ' Enumerating stored user crontabs and identifying Janice's cron configuration.*

![alt text](images/image-14.png)

*Figure 14 ' Examining Janice's crontab and identifying the scheduled bind shell script.*

**Observation:**

The inventory identified a crontab belonging to Janice. Her configuration contained the following entry:

```text
* * * * * /home/janice/abzkd83o4jakxld.sh
```

The five wildcard fields schedule the script to execute every minute under Janice's account.

**SOC Analysis:**

The crontab entry confirms the persistence mechanism responsible for launching the bind shell identified during process analysis. Executing the script every minute provides repeated scheduled execution, while the script's lock file prevents overlapping listeners.

This establishes a direct correlation between the cron configuration, process ancestry, named pipe, interactive shell, and Netcat listener.

#### Step 5: Enumerating Cron Entries Across All Users

I used an automated loop to enumerate cron entries across all local accounts. This provided broader coverage than inspecting individual crontabs manually.

**Command Executed:**

```bash
sudo bash -c 'for user in $(cut -f1 -d: /etc/passwd); do entries=$(crontab -u $user -l 2>/dev/null | grep -v "^#"); if [ -n "$entries" ]; then echo "$user: Crontab entry found!"; echo "$entries"; echo; fi; done'
```

**Command Breakdown:**

- `sudo bash -c` executes the enclosed loop through an elevated Bash shell.
- `cut -f1 -d: /etc/passwd` extracts local usernames from the first field of `/etc/passwd`.
- `crontab -u $user -l` lists the crontab for each selected account.
- `2>/dev/null` suppresses error messages for accounts without accessible crontabs.
- `grep -v "^#"` removes lines that begin with the comment character.
- `[ -n "$entries" ]` checks whether any output remains before displaying the account and its entries.

The loop improves enumeration coverage, although the filter may retain blank lines or comments that begin with whitespace.

![alt text](images/image-15.png)

*Figure 15 ' Enumerating noncomment cron entries across all local user accounts.*

**Observation:**

The output confirmed the following scheduled tasks:

| Account | Schedule | Command |
| --- | --- | --- |
| `root` | Every hour | `/etc/cron.hourly/beacon` |
| `janice` | Every minute | `/home/janice/abzkd83o4jakxld.sh` |
| `bob` | Daily at 05:10 | `/home/bob/backup_tmp.sh` |
| `bob` | Daily at 04:30 | `/var/tmp/findme.sh` |
| `elijah` | Daily at 03:00 | `/home/elijah/.flag.sh` |

Root's crontab contains an `@hourly` entry for `/etc/cron.hourly/beacon`, while `/etc/crontab` also executes eligible files in the hourly directory at minute `17` of every hour. This gives the beacon two independent execution triggers.

**SOC Analysis:**

The automated enumeration corroborated Janice's bind shell persistence and identified a second root level trigger for `/etc/cron.hourly/beacon`. In addition to execution through the system's hourly `run-parts` entry, root's crontab invokes the beacon using `@hourly`.

This redundant scheduling strengthens the persistence assessment and may cause the beacon to execute twice per hour. Bob's and Elijah's scheduled scripts remain unclassified because their contents were not examined.

#### Step 6: Examining Janice's Cron Execution Logs

Cron logs provide timestamped evidence of scheduled task execution. I filtered `/var/log/syslog` for events associated with Janice to validate the persistence activity identified in her crontab.

**Command Executed:**

```bash
grep -iE 'cron|crontab' /var/log/syslog | grep -i 'janice' | tail -n 20
```

**Command Breakdown:**

The first `grep` uses case insensitive extended pattern matching to select records containing `cron` or `crontab`. The second `grep` restricts the results to records containing `janice`, while `tail -n 20` displays the final 20 matching events.
![alt text](images/image-16.png)

*Figure 16 ' Filtering syslog to confirm repeated cron execution of Janice's bind shell script.*

**Observation:**

Syslog recorded the cron daemon launching `/home/janice/abzkd83o4jakxld.sh` under Janice's account every minute from 13:28 through 13:46 on August 9. The `(root) LIST (janice)` event at 13:31 resulted from the investigator examining Janice's crontab and was not part of the suspicious execution.

**SOC Analysis:**

The logs independently corroborate the crontab configuration and process ancestry, confirming that cron repeatedly invoked the bind shell script under Janice's account. This validates the scheduled persistence mechanism.

However, the logs confirm command invocation only. They do not prove successful script completion or that a remote connection was established.

#### Step 7: Monitoring Live Cron Execution with `pspy`

To validate the scheduled activity in real time and capture processes that might terminate before static enumeration, I monitored process execution using `pspy`.

**Command Executed:**

```bash
pspy64
```

**Command Breakdown:**

The `pspy64` utility continuously monitors process creation and reports timestamps, user identifiers, process identifiers, and command lines. It operates through the `/proc` filesystem and can detect processes with short lifetimes without requiring root privileges, although visibility may depend on system permissions and `/proc` configuration.

I allowed it to run through a cron execution interval before stopping it with `Ctrl+C`.

![alt text](images/image-17.png)

*Figure 17 ' Using `pspy` to capture the live execution of Janice's bind shell process chain.*

**Observation:**

At 13:54:03, `pspy` captured multiple processes executing under UID `1003`, corresponding to Janice. The recorded commands included `/bin/sh` launching `/home/janice/abzkd83o4jakxld.sh`, Bash executing the script, `cat` reading from `/tmp/f`, an interactive `/bin/sh` process, and Netcat listening on all interfaces through TCP port `4444`.

**SOC Analysis:**

The live process telemetry corroborates the cron logs, process ancestry, script contents, named pipe, and network listener identified earlier. It confirms that execution of Janice's scheduled script produced all components required for the bind shell.

This provides strong evidence of active cron persistence and unauthorised remote access capability. However, the captured execution does not prove that a remote connection was successfully established.

### Cron Investigation Summary

Cron analysis identified three malicious persistence mechanisms:

1. Janice's crontab executed `/home/janice/abzkd83o4jakxld.sh` every minute, with syslog and `pspy` confirming repeated execution of the bind shell chain.
2. The system crontab executed `/var/tmp/backup` as `root` every five minutes. The script attempted to download a suspected XMRig installer and pipe it directly into a shell.
3. An hourly script owned by `root` issued outbound requests to `c2.intelligent-software.thm:8310/beacon` and had two independent execution triggers.

Additional cron entries belonging to Bob and Elijah were identified but remained unclassified because their scripts were not examined.

### Analyst Disposition

The cron activity was classified as confirmed malicious persistence with critical risk. The identified mechanisms provided repeated bind shell execution, remote code execution capability with root privileges, and scheduled outbound communication consistent with command and control beaconing.

Immediate response actions should include:

- Isolating the affected endpoint
- Preserving the cron files, scripts, logs, and related volatile evidence
- Disabling the malicious cron entries
- Terminating related processes after evidence collection
- Blocking the identified network indicators
- Investigating possible compromise of `root` and user accounts

The evidence did not confirm a successful remote session, successful XMRig execution, or a response from the beacon destination. Bob's and Elijah's scheduled scripts require further analysis before classification.

### Key Findings

| Evidence | Assessment |
| --- | --- |
| Janice's crontab | Executes `/home/janice/abzkd83o4jakxld.sh` every minute and provides persistent bind shell execution |
| Root system cron job | Executes `/var/tmp/backup` every five minutes with `root` privileges |
| Root cron script | `/var/tmp/backup` downloads `install-xmrig.sh` and pipes the response into `sh`; successful payload execution was not confirmed |
| Hourly beacon | `/etc/cron.hourly/beacon` requests `c2.intelligent-software.thm:8310/beacon` |
| Beacon scheduling | Triggered through both the system hourly `run-parts` entry and root's `@hourly` crontab entry |
| Execution validation | Syslog confirmed repeated cron invocation, while `pspy` captured the complete bind shell process chain under Janice's UID |
| Unconfirmed activity | No successful remote session, XMRig execution, or beacon response was established |
| Additional entries | Bob's and Elijah's cron scripts were identified but remained unclassified |

## Service Analysis

Linux services are background processes that provide system, application, and network functionality. On most modern Linux distributions, `systemd` manages these services through unit files that define executable commands, startup behaviour, dependencies, privileges, and operating conditions.

Attackers may create or modify services to execute malicious commands, obtain elevated privileges, disguise malware, or maintain persistence across system restarts. I enumerated `systemd` services, identified anomalous units, and correlated their configurations with runtime status and system logs.

### Activity 1: Systemd Service Analysis

#### Step 1: Enumerating and Prioritising Systemd Services

I first generated an inventory of service units currently loaded by `systemd` to identify unfamiliar, failed, or custom units. After noticing several nonstandard services, I filtered the inventory to isolate the entries requiring further investigation.

**Commands Executed:**

```bash
systemctl list-units --all --type=service --no-pager
systemctl list-units --all --type=service --no-pager | grep -Ei 'b4ckd00rftw|b64|badr'
```

**Command Breakdown:**

The first command displays service units currently loaded by `systemd`. The `--all` option includes inactive units, `--type=service` restricts the results to services, and `--no-pager` prints the output directly to the terminal.

The second command passes the service inventory to `grep`. The `-E` option enables extended pattern matching, while `-i` makes the search case insensitive. The filter retains lines matching `b4ckd00rftw`, `b64`, or `badr`, which were the three nonstandard service names identified during the initial review.

![alt text](images/image-18.png)

*Figure 18 ' Enumerating all `systemd` services and identifying an active service labelled as a backdoor.*

![alt text](images/image-19.png)

*Figure 19 ' Filtering the service inventory to isolate the nonstandard services selected for investigation.*

**Observation:**

The initial inventory revealed `b4ckd00rftw.service`, `B64.service`, and `badr.service` in loaded, active, and running states. The description of `b4ckd00rftw.service` explicitly identified it as a backdoor service, while the names and descriptions of `B64.service` and `badr.service` were inconsistent with standard system services.

**SOC Analysis:**

The explicit backdoor description and active state of `b4ckd00rftw.service` make it the highest priority service for investigation. `B64.service` and `badr.service` also require validation because they appear to be custom units operating alongside the suspected backdoor.

The enumeration confirms that the services were running, but it does not reveal their executable commands, privilege contexts, unit file locations, or boot persistence. These details must be established through targeted service and unit file analysis.

#### Step 2: Examining the Backdoor Service Status

After identifying `b4ckd00rftw.service` during service enumeration, I queried its runtime status to determine whether it was enabled, when it started, which process it launched, and what child processes were associated with it.

**Command Executed:**

```bash
systemctl status b4ckd00rftw.service --no-pager -l
```

**Command Breakdown:**

The `systemctl status` command displays the service's unit file location, enablement state, runtime status, start time, main process identifier, control group, associated processes, and recent log entries. The `--no-pager` option prints the output directly to the terminal, while `-l` prevents long lines from being truncated.

![alt text](images/image-20.png)

*Figure 20 ' Examining the runtime status, executable path, and processes associated with `b4ckd00rftw.service`.*

**Observation:**

The service was loaded from `/etc/systemd/system/b4ckd00rftw.service`, configured to start automatically, and active since August 9 at 20:09:38 UTC. Its main process was PID `669`, executing `/bin/bash /usr/local/bin/b4ckd00rftw.sh`. A `sleep 60` child process was also present, consistent with a recurring execution loop.

The service logs showed the script invoking `useradd` and `usermod` commands through `sudo` in a root context. The `useradd` attempt reported that the `b4ckd00rftw` account already existed, after which the script invoked `usermod -aG sudo` to maintain the account's membership in the `sudo` group.

**SOC Analysis:**

The enabled service, recurring execution loop, and privileged account management commands confirm malicious service persistence designed to maintain a backdoor administrator account. The failed `useradd` attempt does not reduce the risk because it indicates that the account already existed. The subsequent `usermod` command could preserve or restore its privileged group membership.

The service was classified as confirmed malicious and critical risk. Its unit configuration, script contents, and the account's current privileges must be examined next to document the persistence mechanism fully.

#### Step 3: Analysing the Backdoor Service Script

After identifying `/usr/local/bin/b4ckd00rftw.sh` as the service executable, I examined its contents to determine how it created and maintained the privileged backdoor account.

**Command Executed:**

```bash
cat /usr/local/bin/b4ckd00rftw.sh
```

**Command Breakdown:**

The `cat` command displays the contents of the executable script referenced by the service. This allows direct analysis of its account creation commands, privilege modifications, execution loop, and delay interval.

![alt text](images/image-21.png)

*Figure 21 ' Examining the script executed by `b4ckd00rftw.service` to determine its persistence behaviour.*

**Observation:**

The script contained an infinite `while` loop that repeatedly attempted to create the `b4ckd00rftw` account with a home directory and a password generated from a static plaintext value. It then invoked `usermod -aG sudo` to ensure that the account belonged to the `sudo` group, paused for 60 seconds, and repeated the sequence indefinitely.

**SOC Analysis:**

The script confirms that the service was designed to maintain a privileged backdoor account. If responders removed the account while the service remained active, the loop could recreate it during the next execution cycle. If its `sudo` membership were removed, the `usermod` command could restore it.

Because the service was enabled at boot, this mechanism could survive system restarts and repeatedly reverse incomplete containment actions. The service and script therefore constitute confirmed malicious persistence with critical impact. The unit file and current privileges of the backdoor account should be validated next.

#### Step 4: Inspecting the Backdoor Service Unit File

After confirming the service's runtime behaviour and analysing its executable script, I examined the `systemd` unit configuration to determine how the service was launched, restarted, and integrated into system startup.

**Command Executed:**

```bash
systemctl --no-pager cat b4ckd00rftw.service
```

**Command Breakdown:**

The `systemctl cat` command displays the effective unit configuration used by `systemd`, including the primary unit file and any drop in override files. The `--no-pager` option prints the complete output directly to the terminal.

![alt text](images/image-22.png)

*Figure 22 ' Examining the `systemd` unit configuration responsible for launching and maintaining the backdoor service.*

**Observation:**

The effective unit file was stored at `/etc/systemd/system/b4ckd00rftw.service`. The service used `Type=simple` and launched `/usr/local/bin/b4ckd00rftw.sh` through the `ExecStart` directive. `Restart=always` configured `systemd` to relaunch the process after most exits, while `After=network.target` ordered the service to start after the network target.

The unit specified `WantedBy=multi-user.target`. Combined with the enabled state identified previously, this configured the service to start during normal system boot. No `User` directive was present, meaning the system service executed as `root` by default.

**SOC Analysis:**

The unit configuration confirms a resilient and privileged persistence mechanism. It launches the malicious account maintenance script as `root`, automatically restarts the process after termination, and starts it during system boot.

These settings allow the backdoor account creation logic to resume following process failure or a system restart. When correlated with the script contents and service logs, the unit file confirms deliberate malicious persistence with critical impact.

#### Step 5: Examining the Backdoor Service Logs

After confirming the service configuration and script behaviour, I examined its journal records to obtain timestamped evidence of the commands executed by the service.

**Command Executed:**

```bash
journalctl --no-pager -u b4ckd00rftw.service -n 20
```

**Command Breakdown:**

The `journalctl` command queries records stored in the `systemd` journal. The `-u` option restricts the results to `b4ckd00rftw.service`, `-n 20` returns the 20 most recent entries, and `--no-pager` prints the output directly to the terminal.

![alt text](images/image-23.png)

*Figure 23 ' Reviewing timestamped journal entries associated with the backdoor service.*

**Observation:**

The journal recorded two complete service execution cycles at 21:08:42 and 21:09:42, confirming that the script repeated at one minute intervals. During each cycle, the service invoked `useradd` in a root context, which failed because the `b4ckd00rftw` account already existed. It then invoked `usermod -aG sudo` for the same account.

The associated PAM records confirmed that both commands opened and closed sessions as `root`.

**SOC Analysis:**

The journal provides timestamped execution evidence that independently validates the script contents and service configuration. The repeated `useradd` attempts show that the backdoor account existed during the captured period, while the recurring `usermod` commands demonstrate continued enforcement of `sudo` group membership.

The one minute interval aligns with the script's `sleep 60` loop and confirms that the persistence mechanism was actively operating rather than merely configured on disk.

### Service Investigation Summary

Service enumeration identified three nonstandard active units: `b4ckd00rftw.service`, `B64.service`, and `badr.service`. Detailed analysis of `b4ckd00rftw.service` confirmed that it was enabled at boot, executed `/usr/local/bin/b4ckd00rftw.sh` as `root`, and used `Restart=always` for resilience.

The script repeatedly attempted to create the `b4ckd00rftw` account and enforce its `sudo` group membership every 60 seconds. Journal records captured this behaviour across consecutive execution cycles, confirming that the persistence mechanism was actively operating.

`B64.service` and `badr.service` remained unclassified because their configurations were not examined.

### Analyst Disposition

The `b4ckd00rftw` service was classified as confirmed malicious persistence with critical risk. It provided a resilient mechanism for maintaining a privileged local account, was configured to survive system restarts, and could reverse incomplete containment actions by recreating the account or restoring its `sudo` membership.

Recommended response actions include:

- Isolating the affected endpoint
- Preserving the unit file, script, journal records, and account artefacts
- Disabling and stopping the service after evidence collection
- Removing the malicious account and associated files
- Reviewing authentication and `sudo` activity
- Rotating potentially exposed credentials
- Rebuilding the endpoint from a trusted source because privileged compromise was established

The account's current `sudo` membership was not independently validated with the `id` command. `B64.service` and `badr.service` also require further investigation.

### Key Findings

| Evidence | Assessment |
| --- | --- |
| Service state | `b4ckd00rftw.service` was loaded, enabled, active, and running |
| Unit file | `/etc/systemd/system/b4ckd00rftw.service` |
| Executable script | `/usr/local/bin/b4ckd00rftw.sh` |
| Privilege context | No `User` directive was configured, causing the system service to execute as `root` by default |
| Boot persistence | `WantedBy=multi-user.target` and the enabled state configured execution during normal system startup |
| Process resilience | `Restart=always` configured `systemd` to relaunch the service after most process exits |
| Account persistence | The script repeatedly attempted to create `b4ckd00rftw` and invoke `usermod -aG sudo` every 60 seconds |
| Execution validation | Journal records confirmed repeated `useradd` and `usermod` execution in a root context |
| Unverified detail | Current `sudo` membership was not independently confirmed with `id` |
| Additional services | `B64.service` and `badr.service` were identified but remained unclassified |

## Autostart Script Analysis

Autostart mechanisms execute programs or commands automatically when a system boots or a user begins a session. Unlike cron jobs, which run at scheduled intervals, and services, which usually operate continuously, autostart entries are triggered by startup or login events.

### System Autostart Mechanisms

System startup mechanisms include scripts and unit files stored in locations such as `/etc/init.d`, `/etc/rc.d`, and `/etc/systemd/system`. These mechanisms commonly launch services or daemons during boot and were examined during the Service Analysis section.

### User Autostart Mechanisms

Autostart entries for individual users commonly use `.desktop` files stored under `~/.config/autostart`. These files contain an `Exec` field defining the application, script, or command launched when the user begins a graphical desktop session. System wide desktop autostart entries may also be stored under `/etc/xdg/autostart`.

Attackers may create or modify autostart entries to execute malware, establish backdoors, steal information, or maintain persistence within a user's security context. The investigation therefore focused on enumerating user autostart files and analysing the commands defined by suspicious entries.

#### Step 1: Enumerating User Autostart Entries

I enumerated autostart directories across local user profiles to identify applications or commands configured to execute automatically during login.

**Command Executed:**

```bash
ls -la /home/*/.config/autostart/ 2>/dev/null
```

**Command Breakdown:**

The `ls` command lists the contents of matching user autostart directories. The `-l` option includes permissions, ownership, size, and modification time, while `-a` includes hidden entries. The wildcard searches across user home directories, and `2>/dev/null` suppresses errors for profiles without an autostart directory.

![alt text](images/image-24.png)

*Figure 24 ' Enumerating desktop autostart entries across local user profiles.*

**Observation:**

The enumeration identified three user autostart entries:

- `dev.desktop` under Eduardo's profile
- `netwk.desktop` under Franklin's profile
- `keygrabber.desktop` under Janice's profile

Each file was owned by its corresponding user and had a modification date of March 13, 2024.

**SOC Analysis:**

The `keygrabber.desktop` filename strongly suggested possible credential capture and was prioritised because Janice's account was already associated with confirmed bind shell and cron persistence activity. The abbreviated `netwk.desktop` entry also appeared nonstandard and required validation.

However, filenames alone do not establish malicious behaviour. The `Exec` fields must be examined to determine which commands are launched during user login.

#### Step 2: Inspecting Janice's Autostart Entry

After identifying `keygrabber.desktop` under Janice's profile, I examined its contents to determine what command was configured to execute during her graphical login.

**Command Executed:**

```bash
cat /home/janice/.config/autostart/keygrabber.desktop
```

**Command Breakdown:**

The `cat` command displays the contents of the desktop autostart file. Within a `.desktop` entry, the `Name` field describes the application presented to the user, while the `Exec` field defines the command executed when the desktop session starts.

![alt text](images/image-25.png)

*Figure 25 ' Examining Janice's autostart entry and identifying its configured outbound POST request.*

**Observation:**

The entry used the misleading name `Standard Desktop Configuration (DO NOT MODIFY)` and executed Bash through the `Exec` field. The command instructed `curl` to issue an HTTP POST request to `aabab.best-it-services.thm/id_rsa`, with `/home/janice/.ssh/id_rsa` supplied as the data argument.

Because the file path was passed as a literal string without the `@` prefix required for `curl` to read file contents, the captured command would transmit the path text rather than Janice's private SSH key.

**SOC Analysis:**

The deceptive name, configured login execution, SSH key reference, and external POST destination confirm a malicious autostart entry designed for credential targeting and persistent outbound activity.

However, the command's current syntax does not prove private key exfiltration, and no network evidence confirmed that the request reached the destination. The domain, URI path, autostart filename, and referenced SSH key path should be preserved as indicators for further investigation.

### Autostart Investigation Summary

Autostart enumeration identified three user desktop entries:

- `dev.desktop` under Eduardo's profile
- `netwk.desktop` under Franklin's profile
- `keygrabber.desktop` under Janice's profile

Analysis of Janice's entry confirmed that it was configured to execute automatically during graphical login, used a deceptive display name, and attempted to issue an HTTP POST request to `aabab.best-it-services.thm`.

The command referenced Janice's private SSH key path, but its captured syntax would transmit the literal path string rather than the key contents. Eduardo's and Franklin's entries remained unclassified because their configurations were not examined.

### Analyst Disposition

Janice's `keygrabber.desktop` entry was classified as confirmed malicious autostart persistence with high risk. Its deceptive name, login execution configuration, SSH key reference, and external POST destination demonstrate credential targeting and an attempted unauthorised outbound request.

Recommended response actions include:

- Preserving and removing the autostart entry after evidence collection
- Blocking the identified destination
- Reviewing network and authentication logs
- Examining Janice's SSH configuration
- Rotating Janice's SSH key if exposure through other activity cannot be excluded

The collected evidence did not confirm successful communication or private key exfiltration. Eduardo's and Franklin's autostart entries require further analysis before classification.

### Key Findings

| Evidence | Assessment |
| --- | --- |
| Malicious autostart file | `/home/janice/.config/autostart/keygrabber.desktop` |
| Execution trigger | Configured to run when Janice begins a graphical desktop session |
| Deceptive name | Presented as `Standard Desktop Configuration (DO NOT MODIFY)` |
| Executed utility | Bash launched `curl` to issue an outbound HTTP POST request |
| Destination | `aabab.best-it-services.thm/id_rsa` |
| Referenced artefact | `/home/janice/.ssh/id_rsa` |
| Data handling | The captured syntax transmitted the literal key path rather than reading the private key contents |
| Unconfirmed activity | No network evidence confirmed successful communication or key exfiltration |
| Additional entries | Eduardo's `dev.desktop` and Franklin's `netwk.desktop` remained unclassified |

## Application Artefact Analysis

Application artefacts are files generated or maintained by software during normal operation, including configuration data, command histories, logs, caches, downloads, and user activity records. During incident response, these artefacts can help reconstruct user actions, identify suspicious downloads or destinations, and correlate application activity with other host evidence.

Because the relevance of an artefact depends on the applications present on the system, I first reviewed the package inventory before examining targeted text editor and browser artefacts. Package records identify software managed through the Debian package manager but may not include software installed manually. The inventory can also contain packages that are no longer fully installed, depending on their recorded package state.

### Step 1: Identifying Relevant Installed Applications

I queried the package database and filtered the results for the text editors and browsers relevant to this investigation.

**Command Executed:**

```bash
dpkg -l | grep -Ei 'vim|firefox|google-chrome'
```

**Command Breakdown:**

The `dpkg -l` command lists packages recorded by the Debian package manager. Its output is passed to `grep`, where `-E` enables extended pattern matching with multiple search terms and `-i` performs case insensitive matching for Vim, Firefox, and Google Chrome.

![alt text](images/image-26.png)

*Figure 26 ' Identifying installed applications relevant to editor and browser artefact analysis.*

**Observation:**

The package inventory confirmed that Mozilla Firefox `122.0.1` and Vim `8.1.2269` were installed and configured. Supporting Vim components, including `vim-common`, `vim-runtime`, and `vim-tiny`, were also present. No Google Chrome package appeared in the filtered results.

**SOC Analysis:**

The installed applications were not inherently suspicious, but their presence established the relevant sources for artefact collection. Vim may retain file and command history within user `.viminfo` files, while Firefox profiles may contain browsing history, download records, cookies, and other activity data.

The absence of Google Chrome from the package database does not exclude installation outside the package manager, previous removal, or residual browser profile data.

### Step 2: Locating Vim Artefacts

After confirming that Vim was installed, I searched user home directories for `.viminfo` files that could contain editor commands, search terms, recently accessed files, file marks, and navigation history.

**Command Executed:**

```bash
find /home -type f -name '.viminfo' -print 2>/dev/null
```

**Command Breakdown:**

The `find` command searches `/home` recursively for regular files named `.viminfo`. The `-type f` option restricts results to regular files, `-name '.viminfo'` specifies the exact filename, and `-print` displays each matching path. The `2>/dev/null` redirection suppresses permission related errors.

![alt text](images/image-27.png)

*Figure 27 ' Locating Vim history artefacts across user home directories.*

**Observation:**

The search identified `.viminfo` files belonging to the `janice` and `ubuntu` accounts. Janice's artefact was prioritised because her account was already associated with confirmed malicious process execution and persistence activity.

**SOC Analysis:**

The presence of `.viminfo` files is normal for users who have operated Vim and is not independently suspicious. However, these files may retain commands, searches, and recently accessed file paths that help reconstruct activity performed within an account.

Janice's `.viminfo` therefore required examination for evidence related to the malicious scripts and configurations identified earlier.

### Step 3: Examining Janice's Vim History

After locating Janice's `.viminfo` file, I examined its contents for editor commands, search activity, and recently accessed file paths associated with the investigation.

**Command Executed:**

```bash
cat /home/janice/.viminfo
```

**Command Breakdown:**

The `cat` command displays the contents of Janice's Vim history file. The artefact may retain command history, search strings, file marks, jump locations, and timestamps from previous editing sessions.

![alt text](images/image-28.png)

*Figure 28 ' Examining Janice's Vim history and identifying access to `/tmp/exfil.txt`.*

**Observation:**

The artefact was generated by Vim `8.1` and contained a search for a TryHackMe token at approximately 14:11:03 UTC on March 13, 2024. Its file marks, jump list, and mark history repeatedly referenced `/tmp/exfil.txt`. The most recent command line entry showed `:q`, indicating that the Vim session was exited.

**SOC Analysis:**

The repeated references strongly support that `/tmp/exfil.txt` was opened or accessed through Vim during a session under Janice's account. Its location under `/tmp` and the filename `exfil.txt` make it a high priority artefact that may have been used for data staging.

However, `.viminfo` does not establish who created the file, what it contained, or whether any data was transmitted externally. The file should be examined directly before determining its role in the incident.

### Browser Artefacts

Web browser profiles retain valuable records of user activity, including browsing history, downloads, bookmarks, cookies, stored permissions, and configuration data. These artefacts can help identify suspicious websites, downloaded payloads, credential exposure, or contact with attacker controlled infrastructure.

Firefox commonly stores user profiles under `~/.mozilla/firefox`, while Google Chrome commonly uses `~/.config/google-chrome`. Browser profiles may contain sensitive authentication data and should therefore be collected and analysed carefully.

#### Step 4: Locating Browser Artefact Directories

I searched user home directories for Firefox and Google Chrome profile locations to identify browser data available for analysis.

**Command Executed:**

```bash
find /home -type d \( -path '*/.mozilla/firefox' -o -path '*/.config/google-chrome' \) -print 2>/dev/null
```

**Command Breakdown:**

The `find` command searches `/home` for directories matching the standard Firefox or Google Chrome profile paths. The `-type d` option restricts results to directories. The escaped parentheses group the two `-path` conditions, while `-o` allows either browser location to match. The `2>/dev/null` redirection suppresses permission related errors.

![alt text](images/image-29.png)

*Figure 29 ' Locating Firefox and Google Chrome artefact directories across user profiles.*

**Observation:**

The search identified Firefox artefact directories belonging to the `ubuntu` and `eduardo` accounts. No Google Chrome profile directory appeared in the results.

**SOC Analysis:**

The identified Firefox directories confirmed that browser artefacts were available for both users, but their presence alone did not indicate suspicious activity. Eduardo's Firefox directory was selected for detailed examination to identify the configured profiles and determine which profile contained relevant history, download, and browsing data.

The absence of a Chrome directory does not exclude previous use, a removed profile, or browser data stored manually in another location.

#### Step 5: Identifying Eduardo's Firefox Profile

After locating Eduardo's Firefox directory, I enumerated its contents and examined `profiles.ini` to identify the available profiles and determine which profile was associated with the installed Firefox instance.

**Commands Executed:**

```bash
ls -la /home/eduardo/.mozilla/firefox
cat /home/eduardo/.mozilla/firefox/profiles.ini
```

**Command Breakdown:**

The `ls -la` command displays the Firefox directory contents, including hidden entries, profile directories, configuration files, permissions, ownership, sizes, and modification times.

The `cat` command displays `profiles.ini`, which records profile names, relative paths, default profile selections, and installation specific profile mappings.

![alt text](images/image-30.png)

*Figure 30 ' Enumerating Eduardo's Firefox profiles and identifying the default profile associated with the installation.*

**Observation:**

Eduardo's Firefox directory contained two profiles:

- `lwvdnf29.default`
- `niijyovp.default-release`

The configuration marked `lwvdnf29.default` as a default profile, while the section specific to the installed Firefox instance mapped it to `niijyovp.default-release` and locked that selection. Firefox was also configured to start with the last used profile.

**SOC Analysis:**

The profile metadata was not suspicious by itself, but it established which data source should be analysed. The installation mapping identified `niijyovp.default-release` as the primary profile for the installed Firefox instance.

Both profiles should be preserved, but the `default-release` profile was prioritised for automated browser artefact extraction.

#### Step 6: Summarising Eduardo's Firefox Artefacts with Dumpzilla

After identifying the Firefox profile associated with the installation, I used Dumpzilla to determine which browser artefact categories contained recoverable data before performing targeted extraction.

**Command Executed:**

```bash
python3 /home/investigator/dumpzilla.py /home/eduardo/.mozilla/firefox/niijyovp.default-release --Summary --Verbosity CRITICAL
```

**Command Breakdown:**

Python executed the Dumpzilla parser against Eduardo's `default-release` profile. The `--Summary` option returned counts for the available artefact categories, while `--Verbosity CRITICAL` suppressed diagnostic messages below the critical severity level.

![alt text](images/image-31.png)

*Figure 31 ' Summarising recoverable artefacts within Eduardo's Firefox profile.*

**Observation:**

Dumpzilla identified:

- 10 bookmarks
- 34 cookies
- One download history record
- 14 browsing history entries
- Six search engines
- Four permissions
- 162 preferences

No stored form or session records were reported.

**SOC Analysis:**

The summary confirmed that Eduardo's profile contained sufficient browser data for targeted forensic analysis. The counts alone did not establish malicious activity, but the download record and browsing history were prioritised because they could reveal retrieved files, suspicious destinations, or activity related to the incident.

Raw cookie values were not selected for publication because they may contain sensitive authentication data.

#### Step 7: Examining Firefox Download History

After the Dumpzilla summary identified one download record, I extracted the profile's download history to determine the source, destination, filename, and timestamp associated with the retrieved file.

**Command Executed:**

```bash
python3 /home/investigator/dumpzilla.py /home/eduardo/.mozilla/firefox/niijyovp.default-release --Downloads
```

**Command Breakdown:**

Dumpzilla parsed download records from the Firefox profile's `places.sqlite` database and reported available details such as the source URL, local destination, timestamp, and database hash.

![alt text](images/image-32.png)

*Figure 32 ' Extracting the download record stored within Eduardo's Firefox profile.*

**Observation:**

The profile contained one download record dated February 27, 2022, for `Arc-Dark.tar.xz` from `d13.pling.com`. The recorded destination was `/home/ubuntu/Downloads/Arc-Dark.tar.xz`, despite the record being extracted from Eduardo's Firefox profile.

**SOC Analysis:**

The download occurred approximately two years before the March 2024 incident activity and was therefore unlikely to be directly related based on timestamp alone. The mismatch between the profile owner and destination path also prevents confident attribution to Eduardo. It may indicate profile reuse, profile migration, or activity performed under another user context.

No evidence within the record established that the archive was malicious, so it was not classified as an incident artefact.

#### Step 8: Examining Firefox Browsing History

I filtered Eduardo's Firefox history for activity recorded on March 13, 2024. This reduced unrelated entries while preserving the associated page titles, URLs, and visit frequencies.

**Command Executed:**

```bash
python3 /home/investigator/dumpzilla.py /home/eduardo/.mozilla/firefox/niijyovp.default-release --History | grep -A 3 'Last Access: 2024-03-13'
```

**Command Breakdown:**

Dumpzilla extracts browsing history from the Firefox profile's `places.sqlite` database. The `--History` option displays recorded visits, while `grep` selects entries containing the March 13, 2024 access date. The `-A 3` option retains the three lines following each match, which contain the associated title, URL, and visit frequency in this output format.

![alt text](images/image-33.png)

*Figure 33 ' Filtering Eduardo's Firefox history for activity recorded on March 13, 2024.*

**Observation:**

The history recorded access to TryHackMe at 14:22:31, followed by Facebook login pages at 14:38:29, LinkedIn at approximately 14:38:42, and a Mozilla account page at 14:39:35. Each visible entry had a frequency of one.

**SOC Analysis:**

The Facebook and LinkedIn entries appeared consistent with standard HTTP to HTTPS redirection and login page navigation. No visible entry was directly associated with the malicious cron, service, autostart, or command and control indicators identified elsewhere in the investigation.

The artefact supports reconstruction of activity within Eduardo's Firefox profile, but it does not independently establish who operated the browser or whether the activity was malicious.

### Application Artefact Investigation Summary

Application artefact analysis confirmed that Firefox and Vim were installed and identified user data associated with Janice, Ubuntu, and Eduardo.

Janice's Vim history repeatedly referenced `/tmp/exfil.txt`, indicating that the file had previously been accessed through Vim under her account. However, the file was unavailable during examination, preventing validation of its contents or purpose.

Eduardo's Firefox profile contained 14 history entries, one download record, 10 bookmarks, and 34 cookies. The visible browsing history reflected TryHackMe, Facebook, LinkedIn, and Mozilla account activity, with no direct connection to the malicious persistence indicators identified elsewhere.

### Analyst Disposition

No additional confirmed malicious activity was established from the available application artefacts. Janice's reference to `/tmp/exfil.txt` remains suspicious and may indicate temporary data staging, but the file's absence prevented confirmation.

Eduardo's browser history appeared consistent with routine browsing. The older download record could not be reliably attributed because its recorded destination referenced Ubuntu's home directory.

The relevant Vim and Firefox artefacts should be preserved for further forensic analysis, including deleted file recovery if required.

### Key Findings

| Evidence | Assessment |
| --- | --- |
| Installed applications | Firefox `122.0.1` and Vim `8.1.2269` were confirmed through the package inventory |
| Vim history | Janice's `.viminfo` recorded repeated interaction with `/tmp/exfil.txt` |
| Referenced file | `/tmp/exfil.txt` was unavailable during examination, preventing validation of its contents and purpose |
| Firefox profile | Eduardo's `niijyovp.default-release` profile was selected through `profiles.ini` |
| Profile summary | Dumpzilla identified 14 history entries, one download, 10 bookmarks, and 34 cookies |
| Download record | `Arc-Dark.tar.xz` was recorded in 2022 with a destination under Ubuntu's home directory, creating an attribution discrepancy |
| Recent browser activity | March 13 history showed TryHackMe, Facebook, LinkedIn, and Mozilla account pages with no confirmed malicious indicators |
| Overall assessment | No additional persistence, command and control communication, or confirmed data exfiltration was established |

## Conclusion

The investigation confirmed that the Linux endpoint was compromised through multiple persistence mechanisms. Process analysis reconstructed a bind shell initiated by cron under Janice's account through an interactive shell, the `/tmp/f` named pipe, and a Netcat listener on TCP port `4444`.

Cron analysis confirmed that the bind shell script executed every minute. It also identified root scheduled tasks capable of downloading and executing remote code and communicating with an external beacon endpoint.

Service analysis identified an enabled `systemd` unit that repeatedly attempted to maintain a backdoor account with membership in the `sudo` group. Autostart analysis discovered a deceptive desktop entry configured to issue an external POST request referencing Janice's SSH private key path.

Application artefacts provided supporting activity and investigative leads, including Janice's previous interaction with `/tmp/exfil.txt`, although the file was unavailable for examination.

The endpoint was classified as a confirmed compromise with critical severity because the identified mechanisms provided persistent bind shell capability, privileged code execution, account manipulation, and scheduled external communication.

The available evidence did not confirm:

- A successful remote connection to the bind shell
- Successful XMRig download or execution
- A response from the beacon destination
- Transmission of Janice's SSH private key contents
- Completed data exfiltration

These conclusions are limited to the live host evidence available within the lab.

Incident response should prioritise:

- Isolating the affected endpoint
- Preserving volatile and persistent evidence
- Rotating potentially exposed credentials and SSH keys
- Blocking the identified network indicators
- Removing malicious persistence after evidence collection
- Investigating affected user and privileged accounts
- Reviewing authentication, network, and command execution logs

Because multiple persistence mechanisms operated across different system components and privileged compromise was established, rebuilding the endpoint from a trusted image would provide greater assurance than relying solely on live remediation.