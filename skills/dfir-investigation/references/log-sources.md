# What each log can and cannot show

Before using a source, write down five things about it. Copy them into the report's scope section and into the coverage sheet of any workbook.

1. What it records: every request, or only what a rule matched?
2. What it does not record.
3. Its clock: the zone, and whether the stamp is start, end, ingestion or export time.
4. The counting unit: line, request, transaction, session, process.
5. The period you hold and how complete it is.

The tables list traps met in real cases. Products, versions and configurations differ, so treat every entry as something to check on the customer's system, not as a fact about it.

## Contents

- Edge WAF or cloud application gateway
- Second-line WAF, load balancer or ADC
- Web server logs
- Application and service logs
- Back-end effect records
- Database: SQL Server
- EDR exports and consoles
- Windows event logs, DNS, proxy and firewall
- SIEM incidents, tickets and chats

**Bundled readers.** `scripts/` holds a tested reader for several of these sources: IIS (`iis_read.py`), Apache, Nginx and Tomcat access logs (`access_log_read.py`), Azure Application Gateway WAF (`azure_waf_read.py`), F5 ASM (`f5_asm_read.py`), SQL Server trace files and error logs (`sql_trace_read.py`, `sql_errorlog_read.py`), Windows event log files (`evtx_read.py`) and any export with a time column (`csv_coverage.py`). Each prints coverage and counts first, which is what registering a source needs. `tooling.md` lists them with their options.

## Edge WAF or cloud application gateway

| Check | Why it matters |
|---|---|
| Firewall or detection log versus access log | The firewall log usually holds a request only when a managed or custom rule matched. A request that passed with no match leaves no line. Ask for the access log as well: it is the only edge record of every request with status, size and client address. Without it you cannot say what the gateway let through. |
| The action field | "Matched" and "detected" are not "blocked". In detection mode nothing is blocked. Anomaly-scoring rule sets write several matched lines and one final decision per request, so count by transaction ID, not by line. |
| Custom rules | A custom allow rule (address, country, host name) can end evaluation, so the request skips the managed rules: no inspection, and no payload in the log. Read the policy and compare the attacker's sources with every allow rule. One broad allow rule can pass an entire attack uninspected, and the firewall log then shows nothing for it. |
| What matched, and where | The match detail is a fragment, not the request. Check its location (argument, cookie, header). A site's own cookies and tokens can match injection rules, which inflates attack counts. |
| Host and site coverage | Which host names have a policy, which mode each is in, and which log nothing. Blocked rows can have a blank host field with the name in another column. |
| Clock | Often UTC. Under load the stamp can lag the web server's record by seconds to a minute. |

## Second-line WAF, load balancer or ADC

| Check | Why it matters |
|---|---|
| Logging profile | It decides what is written: violations only, every request, or violations plus a sample. Find out before counting. An export of violations plus sampled legal requests is not an access log, so say "the log holds N". |
| Counting unit | Some devices write one entry per violation, so one request appears several times. Count by the device's request ID. |
| Request text | Entries can hold the full request: user names, passwords, cookies and tokens in clear. Never print bodies; mask when extracting. Requests are cut at a size limit, so the end of a payload can be missing. |
| Enforcement | Signatures in staging or alarm-only mode log without blocking. Read the blocked flag per request. A reply code of 0 or blank means the device recorded no reply. |
| Coverage | Which virtual servers have a policy at all, and production versus DR devices. An application with no policy has no perimeter record. |
| Clock | Often device local time. |

## Web server logs (IIS, Apache, Nginx, Tomcat)

| Check | Why it matters |
|---|---|
| Client address | Behind a gateway or proxy the client column holds the proxy's address unless forwarding of the original address was configured. Rows known only from such a log have "source not recorded". |
| Bodies | Not logged. Parameters sent by POST are invisible, so statements injected that way never appear. Only the query string does. |
| Time | IIS writes UTC by default and stamps a request when it completes: start is the stamp minus time-taken. Tomcat and Apache usually write server local time, often with the offset in the stamp. Join on intervals, not on equal stamps. |
| Counting | URLs can differ only by case, so normalize before counting. There is one file per site per day; check every site on the server. |
| Status semantics | They are per application. A 404, a 500 or a 200 with no content can each be the application's answer to an injection that reached the database. Establish the reply pattern (status, size, time) of a working and a failing request from baseline days. |
| Baseline | Ordinary browsers and scanners hit the same paths before and after the attack. Measure the days before. |

## Application and service logs

| Check | Why it matters |
|---|---|
| Double entries | One request can be logged by two layers (middleware and data layer). De-duplicate by request. |
| Caller | Many service logs record neither the caller's address nor an identity. Say "caller not logged" and do not attribute; genuine use is mixed in. |
| Rollover | Size-based rollover loses the busiest hours first. Compare totals with a back-end record before quoting a count. |
| Secrets and personal data | Logs can hold service-account passwords, tokens and customers' details. That is a finding in itself. Mask on extraction. |
| Free text | Spacing and wording vary and break strict patterns. Reconcile the parser's total with a plain line count. |
| Stack traces | They name the failing code path (file and line). Give it to the vendor for the fix. |
| Error text | An object named in an "invalid object" or "not found" error did not exist for that statement. |

## Back-end effect records (message, ticket, OTP, queue and mail logs)

| Check | Why it matters |
|---|---|
| What they prove | That the back end acted: a message was requested, a record was created. Not delivery or receipt. |
| Why they matter | They turn "answered" into "succeeded", and are often the only complete count when front-end logs rolled over or were sampled. |
| Privacy | They hold recipients and message bodies. Report kinds, counts and classes of recipient only. |
| Baseline | If the record starts inside the attack window it gives no normal level; say so. |

## Database: SQL Server

| Check | Why it matters |
|---|---|
| Default trace | It records schema, security and configuration events by object and action. It does not record reads or ordinary data changes, and holds no statement text for most events. It keeps a few small rollover files, so under attack load it covers little time. Creations and alterations are logged as a begin and a commit: count commits. |
| Error log | Configuration changes (often without the login that made them), log-in failures, backups with device paths, integrity checks, stack dumps. Files are UTF-16. A backup line shows who ran it and where the file went. |
| Agent jobs | Definitions and history sit in each node's own system database. Job IDs differ between nodes and history is short. Find jobs by name or command text. |
| Statement text | Query Store and the plan cache can hold it, and an attacker with rights can alter or purge them. Preserve early. |
| Database versus server | Objects, triggers, procedures and added files are inside the database and follow it on failover or restore. Logins, server roles, options and jobs belong to each node. Check both levels on every node. |
| Identity | A database user is not a login and not the owner. Read which one the record gives before writing "as the database owner". |
| Options | A statement that sets an option to the value it already had is not a change. |
| Getting the data | Prefer an export made by the customer's DBA with native functions. If you must parse binary trace files yourself (`scripts/sql_trace_read.py`), reconcile record counts with a native count before relying on any absence, and check values as well as counts: a trace file writes a session's login, host and application once and afterwards only marks them as repeated, so a reader that fills them from the wrong record gives right counts and wrong names. |

Other database engines differ in detail but the questions are the same: what is audited, where statement text lives, what moves with the data and what stays on the server.

## EDR exports and consoles

| Check | Why it matters |
|---|---|
| Retention and caps | Raw hunting data is often kept about 30 days, and exports are capped per query. Split by host and day. A round row count suggests truncation (`scripts/csv_coverage.py` flags it and shows coverage per host). |
| Clock | An export can carry the time zone of the analyst who made it, and the same table exported twice can differ. Verify each export against a known event, or prove the offset from rows that are the same event in two exports (`scripts/csv_coverage.py --offset`). |
| Sampling and gaps | File and network events can be sampled or aggregated, and a sensor can stop reporting for hours. Chart records per hour per host before asserting absence. |
| Rows are not processes | Count unique process IDs. A child can be recorded when its parent's record is missing. Aggregate counts are not chains: retrieve the storyline. |
| Useful fields | Logon records can show whether an account is a local administrator, which sets the reach of anything run as a service account. |
| Routine activity | Sensor tasks, management agents and interpreter self-tests can look like response or attacker activity. Baseline before labelling. |
| Coverage | Hosts without agents and platforms the agent does not support are invisible. Name them. |
| Console queries | Validate fields against the console, wait for results to finish loading, record the query, range, zone and result count, and re-test surprising zero results with a simpler query. |

## Windows event logs, DNS, proxy and firewall

| Check | Why it matters |
|---|---|
| Security log | Audit policy decides what exists, and busy servers overwrite within days. Record the oldest event in each log. |
| Copied log files | A log file cut short by a failed copy or download still opens and still looks complete. Compare the chunk count in its header with the file (`scripts/evtx_read.py` does) and record the newest event as well as the oldest. |
| DNS | Resolver logs show external names looked up by servers that have no direct route out. A look-up can carry data and can be an attacker's call-back test. It is usually the first missing piece when the question is exfiltration. |
| Firewall and proxy | Allowed versus denied, address translation, and whether DR sites follow the same rules as production. |

## SIEM incidents, tickets and chats

| Check | Why it matters |
|---|---|
| Incident lists | Alert time, classification, assignee and closure give the detection and response timeline. Ingestion time is not event time. |
| Chats, e-mail and tickets | They are the source for what the customer says it did. Record each as "reported by role, at time" and keep it apart from what the evidence verifies. Never reproduce names or message text. |
