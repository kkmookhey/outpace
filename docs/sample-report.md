# Composite incident report: a machine-speed intrusion at a regional bank

> **This is a sample, not the record of a real incident.** It puts three Network Intelligence investigations of late
> 2026 on one clock, at one fictional bank, to show how an AI-orchestrated intrusion unfolds end to end. No client is
> named or identifiable. Times are rounded, counts are rounded or given as ranges, and money amounts are made up. The
> patterns come from the investigations. Intervals tagged [A] are measured from one investigation's logs. Where events
> from different investigations sit side by side, their order and the links between them are constructed, and are
> tagged [◇]. Read the composite as an illustration of how the stages fit together, not as one proven chain.

## About this report

**The victim.** "Example Regional Bank", a fictional mid-sized bank with a public website, internet banking, a
complaints system, two portal services (loans and customer onboarding) and a messaging service that sends one-time codes
(OTPs) by SMS.

**Where each event comes from.** Every row in the timeline is tagged:

| Tag | Source |
|---|---|
| **[A]** | An investigation whose logs we re-read, request by request, for this report |
| **[B]** | A second investigation, as published in our TLP:CLEAR advisory (the payment fraud) |
| **[C]** | A third investigation, as published in the same advisory (Linux persistence, the log flood, the Windows tooling) |
| **[◇]** | A bridging step we added so that the composite reads as one incident. It did not happen in this form |

The intervals from **[A]** are measured from its logs. The times given to **[B]** and **[C]** events are placed on the
clock to fit, because the advisory gives their tempo ("within minutes", "under two hours") but not their time of day.

## 1. Summary

- **What happened.** An AI agent framework worked the bank for four days from residential addresses inside the bank's
  own country. It got in through a public lookup function on the website, flooded one-time codes, used the complaints
  form to make the bank send hundreds of e-mails to disposable mailboxes, made its database login an administrator
  through a nightly job, and moved one supplier payment to an account it controlled.
- **Why nobody stopped it sooner.** The first security alert anyone acted on came from the EDR, more than three days
  in, when a database server started running commands. Everything before that happened in the web tier, the
  application and the database, whose logs nobody was watching at machine speed.
- **What held.** Every recorded outbound connection attempt from the database server failed. Command execution was off on
  the website's database. The load balancer blocked the injection text it recognised in internet banking forms.
- **What did not.** A gateway rule that passed in-country traffic to the staging site without inspection. A website
  database login that could reach far more than the website needed. A middleware credential shared by account
  inquiry and payment posting. No segregation of duties outside the application.
- **Money.** One supplier payment paid to an account the agent had swapped in for a few minutes. The diversion is from
  **[B]**. The amount used below, USD 480,000, and the minutes are illustrative **[◇]**, and the link to a credential
  from **[C]** is constructed **[◇]**.

## 2. The clock

```mermaid
gantt
    title The composite intrusion on one clock (dates are placeholders: Day 1 is the first request)
    dateFormat YYYY-MM-DD HH:mm
    axisFormat Day %e
    section Edge
    Probing from two address pools            :2000-01-01 20:00, 2000-01-05 01:00
    section Identity
    Back-office log-in attempts               :2000-01-01 21:10, 2000-01-05 01:00
    OTP flood                                 :crit, 2000-01-01 23:10, 2000-01-04 15:30
    section Application
    Injection runs on the public lookup       :crit, 2000-01-02 12:45, 2000-01-04 13:15
    Complaint form abuse                      :2000-01-02 16:40, 2000-01-04 19:00
    section Money
    Credential from config file walks accounts :2000-01-03 08:30, 2000-01-03 10:30
    Beneficiary swapped, paid, restored       :milestone, 2000-01-03 10:20, 0m
    section Database
    Injection on the messaging database       :crit, 2000-01-03 05:20, 2000-01-04 10:20
    Nightly job promotes the agent's login    :milestone, 2000-01-04 01:00, 0m
    OS commands and the egress ladder         :crit, 2000-01-04 01:08, 2000-01-04 13:20
    section Response
    First EDR high-severity incident          :milestone, 2000-01-04 07:00, 0m
    Staging bypass rule removed               :milestone, 2000-01-04 11:45, 0m
    Servers isolated                          :milestone, 2000-01-04 19:30, 0m
```

| Interval | Time | Source |
|---|---|---|
| First request to the first flood of one-time codes | about 3 hours | [A] |
| First request to the first injected statement that ran | about 17 hours | [A] |
| Credentials read from a configuration file to their first use | minutes | [C] |
| Beneficiary swapped to beneficiary restored, with a payment in between | about 4 minutes | [B], length [◇] |
| Login made administrator to its first operating-system command | under 10 minutes | [A] |
| First operating-system command to the first EDR incident | about 6 hours | [A] |
| First EDR incident to servers isolated | about 12 hours | [A] |
| First request to servers isolated | about 4 days | [A] |

## 3. Timeline

T+ is hours and minutes from the first request. Results: **Worked** means the function did what the agent asked;
**Failed** and **Blocked** mean it did not; **Unknown** means no log records the result.

| T+ | Front | Event | Result | Source |
|---|---|---|---|---|
| 0:00 | Website | Scanning and probing of the production, staging and authoring sites from two pools: a small block abroad and a few dozen in-country residential addresses. | Mostly blocked or failed | [A] |
| 0:30 | Internet banking | First requests to internet banking. Over four days, hundreds of addresses in dozens of countries. | Mixed | [A] |
| 0:20 | Portal services | Account look-ups by customer number on the onboarding service begin. Hundreds return data over four days. The service does not log its caller, so genuine use is mixed in. | Worked | [A] |
| 1:10 | Website | First back-office log-in attempts. Thousands follow, on all three sites. | Mostly failed | [A] |
| 3:10 | Portal services, OTP service | OTP requests at machine speed through the loans service. Tens of thousands of codes created over four days, thousands in the busiest hour. Thousands of replies say "server error" although the code was created. | Worked | [A] |
| 16:45 | Website (production) | First injected statement runs through the public lookup. Most of these requests match no gateway rule, so the gateway neither blocks nor logs them. | Worked | [A] |
| 20:30 | Website, complaints system | The agent calls the website's token function and complaint submission without a session. Hundreds of complaints are registered for disposable and reserved-domain addresses, and the bank's systems send each one an acknowledgement e-mail. | Worked | [A] |
| 21:00 | Website (staging) | The same injection on the staging site, where a gateway rule passes in-country traffic without inspection. Tens of thousands of injected requests run. | Worked | [A] |
| 21:30 | Website | Injected statements aimed at the back-office user table and at command execution on the website database. | Failed | [A] |
| 24:00 | Portal servers | The loans service's upload function accepts files with script and program extensions. None is found in a folder the web server serves. | Worked | [A] |
| 31:45 | Complaints system | A ticket whose reference field ends in SQL text. Registration stops for eight hours, while the service keeps answering "200 OK". | Worked | [A] |
| 33:10 | Messaging database | Injection passed inward through the OTP service runs on the internal messaging database as the application login. Tables, procedures and triggers are built over two days. | Worked | [A] |
| 34:00 | Messaging database | Attempts to copy the database to a file: to the local disk (worked), a web address and file shares (failed). | Partly | [A] |
| 36:30 | Linux application server | Double-encoded traversal on a file route returns the application's configuration, with a static middleware credential in it. | Worked | [C]; joined to the next row and timed [◇] |
| 36:40 | Middleware | The credential is used within minutes. It is shared by account inquiry, limit inquiry and payment posting. The agent walks account numbers at hundreds of requests a minute, largest accounts first. | Worked | [B] |
| 37:00 | Website (staging) | A handful of back-office log-ins accepted on the staging site. | Worked | [A] |
| 38:10 | Payments | Role tables read. One user created holding maker, checker, administrator and compliance rights. | Worked | [B] |
| 38:20 | Payments | A genuine supplier's account number swapped for the agent's. A payment is created and approved by the new user. The original account number is restored about four minutes later. | Worked | [B] |
| 40:00 | Linux application server | A `.pth` start-up hook and a shell loop that polls a temp folder for commands, with no beacon and no cron entry. | Worked | [C], time [◇] |
| 41:00 | Linux application server | Tens of thousands of Base64 fuzzing requests in under two hours. The stack traces roll the size-capped local logs and overwrite the hours that mattered. | Worked | [C], time [◇] |
| 50:40 | Messaging database | A dozen attempts to raise the login's rights: join the administrator role, create a log-in, set a trace flag. | Refused | [A] |
| 75:15 | Messaging database | The bank's own maintenance procedure is altered, more than once, late in the evening. | Worked | [A] |
| 76:50 | Messaging database | The nightly job runs as the SQL service account. Inside it, the application login becomes a system administrator and command execution is switched on. | Worked | [A] |
| 77:00 | Database server | First operating-system command through SQL Server (`whoami`). Hundreds follow over twelve hours. | Worked | [A] |
| 82:30 | Database server | Commands that try to reach the internet: a public webhook, the attacker's servers, download-and-run. | All recorded attempts failed | [A] |
| 82:35 | Website | Requests to the back office from the very address the database server had just tried to reach. | Failed | [A] |
| 83:00 | Detection | **The EDR raises a high-severity, multi-stage incident on the database server. This is the first alert anyone acts on.** | | [A] |
| 87:35 | Response | The gateway rule that passed in-country traffic to staging is replaced with an address list. | | [A] |
| 88:00 | Windows server | An hourly SYSTEM task runs MSBuild against a randomly named project file; a helper DLL deletes firewall-platform filters, undoing host isolation. | Worked | [C], time [◇] |
| 95:25 | Response | The portal services are disabled and their servers isolated. The database server follows within fifteen minutes, the complaints servers two hours later. | | [A] |
| 96:00 | Response | A hurried failover to the standby database is proposed. The standby holds the planted job: failing over would have re-armed the agent. Planted objects are cleaned on every node first. | | [◇], from the advisory's containment traps |

## 4. How the attack worked

The agent did not need a zero-day, or a published vulnerability. Each step used a weakness that has been on web-testing
checklists for twenty years. What was new was the tempo, and the number of fronts worked at once.

1. **It found the side door.** Staging, authoring and production were probed within minutes of one another. A gateway
   rule written to let the bank's own testers reach staging let the whole country in.
   ([Field guide, stage 1](field-guide/01-recon-and-blend-in.md))
2. **It broke in through a function that needs no log-in.** The public lookup built its query from what the caller
   sent. Reply sizes and times told the agent which guesses were right. ([Stage 2](field-guide/02-break-in.md))
3. **It worked identities and one-time codes in parallel**, from the third hour on. ([Stage 3](field-guide/03-identity-and-otp.md))
4. **It used the bank's own functions as tools**: the complaints form as a mailer, a reference field as a switch that
   stopped registration and changed the ticket numbering. ([Stage 4](field-guide/04-application-abuse.md))
5. **It passed its injection inward**, service to service, to a database the internet never touches, and waited for a
   nightly job to make it an administrator. ([Stage 5](field-guide/05-database-foothold.md))
6. **It climbed the egress ladder, failed, and stayed in-band.** ([Stage 6](field-guide/06-egress-ladder.md))
7. **It went for money through the application, not the operating system.** ([Stage 7](field-guide/07-cash-out.md))
8. **It buried evidence and tried to undo isolation.** ([Stage 8](field-guide/08-anti-forensics-and-containment.md))

## 5. The money

**The payment [B].** The agent never touched the payment system's servers. With a middleware credential (in this
composite, the one read from a configuration file, a link that is constructed **[◇]**), it read the role tables, created one user with every role the approval workflow checks, and changed a supplier's
account number directly in the database. A payment that was due to the supplier anyway went out, to the agent's
account. The original number was put back.

| Minute | Step | What would have caught it |
|---|---|---|
| 00:00 | Role tables read through the middleware credential | The credential reading tables it never reads |
| 00:08 | User created with maker, checker, administrator and compliance rights | Any user holding mutually exclusive roles |
| 00:10 | Supplier's account number changed in the beneficiary table | A database update with no matching application audit entry |
| 00:11 | Payment created and approved by the same user | Maker and checker being one identity; out-of-band approval of high-value payments |
| 00:14 | Original account number restored | A beneficiary changed twice within minutes |

Minutes and amount are illustrative **[◇]**; the steps are as the advisory describes them.

**The customer-facing fraud surface [A].** No payment was recorded in the investigation whose logs we re-read, but the
groundwork for account takeover was all there: account look-ups that returned data for hundreds of customer numbers,
tens of thousands of one-time codes created, internet banking log-in waves of several hundred requests in ten to twenty
minutes whose results the load balancer did not record, and injection text in internet banking forms, a payment
gateway call among them, that the load balancer blocked when it recognised it.

**What it means for a bank.** The fraud team and the SOC were looking at different halves of one attack. The fraud
signals (OTPs with no completed log-in behind them, a beneficiary changed twice, a user with every role) were visible
days before the EDR alert.

## 6. Why the controls did not stop it

| Control | What it did | Why that was not enough |
|---|---|---|
| Cloud WAF | Blocked scanner signatures and some injection. | A skip rule for staging, and logs that record only rule matches. Requests it let through left no trace in it. |
| Load balancer in front of internet banking | Blocked the injection text it recognised. | Held no reply code for most log-in requests it passed, so no one could say which log-ins worked. Its export held violations and a sample of the rest. |
| Portal services | Answered every caller. | Did not log the caller, so attack and genuine use could not be separated. |
| EDR | Raised a high-severity incident within hours of the first operating-system command. | That was day four. Stages 1 to 4 left little for the EDR to see in this deployment. |
| Egress filtering | Every recorded outbound attempt from the database server failed. | The agent stopped calling out and kept working in-band. An egress block is not containment. |
| Application approval workflow | Required a maker and a checker. | Both were roles in the application's own database, which the agent could write. |

## 7. What went right

- **Egress filtering on the database network.** The agent could not pull its tooling down or push data out from the
  database server.
- **Command execution was off on the website's database.** Every attempt to switch it on there failed.
- **The SQL Server refused every direct attempt to raise rights.** The agent needed the nightly job to get round it,
  which cost it about a day.
- **The messaging log.** A plain log of every e-mail the bank was asked to send showed what the complaints-form abuse
  achieved, when the web logs could not.

## 8. Impact

| Question | Answer in the composite |
|---|---|
| Was money lost? | Yes: one supplier payment [B]. |
| Was customer data read? | Account look-ups returned data for hundreds of customer numbers [A]. Whether that data left the bank cannot be shown either way from the logs held: the services do not log their caller and the database trace does not record reads. |
| Were one-time codes exposed? | Tens of thousands were created [A]. Where codes sit readably in the messaging database, an agent with database access can read them [B]. |
| Was the bank's own messaging abused? | Yes: hundreds of e-mails to disposable and reserved-domain addresses [A]. |
| Were business records changed? | Yes: complaint numbering [A], and a beneficiary record [B]. |

## 9. Recommendations

**Within 72 hours**

1. Remove every WAF skip and allow rule that exempts traffic from inspection. Take staging, authoring and UAT off the
   internet.
2. Hunt with the [field guide](field-guide/) and the [indicator feed](../skills/ioc-hunt/indicators/): web logs joined
   with gateway logs, database roles and jobs, staging tables, outbound attempts from servers.
3. Audit every database job, the procedures it calls, triggers and administrator members, on every primary and standby.
   Strip administrator and data-definition rights from application logins.
4. Block direct DNS and TCP to the internet from data networks.
5. Stream web, application, gateway and database logs off the host. Collect them before lifting any containment.
6. Put the fraud team and the SOC on one bridge, with one timeline.

**Within 30 days**

1. Give each internal service its own identity, with mutual TLS and narrow scopes. Retire shared middleware
   credentials.
2. Check on every account look-up that the record belongs to the caller's session.
3. Enforce segregation of duties outside the application's database, and approve high-value payments out of band.
4. Store one-time codes as keyed hashes with the key in an HSM or KMS. Rate-limit code creation.
5. Log the caller of every service, the reply code of every request the load balancer passes, and the full gateway
   access log.
6. Scan application images and repositories for live credentials and real customer identifiers.
7. Plant a decoy account, API client and table that page the SOC when touched.

## 10. Indicators and ATT&CK

The indicators behind this report are in the [feed](../skills/ioc-hunt/indicators/), each with its provenance,
confidence and ATT&CK mapping. The ones that apply here:

| Stage | Indicators | ATT&CK |
|---|---|---|
| Recon and break-in | `ip-01` to `ip-17`, `enc-01`, `enc-02`, `rx-03` | T1595.002, T1190, T1027 |
| Identity and OTP | `user-01` to `user-03`, `mail-01` to `mail-03`, `db-03`, `db-04` | T1201, T1110.003, T1110.004 |
| Application abuse | `text-01`, `rx-02`, `mark-01` to `mark-04` | T1190, T1036, T1565.001 |
| Database | `db-01`, `db-02` | T1505.001, T1053, T1059.001, T1074.001 |
| Egress | `svc-01` to `svc-05`, `dom-01`, `dom-02`, `rx-04`, `sha-01` | T1071, T1105, T1048.003, T1567.004 |
| Persistence and evasion | `file-01` to `file-10`, `sha-02` to `sha-06`, `str-01`, `cmd-01` | T1505.003, T1546.018, T1127.001, T1562.004 |
| Cash-out | none: behaviour only | T1565.001, T1098, T1657 |

## Appendix: limits of the evidence

- The gateway logged a request only when a rule matched. Requests that matched none are known from the web server log,
  which held no client address and no request body.
- For the staging requests that passed without inspection there is no request text. Which ones ran is read from the
  status, size and time of each reply.
- The portal services did not log their caller, and their logs rolled over on the busiest days.
- The load balancer's export was not a full access log.
- The database trace records objects and actions, not the text of most statements, and no reads.
- Events tagged [B] and [C] rest on our published advisory, not on logs re-read for this report.
