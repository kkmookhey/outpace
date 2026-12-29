# 5. Owning the database

**What the agent does.** Its injected statements run as the application's database login, often on an internal
database the internet never reaches directly: the hostile text is passed inward, service to service. It builds tables,
procedures and triggers, tries to raise its rights, and when that is refused it edits a maintenance procedure that a
privileged scheduled job runs at night. At the scheduled time the database makes the agent's login an administrator and
switches on operating-system commands. (In our investigation the planted statement sat either in that procedure or in
one of the agent's own triggers; the logs did not settle which.)

**Evidence.** Seen in an investigation whose logs we re-read for this guide. The advisory adds scripts stored in tables
and run from memory.

**ATT&CK.** T1505.001 SQL Stored Procedures · T1053 Scheduled Task/Job · T1059.001 PowerShell · T1074.001 Local Data
Staging · T1027 Obfuscated Files or Information

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | The moment the database server starts `cmd.exe` or `powershell.exe` as a child of `sqlservr.exe`. In our investigation its first high-severity incident came some hours after that. | Everything before it: the injection, the objects, the planted procedure, the promotion. |
| Database trace and audit | Objects created, changed and dropped, and by which login. Role changes. Configuration changes. | The text of most statements, and every read. The default trace rolls over quickly and is lost on restart: copy it first. |
| Web and application logs | The requests that carried the statements, at the service that received them. | Which statement each request carried, when the body is not logged. |

## The machine-speed tell

- Hundreds of data-definition statements in two days from a login that should only read and write rows.
- Attempts to copy the database to a file, aimed at the local disk, a web address and file shares in turn. The local
  copies worked; the rest failed.
- A dozen attempts to raise rights (join the administrator role, create a log-in, set a trace flag), all refused, then
  a quiet change to the bank's own maintenance procedure late in the evening, made more than once.
- The scheduled job runs at its usual time. Within ten minutes the first operating-system command arrives (`whoami`),
  then hundreds more over the following hours, mapping the server and trying to reach the internet.

## Hunt

1. Application logins that are members of the administrator role, on every primary, replica and standby.
2. Changes to the procedures that scheduled jobs call, by any login other than your database administrators.
3. `sp_configure` changes to `xp_cmdshell`, `show advanced options` and `Ole Automation Procedures`, and who made them.
4. Objects created by an application login in production. Applications should not run data-definition statements.
5. Child processes of `sqlservr.exe`. On a database server there should be almost none.

## Indicators in this feed

`db-01` (scripts in tables), `db-02` to `db-04` (staging and capture tables), `mark-01`, and the output delimiters
`mark-04`.

## What to change

Strip administrator rights and data-definition rights from application logins. Sign or checksum the procedures that
privileged jobs run, and alert on change. Keep command execution off. Copy the default trace and audit files before
any restart, failover or patch.
