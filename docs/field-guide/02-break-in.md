# 2. Breaking in

**What the agent does.** It finds one public function that builds a database query from what the caller sends, often a
lookup that needs no log-in (a rate calculator, a product search, a lookup by reference number), and works it until the query
runs. It reads every refusal and tries the next encoding. It also tries file upload, directory traversal and command
injection on every other function it found.

**Evidence.** Seen in an investigation whose logs we re-read for this guide. The advisory adds traversal through double
encoding, injection inside values the browser encrypts, and native queries passed through SOAP or XML.

**ATT&CK.** T1190 Exploit Public-Facing Application · T1027 Obfuscated Files or Information · T1505.003 Web Shell

## What each sensor sees

| Sensor | What it records | What it misses |
|---|---|---|
| EDR | Little, unless a web shell is written to disk or the web process starts a shell. | The injection itself, which runs inside the database. |
| WAF, load balancer | The requests it blocked: a small share. In our investigation it blocked about one injection request in forty on the site where a skip rule passed in-country traffic, and logged nothing for the requests it let through. | Encodings it does not decode, values encrypted in the browser, and every request a rule passed. |
| Web server | Status, size and time of every reply. These show the anomalous pattern and help pick out the requests to examine; corroborate execution or data access with application, database or validated response evidence. | The request body, and so the statement, for POST requests. |
| Database | Errors: an attempt to switch on command execution where it is off leaves SQL Server error 15281 in the error log. | Statements that ran and only read data. Most traces record the object and the action, not the text, and no reads. |

## The machine-speed tell

- One parameter of one function receives thousands of requests in a few hours, then tens of thousands over days.
- The reply sizes fall into two or three clusters (a yes, a no, an error) and the reply times split into fast and
  slow (a time-based test). Ordinary use rarely produces that shape: compare with your own baseline.
- Variants follow refusals: `%27`, then `%u0027`, then `%25u0027`, then nested comments, then a sibling endpoint.
- Attempts on the same day to read the back-office user table and to switch on operating-system commands.

## Hunt

1. For each public function, count requests per caller per hour and the number of distinct reply sizes. Rank by both.
2. Search the database error logs of every server behind a public site for errors 15281 and 15247 and for
   `xp_cmdshell`, `sp_configure` and `OPENROWSET`.
3. Diff every web root and upload folder against the deployed release. Never clean by file name: the second shell has a
   bland name (stage 8).
4. ⚠ With approval, and in a test environment where one exists: upload a harmless file with a script extension and a
   path in its name to each upload function you own, and see where it lands.

## Indicators in this feed

`enc-01`, `enc-02` (WAF-bypass encodings), `rx-03` (encoded traversal), `rx-02` (probe token), web shell names
`file-01` to `file-04`, markers `mark-01` to `mark-04`, and the cover text `text-01`.

## What to change

Parameterise the query at the service that runs it, including internal services that receive values from another
service. Give the application's database login only the rights it uses. Keep command execution off and alert on any
attempt to turn it on.
