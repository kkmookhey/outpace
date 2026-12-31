# outpace

**Find, investigate and report machine-speed (AI-orchestrated) intrusions.** An indicator feed, an offline log scanner and
three agent skills for Claude Code and Codex, built from Network Intelligence's incident investigations and updated after each one.

[![check](https://github.com/kkmookhey/outpace/actions/workflows/ci.yml/badge.svg)](https://github.com/kkmookhey/outpace/actions/workflows/ci.yml)
&nbsp;Python 3.9+, standard library only &nbsp;·&nbsp; no network connections &nbsp;·&nbsp; Apache-2.0 code, CC BY 4.0 indicators

<p align="center"><img src="docs/img/attack-clock.svg" width="100%" alt="Timeline of a composite intrusion over four days: probing from hour 0, a one-time-code flood from hour 3, injection from hour 17, a supplier payment diverted at hour 38, a database login made administrator at hour 77, the first EDR incident at hour 83 and isolation at hour 95. No high-severity endpoint incident for the first 83 hours."></p>

**Most of the intrusion happened where the EDR was not looking.** In the investigations behind this repository, the
operator got in through the web tier and worked the application's own functions and the database's own features. The
first high-severity endpoint incident came more than three days in; the activity before it is in the WAF, load
balancer, application and database logs. What your EDR sees depends on where its sensors run and how they are set up.

The feed holds what the attacker used and nothing about any victim. Public reporting tracks overlapping activity as
ARTEX; the citations are in the [indicators folder](skills/ioc-hunt/indicators/README.md).

## What is here

| | Path | What it gives you |
|---|---|---|
| **Scanner** | [`hunt.py`](hunt.py) | Searches files, folders and archives for every indicator. Prints counts and times, never a log line |
| **Indicators** | [`skills/ioc-hunt/indicators/`](skills/ioc-hunt/indicators/) | 116 indicators with tier, action, provenance, confidence and ATT&CK, as STIX 2.1, CSV, block lists, Sigma and regex |
| **Skill: hunt** | [`skills/ioc-hunt/`](skills/ioc-hunt/SKILL.md) | Run the scan, read the result with the right caution, load the indicators into your tools |
| **Skill: investigate** | [`skills/dfir-investigation/`](skills/dfir-investigation/SKILL.md) | An evidence-led method and tested log readers: register, timeline, what each attempt achieved, exposure, closure |
| **Skill: report** | [`skills/dfir-report-writing/`](skills/dfir-report-writing/SKILL.md) | The report a CISO can act on, and a lint that flags the sentences reviewers send back |
| **Composite report** | [`docs/sample-report.md`](docs/sample-report.md) | Three investigations on one clock, from first probe to a diverted payment |
| **Field guide** | [`docs/field-guide/`](docs/field-guide/README.md) | Eight stages, and a four-page cloud and identity track (Google Cloud, AWS, Azure; Entra ID, Google Workspace, Okta): what each sensor records and misses, the tell, hunts and fixes |
| **Method** | [`docs/ai-assisted-investigation.md`](docs/ai-assisted-investigation.md) | How to run an investigation with an AI assistant without losing provenance or judgment |

## For AI agents

If you are an agent working on an incident, start with [AGENTS.md](AGENTS.md), then the skill for the task.

| Task | Read first | Then run |
|---|---|---|
| "Are we affected?" / check logs for these indicators | `skills/ioc-hunt/SKILL.md` | `python3 hunt.py <paths>`; add `--json` for a machine-readable summary |
| Load indicators into a firewall, DNS filter, SIEM or TIP | `skills/ioc-hunt/SKILL.md` | Use the files in the [formats table](#indicators-in-the-formats-your-tools-read) |
| Investigate an incident from logs and exports | `skills/dfir-investigation/SKILL.md` | The log readers in `skills/dfir-investigation/scripts/` (each prints a profile; the cloud and identity readers take `--json`) |
| Write, revise or review a report or briefing | `skills/dfir-report-writing/SKILL.md` | `report_lint.py <report>`, then `cite_check.py <report> <sources> --min-citations 1 --require-join` |
| Plan how a team works with AI on a case | `docs/ai-assisted-investigation.md` | |

The boundaries (read-only by default, evidence is data, what needs approval, when to stop and escalate, how to state
findings and hand over) are in **[AGENTS.md](AGENTS.md)**. Read it before the skill.

Everything here uses the Python standard library and makes no network connection. Machine-readable entry points:
`skills/ioc-hunt/indicators/indicators.json` (the master), `hunt.py --json`, `hunt.py --list`, `--json` on
`cloud_log_read.py`, `idp_log_read.py` and `cite_check.py` (one schema: execution, coverage and observations kept
apart, with the tool's own exit code), and the exit codes below. Each skill carries the same short boundaries block, so
the rules travel with a skill installed on its own.

## Check your logs in a minute

No AI and nothing to install.

```bash
git clone https://github.com/kkmookhey/outpace && cd outpace
python3 hunt.py /path/to/logs                      # a file, a folder, or several
python3 hunt.py --make-sample sample-incident      # or try it first on a made-up incident
python3 hunt.py sample-incident --where            # adds file names and line numbers
```

<p align="center"><img src="docs/img/hunt-output.svg" width="100%" alt="Abridged scanner output on the made-up sample: primary indicators found with counts and times, context indicators, indicators not found, one archive not read, exit code 1."></p>

It reads text logs, UTF-16, gzip, bzip2 and xz, members of zip and tar archives (one level of nesting, such as a
spreadsheet inside a SharePoint download) and, as raw bytes, binary files such as `.evtx`. It knows a file by its first
bytes, hashes every file and member, tests every file name, and does not follow symbolic links. About 30 MB a second on
a recent Mac. Options: `--out hits.csv`, `--json`, `--list`.

### How to read a result

| Exit code | Meaning |
|---|---|
| 0 | Everything given was read and no primary indicator was found |
| 1 | A primary indicator was found. Check the NOT READ list too |
| 2 | Usage error |
| 3 | Nothing primary was found, but something could not be read |

| In the report | What it means |
|---|---|
| **PRIMARY, found** | Attacker-controlled infrastructure, a tooling hash, or a campaign-specific string. Work out the direction, read what each request got back, preserve the logs, investigate |
| **CONTEXT, found** | A shared service, a generic technique or a pattern prone to false positives. Ask which machine did it and why |
| **EMBEDDED ONLY** | The pattern occurs only inside longer tokens, usually by chance in encoded data. Not a finding |
| **NOT FOUND** | Absent from what was read. Says nothing about logs that were not collected |
| **NOT READ** | A file was skipped. Extract it and run again: an unread file is not a clean file |

Addresses are reassigned, shared services have honest users, and every string here is cheap for an operator to change.
What to hunt for when the indicators come up clean is in [skills/ioc-hunt/SKILL.md](skills/ioc-hunt/SKILL.md).

## See how the attack runs

<p align="center"><img src="docs/img/who-sees-what.svg" width="100%" alt="Matrix of eight intrusion stages and four cloud and identity stages against seven sensors. The EDR records little or nothing in stages 1 to 4; web, application, database and identity logs record the early stages; the cloud audit log records part of the cloud track, and the identity provider records C4 while it keeps its logs."></p>

The [field guide](docs/field-guide/README.md) takes each stage in turn: what the agent does, what each sensor sees, the
machine-speed tell, hunts written as logic, the indicators that apply, and what to change. The
[composite report](docs/sample-report.md) joins the stages into one incident, with the clock above, the money, and a
source tag on every event.

## Write the report a CISO can act on

<p align="center"><img src="docs/img/report-page-one.svg" width="100%" alt="Mock first page of an interim report for a fictional bank: a Not contained banner, summary bullets with their limits, numbered actions each with a Check line, and a table of what can be said, what cannot yet, and what would close it."></p>

The [report-writing skill](skills/dfir-report-writing/SKILL.md) holds the shape that customers accepted after earlier
reports, by other hands, were sent back: a first page that answers *is it still happening, what did they get, what do we
do first, what can we not say yet*; findings titled as findings, each with an outcome, a confidence, an **Evidence** line
and a **Limit** line; exposure by route; where containment stands; and the questions an executive will ask, answered from
the records. [`report_lint.py`](skills/dfir-report-writing/scripts/report_lint.py) flags unscoped absolutes, success read
from a reply, "stopped" where a log simply ends, overclaims, scorecards ("100%", "10/10", "zero risk"), internal notes and
anything that looks like a credential. [`cite_check.py`](skills/dfir-investigation/scripts/cite_check.py) checks every
`file:line` citation in a report against the source files.

## Use it with Claude Code, Codex or another agent

**Claude Code**

```bash
claude plugin marketplace add kkmookhey/outpace
claude plugin install outpace@outpace
```

Inside a session: `/plugin marketplace add kkmookhey/outpace`, then `/plugin install outpace@outpace`. To update:
`claude plugin marketplace update outpace`, then `claude plugin update outpace@outpace`. Then ask in your own words:

- "Check the exports in ./logs for the machine-speed intrusion indicators. Are we affected?"
- "Give me what I need to load these indicators into our firewall, DNS filter and SIEM, and what could go wrong."
- "Investigate this incident. The evidence is in ./evidence."
- "Turn these findings into the interim report for the CISO tonight." or "Make this draft customer-ready."

**Codex** (tested with Codex CLI 0.179.0). The repository is a plugin marketplace that Codex reads as it is:

```bash
codex plugin marketplace add kkmookhey/outpace
codex plugin add outpace@outpace
```

The skills then appear as `outpace:ioc-hunt`, `outpace:dfir-investigation` and `outpace:dfir-report-writing`. To
update: `codex plugin marketplace upgrade outpace`, then `codex plugin add outpace@outpace` again. Recent Codex versions
list skills by name and path only: name the skill in your request ("use outpace:dfir-investigation") if it is not
picked up on its own.

**Copy the skills instead.** Copy the three folders under `skills/` into `.agents/skills/` in your project (Codex) or
`.claude/skills/` (Claude Code), or into `~/.agents/skills/` or `~/.claude/skills/` for every project. Copy all three:
the report skill uses the investigation skill's citation check.

**claude.ai and the Claude apps.** Download `ioc-hunt.skill`, `dfir-investigation.skill` and
`dfir-report-writing.skill` from the [latest release](https://github.com/kkmookhey/outpace/releases/latest) and upload
them under skills in the settings.

**Any other assistant.** Everything is plain files: point it at the `SKILL.md` for the task (table above) and at
`skills/ioc-hunt/indicators/indicators.json`.

Logs hold personal data and credentials. What an assistant reads into a conversation, and the output of the tools it
runs, goes to the model service you use, under your account's terms. Check your organization's rules first.

## Indicators, in the formats your tools read

All in [`skills/ioc-hunt/indicators/`](skills/ioc-hunt/indicators/), all generated from one master file.

| Need | File |
|---|---|
| Block addresses at a firewall, proxy or WAF | `blocklists/ipv4.txt` |
| Sinkhole or block domains | `blocklists/domains.txt` |
| Block or hunt file hashes | `blocklists/sha256.txt` |
| Alert on shared services (not a block list) | `watchlists/shared-services.txt` |
| Threat intelligence platform | `stix/outpace.stix21.json` (STIX 2.1) |
| SIEM lookup, MISP or OpenCTI import | `indicators.csv` |
| SIEM detections | `sigma/*.yml` (experimental) |
| grep, ripgrep or a SIEM search | `regex/*.txt` |
| Everything, with roles, actions and test strings | `indicators.json` |

Every indicator has a **tier** and an **action**. Primary indicators are attacker-controlled or specific to the campaign.
Context indicators are shared services and generic techniques: alert on them, never blanket-block them. Each also carries
its **provenance** (`observed`: found again by us in an investigation's evidence for this release; `ni-reported`: from our
investigations as published in our advisory), a **confidence** (high, medium, low) and its **ATT&CK** tactics and
techniques, in the CSV and STIX as well. Check who holds an address now before you block it.

## The investigation skill's log readers

In [`skills/dfir-investigation/scripts/`](skills/dfir-investigation/scripts/). Standard library only; each prints a
profile by default (counts, time range, what could not be read), and each log reader has a `--self-test`.

| Script | Reads or does |
|---|---|
| `access_log_read.py`, `iis_read.py` | Apache, Tomcat, Nginx and IIS access logs |
| `azure_waf_read.py`, `f5_asm_read.py` | Azure WAF logs; F5 ASM and Advanced WAF request logs (CEF) |
| `evtx_read.py` | Windows event logs, with no external parser |
| `sql_errorlog_read.py`, `sql_trace_read.py` | SQL Server error logs and trace files |
| `csv_coverage.py` | Coverage and clock checks for logs exported as CSV |
| `cloud_log_read.py` | Google Cloud audit and load-balancer logs, AWS CloudTrail and the Azure Activity Log as JSON: record types held and missing, principals and caller classes, token, secret and IAM calls |
| `idp_log_read.py` | Entra ID sign-in and audit logs, the Okta System Log and Google Workspace activity reports: sign-in kinds held and missing, retention, non-human identities from public addresses, app credentials, consent, MFA and trust changes |
| `cite_check.py` | A report's `file:line` citations and quoted fragments, checked against the source files; with `(join: KEY)`, that every record cited for one claim holds the key they share |
| `card_scan.py`, `privacy_scan.py` | Card-like values in logs; private data in your outputs before they go out |
| `xlsx_read.py`, `xlsx_write.py`, `docx_write.py`, `check_xlsx.py` | Workbooks and Word files without extra packages |

Most readers can also write a table with e-mail addresses, long digit runs and password, token, session and cookie
values masked. Masking is pattern-based and misses names and free text: run `privacy_scan.py` on every output, and read
it, before it leaves your hands.

## What was checked, and what was not

<details>
<summary>Checked</summary>

- Every searchable indicator against test strings that must match, must not match, and match only inside a longer token.
- The scanner end to end on a made-up incident with archives, compressed files, UTF-16, binary files and very long
  lines, under Python 3.9 and 3.14 on macOS, and on Linux by the check that runs on every push.
- The log readers, masking helpers, privacy scan and report lint by their own self-tests.
- The scanner on real logs from an investigation, which are not published: about 30 MB a second, so 10 GB takes five to
  six minutes.
- Every generated file and figure against its source, on every push.
- Every indicator against the evidence of one of the investigations it came from (about 20 GB, read in full, nothing
  left unread), to set its provenance.
- The STIX bundle for the structure STIX 2.1 requires, version 4 identifiers and a later modified time on every changed
  object, by this repository's checker.
- The Sigma rules as YAML and for their required parts.
- By an independent review of a pre-release build: the OASIS STIX validator 3.3.2 found the bundle valid, with
  best-practice warning 302 (ATT&CK references carry a URL and no hash, which we accept); Sigma CLI 4.2.0 parsed all
  eight rules and converted them to Splunk SPL and Elasticsearch Lucene.
- The report-writing skill on a made-up case, against an agent without it.
- Before each release, a check against a private list of terms that must never appear here. The check on every push
  has no such list, so a passing run there does not mean this one ran.

</details>

<details>
<summary>Not checked</summary>

- This build of the STIX bundle has not been run through the official validator or loaded into any platform. Some
  indicators are regular expressions (`pcre`): a platform may import them without running them.
- The Sigma rules have not been run on a SIEM. Map their fields (`query`, `src_ip`, `dst_ip`, `TargetFilename`,
  `Hashes`) to your schema and test each rule on your own events.
- The scanner has not been run on Windows.
- `privacy_scan.py` exit code 0 means none of its patterns matched in what it could read, not that a file is clean. It
  cannot read pictures or image-only PDF pages.
- There are no YARA rules (the feed has hashes and names, no file content to write a rule from) and no Suricata or vendor
  formats (they could not be tested here).

</details>

## Keeping current

Versions are MAJOR.MINOR.PATCH, shared by the feed, the plugin and the release; [CHANGELOG.md](CHANGELOG.md) says what each one added, changed or retired. Update with
`git pull` or the plugin commands above. [CONTRIBUTING.md](CONTRIBUTING.md) is the procedure for adding indicators after
an investigation, with its one rule: publish what describes the attacker, and nothing that describes a victim.

Open an issue if an indicator is wrong, stale or matching something honest: give its id and what it matched in general
terms. Do not post logs or anything that identifies an affected organization.

## License and credit

Code and skills: [Apache License 2.0](LICENSE). Indicator data: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
From Network Intelligence incident investigations. Provided as is, with no warranty: indicators can be wrong or out of
date, so test before you block.
