# Keeping this repository current

This feed is updated after each investigation. This page is the procedure, for maintainers and for an AI assistant asked to do it.

## The one rule

**Publish what describes the attacker. Publish nothing that describes a victim.**

Attacker side, and welcome: the addresses and domains the attacker used, hashes of their tooling, the file, object and account names they created, the strings and markers they left, the request patterns they sent.

Victim side, and never here: any customer, host, internal address, internal domain, account, staff name, URL path that names a product or a bank, date or figure that could tell a reader which organization was hit. That includes "harmless" detail in a test string, a comment, a sample log, a commit message or a file name. When a real request is the best test string, rebuild it with made-up values: `example.org`, the documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), invented paths.

If an indicator can only be explained by describing the victim, it is not ready to publish.

## What may become an indicator

- It was seen in the evidence of an investigation, and the note in the case file says where. A value copied from someone else's report is a reference, not our indicator: cite the report in the change log instead.
- **Primary** tier only for what the attacker controls or what is specific to the campaign: their own servers and domains, their tooling, their naming.
- **Context** tier for everything with honest users or other attackers: shared services (tunnels, callback testers, cloud storage, messaging APIs, disposable mail), generic attack techniques, and any pattern that will match by chance. A context indicator may alert or hunt. It may never block.
- An address or a domain must be checked for shared hosting before it goes in as primary. A content delivery network, a cloud load balancer or a shared egress address is context at most, and usually nothing.
- Every pattern needs test strings: at least one that must match, at least one near miss that must not, and, for anything short, one where it sits inside a longer token.

## After an investigation

1. Run `python3 -I skills/ioc-hunt/scripts/ioc_scan.py <evidence> --json` with the current feed and the new indicators, and set each indicator's `provenance` from the result (see the field table).
1. Edit `skills/ioc-hunt/indicators/indicators.json`, and only that file. Add each new indicator with the next free id for its type (`ip-18`, `dom-03`, ...). Never reuse or renumber an id: the STIX and Sigma identifiers are derived from it. Set `added` to today's date.
2. To change an existing indicator, edit it. The build gives every STIX object whose content changed, through a shared field or a group's value too, a new modified time, and keeps ids and times in `stix-state.json`: commit that file with the rest. To retire an indicator, delete it from the master and list its id and its STIX id under Retired in the change log. A platform that imported it earlier may keep it active when it simply disappears from a later bundle: tell consumers to expire retired ids, and check how each of your own integrations handles it. Revoked STIX objects for retired indicators are planned, not yet built.
3. In the `feed` block set `updated` to today and raise `version` (MAJOR.MINOR.PATCH): the patch number for corrections, the minor number for added or retired indicators and new features, the major number for a change that breaks how the files are read.
4. Set the same version in `.claude-plugin/plugin.json`, and add an entry at the top of `CHANGELOG.md` that says what was added, changed and retired, by count and type.
5. Write the other formats, then check everything:

   ```bash
   python3 -I tools/build_feed.py
   python3 -I tools/check_release.py
   ```

   The check must end with `all 8 checks passed`. It runs every self-test, compares each generated file with the master, and searches the whole repository for addresses that are not indicators, e-mail addresses outside the example domains, home-folder paths and the terms in your private deny list.
6. Read the diff yourself, line by line, with the one rule in mind. The check finds shapes; only a reader finds meaning.
7. Commit, push, then build and attach the release files:

   ```bash
   python3 -I tools/build_release.py
   gh release create v<version> dist/* --title "<version>" --notes-file <notes>
   ```

## The private deny list

Keep a text file **outside** this repository with one term per line: the names of customers, their domains and host-name schemes, staff names, product names, anything that must never appear here. `tools/check_release.py` reads it from `--deny-list`, from `$OUTPACE_DENY_LIST`, or from `~/.config/outpace/deny-list.txt`, and fails if any term occurs in any file. A hit prints the term's line number in the deny list, never the term. Add the terms of each new case before you start step 1. The check that runs on GitHub has no deny list by design, so run the check locally before every push.

## The indicator file

One object per indicator. Values shared by several indicators live once in `groups` and are filled in by `"group": "<name>"`.

| Field | Meaning |
|---|---|
| `id` | Letters, a dash, two digits. Stable for ever |
| `type` | `ipv4`, `domain`, `sha256`, `filename`, `db-object`, `username`, `email`, `text`, `marker` or `log-regex` |
| `value` | What a person would search for. `*.example.net` means the name and everything under it |
| `tier`, `action` | `primary` or `context`; `block`, `alert` or `hunt` |
| `role`, `action_note`, `where` | What it is, what to do, which logs to search |
| `added` | The date it was added |
| `provenance` | `observed`: you found it again in the case's evidence with the scanner, standalone, and a short pattern prone to chance matches was confirmed by reading its hits. `ni-reported`: from an NI investigation whose evidence this release was not checked against. `public`: from public reporting only; name the report in `note` |
| `confidence` | `high`: specific to the tooling or operator. `medium`: infrastructure that ages, public offensive tools, short patterns. `low`: shared services and generic techniques. A context-tier indicator is never high |
| `stage`, `attack` | ATT&CK tactic short names (`initial-access`) and technique ids (`T1190`, `T1505.003`). Empty lists when the role is not known |
| `regex` | The pattern, lower case unless `"case_sensitive": true`, without a leading `(?i)` |
| `anchors` | Lower-case literals, at least one of which occurs in every match. They make the search fast |
| `match`, `no_match`, `embedded` | Test strings: must hit standalone, must not hit, must hit only as part of a longer token |
| `scan_regex` | A variant for the scanner when the published pattern expects a single field and not a whole line |
| `name_regex`, `glob`, `os` | For file names: the whole-name pattern, a shell glob for Sigma, and `windows`, `linux` or `any` |
| `stix_regex` | For user names and e-mail addresses: the pattern to use in a STIX `MATCHES` |
| `keywords` | Fixed strings for keyword-style detections. Each must be matched by the indicator's own pattern |
| `scan`, `scan_note` | `"scan": false` for what cannot be searched as text, with the check to do instead |
| `fbi_listed` | For addresses: whether it was on the FBI's published lists on the date in `fbi_lists_checked` |

## Changing a skill or a script

The `dfir-investigation` skill is developed in casework and copied here. Keep the two copies identical: change it there, test it there, then copy the folder over this one and run the check. Every bundled script keeps to the same conventions: standard library only, run as `python3 -I`, counts by default, every unread file listed, a `--self-test` that builds its own input.

## Reporting a problem from outside

Open an issue if an indicator is wrong, stale or hitting something honest. Say which indicator id and what it matched in general terms. Do not post logs, addresses of your own systems or anything else that identifies an affected organization: an issue on a public repository is public.
