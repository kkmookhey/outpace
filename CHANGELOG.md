# Change log

Versions are MAJOR.MINOR.PATCH. Each entry says what changed in the indicators and in the tools.

## 1.3.0 (2026-12-31)

Two lessons from NI investigations: ask first whether the activity could be authorized, and show the customer's
environment as the records show it, not only as the customer described it. No change to the indicators.

- Investigation skill, intake: the first question is whether any of the activity could be authorized: penetration
  tests, red teams, vulnerability and ASV scans, attack-surface monitoring, bug bounty, the SOC's or MDR's own scans,
  posture tools, uptime monitors, vendor or developer testing and IT scripts, asked by name and of more than one
  party. Activity is set aside only when source, time window, tool and targets all match what was declared; an address
  match alone is not enough. Ask again when traffic looks like a scanner. Preservation does not wait for the answer.
  It is the first of the first-pass questions and part of the coverage gate.
- Investigation skill, environment: walk the request path outside in at intake (DNS and CDN, WAF, firewall, load
  balancer, web, application, database, identity, remote access, cloud, third parties) and mark each element as told
  by whom. Confirm it from the records (the client address each layer sees, forwarded-for hops, headers, host names,
  NAT, inventories) and mark each element seen, told, inferred or contradicted. A contradiction, such as an origin
  reachable without the CDN, is a finding.
- Deliverables and report skill: the report's evidence section opens with an environment figure (solid seen, dashed
  told, dotted inferred, each log source on the layer that wrote it) and an "Authorized activity" paragraph that says
  what was declared, who was asked and how it was separated from the attack. The report skill now has six figures.
- Two evaluation scenarios for the investigation skill: a WAF scanner nobody declared, and an environment the logs
  contradict.

## 1.2.0 (2026-12-30)

Indicators from three more NI investigations, and changes that make the repository easier for agents to use, from an
outside review of how Claude Code and Codex find and run it.

- Indicators: 53 added, 116 in all (64 primary, 52 context).
  - 2 primary addresses (`ip-18`, `ip-19`): a cloud host that sent campaign probes and pulled data, and the command
    address an operator settled on after rotating proxies.
  - 37 context addresses in three new groups, alert only: commercial VPN exits (`vpn-exit`, 17), a rotating residential
    proxy pool used with stolen cloud keys (`residential-proxy`, 17) and addresses that probed alongside the campaign
    (`probe-source`, 3).
  - 11 SHA-256 hashes: nine MSBuild inline-task loader DLLs (`sha-07` to `sha-15`) and two inline C# web shells
    (`sha-16`, `sha-17`).
  - 3 log patterns: cloud servers and functions named i, digits and a role (`rx-06`) and a canary role name (`rx-07`),
    both primary; a DLL in Windows Temp inside a folder of its own random name (`rx-05`), context, because legitimate
    .NET compilation can write the same shape.
  - All 56 addresses checked against the FBI FLASH and announcement on this activity on 2026-12-30: none of the new
    ones is listed, and the existing entries are unchanged.
  - The definition of `ni-reported` now says what it means for every such entry: taken from an NI investigation's
    findings and not checked again with the scanner against that case's evidence for this release.
- Codex: the README gives the tested install (`codex plugin marketplace add kkmookhey/outpace`, then
  `codex plugin add outpace@outpace`) and a copy route into `.agents/skills` or `.claude/skills`.
- `cite_check.py`: `(join: KEY)` on a report line makes every citation on it hold the key, so two true citations of
  different records can no longer support one claim; a line that cites two sources without a key is listed, and
  `--require-join` fails it. `--min-citations N` fails a report with too few citations. `--json`.
- `cloud_log_read.py` and `idp_log_read.py`: `--json`, one schema (`outpace-result/1`) that keeps execution, coverage,
  observations and limits apart, with the reader's own exit code.
- Skills: each SKILL.md carries the same boundaries block, so the rules travel with a skill installed on its own, and
  `check_release.py` fails if the copies drift from each other or from AGENTS.md. The investigation skill has a task
  index, a rule that two records are one event only when they share an exact key, and keeps a claim's basis (observed,
  reported, unknown) apart from its confidence. The report skill says what to do when it is installed without the
  investigation skill.

## 1.1.1 (2026-12-30)

Fixes from an outside review of 1.1.0 and an automated security review. No change to the indicators.

- Readers: folders left out (hidden, linked, or not listable) are reported instead of skipped silently, and links
  inside folders are not followed. `cloud_log_read.py` and `idp_log_read.py` cap sizes after decompression, read a
  first JSON line of any length before deciding the format, cap each JSON line, count stamps that carry no time zone
  instead of calling them UTC, read Azure resource IDs in any case, and exit with 3 when coverage is partial.
- A public caller address on a workload identity is reported as unexplained until matched to the workload's own
  addresses, not as a stolen token. Entra managed identity sign-ins carry no IP address, and the guide says so.
- AWS wording: Secrets Manager calls are recorded by CloudTrail; `iam:PassRole` is a permission with no event of its own;
  impersonation rights are read from policy bindings. The reader's method family for them, which could not match, is
  removed.
- C3 and the skill speak of the first recorded access, not the first access.
- C1 and C2 give the case's tempo in wider ranges.
- `privacy_scan.py` refuses an office file with two parts of the same name and reads each checked part directly.
- `check_release.py` skips folders and a worktree's `.git` pointer.

## 1.1.0 (2026-12-29)

Lessons from a cloud control-plane case, made provider-neutral, and a new page on the identity provider. No change to
the indicators: the 1.0.0 feed was run over that case's evidence and matched nothing, and its own indicators are held
until the case closes.

- Field guide: a cloud and identity track of four pages (vendor appliance break-in and tenant fan-out, shell to cloud
  identity, keys for security and AI services, the identity provider), a cloud audit log column in the "who sees what"
  matrix and figure, and two containment traps (a snapshot restore brings back stolen keys; a path rule leaves sibling
  routes open). The case was on Google Cloud; each page maps the same step to AWS and Azure, and the identity page
  covers Entra ID, Google Workspace and Okta, from the providers' documentation. The field guide's README says what the
  customer's cloud security tools can and cannot answer.
- `dfir-investigation`: in `log-sources.md`, cloud audit logs mapped across Google Cloud, AWS and Azure, and sections
  for load balancers and edge policy, host syslog, identity-provider logs (retention, licence, the four Entra sign-in
  logs) and the customer's cloud security tools (what they answer fast; why they are not the record). Cloud and
  identity coverage, cloud identity and identity-provider hunts, scope-by-access and always-200 rules, a citation
  check, a pack-wide contradiction check, a manifest and a revision note in the pre-issue gate; five new evals.
- New scripts: `cloud_log_read.py` (Google Cloud audit and load-balancer logs, AWS CloudTrail, the Azure Activity Log),
  `idp_log_read.py` (Entra ID sign-in and audit logs, the Okta System Log, Google Workspace activity reports) and
  `cite_check.py` (file-and-line citations against the sources).
- `report_lint.py`: a `score` rule ("100%", "10/10", "zero evidence") and a wider `overclaim` rule; one new eval.
- `privacy_scan.py`: refuses office-file parts with unusual compression, caps the total size read, and scans alt text,
  titles, tooltips and validation messages.
- `AGENTS.md` and the method guide: a security tool's view is a lead, not the record; before the first record held
  the answer is "not available"; live contact with the customer's hosts needs approval, the customer's rules of
  engagement are hard limits, write access is not permission to send; a second agent checks the pack from the raw
  evidence; a watcher flags superseded files in the customer's folder.

## 1.0.0 (2026-12-29)

First public release.

- Indicators: 63 in all, 49 primary and 14 context: 17 IPv4 addresses, 7 domain names (2 attacker, 5 shared services),
  6 SHA-256 hashes, 10 file names, 4 database object names, 3 user names, 3 e-mail address patterns, 5 strings,
  4 markers and 4 log patterns. Each carries a tier, an action, its provenance (24 `observed`, 39 `ni-reported`), a
  confidence and its ATT&CK tactics and techniques.
- Formats: the JSON master, CSV, a STIX 2.1 bundle, three block lists, a watch list for shared services, four regex files
  and eight Sigma rules.
- `hunt.py`: an offline scanner for files, folders and archives, standard library only.
- Skills: `ioc-hunt`, `dfir-investigation` with its log readers, and `dfir-report-writing` with `report_lint.py`.
- Documents: a field guide to the eight stages of a machine-speed intrusion, a composite incident report, and a method
  for investigating with an AI assistant.
