# Change log

Versions are MAJOR.MINOR.PATCH. Each entry says what changed in the indicators and in the tools.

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
