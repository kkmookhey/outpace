# Change log

Versions are MAJOR.MINOR.PATCH. Each entry says what changed in the indicators and in the tools.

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
