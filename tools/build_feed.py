#!/usr/bin/env python3
"""Write every published format of the indicator feed from the one master file. Standard library only.

Usage: python3 -I tools/build_feed.py            write the files
       python3 -I tools/build_feed.py --check    write nothing; exit 1 when a file on disk differs, is missing or is left over

The master is skills/ioc-hunt/indicators/indicators.json: edit that file and nothing else. Written next to it:

  README.md                              what the feed holds, by type and tier, and how to load each file
  indicators.csv                         one row per indicator
  stix/outpace.stix21.json STIX 2.1 bundle: an identity, the TLP marking and one indicator per row
  stix-state.json                        the STIX ids and modified times the build keeps from one release to the next
  blocklists/ipv4.txt domains.txt sha256.txt   primary-tier values whose action is "block", one per line
  watchlists/shared-services.txt         context-tier domains: alert on them, never blanket-block them
  regex/<id>-<name>.txt                  each published pattern alone on one line
  sigma/*.yml                            Sigma rules, marked experimental

The output depends only on the master and stix-state.json, so two builds of the same master are byte-identical. STIX
identifiers are random (UUIDv4), given once and kept in stix-state.json. An object whose content changes in any way, a
shared field or a group's value included, gets a new modified time, in UTC to the millisecond; one that has not changed
keeps its time. Sigma identifiers are derived from each rule's key, so they too stay the same from one release to the next.

What these files are not: tools/check_release.py checks the STIX bundle's structure, ids and modified times, not as the
official STIX validator does; the Sigma rules are checked for structure and have not been run on any SIEM.
"""
import sys
sys.dont_write_bytecode = True
import os, re, io, csv, json, uuid, datetime, hashlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, 'skills', 'ioc-hunt')
OUT = os.path.join(SKILL, 'indicators')
MASTER = os.path.join(OUT, 'indicators.json')
STATE_NAME = 'stix-state.json'
sys.path.insert(0, os.path.join(SKILL, 'scripts'))
import ioc_scan                                             # noqa: E402  (the loader and the wording helper live there)

GENERATED_DIRS = ('stix', 'blocklists', 'watchlists', 'regex', 'sigma')
NS = uuid.uuid5(uuid.NAMESPACE_DNS, 'outpace.indicators')
TLP_WHITE = {       # the marking definition that the STIX 2.1 specification itself defines; TLP:CLEAR is its current name
    'type': 'marking-definition', 'spec_version': '2.1',
    'id': 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
    'created': '2017-01-20T00:00:00.000Z', 'definition_type': 'tlp', 'name': 'TLP:WHITE', 'definition': {'tlp': 'white'}}
CONFIDENCE = {'high': 85, 'medium': 50, 'low': 15}        # the STIX 2.1 confidence scale, Appendix A: High, Medium, Low
PROVENANCE = {
    'observed': 'Seen by Network Intelligence in an investigation, and found again in that case\'s evidence with this '
                'repository\'s scanner when this release was checked.',
    'ni-reported': 'Seen by Network Intelligence in an investigation and taken from that investigation\'s findings (its '
                   'report or TLP:CLEAR advisory). Not checked again with this repository\'s scanner against that case\'s '
                   'evidence for this release.',
    'public': 'Taken from public reporting only.'}
TACTICS = ('reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation',
           'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control',
           'exfiltration', 'impact')
TYPE_NAMES = (('ipv4', 'IPv4 addresses'), ('domain', 'Domain names'), ('sha256', 'File hashes (SHA-256)'),
              ('filename', 'File names'), ('db-object', 'Database object names'), ('username', 'User names'),
              ('email', 'E-mail addresses'), ('text', 'Strings'), ('marker', 'Markers'), ('log-regex', 'Log patterns'))


def review_date(d, feed):
    days = feed.get('address_review_days')
    if d['type'] != 'ipv4' or not days:
        return ''
    return (datetime.date(*[int(x) for x in d['added'].split('-')]) + datetime.timedelta(days=days)).isoformat()


def zone(value):
    return value[2:] if value.startswith('*.') else value


def header(feed, *lines):
    top = '%s %s, updated %s, TLP:%s' % (feed['name'], feed['version'], feed['updated'], feed['tlp'])
    return ''.join('# %s\n' % x for x in (top,) + lines + (feed['homepage'],))


# ---- CSV ------------------------------------------------------------------------------------------------------------

def csv_text(feed, inds):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\n')
    w.writerow(['id', 'type', 'value', 'tier', 'action', 'added', 'review_after', 'role', 'action_note', 'where_to_look',
                'pattern', 'case_sensitive', 'fbi_listed', 'confidence', 'provenance', 'attack_tactics', 'attack_techniques', 'note'])
    for d in inds:
        listed = d.get('fbi_listed')
        rx = d.get('regex', '')
        if rx and not d.get('case_sensitive'):
            rx = '(?i)' + rx                # ready to use as it stands, and never starts with a character a spreadsheet reads as a formula
        w.writerow([d['id'], d['type'], d['value'], d['tier'], d['action'], d['added'], review_date(d, feed), d.get('role', ''),
                    d.get('action_note', ''), '; '.join(d.get('where', ())), rx,
                    'yes' if d.get('case_sensitive') else 'no', '' if listed is None else 'yes' if listed else 'no',
                    d['confidence'], d['provenance'], '; '.join(d.get('stage', ())), '; '.join(d.get('attack', ())), d.get('note', '')])
    return buf.getvalue()


# ---- STIX 2.1 -------------------------------------------------------------------------------------------------------

def ts(date):
    return date + 'T00:00:00.000Z'


def now_ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def fingerprint(o):
    """A STIX object's content without its modified time."""
    rest = dict((k, v) for k, v in o.items() if k != 'modified')
    return hashlib.sha256(json.dumps(rest, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


def settle(slot, key, o, stamp):
    """Give o the id kept in slot[key], or a new random one; keep its modified time if its content is unchanged, else
    give it stamp. Record what was given."""
    prev = slot.get(key) or {}
    o['id'] = prev.get('id') or '%s--%s' % (o['type'], uuid.uuid4())
    fp = fingerprint(o)
    if prev.get('fingerprint') == fp and prev.get('modified'):
        o['modified'] = prev['modified']
    else:
        if prev.get('modified') and stamp <= prev['modified']:
            raise SystemExit('the clock is behind the last recorded change of %s: fix the clock and build again' % key)
        o['modified'] = stamp
    slot[key] = {'id': o['id'], 'fingerprint': fp, 'modified': o['modified']}


def load_state():
    path = os.path.join(OUT, STATE_NAME)
    if not os.path.exists(path):
        return {}
    with open(path, encoding='utf-8') as fh:
        return json.load(fh)


def quoted(text):
    """A STIX pattern string literal: backslash and single quote are escaped with a backslash."""
    return "'" + text.replace('\\', '\\\\').replace("'", "\\'") + "'"


def stix_pattern(d):
    """Return (pattern type, pattern). A STIX pattern where an observable fits, else a regular expression for log text."""
    t, v = d['type'], d['value']
    if t == 'ipv4':
        return 'stix', '[ipv4-addr:value = %s]' % quoted(v)
    if t == 'sha256':
        return 'stix', "[file:hashes.'SHA-256' = %s]" % quoted(v)
    if t == 'domain':
        if d.get('regex'):
            return 'stix', '[domain-name:value MATCHES %s]' % quoted('(?i)' + d['regex'])
        if v.startswith('*.'):
            return 'stix', '[domain-name:value MATCHES %s]' % quoted('(?i)(^|\\.)' + re.escape(zone(v)) + '$')
        return 'stix', '[domain-name:value = %s]' % quoted(v)
    if t == 'filename':
        return 'stix', '[file:name MATCHES %s]' % quoted('(?i)^' + d['name_regex'] + '$')
    if t == 'username':
        return 'stix', '[user-account:account_login MATCHES %s]' % quoted(d['stix_regex'])
    if t == 'email':
        return 'stix', '[email-addr:value MATCHES %s]' % quoted(d['stix_regex'])
    if t == 'log-regex':
        return 'pcre', v
    return 'pcre', d['regex'] if d.get('case_sensitive') else '(?i)' + d['regex']


def describe(d, feed, ptype):
    parts = [ioc_scan.about(d)]
    if d.get('note'):
        parts.append(d['note'])
    if d['type'] == 'ipv4':
        parts.append('Check who holds the address now before blocking it; review after %s.' % review_date(d, feed))
        if d.get('fbi_listed') is True:
            parts.append('Reported as listed in FBI %s, as checked on %s.' % (feed['fbi_flash_id'], feed['fbi_lists_checked']))
        elif d.get('fbi_listed') is False:
            parts.append('Not in the FBI FLASH or announcement on this activity, as checked on %s.' % feed['fbi_lists_checked'])
    if ptype == 'pcre':
        parts.append('The pattern is a regular expression to apply to log text; no STIX observable fits it.')
    if d['tier'] == 'context':
        parts.append('Context tier: a shared service, a generic technique or a pattern prone to false positives. Alert and review; do not blanket-block.')
    if d.get('where'):
        parts.append('Where to look: %s.' % ', '.join(d['where']))
    parts.append('Confidence %s. Provenance: %s' % (d['confidence'], PROVENANCE[d['provenance']]))
    return ' '.join(parts)


def stix_text(feed, inds, state=None):
    """Return (bundle text, the state to keep)."""
    state = json.loads(json.dumps(state or {}))
    for k in ('identity', 'indicators', 'bundles'):
        state.setdefault(k, {})
    stamp = now_ts()
    identity = {
        'type': 'identity', 'spec_version': '2.1', 'id': None, 'created': ts(feed['created']), 'modified': None,
        'name': feed['name'], 'identity_class': 'organization',
        'description': 'Open indicator feed drawn from %s. %s' % (feed['source'], feed['homepage'])}
    settle(state['identity'], feed['name'], identity, stamp)
    ident = identity['id']
    objects = [identity, TLP_WHITE]
    for d in inds:
        ptype, pattern = stix_pattern(d)
        value = d['value'] if len(d['value']) <= 80 else d['value'][:77] + '...'
        o = {'type': 'indicator', 'spec_version': '2.1', 'id': None, 'created_by_ref': ident,
             'created': ts(d['added']), 'modified': None,
             'name': '%s: %s' % (d['id'], value), 'description': describe(d, feed, ptype),
             'indicator_types': ['malicious-activity' if d['tier'] == 'primary' else 'anomalous-activity'],
             'pattern': pattern, 'pattern_type': ptype}
        if ptype == 'stix':
            o['pattern_version'] = '2.1'
        o['valid_from'] = ts(d['added'])
        if review_date(d, feed):
            o['valid_until'] = ts(review_date(d, feed))
        o['labels'] = ['tier:' + d['tier'], 'action:' + d['action'], 'type:' + d['type'], 'provenance:' + d['provenance']]
        o['confidence'] = CONFIDENCE[d['confidence']]
        if d.get('stage'):
            o['kill_chain_phases'] = [{'kill_chain_name': 'mitre-attack', 'phase_name': p} for p in d['stage']]
        refs = [{'source_name': 'mitre-attack', 'external_id': t,
                 'url': 'https://attack.mitre.org/techniques/%s/' % t.replace('.', '/')} for t in d.get('attack', ())]
        if d.get('fbi_listed') is True:
            refs.append({'source_name': 'FBI', 'external_id': feed['fbi_flash_id']})
        if refs:
            o['external_references'] = refs
        o['object_marking_refs'] = [TLP_WHITE['id']]
        settle(state['indicators'], d['id'], o, stamp)
        objects.append(o)
    bundle = state['bundles'].get(feed['version']) or 'bundle--%s' % uuid.uuid4()
    state['bundles'][feed['version']] = bundle
    return json.dumps({'type': 'bundle', 'id': bundle, 'objects': objects}, indent=1) + '\n', state


# ---- Sigma ----------------------------------------------------------------------------------------------------------

def yq(value):
    """A YAML single-quoted scalar. Inside one, a backslash is an ordinary character and a quote is doubled."""
    return "'" + str(value).replace("'", "''") + "'"


def selection(name, field, values):
    return ['  %s:' % name, '    %s:' % field] + ['      - ' + yq(v) for v in values]


def sigma_rule(feed, key, title, description, logsource, detection, tags, false_positives, level):
    lines = ['title: ' + yq(title), 'id: %s' % uuid.uuid5(NS, 'sigma:' + key), 'status: experimental',
             'description: ' + yq(description + ' From the %s indicator feed, version %s. Structure-checked only: test it in your own SIEM before use.'
                                  % (feed['name'], feed['version'])),
             'references:', '  - ' + yq(feed['homepage']), 'author: ' + yq(feed['name']), 'date: ' + feed['created']]
    if feed['updated'] != feed['created']:
        lines.append('modified: ' + feed['updated'])
    lines += ['tags:'] + ['  - ' + t for t in tags]
    lines += ['logsource:'] + ['  %s: %s' % kv for kv in logsource]
    lines += ['detection:'] + detection
    lines += ['falsepositives:'] + ['  - ' + yq(f) for f in false_positives]
    lines += ['level: ' + level]
    return '\n'.join(lines) + '\n'


def sigma_files(feed, inds):
    out = {}
    prim = [d for d in inds if d['tier'] == 'primary']
    ips = [d['value'] for d in prim if d['type'] == 'ipv4' and d['action'] == 'block']
    out['net_attacker_ipv4.yml'] = sigma_rule(
        feed, 'net-ipv4', 'Connection To Or From A Machine-Speed Intrusion Address',
        'A firewall, proxy or flow record whose source or destination is an address used as a relay, delivery server, command and control server, payload stager or scanner in machine-speed intrusions. Addresses are reassigned: check who holds one now before acting on a match.',
        [('category', 'firewall')],
        selection('selection_dst', 'dst_ip', ips) + selection('selection_src', 'src_ip', ips) + ['  condition: 1 of selection_*'],
        ['attack.t1071.001', 'attack.t1190'], ['The address has been reassigned to an unrelated owner since the feed was published'], 'high')

    doms = [d for d in prim if d['type'] == 'domain' and d['action'] == 'block' and not d.get('regex')]
    names = sorted(set(zone(d['value']) for d in doms))
    zones = sorted(set('.' + zone(d['value']) for d in doms if d['value'].startswith('*.')))
    out['dns_attacker_domain.yml'] = sigma_rule(
        feed, 'dns-domain', 'DNS Query For A Machine-Speed Intrusion Command And Control Domain',
        'A DNS query for an attacker-controlled domain or any name under it. The domain is fronted by a content delivery network: block the name, not the addresses it resolves to.',
        [('category', 'dns')],
        selection('selection_name', 'query', names) + selection('selection_zone', 'query|endswith', zones) + ['  condition: 1 of selection_*'],
        ['attack.t1071.001'], ['None expected'], 'high')

    shared = [d for d in inds if d['type'] == 'domain' and d['tier'] == 'context']
    names = sorted(set(zone(d['value']) for d in shared if not d.get('regex')))
    zones = sorted(set('.' + zone(d['value']) for d in shared if d['value'].startswith('*.') and not d.get('regex')))
    parts = sorted(set(d['anchors'][0] for d in shared if d.get('regex')))
    out['dns_shared_callback_services.yml'] = sigma_rule(
        feed, 'dns-shared', 'DNS Query From A Server For A Shared Callback, Tunnel Or Storage Service',
        'A DNS query for a shared service that machine-speed intrusions use for out-of-band execution checks, tunnels, payload retrieval and bot callbacks. These services are not attacker-owned and have honest users: scope this rule to server and data networks, alert on it, and do not blanket-block.',
        [('category', 'dns')],
        selection('selection_name', 'query', names) + selection('selection_zone', 'query|endswith', zones)
        + selection('selection_part', 'query|contains', parts) + ['  condition: 1 of selection_*'],
        ['attack.t1102', 'attack.t1105', 'attack.t1572'],
        ['Developers and security testers', 'Applications that use dual-stack S3 endpoints, quick tunnels or bot APIs on purpose'], 'low')

    words = [k for d in prim for k in d.get('keywords', ())]
    out['web_campaign_marker_strings.yml'] = sigma_rule(
        feed, 'web-markers', 'Machine-Speed Intrusion Marker String In A Web Request',
        'A web server, WAF or API gateway record that holds a fixed string these intrusions leave behind: a made-up user name, a web shell or poller file name, or the cover text that presents the activity as a sanctioned test. The markers that need a regular expression are not in this rule: see the regex folder of the feed.',
        [('category', 'webserver')],
        ['  keywords:'] + ['    - ' + yq('*%s*' % k) for k in words] + ['  condition: keywords'],
        ['attack.t1190', 'attack.t1505.003'], ['A sanctioned test that copied these strings from public reporting'], 'high')

    files = [d for d in prim if d['type'] == 'filename']
    win = [d for d in files if d['os'] in ('windows', 'any')]
    lin = [d for d in files if d['os'] in ('linux', 'any')]
    out['file_event_win_campaign_file_names.yml'] = sigma_rule(
        feed, 'file-win', 'File Created With A Machine-Speed Intrusion File Name On Windows',
        'A file created with a name these intrusions use for web shells and tooling. One web shell means look for a second, blandly named one in a sibling directory.',
        [('category', 'file_event'), ('product', 'windows')],
        selection('selection', 'TargetFilename', ['*\\' + d['glob'] for d in win]) + ['  condition: selection'],
        ['attack.t1505.003'], ['An unrelated file that happens to share the name: confirm by path and content'], 'high')
    out['file_event_lnx_campaign_file_names.yml'] = sigma_rule(
        feed, 'file-lnx', 'File Created With A Machine-Speed Intrusion File Name On Linux',
        'A file created with a name these intrusions use for a Python start-up hook, a command poller, its command files or a web shell. Rebuild the host or container from a trusted image: cleaning in place leaves siblings behind.',
        [('category', 'file_event'), ('product', 'linux')],
        selection('selection', 'TargetFilename', [d['value'] if d['value'].startswith('/') else '*/' + d['glob'] for d in lin])
        + ['  condition: selection'],
        ['attack.t1505.003', 'attack.t1546.018'], ['An unrelated file that happens to share the name: confirm by path and content'], 'high')

    hashes = ['SHA256=' + d['value'].upper() for d in prim if d['type'] == 'sha256']
    for key, category, what in (('proc-hash', 'process_creation', 'Process Started From'), ('image-hash', 'image_load', 'Module Loaded From')):
        out['%s_win_campaign_tool_hashes.yml' % ('proc_creation' if key == 'proc-hash' else 'image_load')] = sigma_rule(
            feed, key, '%s A Machine-Speed Intrusion Tool By Hash' % what,
            'The SHA-256 of a tool seen in machine-speed intrusions: a stager payload, a loader, a DLL that deletes Windows Filtering Platform filters, a shellcode runner and two public privilege-escalation tools. A changed byte changes the hash, so no match does not mean the tool is absent.',
            [('category', category), ('product', 'windows')],
            selection('selection', 'Hashes|contains', hashes) + ['  condition: selection'],
            ['attack.execution'], ['A red team using the same public privilege-escalation tools'], 'high')
    return out


# ---- the folder's own guide ---------------------------------------------------------------------------------------------

def guide_text(feed, inds):
    rows = []
    for key, title in TYPE_NAMES:
        mine = [d for d in inds if d['type'] == key]
        if mine:
            rows.append('| %s | %d | %d |' % (title, sum(d['tier'] == 'primary' for d in mine), sum(d['tier'] == 'context' for d in mine)))
    total = '| **All** | **%d** | **%d** |' % (sum(d['tier'] == 'primary' for d in inds), sum(d['tier'] == 'context' for d in inds))
    lines = [
        '# %s' % feed['title'], '',
        'Version %s, updated %s. TLP:%s. Source: %s.' % (feed['version'], feed['updated'], feed['tlp'], feed['source']), '',
        'This page and every file listed below are written by `tools/build_feed.py` from `indicators.json`. Edit that file only.', '',
        '| Type | Primary | Context |', '|---|---|---|'] + rows + [total, '',
        '**Primary** indicators are attacker-controlled or specific to the campaign. **Context** indicators are shared services, '
        'generic attack techniques and patterns prone to false positives: alert on them and read before acting.', '',
        '## Provenance and confidence', '',
        'Every indicator says where it comes from and how much weight a match deserves. In the CSV these are the columns '
        '`provenance`, `confidence`, `attack_tactics` and `attack_techniques`; in STIX the label `provenance:<value>`, the '
        '`confidence` property (85, 50 or 15 on the STIX scale), `kill_chain_phases` and MITRE ATT&CK external references.', '',
        '| Provenance | Count | Meaning |', '|---|---|---|'] + [
        '| `%s` | %d | %s |' % (k, sum(d['provenance'] == k for d in inds), v) for k, v in PROVENANCE.items()] + ['',
        '| Confidence | Count | Meaning |', '|---|---|---|',
        '| high | %d | Specific to the tooling or the operator. A match is very unlikely to be chance or an honest user. |' % sum(d['confidence'] == 'high' for d in inds),
        '| medium | %d | Attacker infrastructure that ages (addresses), public offensive tools, or short patterns that can match by chance. |' % sum(d['confidence'] == 'medium' for d in inds),
        '| low | %d | Shared services and generic techniques. Useful context; never a verdict on its own. |' % sum(d['confidence'] == 'low' for d in inds), '',
        'Confidence is a judgment of how specific an indicator is to this operator, not a calibrated probability: the STIX '
        'values 85, 50 and 15 are the scale\'s High, Medium and Low. It says nothing about freshness. `ni-reported` means '
        'not found again in the one evidence set checked for this release; it does not mean doubtful. An address that '
        'was hostile at the review date may have been reassigned since.', '',
        'The ATT&CK mapping is the maintainers\' reading of what each indicator shows. ATT&CK references carry a URL and '
        'no hash, because the pages change; the OASIS validator reports this as best-practice warning 302, which we '
        'accept. Corrections are welcome.', '',
        '## Read this before you block anything', ''] + ['- ' + c for c in feed['caveats']] + ['',
        '## The files', '',
        '| File | What it is | Use it for |', '|---|---|---|',
        '| `indicators.json` | The master: every indicator with its role, action, where to look, pattern and test strings | Reading by a person or an AI assistant; the scanner reads it |',
        '| `indicators.csv` | One row per indicator. A pattern that ignores case starts with `(?i)` | Spreadsheets, SIEM lookup tables, MISP or OpenCTI CSV import |',
        '| `stix/outpace.stix21.json` | STIX 2.1 bundle | Threat intelligence platforms that import STIX |',
        '| `blocklists/ipv4.txt` | Attacker addresses, one per line | Firewall, proxy and WAF block lists; retro-hunt in flow logs |',
        '| `blocklists/domains.txt` | Attacker domains, one per line. Block each name and everything under it | DNS sinkhole or response policy zone, proxy, SNI filter |',
        '| `blocklists/sha256.txt` | Hashes of attacker tooling | EDR and antivirus block and hunt lists |',
        '| `watchlists/shared-services.txt` | Shared services the intrusions use | Alerts from server networks. Not a block list |',
        '| `regex/*.txt` | Each published pattern alone on one line | `rg -f`, `grep -P -f`, SIEM searches |',
        '| `sigma/*.yml` | Sigma rules, status experimental | Conversion to your SIEM query language |', '',
        'The lists carry a few comment lines that start with `#`. Addresses carry a review date %d days after they were added, '
        'which is this feed\'s own convention: cloud addresses change hands.' % feed['address_review_days'], '',
        '## Related public reporting', '',
        'As cited by the source. Look each one up at its publisher.', ''] + ['- ' + r for r in feed['public_reporting']] + ['',
        '## License', '',
        'The indicator data in this folder is licensed under CC BY 4.0: https://creativecommons.org/licenses/by/4.0/', '']
    return '\n'.join(lines)


# ---- everything -----------------------------------------------------------------------------------------------------

def outputs(feed, inds, state=None):
    """Return {path below the indicators folder: text} for every generated file. state is stix-state.json as it is on
    disk; by default it is read from there."""
    bundle, kept = stix_text(feed, inds, load_state() if state is None else state)
    out = {'README.md': guide_text(feed, inds), 'indicators.csv': csv_text(feed, inds),
           'stix/%s.stix21.json' % feed['name']: bundle, STATE_NAME: json.dumps(kept, indent=1, sort_keys=True) + '\n'}
    block = [d for d in inds if d['tier'] == 'primary' and d['action'] == 'block']
    out['blocklists/ipv4.txt'] = header(
        feed, 'Attacker IPv4 addresses. Block in and out, on every port.',
        'Check who holds an address now before blocking it. Each address is due for review %d days after it was added.' % feed['address_review_days']
    ) + ''.join(d['value'] + '\n' for d in block if d['type'] == 'ipv4')
    out['blocklists/domains.txt'] = header(
        feed, 'Attacker domains. Block each name and every name under it, in DNS or by SNI.',
        'Do not block the addresses of a content delivery network that fronts one of them.'
    ) + ''.join(n + '\n' for n in sorted(set(zone(d['value']) for d in block if d['type'] == 'domain')))
    out['blocklists/sha256.txt'] = header(
        feed, 'SHA-256 hashes of attacker tooling. A changed byte changes the hash: no match does not mean the tool is absent.'
    ) + ''.join(d['value'] + '\n' for d in block if d['type'] == 'sha256')
    out['watchlists/shared-services.txt'] = header(
        feed, 'Shared services the intrusions use. They are not attacker-owned and have honest users.',
        'Alert on them from server and data networks. Do not blanket-block them.'
    ) + ''.join(d['value'] + '\n' for d in inds if d['type'] == 'domain' and d['tier'] == 'context')
    for d in inds:
        if d['type'] == 'log-regex':
            out['regex/%s-%s.txt' % (d['id'], d['slug'])] = d['value'] + '\n'
    for name, text in sigma_files(feed, inds).items():
        out['sigma/' + name] = text
    return out


def on_disk():
    """Paths below the indicators folder that a build owns and that exist now."""
    have = set(n for n in ('README.md', 'indicators.csv', STATE_NAME) if os.path.exists(os.path.join(OUT, n)))
    for d in GENERATED_DIRS:
        for root, dirs, files in os.walk(os.path.join(OUT, d)):
            have.update(os.path.relpath(os.path.join(root, f), OUT).replace(os.sep, '/') for f in files)
    return have


def differences(files):
    """What a build would change: a list of (path, 'missing' | 'differs' | 'left over')."""
    out = []
    for rel in sorted(files):
        path = os.path.join(OUT, *rel.split('/'))
        if not os.path.exists(path):
            out.append((rel, 'missing'))
        else:
            with open(path, encoding='utf-8', newline='') as fh:
                if fh.read() != files[rel]:
                    out.append((rel, 'differs'))
    return out + [(rel, 'left over') for rel in sorted(on_disk() - set(files))]


def main(argv):
    if [a for a in argv if a != '--check']:
        print(__doc__)
        return 2
    feed, inds = ioc_scan.load_feed(MASTER)
    files = outputs(feed, inds)
    diff = differences(files)
    if '--check' in argv:
        for rel, what in diff:
            print('%s: %s' % (rel, what))
        print('%d generated files checked: %s' % (len(files), 'all current' if not diff else '%d out of date; run tools/build_feed.py' % len(diff)))
        return 1 if diff else 0
    for rel, what in diff:
        path = os.path.join(OUT, *rel.split('/'))
        if what == 'left over':
            os.remove(path)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(files[rel])
        print('%s: %s' % (rel, 'removed' if what == 'left over' else 'written'))
    print('%s %s: %d indicators, %d files, %d changed' % (feed['name'], feed['version'], len(inds), len(files), len(diff)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
