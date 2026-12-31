#!/usr/bin/env python3
"""Check the repository before anything is pushed or released. Standard library only; PyYAML is used when present.

Usage: python3 -I tools/check_release.py [--deny-list FILE] [--skip-self-tests]

Checks, in order:
  1 master      the indicator file follows the rules in CONTRIBUTING.md: ids, types, public addresses only, patterns that
                compile, keywords their own pattern matches
  2 generated   every generated file is exactly what tools/build_feed.py would write now, and every README figure what
                tools/readme_figures.py would write
  3 stix        the STIX bundle has the structure the 2.1 specification requires. This is not the official validator
  4 sigma       each Sigma rule has the required parts; parsed with PyYAML when it is installed
  5 skills      each skill has valid front matter; no cache files are lying about
  6 versions    indicator file, plugin manifest, marketplace file and change log agree
  7 privacy     every address in the repository is an indicator, a documentation address or on the short allow list;
                every e-mail address uses a reserved example domain or is an indicator; no home-folder path; none of the
                private terms in the deny list, a file kept OUTSIDE the repository (--deny-list, or $OUTPACE_DENY_LIST, or
                ~/.config/outpace/deny-list.txt). A deny-list hit prints the term's line number, not the term
  8 self-tests  every script that has a --self-test passes it

Exit code 0: every check passed. 1: a check failed. 2: usage.

The privacy check finds shapes, not meaning. A person still reads every new indicator and asks whether it describes the
attacker or the victim. Only the first belongs in this repository.
"""
import sys
sys.dont_write_bytecode = True
import os, re, json, ipaddress, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import build_feed                                           # noqa: E402
ioc_scan = build_feed.ioc_scan

DATE = re.compile(r'^\d{4}-\d\d-\d\d$')
HOST = re.compile(r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
STIX_ID = re.compile(r'^([a-z][a-z0-9-]*)--%s$' % UUID)
STIX_TIME = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$')
STIX_PATTERN = re.compile(r"^\[([a-z0-9-]+):([A-Za-z0-9_.'-]+) (=|MATCHES) '((?:[^'\\]|\\.)*)'\]$")
# Services with honest users. An indicator for one of them may alert, never block.
SHARED = ('amazonaws.com', 'cloudfront.net', 'cloudflare.com', 'trycloudflare.com', 'workers.dev', 'pages.dev', 'akamai.net',
          'akamaiedge.net', 'fastly.net', 'azureedge.net', 'azurewebsites.net', 'windows.net', 'googleapis.com',
          'googleusercontent.com', 'github.com', 'githubusercontent.com', 'telegram.org', 'oast.site', 'webhook.site',
          'ngrok.io', 'ngrok-free.app')
ALLOW_IPV4 = {'10.0.0.5'}                                   # a made-up address in the bundled log readers' self-tests
DOC_NETS = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]
MAIL_OK = ('example.com', 'example.org', 'example.net', 'example.invalid')
HOME_OK = {'shared', 'public', 'default', 'all', 'runner'}
IPV4 = re.compile(rb'(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])')
MAIL = re.compile(rb'[A-Za-z0-9._+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)')
HOME = re.compile(rb'(?:/Users/|/home/|[A-Za-z]:\\Users\\)([A-Za-z0-9._-]+)')
SKIP_DIRS = {'.git', 'dist', '__pycache__'}


def zone(value):
    return value[2:] if value.startswith('*.') else value


def check_master(feed, dicts):
    errs = []
    with open(build_feed.MASTER, encoding='utf-8') as fh:
        raw = json.load(fh)
    for key in ('name', 'title', 'version', 'created', 'updated', 'tlp', 'source', 'homepage', 'license', 'address_review_days',
                'fbi_lists_checked', 'fbi_flash_id', 'caveats', 'public_reporting'):
        if not feed.get(key):
            errs.append('feed block: no %s' % key)
    if errs:
        return errs
    if not all(DATE.match(feed[k]) for k in ('created', 'updated')) or feed['created'] > feed['updated']:
        errs.append('feed block: created and updated must be dates, created first')
    elif not re.match(r'^\d+\.\d+\.\d+$', feed['version']):
        errs.append('feed block: version %s is not MAJOR.MINOR.PATCH' % feed['version'])
    used = set(r.get('group') for r in raw['indicators'] if r.get('group'))
    errs += ['group %s is named by an indicator but not defined' % g for g in sorted(used - set(raw.get('groups', {})))]
    errs += ['group %s is defined but not used' % g for g in sorted(set(raw.get('groups', {})) - used)]
    inds = ioc_scan.build(dicts)
    seen = set()
    for d, ind in zip(dicts, inds):
        i = d.get('id', '?')
        if not re.match(r'^[a-z]+-\d\d$', i):
            errs.append('%s: an id is lower-case letters, a dash and two digits' % i)
        if i in seen:
            errs.append('%s: the id is used twice' % i)
        seen.add(i)
        missing = [k for k in ('type', 'value', 'tier', 'action', 'added', 'role', 'action_note', 'where') if not d.get(k)]
        if missing:
            errs.append('%s: no %s' % (i, ', '.join(missing)))
            continue
        t, v = d['type'], d['value']
        if t not in ioc_scan.TYPES or d['tier'] not in ('primary', 'context') or d['action'] not in ('block', 'alert', 'hunt'):
            errs.append('%s: unknown type, tier or action' % i)
            continue
        if not DATE.match(d['added']) or d['added'] > feed['updated']:
            errs.append('%s: added must be a date no later than the feed\'s updated date' % i)
        if v != v.strip() or v[:1] in ('=', '+', '-', '\t', '\r'):
            errs.append('%s: the value starts with a character a spreadsheet would read as a formula, or has stray spaces' % i)
        if d['tier'] == 'context' and d['action'] == 'block':
            errs.append('%s: a context-tier indicator cannot carry action block' % i)
        if d.get('confidence') not in build_feed.CONFIDENCE or d.get('provenance') not in build_feed.PROVENANCE:
            errs.append('%s: confidence must be high, medium or low, and provenance one of %s' % (i, ', '.join(build_feed.PROVENANCE)))
        if not isinstance(d.get('stage'), list) or [p for p in d['stage'] if p not in build_feed.TACTICS]:
            errs.append('%s: stage is a list of ATT&CK tactic short names' % i)
        if not isinstance(d.get('attack'), list) or [t for t in d['attack'] if not re.match(r'^T\d{4}(\.\d{3})?$', t)]:
            errs.append('%s: attack is a list of ATT&CK technique ids such as T1190 or T1505.003' % i)
        if d.get('confidence') == 'high' and d['tier'] == 'context':
            errs.append('%s: a context-tier indicator cannot carry high confidence' % i)
        if d.get('provenance') == 'public' and d.get('fbi_listed') is False:
            errs.append('%s: taken from public reporting, yet not on the FBI lists: name the report' % i)
        if t == 'ipv4':
            try:
                a = ipaddress.ip_address(v)
            except ValueError:
                errs.append('%s: not an address' % i)
                continue
            if a.version != 4 or not a.is_global:
                errs.append('%s: not a public address. Internal and reserved addresses describe the victim side and never belong here' % i)
            if d.get('fbi_listed') not in (True, False):
                errs.append('%s: an address says fbi_listed true or false (through its group)' % i)
        elif t == 'sha256':
            if not re.match(r'^[0-9a-f]{64}$', v):
                errs.append('%s: a SHA-256 is 64 lower-case hex digits' % i)
        elif t == 'domain':
            name = zone(v)
            if not d.get('regex') and not HOST.match(name):
                errs.append('%s: not a host name' % i)
            if d['action'] == 'block' and any(name == s or name.endswith('.' + s) for s in SHARED):
                errs.append('%s: a shared service may alert, never block' % i)
        elif t == 'filename':
            if not all(d.get(k) for k in ('regex', 'name_regex', 'glob')) or d.get('os') not in ('windows', 'linux', 'any'):
                errs.append('%s: a file name needs regex, name_regex, glob and os (windows, linux or any)' % i)
        elif t in ('username', 'email'):
            if not d.get('regex') or not d.get('stix_regex'):
                errs.append('%s: needs regex and stix_regex' % i)
        elif t == 'log-regex':
            if not d.get('slug') or not v.startswith('(?i)'):
                errs.append('%s: a log pattern needs a slug, and its value starts with (?i)' % i)
        for k in ('regex', 'scan_regex', 'name_regex', 'stix_regex'):
            if d.get(k):
                try:
                    re.compile(d[k])
                except re.error as e:
                    errs.append('%s: %s does not compile: %s' % (i, k, e))
        if ind.rx is None and d.get('scan') is not False:
            errs.append('%s: cannot be searched as text and does not say "scan": false' % i)
        if d.get('scan') is False and not d.get('scan_note'):
            errs.append('%s: says "scan": false without a scan_note' % i)
        for k in d.get('keywords', ()):
            if ind.rx is None or ioc_scan.probe(ind, k)[0] < 1:
                errs.append('%s: keyword %r is not matched by its own pattern' % (i, k))
    return errs


def earlier_bundles():
    """(git ref, bundle) for the STIX bundle as committed at HEAD and at each release tag on another commit; none when
    git or the history is not there, as in a shallow clone."""
    out = []
    try:
        head = subprocess.run(['git', '-C', ROOT, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
        tags = subprocess.run(['git', '-C', ROOT, 'tag', '--list', 'v*'], capture_output=True, text=True).stdout.split()
        refs = ['HEAD'] + [t for t in tags if subprocess.run(['git', '-C', ROOT, 'rev-list', '-n', '1', t],
                                                              capture_output=True, text=True).stdout.strip() != head]
        for ref in refs:
            names = subprocess.run(['git', '-C', ROOT, 'ls-tree', '-r', '--name-only', ref, 'skills/ioc-hunt/indicators/stix/'],
                                   capture_output=True, text=True).stdout.split()
            for name in names:
                if name.endswith('.stix21.json'):
                    text = subprocess.run(['git', '-C', ROOT, 'show', '%s:%s' % (ref, name)], capture_output=True, text=True).stdout
                    try:
                        out.append((ref, json.loads(text)))
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


def check_stix(feed, dicts, notes):
    path = os.path.join(build_feed.OUT, 'stix', '%s.stix21.json' % feed['name'])
    try:
        with open(path, encoding='utf-8') as fh:
            bundle = json.load(fh)
    except (OSError, ValueError) as e:
        return ['cannot read the bundle: %s' % e]
    errs = []
    if bundle.get('type') != 'bundle' or not STIX_ID.match(bundle.get('id', '')) or 'spec_version' in bundle:
        errs.append('the bundle needs type bundle and an id, and no spec_version of its own')
    for o in [bundle] + list(bundle.get('objects') or []):
        u = o.get('id', '').split('--')[-1]
        if len(u) != 36 or u[14] != '4' or u[19] not in '89ab':
            errs.append('%s: the id is not a version 4 (random) UUID' % o.get('id'))
    objs = bundle.get('objects') or []
    ids = [o.get('id') for o in objs]
    if len(ids) != len(set(ids)):
        errs.append('an object id is used twice')
    known = set(ids)
    values = dict((d['id'], d) for d in dicts)
    n = 0
    for o in objs:
        t, oid = o.get('type'), o.get('id', '')
        m = STIX_ID.match(oid)
        if not m or m.group(1) != t:
            errs.append('%s: the id does not have the form type--uuid' % oid)
        if o.get('spec_version') != '2.1' or not STIX_TIME.match(o.get('created', '')):
            errs.append('%s: needs spec_version 2.1 and a created time' % oid)
        if t == 'marking-definition':
            if o != build_feed.TLP_WHITE:
                errs.append('%s: is not the marking the specification defines' % oid)
            continue
        if not STIX_TIME.match(o.get('modified', '')) or o['modified'] < o.get('created', ''):
            errs.append('%s: needs a modified time no earlier than created' % oid)
        elif not re.match(r'.*\.\d{3}Z$', o['modified']):
            errs.append('%s: the modified time needs milliseconds, so two changes on one day differ' % oid)
        if t == 'identity':
            if not o.get('name') or o.get('identity_class') not in ('individual', 'group', 'system', 'organization', 'class', 'unknown'):
                errs.append('%s: an identity needs a name and a known identity_class' % oid)
        elif t == 'indicator':
            n += 1
            if not all(o.get(k) for k in ('pattern', 'pattern_type', 'valid_from', 'name', 'description')):
                errs.append('%s: an indicator needs pattern, pattern_type, valid_from, name and description' % oid)
                continue
            if o['pattern_type'] not in ('stix', 'pcre', 'sigma', 'snort', 'suricata', 'yara'):
                errs.append('%s: unknown pattern_type' % oid)
            if not set(o.get('indicator_types', ())) <= {'anomalous-activity', 'anonymization', 'benign', 'compromised', 'malicious-activity', 'attribution', 'unknown'}:
                errs.append('%s: unknown indicator_types value' % oid)
            if not STIX_TIME.match(o['valid_from']) or ('valid_until' in o and not o['valid_until'] > o['valid_from']):
                errs.append('%s: valid_from must be a time, and valid_until later than it' % oid)
            if o.get('created_by_ref') not in known or not set(o.get('object_marking_refs', ())) <= known or not o.get('object_marking_refs'):
                errs.append('%s: a reference does not resolve inside the bundle' % oid)
            if not all(isinstance(x, str) and x for x in o.get('labels', ())):
                errs.append('%s: labels must be non-empty strings' % oid)
            for ref in o.get('external_references', ()):
                if not ref.get('source_name') or not (ref.get('external_id') or ref.get('url') or ref.get('description')):
                    errs.append('%s: an external reference needs a source name and one more field' % oid)
            if not isinstance(o.get('confidence'), int) or not 0 <= o['confidence'] <= 100:
                errs.append('%s: confidence must be an integer from 0 to 100' % oid)
            for ph in o.get('kill_chain_phases', ()):
                if ph.get('kill_chain_name') != 'mitre-attack' or ph.get('phase_name') not in build_feed.TACTICS:
                    errs.append('%s: a kill chain phase must be an ATT&CK tactic under kill_chain_name mitre-attack' % oid)
            src = values.get(o['name'].split(':', 1)[0])
            if src is None:
                errs.append('%s: its name does not start with an indicator id from the master' % oid)
                continue
            try:
                if o['pattern_type'] == 'stix':
                    pm = STIX_PATTERN.match(o['pattern'])
                    if not pm:
                        errs.append('%s: the pattern is not [type:path = or MATCHES \'value\']' % oid)
                        continue
                    literal = re.sub(r'\\(.)', r'\1', pm.group(4))
                    if pm.group(3) == 'MATCHES':
                        re.compile(literal)
                    elif literal != src['value']:
                        errs.append('%s: the pattern does not hold the master value' % oid)
                else:
                    re.compile(o['pattern'])
            except re.error as e:
                errs.append('%s: the pattern does not compile as a regular expression: %s' % (oid, e))
        else:
            errs.append('%s: an object type this feed does not publish' % oid)
    if n != len(dicts):
        errs.append('%d indicators in the bundle, %d in the master' % (n, len(dicts)))
    # A shared field moves the modified time of exactly the objects whose content it changes (the reviewer's case).
    base, kept = build_feed.stix_text(feed, dicts, build_feed.load_state())
    moved, _ = build_feed.stix_text(dict(feed, fbi_lists_checked='2000-01-01'), dicts, kept)
    a = dict((o['id'], o) for o in json.loads(base)['objects'] if o['type'] == 'indicator')
    b = dict((o['id'], o) for o in json.loads(moved)['objects'] if o['type'] == 'indicator')
    changed = [i for i in a if a[i]['description'] != b[i]['description']]
    if not changed or any(not b[i]['modified'] > a[i]['modified'] for i in changed) or \
            any(b[i]['modified'] != a[i]['modified'] for i in a if i not in changed):
        errs.append('changing a shared field does not move the modified time of exactly the objects it changes')
    now = dict((o.get('id'), o) for o in objs)
    earlier = earlier_bundles()
    for ref, old in earlier:
        for o in old.get('objects') or []:
            new = now.get(o.get('id'))
            if new is None or o.get('type') == 'marking-definition':
                continue
            if build_feed.fingerprint(new) != build_feed.fingerprint(o) and not new.get('modified', '') > o.get('modified', ''):
                errs.append('%s: changed since %s without a later modified time' % (o['id'], ref))
    releases = sorted(set(r for r, _ in earlier if r != 'HEAD'))
    notes.append('structure, UUIDv4 ids, modified times against %s and %s' % (
        'the last commit' if any(r == 'HEAD' for r, _ in earlier) else 'no commit (no git history here)',
        '%d earlier release%s' % (len(releases), '' if len(releases) == 1 else 's') if releases else 'no earlier release in this checkout'))
    return errs


def check_sigma():
    try:
        import yaml
    except ImportError:
        yaml = None
    folder = os.path.join(build_feed.OUT, 'sigma')
    errs, ids = [], []
    names = sorted(f for f in os.listdir(folder) if f.endswith('.yml'))
    for name in names:
        with open(os.path.join(folder, name), encoding='utf-8') as fh:
            text = fh.read()
        for key in ('title', 'id', 'status', 'description', 'logsource', 'detection', 'falsepositives', 'level'):
            if not re.search(r'^%s:' % key, text, re.M):
                errs.append('%s: no %s' % (name, key))
        if not re.search(r'^  condition: \S', text, re.M):
            errs.append('%s: no condition' % name)
        m = re.search(r'^id: (%s)$' % UUID, text, re.M)
        if not m:
            errs.append('%s: the id is not a UUID' % name)
        else:
            ids.append(m.group(1))
        if yaml is None:
            continue
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            errs.append('%s: does not parse as YAML: %s' % (name, str(e).split('\n')[0]))
            continue
        det = doc.get('detection') if isinstance(doc, dict) else None
        if not isinstance(det, dict) or not isinstance(det.get('condition'), str):
            errs.append('%s: detection must be a mapping with a condition' % name)
            continue
        parts = [k for k in det if k != 'condition']
        for k in parts:
            block = det[k]
            lists = [block] if isinstance(block, list) else list(block.values()) if isinstance(block, dict) else [None]
            if not all(isinstance(x, list) and x and all(isinstance(v, str) and v for v in x) for x in lists):
                errs.append('%s: %s must hold non-empty lists of strings' % (name, k))
        cond = det['condition']
        wanted = [p for p in parts if p.startswith(cond[5:-1])] if cond.startswith('1 of ') and cond.endswith('*') else [cond] if cond in parts else []
        if not wanted:
            errs.append('%s: the condition names nothing in the detection' % name)
        if doc.get('status') != 'experimental' or doc.get('level') not in ('informational', 'low', 'medium', 'high', 'critical'):
            errs.append('%s: status must be experimental and level a Sigma level' % name)
        if not isinstance(doc.get('logsource'), dict) or not doc['logsource'].get('category'):
            errs.append('%s: logsource needs a category' % name)
        if not all(isinstance(t, str) and re.match(r'^attack\.[a-z0-9_.-]+$', t) for t in doc.get('tags') or ['']):
            errs.append('%s: tags must be attack.* strings' % name)
    if len(ids) != len(set(ids)):
        errs.append('a rule id is used twice')
    return errs, len(names), yaml is not None


def skill_dirs():
    base = os.path.join(ROOT, 'skills')
    return sorted(d for d in os.listdir(base) if os.path.isfile(os.path.join(base, d, 'SKILL.md')))


BOUNDARIES = re.compile(r'<!-- outpace:boundaries\b.*?<!-- /outpace:boundaries -->', re.S)


def check_skills():
    errs, blocks = [], {}
    for name in skill_dirs():
        with open(os.path.join(ROOT, 'skills', name, 'SKILL.md'), encoding='utf-8') as fh:
            text = fh.read()
        m = re.match(r'^---\n(.*?)\n---\n', text, re.S)
        if not m:
            errs.append('%s: SKILL.md does not start with front matter' % name)
            continue
        front = dict(re.findall(r'^([a-z_-]+):\s*(.*)$', m.group(1), re.M))
        if front.get('name') != name:
            errs.append('%s: front matter name is %r' % (name, front.get('name')))
        desc = front.get('description', '').strip('"\'')
        if not desc.startswith('Use when') or len(desc) > 1024:
            errs.append('%s: the description must start with "Use when" and stay under 1,024 characters' % name)
        b = BOUNDARIES.search(text)
        if not b:
            errs.append('%s: SKILL.md has no boundaries block (<!-- outpace:boundaries ... -->)' % name)
        else:
            blocks[name] = b.group(0)
    if len(set(blocks.values())) > 1:
        errs.append('the boundaries block differs between skills (%s): copy one into the others' % ', '.join(sorted(blocks)))
    with open(os.path.join(ROOT, 'AGENTS.md'), encoding='utf-8') as fh:
        agents = fh.read()
    for head in re.findall(r'^\d\. \*\*([^*]+?)\.?\*\*', agents.split('## Boundaries', 1)[-1].split('\n## ', 1)[0], re.M):
        if blocks and head not in next(iter(blocks.values())):
            errs.append('AGENTS.md boundary "%s" is not in the skills\' boundaries block' % head)
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in ('.git', 'dist')]
        errs += ['stray %s' % os.path.relpath(os.path.join(root, f), ROOT) for f in files if f == '.DS_Store' or f.endswith('.pyc')]
        errs += ['stray %s' % os.path.relpath(os.path.join(root, d), ROOT) for d in dirs if d == '__pycache__']
    return errs


def check_versions(feed):
    errs = []
    try:
        with open(os.path.join(ROOT, '.claude-plugin', 'plugin.json'), encoding='utf-8') as fh:
            plugin = json.load(fh)
        with open(os.path.join(ROOT, '.claude-plugin', 'marketplace.json'), encoding='utf-8') as fh:
            market = json.load(fh)
        with open(os.path.join(ROOT, 'CHANGELOG.md'), encoding='utf-8') as fh:
            log = fh.read()
    except (OSError, ValueError) as e:
        return ['cannot read a manifest or the change log: %s' % e]
    if plugin.get('version') != feed['version']:
        errs.append('plugin.json version %s, indicator file version %s' % (plugin.get('version'), feed['version']))
    listed = [p.get('name') for p in market.get('plugins', ())]
    if listed != [plugin.get('name')]:
        errs.append('marketplace.json lists %s, plugin.json is named %s' % (listed, plugin.get('name')))
    first = re.search(r'^## (\S+)', log, re.M)
    if not first or first.group(1) != feed['version']:
        errs.append('the newest change log entry is %s, the indicator file is %s' % (first.group(1) if first else 'missing', feed['version']))
    return errs


def deny_terms(path):
    path = (path or os.environ.get('OUTPACE_DENY_LIST') or os.environ.get('MSD_DENY_LIST')
            or os.path.join(os.path.expanduser('~'), '.config', 'outpace', 'deny-list.txt'))
    if not os.path.isfile(path):
        return None
    terms = []
    with open(path, encoding='utf-8') as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip().lower()
            if line and not line.startswith('#'):
                rx = re.escape(line.encode('utf-8'))
                terms.append((n, re.compile(rx if len(line) >= 5 else rb'(?<![a-z0-9])' + rx + rb'(?![a-z0-9])')))
    return terms


def check_privacy(dicts, deny_path):
    feed_ips = set(d['value'] for d in dicts if d['type'] == 'ipv4')
    feed_mail = set(d['value'].rsplit('@', 1)[-1].lower() for d in dicts if d['type'] == 'email')
    terms = deny_terms(deny_path)
    errs, count, tally = [], 0, {'feed': set(), 'documentation': set(), 'allow list': set()}
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(root, f), ROOT)
            if rel == '.git':                       # a worktree's pointer to its repository: Git metadata, not content
                continue
            with open(os.path.join(root, f), 'rb') as fh:
                data = fh.read()
            count += 1
            bad = set()
            for m in IPV4.finditer(data):
                if any(int(x) > 255 for x in m.groups()):
                    continue
                ip = m.group(0).decode()
                kind = ('feed' if ip in feed_ips else 'allow list' if ip in ALLOW_IPV4 else
                        'documentation' if any(ipaddress.ip_address(ip) in n for n in DOC_NETS) else None)
                if kind:
                    tally[kind].add(ip)
                else:
                    bad.add('an address that is not an indicator, a documentation address or allow-listed (shape %s)'
                            % re.sub(r'\d', '9', ip))
            for m in MAIL.finditer(data):
                dom = m.group(1).decode().lower()
                if not any(dom == ok or dom.endswith('.' + ok) for ok in MAIL_OK) and dom not in feed_mail:
                    bad.add('an e-mail address outside the reserved example domains')
            for m in HOME.finditer(data):
                if m.group(1).decode().lower() not in HOME_OK:
                    bad.add('a home-folder path')
            low = data.lower()
            for n, rx in terms or ():
                if rx.search(low) or rx.search(rel.lower().encode('utf-8')):
                    bad.add('deny-list term on line %d of the deny list' % n)
            errs += ['%s: %s' % (rel, b) for b in sorted(bad)]
    note = '%d files; addresses: %s; deny list: %s' % (
        count, ', '.join('%d %s' % (len(v), k) for k, v in tally.items()),
        'not found, so not applied (maintainers keep one outside the repository)' if terms is None else '%d terms' % len(terms))
    return errs, note


def check_self_tests():
    errs, n = [], 0
    for name in skill_dirs():
        folder = os.path.join(ROOT, 'skills', name, 'scripts')
        for f in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
            path = os.path.join(folder, f)
            if not f.endswith('.py') or not os.path.isfile(path):
                continue
            with open(path, encoding='utf-8') as fh:
                if '--self-test' not in fh.read():
                    continue
            n += 1
            run = subprocess.run([sys.executable, '-I', '-B', path, '--self-test'], capture_output=True, text=True, timeout=600)
            if run.returncode or 'self-test: passed' not in run.stdout:
                errs.append('%s/%s: self-test failed (exit code %d)' % (name, f, run.returncode))
    return errs, n


def main(argv):
    deny, skip = None, False
    i = 0
    while i < len(argv):
        if argv[i] == '--deny-list' and i + 1 < len(argv):
            deny = argv[i + 1]
            i += 2
        elif argv[i] == '--skip-self-tests':
            skip = True
            i += 1
        else:
            print(__doc__)
            return 2
    if deny and not os.path.isfile(deny):
        print('deny list not found: %s' % deny)
        return 2
    feed, dicts = ioc_scan.load_feed(build_feed.MASTER)
    results = []
    results.append(('master', check_master(feed, dicts), '%d indicators' % len(dicts)))
    files = build_feed.outputs(feed, dicts)
    errs = ['%s: %s' % x for x in build_feed.differences(files)]
    import csv, io
    for row in csv.reader(io.StringIO(files['indicators.csv'])):
        errs += ['indicators.csv: %s has a cell that a spreadsheet would read as a formula' % row[0]
                 for cell in row if cell[:1] in ('=', '+', '-', '@', '\t', '\r')]
    import readme_figures
    for name, fn in readme_figures.FIGURES.items():
        path = os.path.join(readme_figures.OUT, name)
        current = open(path, encoding='utf-8').read() if os.path.exists(path) else None
        if current != fn():
            errs.append('docs/img/%s: not what tools/readme_figures.py writes now; run it' % name)
    results.append(('generated', errs, '%d files, %d figures' % (len(files), len(readme_figures.FIGURES))))
    notes = []
    errs = check_stix(feed, dicts, notes)
    results.append(('stix', errs, notes[0] if notes else 'structure'))
    errs, n, parsed = check_sigma()
    results.append(('sigma', errs, '%d rules, %s' % (n, 'parsed as YAML' if parsed else 'PyYAML not installed: text checks only')))
    results.append(('skills', check_skills(), ', '.join(skill_dirs())))
    results.append(('versions', check_versions(feed), feed['version']))
    errs, note = check_privacy(dicts, deny)
    results.append(('privacy', errs, note))
    if skip:
        results.append(('self-tests', [], 'SKIPPED'))
    else:
        errs, n = check_self_tests()
        results.append(('self-tests', errs, '%d scripts under Python %d.%d' % ((n,) + sys.version_info[:2])))
    failed = 0
    for n, (name, errs, note) in enumerate(results, 1):
        print('%d %-10s %s  %s' % (n, name, 'FAIL' if errs else 'ok  ', note))
        for e in errs[:25]:
            print('     ' + e)
        if len(errs) > 25:
            print('     and %d more' % (len(errs) - 25))
        failed += bool(errs)
    print('RESULT: ' + ('all %d checks passed' % len(results) if not failed else '%d of %d checks failed' % (failed, len(results))))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
