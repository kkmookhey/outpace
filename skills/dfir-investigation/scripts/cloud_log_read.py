#!/usr/bin/env python3
"""Profile cloud audit and load-balancer logs exported as JSON. Standard library only.

Usage: python3 -I cloud_log_read.py <file or folder> [...] [--names] [--out table.csv]
       python3 -I cloud_log_read.py --self-test

Reads JSON lines (one record per line) and JSON documents that are an array of records or an object holding one
(CloudTrail's and Azure's "records", an "entries" or "value" list). Recognizes four kinds of record:

  gcp-audit   Google Cloud audit log entries (protoPayload of type AuditLog). The record type comes from the log name:
              admin activity, data access, system event, policy denied.
  gcp-lb      Google Cloud HTTP(S) load balancer entries (httpRequest with a load-balancing payload): status, status
              detail, and the enforced and preview outcomes of a security policy.
  aws-trail   AWS CloudTrail records: event category (management, data), read-only or not, the access key's prefix.
  azure-activity  Azure Activity Log records, as exported by a diagnostic setting (time, operationName, category,
              callerIpAddress, identity) or by `az monitor activity-log list` (eventTimestamp, operationName.value,
              caller, httpRequest.clientIpAddress). The record type is the category: administrative, security, policy.

Microsoft Entra sign-in and audit logs, Okta and Google Workspace logs are read by idp_log_read.py; records of those
kinds found here are counted and named so.

Anything else is counted as not recognized; lines that are not JSON are counted as not read, per file.

The profile prints counts only: records per kind and per file, period and records per day (UTC), which record types are
present and which are absent, principals by count with their kind (service account, user, role), how many distinct
caller addresses each principal used and of which class (inside the cloud, private, public), delegation chains, method
families that matter in an intrusion (token minting, secret reads, key creation, IAM policy changes, snapshots and
disks, firewall and edge policy), status codes, load-balancer status details and policy outcomes, and any sample-rate
field the records carry. Principals and policies are numbered (P1, P2, R1) unless --names is given. Addresses are never
printed. --out writes one row per record with principals labelled (or named with --names), the caller as a class and a
label, and request URLs masked.

What these logs cannot show, and the profile says so where it applies:
- Data-access records (secret reads, token minting, object reads) are off by default on most clouds. With none held,
  a secret that a compromised identity could read must be treated as exposed: never write "was read" or "was not read".
  On Azure, data-plane operations (Key Vault secret reads, storage reads) are resource logs, collected only when a
  diagnostic setting sends them somewhere; the Activity Log holds the control plane, and is kept 90 days.
- A token taken from an instance's metadata server leaves no audit record in the cloud's audit log. The first sign is
  the token's use, often from an address outside the cloud. (On Azure, Entra records managed identity sign-ins in
  their own log, which idp_log_read.py reads.)
- Load-balancer logging is set per backend and can be sampled. Count with the sample rate in hand. A status detail such
  as a client disconnect or a backend timeout describes the edge's wait, not the server: the request can still run.

Time: records carry UTC (an offset in the stamp is applied). The coverage is in UTC.
Exit code 0: every file and line read. 1: a file or a line could not be read, or no record was recognized. 2: usage.
"""
import sys, os, re, json, ipaddress, argparse, datetime, tempfile, contextlib, io
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import walk, parse_time, Cover, hid, open_text
from mask import mask, mask_url, csv_writer

MAX_DOC = 512 * 1024 ** 2          # a JSON document (not JSON lines) larger than this is not loaded into memory

FAMILIES = [
    ('remote command',       r'(?i)runCommand|SendCommand|StartSession|executeCommand|setMetadata.*ssh|osLogin'),
    ('token minting',        r'GenerateAccessToken|GenerateIdToken|SignBlob|SignJwt|AssumeRole|GetSessionToken|GetFederationToken|AssumeRoleWith|GetRoleCredentials'),
    ('secret read',          r'AccessSecretVersion|GetSecretValue|BatchGetSecretValue|GetParameters?\b|GetParametersByPath|\.Decrypt$|^Decrypt$|(?i:/listKeys/action|/listSecrets/action|/listCredentials?/action|/secrets/getSecret)'),
    ('key creation',         r'CreateServiceAccountKey|CreateAccessKey|CreateLoginProfile|UploadSSHPublicKey|CreateKey\b'),
    ('IAM policy change',    r'SetIamPolicy|PutRolePolicy|PutUserPolicy|AttachRolePolicy|AttachUserPolicy|UpdateAssumeRolePolicy|CreateRole\b|setIamPolicy|(?i:roleAssignments/write|roleDefinitions/write|elevateAccess)'),
    ('impersonation right',  r'serviceAccountTokenCreator|actAs|PassRole'),
    ('snapshot or disk',     r'(?i)snapshot|attachDisk|detachDisk|disks\.(insert|delete|createSnapshot)|CreateImage|CopyImage'),
    ('firewall or edge rule', r'(?i)firewalls?\.|securityPolicies|SecurityGroup|AuthorizeSecurityGroup|NetworkAcl|WebACL|networkSecurityGroups|securityRules|firewallPolicies|azureFirewalls|ApplicationGatewayWebApplicationFirewallPolicies'),
    ('logging change',       r'(?i)sinks\.|UpdateSink|DeleteSink|StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|auditConfigs|diagnosticSettings/(write|delete)'),
]
FAMILIES = [(n, re.compile(p)) for n, p in FAMILIES]
DOC = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32')]   # documentation ranges count as public, for examples
AZURE_CATS = ('administrative', 'security', 'policy', 'alert', 'recommendation', 'servicehealth', 'resourcehealth', 'autoscale')
IDP_CATS = ('signinlogs', 'noninteractiveusersigninlogs', 'serviceprincipalsigninlogs', 'managedidentitysigninlogs', 'auditlogs',
            'provisioninglogs', 'microsoftgraphactivitylogs')
GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
GCP_TYPES = [('activity', 'admin activity'), ('data_access', 'data access'), ('system_event', 'system event'), ('policy', 'policy denied')]


def get(d, *path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def utc(text):
    got = parse_time(str(text or ''))
    if not got:
        return None
    t, off, _ = got
    return t - datetime.timedelta(minutes=off) if off else t


def principal_kind(p):
    p = p or ''
    if not p:
        return 'none recorded'
    if p.endswith('.gserviceaccount.com'):
        return 'service account'
    if p.startswith('arn:aws:sts::') and ':assumed-role/' in p:
        return 'assumed role'
    if p.startswith('arn:aws:iam::') and p.endswith(':root'):
        return 'account root'
    if p.startswith('arn:aws:iam::') and ':user/' in p:
        return 'IAM user'
    if p.startswith('arn:aws:iam::') and ':role/' in p:
        return 'role'
    if p.startswith('AWSService:') or p.endswith('.amazonaws.com'):
        return 'cloud service'
    if '@' in p:
        return 'user'
    if GUID.match(p):
        return 'app or managed identity'
    return 'other'


def caller_class(c):
    c = (c or '').strip()
    if not c:
        return 'not recorded'
    if c in ('gce-internal-ip', 'private') or c.endswith(('.googleapis.com', '.amazonaws.com')) or c.startswith('AWS Internal'):
        return 'inside the cloud'
    try:
        a = ipaddress.ip_address(c.split('%')[0])
    except ValueError:
        return 'other'
    if a.is_loopback or a.is_link_local or (not a.is_global and not any(a in n for n in DOC if n.version == a.version)):
        return 'private'                                        # RFC 1918, shared address space, unique local, reserved
    return 'public'


def normalize(r):
    """One dict per record, or None when it is not a kind this reader knows."""
    pp = r.get('protoPayload') if isinstance(r, dict) else None
    if isinstance(pp, dict) and 'AuditLog' in str(pp.get('@type', '')):
        log = str(r.get('logName', ''))
        rtype = next((label for key, label in GCP_TYPES if log.endswith('%2F' + key) or log.endswith('/' + key)), 'other')
        auth = pp.get('authenticationInfo') or {}
        chain = auth.get('serviceAccountDelegationInfo') or []
        return {'kind': 'gcp-audit', 'type': rtype, 'time': utc(r.get('timestamp')),
                'principal': auth.get('principalEmail') or '', 'caller': get(pp, 'requestMetadata', 'callerIp') or '',
                'method': pp.get('methodName') or '', 'service': pp.get('serviceName') or '',
                'status': str(get(pp, 'status', 'code') or 0), 'delegated': bool(chain),
                'sample': None, 'url': ''}
    if isinstance(r, dict) and isinstance(r.get('httpRequest'), dict) and (
            'loadbalancing' in str(get(r, 'jsonPayload', '@type') or '').lower()
            or 'load_balancer' in str(get(r, 'resource', 'type') or '')):
        jp = r.get('jsonPayload') or {}
        hr = r['httpRequest']
        sample = next((jp.get(k) for k in ('sampleRate', 'sample_rate', 'samplingRate') if k in jp), None)
        return {'kind': 'gcp-lb', 'type': 'request', 'time': utc(r.get('timestamp')),
                'principal': '', 'caller': hr.get('remoteIp') or '', 'method': hr.get('requestMethod') or '',
                'service': '', 'status': '' if hr.get('status') is None else str(hr.get('status')), 'delegated': False,
                'detail': jp.get('statusDetails') or '', 'enforced': get(jp, 'enforcedSecurityPolicy', 'outcome') or '',
                'policy': get(jp, 'enforcedSecurityPolicy', 'name') or '',
                'priority': get(jp, 'enforcedSecurityPolicy', 'priority'),
                'preview': get(jp, 'previewSecurityPolicy', 'outcome') or '', 'sample': sample,
                'url': hr.get('requestUrl') or ''}
    if isinstance(r, dict) and str(r.get('category') or '').lower() in AZURE_CATS and 'operationName' in r and 'time' in r:
        claims = get(r, 'identity', 'claims') or {}
        who = (claims.get('http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn') or claims.get('upn')
               or claims.get('appid') or claims.get('http://schemas.microsoft.com/identity/claims/objectidentifier') or r.get('caller') or '')
        return {'kind': 'azure-activity', 'type': str(r.get('category')).lower(), 'time': utc(r.get('time')), 'principal': who,
                'caller': r.get('callerIpAddress') or '', 'method': str(r.get('operationName') or ''),
                'service': str(r.get('resourceId') or '').split('/providers/')[-1].split('/')[0] if '/providers/' in str(r.get('resourceId') or '') else '',
                'status': str(r.get('resultType') or ''), 'delegated': False, 'sample': None, 'url': ''}
    if isinstance(r, dict) and 'eventTimestamp' in r and isinstance(r.get('operationName'), dict):
        claims = r.get('claims') or {}
        op = get(r, 'operationName', 'value') or ''
        return {'kind': 'azure-activity', 'type': str(get(r, 'category', 'value') or 'other').lower(), 'time': utc(r.get('eventTimestamp')),
                'principal': r.get('caller') or claims.get('appid') or '', 'caller': get(r, 'httpRequest', 'clientIpAddress') or '',
                'method': op, 'service': op.split('/')[0], 'status': str(get(r, 'status', 'value') or ''), 'delegated': False,
                'sample': None, 'url': ''}
    if isinstance(r, dict) and 'eventVersion' in r and 'eventName' in r:
        ui = r.get('userIdentity') or {}
        p = ui.get('arn') or ui.get('principalId') or ui.get('invokedBy') or ''
        key = str(ui.get('accessKeyId') or '')
        cat = str(r.get('eventCategory') or ('Management' if r.get('managementEvent', True) else 'Data'))
        return {'kind': 'aws-trail', 'type': cat.lower(), 'time': utc(r.get('eventTime')), 'principal': p,
                'caller': r.get('sourceIPAddress') or '', 'method': r.get('eventName') or '',
                'service': r.get('eventSource') or '', 'status': r.get('errorCode') or 'ok',
                'delegated': bool(get(ui, 'sessionContext', 'sessionIssuer')), 'readonly': r.get('readOnly'),
                'keyprefix': key[:4] if key else 'none', 'sample': None, 'url': ''}
    return None


def records_of(path, bad):
    """Yield raw records from one file; add (path, reason, count) to bad for what could not be read."""
    fh, why = open_text(path)
    if fh is None:
        bad.append((path, why, 1)); return
    with fh:
        head = fh.read(1 << 16)
        first = head.lstrip()[:1]
        if first == '[' or (first == '{' and _is_document(head)):
            if os.path.getsize(path) > MAX_DOC:
                bad.append((path, 'a JSON document larger than %d MB: convert it to JSON lines' % (MAX_DOC >> 20), 1)); return
            try:
                doc = json.loads(head + fh.read())
            except ValueError:
                bad.append((path, 'not valid JSON', 1)); return
            items = doc if isinstance(doc, list) else (doc.get('Records') or doc.get('entries') or doc.get('records') or doc.get('value') or doc.get('items') or [doc])
            for item in items:
                yield item
            return
        n_bad = 0
        for line in (head + fh.read()).splitlines() if os.path.getsize(path) <= MAX_DOC else _lines(head, fh):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except ValueError:
                n_bad += 1
        if n_bad:
            bad.append((path, 'lines that are not JSON', n_bad))


def _lines(head, fh):
    buf = head
    for chunk in iter(lambda: fh.read(1 << 20), ''):
        buf += chunk
        *done, buf = buf.split('\n')
        for line in done:
            yield line
    if buf:
        yield buf


def _is_document(head):
    """A JSON object that spans lines (pretty-printed, or CloudTrail's {"Records": [...]}) rather than JSON lines."""
    s = head.lstrip()
    first_line = s.split('\n', 1)[0].strip()
    if s.startswith('{"Records"') or s.startswith('{ "Records"'):
        return True
    try:
        one = json.loads(first_line)
    except ValueError:
        return True
    # a whole document on one line ({"records": [...]}) rather than the first of many records
    return isinstance(one, dict) and any(isinstance(one.get(k), list) for k in ('Records', 'records', 'value', 'entries', 'items'))


def main(argv):
    ap = argparse.ArgumentParser(add_help=True, description='Profile cloud audit and load-balancer logs (JSON).')
    ap.add_argument('paths', nargs='*')
    ap.add_argument('--names', action='store_true', help='print principal and policy names instead of labels')
    ap.add_argument('--out', help='write one row per record to this CSV file')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.paths:
        ap.print_usage(); return 2
    files = walk(a.paths)
    bad, unknown, idp_seen = [], 0, 0
    kinds, per_file, types = Counter(), Counter(), defaultdict(Counter)
    cov = Cover()
    plabel, pkind, pcount = {}, {}, Counter()
    pcallers = defaultdict(lambda: defaultdict(set))
    deleg, fam, fam_by_kind, status = Counter(), Counter(), defaultdict(Counter), defaultdict(Counter)
    detail, enforced, preview, rules, samples, keyprefix, readonly = Counter(), Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    rlabel = {}
    out = None
    if a.out:
        out_fh = open(a.out, 'w', newline='', encoding='utf-8')
        out = csv_writer(out_fh)
        out.writerow(['time_utc', 'kind', 'record_type', 'principal', 'principal_kind', 'caller_class', 'caller',
                      'service', 'method', 'status', 'delegated', 'status_detail', 'policy_outcome', 'preview_outcome', 'url'])

    def label(table, prefix, v):
        if v not in table:
            table[v] = '%s%d' % (prefix, len(table) + 1)
        return table[v]

    for path in files:
        for raw in records_of(path, bad):
            r = normalize(raw)
            if r is None:
                unknown += 1
                if isinstance(raw, dict) and (str(raw.get('category') or '').lower() in IDP_CATS or 'eventType' in raw
                                              or str(raw.get('kind', '')).startswith('admin#reports') or 'signInEventTypes' in raw
                                              or 'activityDisplayName' in raw):
                    idp_seen += 1
                continue
            kinds[r['kind']] += 1; per_file[path] += 1
            types[r['kind']][r['type']] += 1
            if r['time']:
                cov.add(r['time'])
            p = r['principal']
            if r['kind'] != 'gcp-lb':
                lab = label(plabel, 'P', p) if p else '-'
                pkind[p] = principal_kind(p); pcount[p] += 1
                cc = caller_class(r['caller'])
                pcallers[p][cc].add(r['caller'])
                if r['delegated']:
                    deleg[p] += 1
                for name, rx in FAMILIES:
                    if rx.search(r['method']):
                        fam[name] += 1; fam_by_kind[name][pkind[p]] += 1
                status[r['kind']][r['status']] += 1
                if r['kind'] == 'aws-trail':
                    keyprefix[r['keyprefix'] if r['keyprefix'] in ('AKIA', 'ASIA', 'none') else 'other'] += 1
                    readonly['read-only' if r.get('readonly') in (True, 'true') else 'changes or unknown'] += 1
            else:
                lab = '-'
                cls = 'no reply (0)' if r['status'] == '0' else (r['status'][:1] + 'xx' if r['status'] else 'not recorded')
                status['gcp-lb'][cls] += 1
                detail[r['detail'] or '(none)'] += 1
                enforced[r['enforced'] or '(no policy outcome)'] += 1
                if r['preview']:
                    preview[r['preview']] += 1
                if r['policy']:
                    rules[(r['policy'], r['priority'], r['enforced'])] += 1
                if r['sample'] is not None:
                    samples[str(r['sample'])] += 1
            if out:
                name = p if a.names else lab
                pol = r.get('policy') or ''
                out.writerow([r['time'].strftime('%Y-%m-%d %H:%M:%S') if r['time'] else '', r['kind'], r['type'],
                              name, pkind.get(p, '') if r['kind'] != 'gcp-lb' else '', caller_class(r['caller']),
                              hid(r['caller']) if r['caller'] else '', r['service'], mask(r['method'], 120), r['status'],
                              'yes' if r['delegated'] else '', r.get('detail', ''),
                              ('%s %s' % (r.get('enforced', ''), (pol if a.names else label(rlabel, 'R', pol)) if pol else '')).strip(),
                              r.get('preview', ''), mask_url(r['url'], 200)])
    if out:
        out_fh.close()

    total = sum(kinds.values())
    print('cloud_log_read: %d files, %d records recognized, %d not recognized' % (len(files), total, unknown))
    for k in ('gcp-audit', 'gcp-lb', 'aws-trail', 'azure-activity'):
        if kinds[k]:
            print('  %-15s %s' % (k, format(kinds[k], ',')))
    print('\nCOVERAGE (UTC)')
    for line in cov.lines(what='records'):
        print(line)
    if kinds['gcp-audit']:
        print('\nGOOGLE CLOUD AUDIT RECORD TYPES')
        for _, t in GCP_TYPES:
            print('  %-15s %s' % (t, format(types['gcp-audit'][t], ',') if types['gcp-audit'][t] else 'none held'))
        if not types['gcp-audit']['data access']:
            print('  No data-access records: secret reads, token minting and object reads are not recorded here.\n'
                  '  A secret a compromised identity could read must be treated as exposed; do not write "was read" or "was not read".')
    if kinds['azure-activity']:
        print('\nAZURE ACTIVITY LOG CATEGORIES')
        for t, n in types['azure-activity'].most_common():
            print('  %-15s %s' % (t, format(n, ',')))
        print('  The Activity Log is the control plane only. Key Vault secret reads and storage reads are resource logs,\n'
              '  held only where a diagnostic setting sent them: ask for them, and without them treat readable secrets as exposed.')
    if kinds['aws-trail']:
        print('\nCLOUDTRAIL EVENT CATEGORIES')
        for t, n in types['aws-trail'].most_common():
            print('  %-15s %s' % (t, format(n, ',')))
        if not types['aws-trail']['data']:
            print('  No data events: object reads, function invocations and similar data-plane calls are not recorded here.')
        print('  access keys by prefix: ' + ', '.join('%s %d' % kv for kv in sorted(keyprefix.items())) +
              '  (AKIA long-lived, ASIA temporary: a session-token call is the pivot between them)')
        print('  ' + ', '.join('%s %d' % kv for kv in sorted(readonly.items())))
    if pcount:
        print('\nPRINCIPALS (%d) by records; callers are counted by distinct address, never printed' % len(pcount))
        for p, n in pcount.most_common(25):
            calls = pcallers[p]
            desc = ', '.join('%s %d' % (c, len(v)) for c, v in sorted(calls.items()))
            name = p if a.names else (plabel.get(p) or '-')
            print('  %-6s %-16s %8s records  callers: %s%s' % (name, pkind[p], format(n, ','), desc,
                                                              '  delegated %d' % deleg[p] if deleg[p] else ''))
        if len(pcount) > 25:
            print('  ... %d more principals' % (len(pcount) - 25))
        both = [p for p in pcount if pkind[p] == 'service account' and 'public' in pcallers[p]]
        print('  service accounts with a public caller address: %d%s' % (len(both),
              ' (a token used outside the cloud: check each against the instance it belongs to)' if both else ''))
    if fam:
        print('\nMETHOD FAMILIES (records, by principal kind)')
        for name, _ in FAMILIES:
            if fam[name]:
                print('  %-22s %6d   %s' % (name, fam[name], ', '.join('%s %d' % kv for kv in fam_by_kind[name].most_common())))
    for k in ('gcp-audit', 'aws-trail', 'azure-activity'):
        if status[k]:
            print('\nSTATUS (%s): %s' % (k, ', '.join('%s %d' % kv for kv in status[k].most_common(10))))
    if kinds['gcp-lb']:
        print('\nLOAD BALANCER')
        print('  status classes: ' + ', '.join('%s %d' % kv for kv in sorted(status['gcp-lb'].items())))
        print('  status details (the edge\'s view of the wait, not the server\'s result):')
        for d, n in detail.most_common(12):
            print('    %-48s %s' % (d[:48], format(n, ',')))
        print('  enforced policy outcome: ' + ', '.join('%s %d' % kv for kv in enforced.most_common()))
        if preview:
            print('  preview outcome (logged, not enforced): ' + ', '.join('%s %d' % kv for kv in preview.most_common()))
        if rules:
            print('  rules that decided requests (name, priority, outcome):')
            for (pol, pri, outc), n in rules.most_common(12):
                print('    %-10s priority %-10s %-8s %s' % (pol if a.names else label(rlabel, 'R', pol), pri, outc, format(n, ',')))
        print('  sample rate: ' + (', '.join('%s on %d records' % kv for kv in samples.items()) if samples else
              'not in the records: read logConfig.sampleRate on each backend before counting'))
    if bad or unknown:
        print('\nNOT READ')
        for path, why, n in bad:
            print('  %s: %s (%d)' % (os.path.basename(path), why, n))
        if unknown:
            print('  %d records of a kind this reader does not know (other services, other clouds)' % unknown)
        if idp_seen:
            print('  %d of them look like identity-provider records (Entra, Okta, Google Workspace): read them with idp_log_read.py' % idp_seen)
    return 1 if bad or not total else 0


def self_test():
    sa, user = 'app-runner' + '@example.iam.gserviceaccount.com', 'admin@example.org'   # a made-up account in the real domain form
    def gcp(t, typ, who, ip, method, chain=False):
        return {'timestamp': t, 'logName': 'projects/example-proj/logs/cloudaudit.googleapis.com%2F' + typ,
                'protoPayload': {'@type': 'type.googleapis.com/google.cloud.audit.AuditLog', 'methodName': method,
                                 'serviceName': 'compute.googleapis.com', 'status': {},
                                 'authenticationInfo': dict({'principalEmail': who}, **({'serviceAccountDelegationInfo': [{}]} if chain else {})),
                                 'requestMetadata': {'callerIp': ip}}}
    audit = [gcp('2026-03-03T10:00:00.123456789Z', 'activity', sa, 'gce-internal-ip', 'v1.compute.instances.get'),
             gcp('2026-03-03T10:02:05Z', 'activity', sa, '203.0.113.9', 'google.iam.admin.v1.SetIamPolicy'),
             gcp('2026-03-03T12:00:00Z', 'activity', user, '198.51.100.7', 'v1.compute.disks.createSnapshot', chain=True)]
    lb = [{'timestamp': '2026-03-03T10:00:01Z', 'resource': {'type': 'http_load_balancer'},
           'httpRequest': {'requestMethod': 'POST', 'requestUrl': 'https://edge.example.org/api/enrol?token=abcdef123456', 'status': 0, 'remoteIp': '203.0.113.9'},
           'jsonPayload': {'@type': 'type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry',
                           'statusDetails': 'client_disconnected_before_any_response',
                           'enforcedSecurityPolicy': {'name': 'edge-policy', 'priority': 1000, 'outcome': 'ACCEPT'}}},
          {'timestamp': '2026-03-03T11:00:01Z', 'resource': {'type': 'http_load_balancer'},
           'httpRequest': {'requestMethod': 'POST', 'requestUrl': 'https://edge.example.org/api/enrol', 'status': 403, 'remoteIp': '203.0.113.9'},
           'jsonPayload': {'@type': 'type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry',
                           'statusDetails': 'denied_by_security_policy',
                           'enforcedSecurityPolicy': {'name': 'edge-policy', 'priority': 900, 'outcome': 'DENY'},
                           'previewSecurityPolicy': {'outcome': 'DENY'}}}]
    trail = {'Records': [
        {'eventVersion': '1.10', 'eventTime': '2026-03-03T10:05:00Z', 'eventName': 'GetSecretValue', 'eventSource': 'secretsmanager.amazonaws.com',
         'eventCategory': 'Management', 'readOnly': True, 'sourceIPAddress': '203.0.113.9',
         'userIdentity': {'type': 'AssumedRole', 'arn': 'arn:aws:sts::111122223333:assumed-role/app/i-0abc', 'accessKeyId': 'ASIAEXAMPLEKEY000001',
                          'sessionContext': {'sessionIssuer': {'arn': 'arn:aws:iam::111122223333:role/app'}}}},
        {'eventVersion': '1.10', 'eventTime': '2026-03-03T10:06:00Z', 'eventName': 'GetSessionToken', 'eventSource': 'sts.amazonaws.com',
         'eventCategory': 'Management', 'readOnly': True, 'sourceIPAddress': '198.51.100.7',
         'userIdentity': {'type': 'IAMUser', 'arn': 'arn:aws:iam::111122223333:user/ci', 'accessKeyId': 'AKIAEXAMPLEKEY000002'}}]}
    azure = {'records': [
        {'time': '2026-03-03T11:30:00.0000000Z', 'resourceId': '/SUBSCRIPTIONS/X/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV1',
         'operationName': 'MICROSOFT.KEYVAULT/VAULTS/WRITE', 'category': 'Administrative', 'resultType': 'Success', 'callerIpAddress': '203.0.113.9',
         'identity': {'claims': {'appid': '11111111-2222-3333-4444-555555555555'}}},
        {'time': '2026-03-03T11:31:00Z', 'operationName': 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE', 'category': 'Administrative',
         'resultType': 'Success', 'callerIpAddress': '203.0.113.9', 'identity': {'claims': {'appid': '11111111-2222-3333-4444-555555555555'}}},
        {'time': '2026-03-03T11:32:00Z', 'category': 'SignInLogs', 'operationName': 'Sign-in activity', 'properties': {}}]}
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, 'azure.json'), 'w') as fh:
            json.dump(azure, fh)
        with open(os.path.join(d, 'audit.jsonl'), 'w') as fh:
            fh.write('\n'.join(json.dumps(x) for x in audit) + '\nnot json\n')
        with open(os.path.join(d, 'lb.json'), 'w') as fh:
            json.dump(lb, fh, indent=2)
        with open(os.path.join(d, 'trail.json'), 'w') as fh:
            json.dump(trail, fh)
        table = os.path.join(d, 'out.csv')
        runs = []
        for args in ([d], [d, '--out', table], [d, '--names']):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(args)
            runs.append((rc, buf.getvalue()))
        with open(table, encoding='utf-8') as fh:
            csv_text = fh.read()
    (rc, out), (_, _), (_, named) = runs
    checks = [
        ('all four kinds are recognized, an Entra record is pointed to the other reader',
         '9 records recognized, 1 not recognized' in out and 'azure-activity  2' in out and 'idp_log_read.py' in out),
        ('an Azure role assignment by an app identity is counted', 'IAM policy change           2' in out and 'app or managed identity' in out),
        ('a missing record type is named, with what it means', re.search(r'data access +none held', out) is not None and 'treated as exposed' in out),
        ('a service account used from a public address is counted', 'service accounts with a public caller address: 1' in out),
        ('no principal, policy name or address is printed by default', not any(s in out for s in (sa, user, 'edge-policy', '203.0.113', '198.51.100', 'arn:aws'))),
        ('names appear with --names', sa in named and 'edge-policy' in named),
        ('token minting, secret reads and IAM changes are counted', 'token minting' in out and 'secret read' in out and 'IAM policy change' in out),
        ('temporary and long-lived keys are told apart', 'AKIA 1, ASIA 1' in out),
        ('load-balancer details, outcomes and a missing sample rate are reported',
         'client_disconnected_before_any_response' in out and 'no reply (0) 1' in out and 'DENY 1' in out and 'logConfig.sampleRate' in out),
        ('a nine-digit fraction of a second is read', 'period: 2026-03-03 10:00:00' in out),
        ('a line that is not JSON is reported and sets exit code 1', 'lines that are not JSON (1)' in out and rc == 1),
        ('the table masks query values and holds no address or principal name',
         'abcdef123456' not in csv_text and '203.0.113' not in csv_text and sa not in csv_text and csv_text.count('\n') == 10),
    ]
    bad = [n for n, ok in checks if not ok]
    for n, ok in checks:
        print('ok  ' if ok else 'FAIL', n)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    if bad:
        print(out)
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
