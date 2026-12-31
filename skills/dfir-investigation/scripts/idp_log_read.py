#!/usr/bin/env python3
"""Profile identity-provider logs: Microsoft Entra sign-in and audit logs, the Okta System Log, Google Workspace
activity reports. Standard library only.

Usage: python3 -I idp_log_read.py <file or folder> [...] [--names] [--out table.csv] [--json]
       python3 -I idp_log_read.py --self-test

Reads JSON lines and JSON documents (an array, or an object holding "value", "records" or "items"). Recognizes:

  entra-signin  Entra sign-in logs, from Microsoft Graph (createdDateTime, userPrincipalName, status, signInEventTypes
                or isInteractive) or from a diagnostic setting (category SignInLogs, NonInteractiveUserSignInLogs,
                ServicePrincipalSignInLogs, ManagedIdentitySignInLogs, with the fields under "properties").
  entra-audit   Entra audit logs, from Graph (activityDateTime, activityDisplayName, initiatedBy) or a diagnostic
                setting (category AuditLogs).
  okta          Okta System Log events (published, eventType, actor, client, outcome).
  gws           Google Workspace activity reports from the Admin SDK Reports API (id.applicationName, actor, ipAddress,
                events): one record per event, so an activity with three events counts three.

The profile prints counts only: records per kind, period (UTC), the sign-in types held and missing, sign-in results and
the most common error codes, principals by kind (user, service principal, managed identity, app) with how many
distinct public addresses and countries each signed in from, non-human identities that signed in from a public address,
users who signed in successfully from more than three countries, and audit events in the families an intruder uses
(federation and trust changes, credentials added to apps, consent and permission grants, MFA and sign-in method changes,
password resets, privileged roles, access policy changes, accounts created, sessions revoked). Principals are numbered
(U1, U2) unless --names is given; addresses are never printed. --out writes one row per record with principals labelled
(or named), the address as a class and a label, and the event name.

What these logs cannot show, and the profile says so where it applies:
- Retention is short. Entra keeps sign-in and audit logs 7 days on the free tier and 30 days with P1 or P2, and
  exporting sign-in logs needs P1 or higher. Okta keeps the System Log 90 days; Google Workspace generally 6 months.
  Anything older than the first record held is gone unless it was exported: say so.
- Entra writes four kinds of sign-in to separate logs. A missing kind means it was not exported, not that none happened.
- A sign-in record shows a token being issued, not every use of it. A stolen token or session cookie used later appears
  in the logs of the service it is used against, and sometimes nowhere.
- Managed identity sign-ins carry no IP address: Microsoft leaves it out because the request starts inside Azure. Where
  a managed identity acted from is a question for the target resource's own logs and the Activity Log, not this one.
- A public address on a non-human identity's sign-in is not by itself a stolen credential: match it to the workload's
  own external, NAT or egress address first.

Time: a stamp with a zone or offset is converted to UTC; one with none is shown as written and counted.
--json prints, in place of the report, one JSON object (schema outpace-result/1) for a program to read: execution
(did it run, and the exit code), coverage (files, period, what was not read or is absent), observations (counts) and
limits (what these records cannot show), kept apart. It names no principal, address or file.
Exit code 0: every file and line read and every record recognized. 1: a file, folder or line could not be read, or no
record was recognized. 3: everything was read but some records were of a kind this reader does not know, or carried no
time zone (partial: read the NOT READ section). 2: usage. Read the coverage, not only the exit code.
"""
import sys, os, re, json, argparse, tempfile, contextlib, io
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import walk, Cover, hid, result, not_read
from mask import mask, csv_writer
from cloud_log_read import records_of, caller_class, utc, get, ZONELESS

SIGNIN_CATS = {'signinlogs': 'interactive user', 'noninteractiveusersigninlogs': 'non-interactive user',
               'serviceprincipalsigninlogs': 'service principal', 'managedidentitysigninlogs': 'managed identity'}
EVENT_TYPES = {'interactiveuser': 'interactive user', 'noninteractiveuser': 'non-interactive user',
               'serviceprincipal': 'service principal', 'managedidentity': 'managed identity'}
FAMILIES = [
    ('federation or trust change', r'set domain authentication|set federation settings|add unverified domain|system\.idp\.lifecycle|_sso_|sso_profile|saml'),
    ('credential added to an app', r'add service principal credentials|update application.{0,6}certificates|application\.lifecycle\.create|app\.oauth2\.client.{0,20}(secret|key)'),
    ('consent or permission grant', r'consent to application|add delegated permission grant|add app role assignment to service principal|app\.oauth2\.as\.consent|^authorize$'),
    ('MFA or sign-in method change', r'security info|authentication method|strongauthentication|user\.mfa\.factor|2sv|two_step'),
    ('password reset', r'reset password|reset user password|change user password|user\.account\.reset_password|password_change|change_password'),
    ('privileged role granted', r'add member to role|add eligible member to role|privilege\.grant|assign_role|grant_admin_privilege|add_privilege'),
    ('access policy changed', r'conditional access policy|policy\.lifecycle\.(update|deactivate|delete)|policy\.rule\.(update|deactivate|delete)'),
    ('account created or re-enabled', r'^add user$|user\.lifecycle\.(create|activate|reactivate|unsuspend)|create_user|unsuspend'),
    ('session or token revoked', r'revoke|session\.clear|invalidate'),
]
FAMILIES = [(n, re.compile(p, re.I)) for n, p in FAMILIES]
RETENTION = {'entra-signin': 'Entra keeps sign-in logs 7 days (free) or 30 days (P1, P2)',
             'entra-audit': 'Entra keeps audit logs 7 days (free) or 30 days (P1, P2)',
             'okta': 'Okta keeps the System Log 90 days', 'gws': 'Google Workspace keeps most activity reports about 6 months'}
NON_HUMAN = ('service principal', 'managed identity', 'app', 'system')


def entra_signin(r):
    cat = str(r.get('category') or '').lower()
    if cat in SIGNIN_CATS:
        p = r.get('properties') or {}
        typ, t = SIGNIN_CATS[cat], r.get('time') or p.get('createdDateTime')
    elif 'createdDateTime' in r and isinstance(r.get('status'), dict) and ('userPrincipalName' in r or 'servicePrincipalName' in r or 'appId' in r):
        p = r
        ev = [str(x).lower() for x in (r.get('signInEventTypes') or [])]
        typ = EVENT_TYPES.get(ev[0], ev[0]) if ev else ({True: 'interactive user', False: 'non-interactive user'}.get(r.get('isInteractive'), 'user, type not given'))
        t = r.get('createdDateTime')
    else:
        return None
    who = p.get('userPrincipalName') or p.get('servicePrincipalName') or p.get('servicePrincipalId') or p.get('appId') or ''
    kind = typ if typ in ('service principal', 'managed identity') else 'user'
    code = str(get(p, 'status', 'errorCode') if get(p, 'status', 'errorCode') is not None else (r.get('resultType') or ''))
    return {'kind': 'entra-signin', 'type': typ, 'time': utc(t), 'principal': who, 'pkind': kind,
            'ip': p.get('ipAddress') or r.get('callerIpAddress') or '', 'country': get(p, 'location', 'countryOrRegion') or '',
            'event': 'sign-in', 'app': p.get('appDisplayName') or p.get('resourceDisplayName') or '',
            'result': 'success' if code == '0' else ('not recorded' if code in ('', 'None') else 'failure'),
            'code': code, 'signin': True}


def entra_audit(r):
    if str(r.get('category') or '').lower() == 'auditlogs' and isinstance(r.get('properties'), dict):
        p, t = r['properties'], r.get('time')
        name = p.get('activityDisplayName') or r.get('operationName') or ''
        result = str(p.get('result') or r.get('resultType') or '')
    elif 'activityDisplayName' in r and 'activityDateTime' in r:
        p, t, name, result = r, r.get('activityDateTime'), r.get('activityDisplayName') or '', str(r.get('result') or '')
    else:
        return None
    ib = p.get('initiatedBy') or {}
    user, app = ib.get('user') or {}, ib.get('app') or {}
    who = user.get('userPrincipalName') or app.get('displayName') or app.get('servicePrincipalId') or ''
    return {'kind': 'entra-audit', 'type': str(p.get('category') or 'other'), 'time': utc(t), 'principal': who,
            'pkind': 'user' if user.get('userPrincipalName') else ('app' if who else 'none recorded'),
            'ip': user.get('ipAddress') or '', 'country': '', 'event': name, 'app': '',
            'result': 'success' if result.lower() in ('success', '0') else (result.lower() or 'not recorded'), 'code': '', 'signin': False}


def okta(r):
    if not ('eventType' in r and 'published' in r and isinstance(r.get('actor'), dict)):
        return None
    a = r['actor']
    atype = str(a.get('type') or '').lower()
    kind = 'user' if atype == 'user' else ('system' if 'system' in atype else 'app')
    ev = str(r.get('eventType') or '')
    res = str(get(r, 'outcome', 'result') or '').lower()
    return {'kind': 'okta', 'type': ev.split('.')[0], 'time': utc(r.get('published')), 'principal': a.get('alternateId') or a.get('id') or '',
            'pkind': kind, 'ip': get(r, 'client', 'ipAddress') or '', 'country': get(r, 'client', 'geographicalContext', 'country') or '',
            'event': ev, 'app': '', 'result': 'success' if res in ('success', 'allow') else (res or 'not recorded'), 'code': '',
            'signin': ev == 'user.session.start'}


def gws(r):
    if not (isinstance(r.get('id'), dict) and 'applicationName' in r['id'] and isinstance(r.get('events'), list)):
        return None
    appname = str(r['id'].get('applicationName') or '')
    actor = r.get('actor') or {}
    who = actor.get('email') or actor.get('profileId') or ''
    kind = 'user' if (actor.get('callerType') or 'USER').upper() == 'USER' and who else 'app'
    out = []
    for e in r['events']:
        name = str(e.get('name') or '')
        signin = appname == 'login' and name.startswith('login_') and name in ('login_success', 'login_failure', 'login_verification')
        out.append({'kind': 'gws', 'type': appname, 'time': utc(r['id'].get('time')), 'principal': who, 'pkind': kind,
                    'ip': r.get('ipAddress') or '', 'country': '', 'event': name, 'app': appname,
                    'result': 'failure' if name.endswith('failure') else 'success' if signin else 'recorded', 'code': '',
                    'signin': signin})
    return out


def normalize(r):
    if not isinstance(r, dict):
        return []
    for f in (entra_signin, entra_audit, okta):
        got = f(r)
        if got:
            return [got]
    return gws(r) or []


def main(argv):
    ap = argparse.ArgumentParser(description='Profile Entra, Okta and Google Workspace logs (JSON).')
    ap.add_argument('paths', nargs='*')
    ap.add_argument('--names', action='store_true', help='print principal names instead of labels')
    ap.add_argument('--out', help='write one row per record to this CSV file')
    ap.add_argument('--json', action='store_true', help='print a JSON summary (execution, observations, coverage) instead of the text report')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.paths:
        if a.json:
            print(json.dumps(result('idp_log_read', 2), indent=2))
            return 2
        ap.print_usage(); return 2
    if not a.json:
        return _profile(a)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc, summary = _profile(a, want=True)
    print(json.dumps(result('idp_log_read', rc, *summary), indent=2))
    return rc


def _profile(a, want=False):
    skipped = []
    files = walk(a.paths, skipped)
    bad, unknown = [(path, why, 1) for path, why in skipped], 0
    ZONELESS[0] = 0
    kinds, firsts, types = Counter(), {}, defaultdict(Counter)
    cov = Cover()
    label, pkind = {}, {}
    pstat = defaultdict(lambda: {'signins': 0, 'ok': 0, 'pub': set(), 'countries': set(), 'ok_countries': set(), 'events': 0})
    results, codes, fam, fam_src = defaultdict(Counter), Counter(), Counter(), defaultdict(Counter)
    out = None
    if a.out:
        out_fh = open(a.out, 'w', newline='', encoding='utf-8')
        out = csv_writer(out_fh)
        out.writerow(['time_utc', 'kind', 'type', 'principal', 'principal_kind', 'address_class', 'address', 'country',
                      'app', 'event', 'result'])
    for path in files:
        for raw in records_of(path, bad):
            recs = normalize(raw)
            if not recs:
                unknown += 1; continue
            for r in recs:
                k = r['kind']
                kinds[k] += 1; types[k][r['type']] += 1
                if r['time']:
                    cov.add(r['time'])
                    if k not in firsts or r['time'] < firsts[k]:
                        firsts[k] = r['time']
                p = r['principal']
                if p and p not in label:
                    label[p] = 'U%d' % (len(label) + 1)
                pkind[p] = r['pkind']
                st = pstat[p]
                cls = caller_class(r['ip'])
                if r['signin']:
                    st['signins'] += 1
                    results[k + ' ' + r['type']][r['result']] += 1
                    if r['result'] != 'success' and r['code']:
                        codes[r['code']] += 1
                    if cls == 'public':
                        st['pub'].add(r['ip'])
                    if r['country']:
                        st['countries'].add(r['country'])
                    if r['result'] == 'success':
                        st['ok'] += 1
                        if r['country']:
                            st['ok_countries'].add(r['country'])
                else:
                    st['events'] += 1
                    for name, rx in FAMILIES:
                        if rx.search(r['event']):
                            fam[name] += 1; fam_src[name][k] += 1
                if out:
                    out.writerow([r['time'].strftime('%Y-%m-%d %H:%M:%S') if r['time'] else '', k, r['type'],
                                  (p if a.names else label.get(p, '-')), r['pkind'], cls, hid(r['ip']) if r['ip'] else '',
                                  r['country'], mask(r['app'], 80), mask(r['event'], 120), r['result']])
    if out:
        out_fh.close()

    total = sum(kinds.values())
    print('idp_log_read: %d files, %d records recognized, %d not recognized' % (len(files), total, unknown))
    for k in ('entra-signin', 'entra-audit', 'okta', 'gws'):
        if kinds[k]:
            print('  %-13s %s' % (k, format(kinds[k], ',')))
    print('\nCOVERAGE (UTC)')
    for line in cov.lines(what='records'):
        print(line)
    if ZONELESS[0]:
        print('  %d records carry no time zone in their stamp: shown as written, not converted; their zone is unknown' % ZONELESS[0])
    print('\nRETENTION: what is older than the first record held is gone unless it was exported')
    for k in ('entra-signin', 'entra-audit', 'okta', 'gws'):
        if kinds[k]:
            print('  %-13s first record %s. %s.' % (k, firsts[k].strftime('%Y-%m-%d %H:%M') if k in firsts else 'with no time', RETENTION[k]))
    if kinds['entra-signin']:
        print('\nENTRA SIGN-IN TYPES')
        for t in ('interactive user', 'non-interactive user', 'service principal', 'managed identity'):
            n = types['entra-signin'][t]
            print('  %-22s %s' % (t, format(n, ',') if n else 'none held: not exported, which is not the same as none'))
        other = sum(n for t, n in types['entra-signin'].items() if t not in SIGNIN_CATS.values())
        if other:
            print('  %-22s %s' % ('type not given', format(other, ',')))
    if results:
        print('\nSIGN-IN RESULTS')
        for k, c in sorted(results.items()):
            print('  %-36s %s' % (k, ', '.join('%s %d' % kv for kv in c.most_common())))
        if codes:
            print('  most common failure codes: ' + ', '.join('%s %d' % kv for kv in codes.most_common(8)))
    if pstat:
        print('\nPRINCIPALS (%d) by records; addresses are counted, never printed' % len([p for p in pstat if p]))
        rows = sorted(((p, s) for p, s in pstat.items() if p), key=lambda x: -(x[1]['signins'] + x[1]['events']))
        for p, s in rows[:25]:
            print('  %-6s %-20s sign-ins %6d (succeeded %d)  public addresses %3d  countries %2d  other events %d'
                  % (p if a.names else label[p], pkind[p], s['signins'], s['ok'], len(s['pub']), len(s['countries']), s['events']))
        if len(rows) > 25:
            print('  ... %d more principals' % (len(rows) - 25))
        nh = [p for p, s in rows if pkind[p] in NON_HUMAN and s['pub']]
        many = [p for p, s in rows if pkind[p] == 'user' and len(s['ok_countries']) > 3]
        print('  non-human identities that signed in from a public address: %d%s' % (len(nh), (' (' + ', '.join((p if a.names else label[p]) for p in nh[:10]) + ')') if nh else ''))
        if nh:
            print('    unexplained until matched to the workload\'s own external, NAT or egress address; not by itself a stolen credential')
        if types['entra-signin']['managed identity']:
            print('  managed identity sign-ins carry no IP address: read the target resource\'s logs and the Activity Log for where they acted from')
        print('  users who signed in successfully from more than three countries: %d%s' % (len(many), (' (' + ', '.join((p if a.names else label[p]) for p in many[:10]) + ')') if many else ''))
    if fam:
        print('\nAUDIT EVENTS AN INTRUDER USES (records, by source)')
        for name, _ in FAMILIES:
            if fam[name]:
                print('  %-32s %5d   %s' % (name, fam[name], ', '.join('%s %d' % kv for kv in fam_src[name].most_common())))
    elif total:
        print('\nAUDIT EVENTS AN INTRUDER USES: none in the records held')
    if bad or unknown:
        print('\nNOT READ')
        for path, why, n in bad:
            print('  %s: %s (%d)' % (os.path.basename(path), why, n))
        if unknown:
            print('  %d records of a kind this reader does not know (cloud audit logs go to cloud_log_read.py)' % unknown)
    rc = 1 if bad or not total else (3 if unknown or ZONELESS[0] else 0)
    if not want:
        return rc
    rows = [(p, s) for p, s in pstat.items() if p]
    coverage = {'files': len(files), 'records_recognized': total, 'records_not_recognized': unknown,
                'records_without_time_zone': ZONELESS[0],
                'first_utc': cov.first.strftime('%Y-%m-%dT%H:%M:%S') if cov.first else None,
                'last_utc': cov.last.strftime('%Y-%m-%dT%H:%M:%S') if cov.last else None,
                'records_per_day': dict(cov.per_day()),
                'first_record_by_kind': {k: t.strftime('%Y-%m-%dT%H:%M:%S') for k, t in firsts.items()},
                'not_read': not_read(bad)}
    if kinds['entra-signin']:
        coverage['entra_signin_types_absent'] = [t for t in ('interactive user', 'non-interactive user', 'service principal', 'managed identity')
                                                 if not types['entra-signin'][t]]
    observations = {'records_by_kind': dict(kinds), 'signin_results': {k: dict(v) for k, v in results.items()},
                    'failure_codes': dict(codes.most_common(8)), 'principals': len(rows),
                    'non_human_signins_from_public_address': len([p for p, s in rows if pkind[p] in NON_HUMAN and s['pub']]),
                    'users_succeeding_from_more_than_three_countries': len([p for p, s in rows if pkind[p] == 'user' and len(s['ok_countries']) > 3]),
                    'intruder_audit_events': {n: {'records': fam[n], 'by_source': dict(fam_src[n])} for n, _ in FAMILIES if fam[n]}}
    limits = ['%s: %s' % (k, RETENTION[k]) for k in ('entra-signin', 'entra-audit', 'okta', 'gws') if kinds[k]]
    if coverage.get('entra_signin_types_absent'):
        limits.append('Entra sign-in types not held (not exported, which is not the same as none): ' + ', '.join(coverage['entra_signin_types_absent']))
    if ZONELESS[0]:
        limits.append('some stamps carry no time zone: do not order them precisely against other sources')
    return rc, (coverage, observations, limits)


def self_test():
    alice, bob = 'alice@example.org', 'bob@example.com'
    sp = 'deploy-app'
    entra_diag = {'records': [
        {'time': '2026-03-03T09:00:00Z', 'category': 'SignInLogs', 'properties': {'userPrincipalName': alice, 'ipAddress': '203.0.113.9',
         'status': {'errorCode': 0}, 'location': {'countryOrRegion': 'XA'}, 'appDisplayName': 'Azure Portal'}},
        {'time': '2026-03-03T09:05:00Z', 'category': 'SignInLogs', 'properties': {'userPrincipalName': alice, 'ipAddress': '198.51.100.7',
         'status': {'errorCode': 50126}, 'location': {'countryOrRegion': 'XB'}}},
        {'time': '2026-03-03T09:10:00Z', 'category': 'ServicePrincipalSignInLogs', 'properties': {'servicePrincipalName': sp,
         'ipAddress': '203.0.113.9', 'status': {'errorCode': 0}}},
        {'time': '2026-03-03T09:11:00Z', 'category': 'ManagedIdentitySignInLogs', 'properties': {'servicePrincipalId': '11111111-2222-3333-4444-555555555555',
         'status': {'errorCode': 0}}}]}
    entra_graph = {'value': [
        {'activityDateTime': '2026-03-03T09:20:00Z', 'activityDisplayName': 'Add service principal credentials', 'category': 'ApplicationManagement',
         'result': 'success', 'initiatedBy': {'user': {'userPrincipalName': alice, 'ipAddress': '203.0.113.9'}}},
        {'activityDateTime': '2026-03-03T09:21:00Z', 'activityDisplayName': 'Consent to application', 'category': 'ApplicationManagement',
         'result': 'success', 'initiatedBy': {'user': {'userPrincipalName': alice}}}]}
    okta_log = [
        {'published': '2026-03-03T10:00:00.000Z', 'eventType': 'user.session.start', 'actor': {'type': 'User', 'alternateId': bob},
         'client': {'ipAddress': '203.0.113.20', 'geographicalContext': {'country': 'XC'}}, 'outcome': {'result': 'SUCCESS'}},
        {'published': '2026-03-03T10:02:00.000Z', 'eventType': 'user.mfa.factor.reset_all', 'actor': {'type': 'User', 'alternateId': bob},
         'client': {'ipAddress': '203.0.113.20'}, 'outcome': {'result': 'SUCCESS'}}]
    gws_items = {'kind': 'admin#reports#activities', 'items': [
        {'kind': 'admin#reports#activity', 'id': {'time': '2026-03-03T11:00:00.000Z', 'applicationName': 'login'},
         'actor': {'email': bob, 'callerType': 'USER'}, 'ipAddress': '203.0.113.20', 'events': [{'type': 'login', 'name': 'login_success'}]},
        {'kind': 'admin#reports#activity', 'id': {'time': '2026-03-03T11:01:00.000Z', 'applicationName': 'token'},
         'actor': {'email': bob, 'callerType': 'USER'}, 'ipAddress': '203.0.113.20', 'events': [{'type': 'auth', 'name': 'authorize'}]},
        {'kind': 'admin#reports#activity', 'id': {'time': '2026-03-03T11:02:00.000Z', 'applicationName': 'admin'},
         'actor': {'email': bob, 'callerType': 'USER'}, 'ipAddress': '203.0.113.20',
         'events': [{'type': 'DELEGATED_ADMIN_SETTINGS', 'name': 'ASSIGN_ROLE'}, {'type': 'USER_SETTINGS', 'name': 'CREATE_USER'}]}]}
    with tempfile.TemporaryDirectory() as d:
        for name, doc in (('entra.json', entra_diag), ('audit.json', entra_graph), ('okta.json', okta_log), ('gws.json', gws_items)):
            with open(os.path.join(d, name), 'w') as fh:
                json.dump(doc, fh, indent=1 if name == 'okta.json' else None)
        with open(os.path.join(d, 'broken.jsonl'), 'w') as fh:
            fh.write('{"eventType": "user.session.start", "published": "2026-03-03T12:00:00Z", "actor": {"type": "User", "alternateId": "x@example.net"}}\n{oops\n')
        table = os.path.join(d, 'out.csv')
        runs = []
        for args in ([d], [d, '--out', table], [d, '--names'], [d, '--json']):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(args)
            runs.append((rc, buf.getvalue()))
        with open(table, encoding='utf-8') as fh:
            csv_text = fh.read()
        part = os.path.join(d, 'partial'); os.mkdir(part)
        with open(os.path.join(part, 'mixed.jsonl'), 'w') as fh:
            fh.write(json.dumps(dict(okta_log[0], published='2026-03-03T10:00:00')) + '\n' + json.dumps({'other': 'tool'}) + '\n')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            part_rc = main([part])
        part_out = buf.getvalue()
    (rc, out), _, (_, named), (jrc, jtext) = runs
    try:
        js = json.loads(jtext)
    except ValueError:
        js = {}
    checks = [
        ('--json prints one JSON summary with execution, coverage and observations kept apart, and the same exit code',
         js.get('schema') == 'outpace-result/1' and js.get('execution', {}).get('exit_code') == rc == jrc
         and js.get('observations', {}).get('records_by_kind', {}).get('okta') == 3
         and 'non-interactive user' in js.get('coverage', {}).get('entra_signin_types_absent', [])
         and js['coverage']['not_read'][0]['count'] == 1),
        ('--json prints no name, file name or address', not any(s in jtext for s in (alice, bob, sp, '203.0.113', '198.51.100', 'broken.jsonl'))),
        ('Entra (diagnostic and Graph), Okta and Workspace records are recognized',
         'entra-signin  4' in out and 'entra-audit   2' in out and 'okta          3' in out and 'gws           4' in out),
        ('a missing Entra sign-in type is named as not exported', re.search(r'non-interactive user +none held: not exported', out) is not None),
        ('a service principal signing in from a public address is flagged', 'non-human identities that signed in from a public address: 1' in out),
        ('failures and their codes are counted', 'failure 1' in out and '50126 1' in out),
        ('intruder audit events are counted across sources',
         all(s in out for s in ('credential added to an app', 'consent or permission grant', 'MFA or sign-in method change',
                                'privileged role granted', 'account created or re-enabled'))
         and re.search(r'consent or permission grant +2', out) is not None),
        ('retention limits are stated with the first record held', 'Entra keeps sign-in logs 7 days' in out and 'Okta keeps the System Log 90 days' in out),
        ('no name or address is printed by default', not any(s in out for s in (alice, bob, sp, '203.0.113', '198.51.100'))),
        ('names appear with --names', alice in named and sp in named),
        ('a public address on a non-human sign-in is not called theft', 'not by itself a stolen credential' in out),
        ('managed identity sign-ins are said to carry no address', 'managed identity sign-ins carry no IP address' in out),
        ('an unknown record and a stamp with no zone give the partial exit code 3',
         part_rc == 3 and '1 records carry no time zone' in part_out),
        ('a line that is not JSON is reported and sets exit code 1', 'lines that are not JSON (1)' in out and rc == 1),
        ('the table holds labels and address classes, not names or addresses',
         alice not in csv_text and '203.0.113' not in csv_text and csv_text.count('\n') == 14),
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
