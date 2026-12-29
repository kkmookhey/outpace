#!/usr/bin/env python3
"""Read Azure web application firewall logs (Application Gateway; Front Door by column name): a profile by default, one
masked row per request on request. Standard library only.

Usage: python3 -I azure_waf_read.py <file or folder> [...] [--names] [--out requests.csv]
       python3 -I azure_waf_read.py --self-test

It reads CSV and .xlsx exports and JSON (one record per line, or a document with a "records" list), and finds columns
by name in the three forms these logs come in: AzureDiagnostics (transactionId_g, action_s ...), the resource-specific
table (TransactionId, Action ...) and the native JSON with a properties object.

Counting unit: the log has one LINE per rule that matched, so one request gives several lines. Count requests, which are
transaction IDs. Each request gets one final action:
  Blocked        any line of the request says blocked
  Allowed        a custom rule allowed it. Evaluation stops there, so the managed rules never inspected the request
  Matched only   rules matched or detected and nothing blocked: the request went on to the application
A line is written only when a rule matched. A request that matched nothing is not in this log at all, so "no line" never
means "no request": use the gateway access log or the web server log for those.

Time: UTC. Lines of one request can differ by a few milliseconds; first and last are both kept.

The profile prints counts only: lines, requests, the final-action mix, managed rule IDs, how many custom rules allowed or
blocked, and the policy mode when the log gives it. Host names and custom rule names are listed only with --names.
--out writes one row per request with the URI and the matched data masked. It holds client addresses: keep it with the
evidence. Matched data can hold whatever the client sent, including passwords; masking is a help, not a guarantee.

As a library (values are raw: mask before printing):

    from azure_waf_read import iter_lines, iter_transactions
    for r in iter_lines(path, stats):             # time, tx, client, host, uri, rule, ruleset, action, message, detail,
        ...                                       # detailmsg, mode, category, file, n
    for t in iter_transactions(paths, stats):     # id, first, last, client, host, uri, rules, custom [(rule, action)],
        ...                                       # actions, final, messages, data, lines, mode

Limits: checked against Application Gateway exports. Front Door logs are read through the same column lookup but were
not checked against a real export: confirm the first counts by hand. A line with no transaction ID is grouped with
lines of the same time stamp, client and URI, and counted: request counts are then approximate, because two requests
in the same instant from one client to one URI count as one.
Exit code 0: all files read. 1: a file could not be read. 2: usage.
"""
import sys, os, re, csv, io, json, argparse, tempfile, contextlib
from collections import Counter, OrderedDict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import open_text, walk, parse_time, Cover
from mask import mask, mask_payload, csv_writer
csv.field_size_limit(10 ** 9)

ALT = OrderedDict([
    ('time', ('timestamp', 'time', 'timegenerated')), ('tx', ('transactionid', 'trackingreference')),
    ('client', ('clientip', 'socketip')), ('host', ('hostname', 'host')), ('uri', ('requesturi',)),
    ('rule', ('ruleid', 'rulename')), ('ruleset', ('rulesettype',)), ('action', ('action',)),
    ('message', ('message', 'detailsmsg')), ('detail', ('detailsdata', 'detaileddata', 'detailsmatches')),
    ('detailmsg', ('detailsmessage', 'detailedmessage')), ('mode', ('policymode',)), ('category', ('category',))])
MANAGED = re.compile(r'(?i)^(\d+$|microsoft[_.]|defaultruleset|botmanager)')
COLS = ['first', 'last', 'client', 'host', 'uri', 'final', 'managed_rules', 'custom_rules', 'lines', 'messages', 'matched_data']


def norm(h):
    h = re.sub(r'(?i)^properties[._]', '', (h or '').strip())
    return re.sub(r'[^a-z0-9]', '', re.sub(r'_[sgdtb]$', '', h).lower())


def _index(header):
    """Field -> every column that can hold it, best name first. A combined export has the same name twice
    (transactionId_g and transactionId_s, say) with only one of them filled, so a row takes the first non-empty."""
    keys = [norm(h) for h in header]
    idx = {f: [i for a in alts for i, k in enumerate(keys) if k == a] for f, alts in ALT.items()}
    return {f: c for f, c in idx.items() if c}


def _take(idx, row):
    return {f: next((row[i] for i in c if i < len(row) and row[i] != ''), '') for f, c in idx.items()}


def _text(v):
    return v if isinstance(v, str) else ('' if v is None else json.dumps(v) if isinstance(v, (list, dict)) else str(v))


def _from_json(o):
    d = {}
    for k, v in (o.items() if isinstance(o, dict) else ()):
        if k == 'properties' and isinstance(v, dict):
            for k2, v2 in v.items():
                if k2 == 'details' and isinstance(v2, dict):
                    d.update(('details' + norm(k3), v3) for k3, v3 in v2.items())
                else:
                    d[norm(k2)] = v2
        else:
            d.setdefault(norm(k), v)
    return {f: next((_text(d[a]) for a in alts if d.get(a) not in (None, '')), '') for f, alts in ALT.items()}


def _rows(path, stats):
    """Yield (record, row number) for every data row of a CSV, workbook or JSON file."""
    if path.lower().endswith('.xlsx'):
        from xlsx_read import sheet_names, iter_rows
        for sh in sheet_names(path):
            it = iter_rows(path, sh, iso_dates=True); idx = _index(next(it, None) or [])
            if 'action' not in idx and 'rule' not in idx:
                stats['sheets_skipped'] += 1
                continue
            for n, row in enumerate(it, 2):
                yield _take(idx, row), n
        return
    fh, why = open_text(path, newline='')
    if fh is None:
        raise OSError(why)
    with fh:
        head = fh.readline()
        if head.lstrip().startswith(('{', '[')):
            try:
                objs = [json.loads(head)]
                for line in fh:
                    line = line.strip().rstrip(',')
                    if line:
                        try:
                            objs.append(json.loads(line))
                        except ValueError:
                            stats['unparsed'] += 1
            except ValueError:                                   # not one record per line: read it as one document
                try:
                    objs = [json.loads(head + fh.read())]
                except ValueError:
                    raise OSError('not valid JSON')
            n = 0
            for o in objs:
                recs = o.get('records') if isinstance(o, dict) and isinstance(o.get('records'), list) else (o if isinstance(o, list) else [o])
                for rec in recs:
                    n += 1
                    yield _from_json(rec), n
            return
        idx = _index(next(csv.reader([head]), []))
        if 'action' not in idx and 'rule' not in idx:
            raise OSError('no rule or action column found')
        for n, row in enumerate(csv.reader(fh), 2):
            yield _take(idx, row), n


def iter_lines(path, stats=None):
    """Yield one dict per firewall log line. stats receives 'other_category', 'not_waf', 'unparsed', 'sheets_skipped'."""
    stats = stats if stats is not None else Counter()
    for rec, n in _rows(path, stats):
        cat = rec.get('category', '')
        if cat and 'firewall' not in cat.lower():
            stats['other_category'] += 1
            continue
        if not rec.get('rule') and not rec.get('action'):
            stats['not_waf'] += 1
            continue
        r = {f: (rec.get(f) or '') for f in ALT}
        r['file'] = path; r['n'] = n
        yield r


def iter_transactions(paths, stats=None):
    """Group lines into requests. Yields one dict per transaction, in order of first appearance."""
    stats = stats if stats is not None else Counter()
    tx = OrderedDict()
    for p in paths:
        try:
            for r in iter_lines(p, stats):
                stats['lines'] += 1
                k = r['tx']
                if not k:
                    stats['no_tx'] += 1
                    k = '|'.join((r['time'], r['client'], r['uri']))
                t = tx.get(k)
                if t is None:
                    t = tx[k] = dict(id=r['tx'], first=r['time'], last=r['time'], client=r['client'], host=r['host'].split(':')[0].lower(),
                                     uri=r['uri'], rules=[], custom=[], actions=set(), messages=[], data='', lines=0, mode=r['mode'])
                t['lines'] += 1
                if r['time'] and (not t['first'] or r['time'] < t['first']):
                    t['first'] = r['time']
                if r['time'] > t['last']:
                    t['last'] = r['time']
                act = r['action'].strip(); rid = r['rule'].strip()
                t['actions'].add(act)
                if r['ruleset'].lower().startswith('custom') or (rid and not MANAGED.match(rid)):
                    if (rid, act) not in t['custom']:
                        t['custom'].append((rid, act))
                elif rid and rid not in t['rules']:
                    t['rules'].append(rid)
                m = r['message']
                if m and not m.startswith('Inbound Anomaly') and m not in t['messages'] and len(t['messages']) < 4:
                    t['messages'].append(m)
                if len(r['detail']) > len(t['data']):
                    t['data'] = r['detail']
                t['mode'] = t['mode'] or r['mode']
            stats['files'] += 1
        except OSError as e:
            stats.setdefault('unread', []).append((p, str(e)))
    for t in tx.values():
        low = {a.lower() for a in t['actions']} - {''}
        t['final'] = ('Blocked' if any(a.startswith('block') for a in low) else 'Allowed' if any(a.startswith('allow') for a in low)
                      else 'Challenged' if low & {'redirect', 'jschallenge', 'captcha'} else 'Matched only' if low else 'No action logged')
        t['actions'] = sorted(t['actions'])
        yield t


def report(files, a):
    st = Counter(); cov = Cover(); final = Counter(); rules = Counter(); custom = Counter(); hosts = Counter(); modes = Counter(); n = written = 0
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(COLS)
    for t in iter_transactions(files, st):
        n += 1
        final[t['final']] += 1; hosts[t['host']] += 1
        when = parse_time(t['first'])
        if when:
            cov.add(when[0])
        for r in t['rules']:
            rules[r] += 1
        for name, act in t['custom']:
            custom[(name, act)] += 1
        if t['mode']:
            modes[t['mode']] += 1
        if w:
            w.writerow([t['first'], t['last'], t['client'], t['host'], mask_payload(t['uri'], 400), t['final'], ' '.join(t['rules']),
                        ' '.join('%s:%s' % c for c in t['custom']) if a.names else str(len(t['custom'])), t['lines'],
                        mask(' | '.join(t['messages']), 300), mask_payload(t['data'], 300)])
            written += 1
    if out:
        out.close()
    unread = st.get('unread', [])
    print('Azure WAF log: %d files read, %s lines, %s requests (transactions)' % (st['files'], format(st['lines'], ','), format(n, ',')))
    print('  one line per rule match: count requests, not lines. A request that matched no rule is NOT in this log')
    skipped = [(k, lab) for k, lab in (('no_tx', 'lines without a transaction ID (grouped by time stamp, client and URI: request counts are approximate)'),
                                       ('other_category', 'rows of another log category left out'), ('not_waf', 'rows with no rule and no action left out'),
                                       ('unparsed', 'lines that were not valid JSON'), ('sheets_skipped', 'sheets without a rule or action column')) if st[k]]
    for k, lab in skipped:
        print('  %s: %s' % (lab, format(st[k], ',')))
    print('  times are UTC')
    for line in cov.lines(what='requests'):
        print(line)
    order = ['Blocked', 'Matched only', 'Allowed', 'Challenged', 'No action logged']
    print('  final action by request: ' + ' | '.join('%s %s' % (k, format(final[k], ',')) for k in order if final[k]))
    if final['Matched only']:
        print('  -> %s requests matched a rule and were NOT blocked: they reached the application. Follow them in the web server log'
              % format(final['Matched only'], ','))
    if final['Allowed']:
        print('  -> %s requests were allowed by a custom rule: the managed rules did not inspect them' % format(final['Allowed'], ','))
    acts = Counter()
    for (name, act), c in custom.items():
        acts[act] += c
    print('  custom rules: %d rule and action pairs; requests by action: %s' % (len(custom), ' | '.join('%s %s' % (k or '(none)', format(v, ',')) for k, v in acts.most_common()) or 'none'))
    print('  managed rules by requests: ' + (' | '.join('%s %s' % (k, format(v, ',')) for k, v in rules.most_common(15)) or 'none'))
    print('  policy mode: ' + (' | '.join('%s %s' % (k, format(v, ',')) for k, v in modes.most_common()) if modes else
                               'not in the log' + ('; no block was logged at all, which fits detection mode' if n and not final['Blocked'] else '')))
    print('  hosts: %d%s' % (len(hosts), '' if a.names else ' (--names lists hosts and custom rule names)'))
    if a.names:
        print('    hosts: ' + ', '.join('%s %s' % (k or '(none)', format(v, ',')) for k, v in hosts.most_common(40)))
        print('    custom rules: ' + ', '.join('%s:%s %s' % (k[0], k[1], format(v, ',')) for k, v in custom.most_common(40)))
    if w:
        print('  wrote %s requests to %s (client addresses and masked payload text inside: keep it with the evidence)' % (format(written, ','), a.out))
    for f, why in unread:
        print('  NOT READ: %s (%s)' % (f, why))
    return 1 if unread else 0


def self_test():
    with tempfile.TemporaryDirectory() as d:
        c = os.path.join(d, 'waf.csv')
        with open(c, 'w', newline='', encoding='utf-8-sig') as fh:
            w = csv.writer(fh)
            w.writerow(['TimeGenerated', 'Category', 'timeStamp_t', 'clientIp_s', 'hostname_s', 'requestUri_s', 'ruleSetType_s', 'ruleId_s', 'Message', 'action_s', 'details_data_s', 'transactionId_g'])
            T = '2026-03-03T10:00:0%dZ'
            w.writerow(['x', 'ApplicationGatewayFirewallLog', T % 1, '203.0.113.9', 'www.example.com:443', '/app/login?user=jane&password=Secret1', 'OWASP_CRS', '942100', 'SQL Injection Attack', 'Matched', "Matched Data: ' or 1=1 found within ARGS:user", 'tx-1'])
            w.writerow(['x', 'ApplicationGatewayFirewallLog', T % 1, '203.0.113.9', 'www.example.com:443', '/app/login?user=jane&password=Secret1', 'OWASP_CRS', '949110', 'Inbound Anomaly Score Exceeded', 'Blocked', '', 'tx-1'])
            w.writerow(['x', 'ApplicationGatewayFirewallLog', T % 2, '203.0.113.9', 'www.example.com:443', '/app/page?id=1', 'OWASP_CRS', '920300', 'Missing header', 'Matched', '', 'tx-2'])
            w.writerow(['x', 'ApplicationGatewayFirewallLog', T % 3, '198.51.100.7', 'api.example.com', '/v1/items', 'Custom', 'AllowPartner', '', 'Allowed', '', 'tx-3'])
            w.writerow(['x', 'ApplicationGatewayFirewallLog', T % 4, '198.51.100.7', 'api.example.com', '/v1/none', 'OWASP_CRS', '920300', 'Missing header', 'Matched', '', ''])
            w.writerow(['x', 'ApplicationGatewayAccessLog', T % 5, '198.51.100.7', 'api.example.com', '/v1/items', '', '', '', '', '', ''])
        j = os.path.join(d, 'waf.json')
        rec = {'timeStamp': '2026-03-03T12:00:00+00:00', 'category': 'ApplicationGatewayFirewallLog',
               'properties': {'clientIp': '203.0.113.9', 'requestUri': '/x', 'ruleSetType': 'OWASP_CRS', 'ruleId': '941100', 'message': 'XSS', 'action': 'Detected',
                              'hostname': 'www.example.com', 'transactionId': 'tx-9', 'details': {'message': 'm', 'data': 'd'}}}
        with open(j, 'w', encoding='utf-8') as fh:
            json.dump({'records': [rec, rec]}, fh, indent=1)
        st = Counter(); txs = {t['id'] or 'none': t for t in iter_transactions([c, j], st)}
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([d, '--out', outp])
        rep = buf.getvalue()
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        checks = [
            ('seven lines, five requests', st['lines'] == 7 and len(txs) == 5),
            ('a block on any line blocks the request', txs['tx-1']['final'] == 'Blocked' and txs['tx-1']['rules'] == ['942100', '949110'] and txs['tx-1']['lines'] == 2),
            ('matched without a block', txs['tx-2']['final'] == 'Matched only'),
            ('custom allow', txs['tx-3']['final'] == 'Allowed' and txs['tx-3']['custom'] == [('AllowPartner', 'Allowed')]),
            ('line without a transaction ID is grouped and counted', st['no_tx'] == 1 and txs['none']['final'] == 'Matched only'),
            ('other log category left out', st['other_category'] == 1),
            ('JSON document with a records list', txs['tx-9']['final'] == 'Matched only' and txs['tx-9']['lines'] == 2 and txs['tx-9']['data'] == 'd'),
            ('host without the port', txs['tx-1']['host'] == 'www.example.com'),
            ('profile: counts and warnings', '5 requests' in rep and 'Blocked 1 | Matched only 3 | Allowed 1' in rep and 'NOT blocked' in rep and '942100 1' in rep),
            ('profile holds no host, rule name, address or value', not re.search(r'example|AllowPartner|203\.0\.113|Secret1|jane', rep)),
            ('table: password withheld, custom rule name withheld', 'Secret1' not in table and 'AllowPartner' not in table and table.count('\n') == 6),
            ('exit code 0', rc == 0),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Read Azure WAF logs: a profile by default, one masked row per request with --out.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--out')
    ap.add_argument('--names', action='store_true', help='list host names and custom rule names'); ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    return report([f for f in walk(a.targets) if f.lower().endswith(('.csv', '.xlsx', '.json', '.jsonl', '.log', '.txt', '.gz'))], a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
