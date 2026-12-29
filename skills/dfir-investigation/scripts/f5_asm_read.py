#!/usr/bin/env python3
"""Read F5 ASM / Advanced WAF request logs in CEF form: a profile by default, one masked row per request on request.
Standard library only.

Usage: python3 -I f5_asm_read.py <file or folder> [...] [--names] [--out requests.csv]
       python3 -I f5_asm_read.py --self-test

It reads text or syslog files with one CEF record per line, and CSV exports in which one cell holds the CEF record
(the form a log platform gives). .gz is read too.

Counting unit: one request is one support ID. The device can write several lines for one request, and a platform can
hold the same line twice, so count support IDs and not lines.

Status is the device's own word for the request: blocked, alerted (a violation was seen and the request was let
through) or passed. Alerted and passed requests reached the application. A response code of 0 or none means the device
recorded no reply from the server, which is what a block looks like.

Time: the device's local time with no zone in the record (rt). Prove the zone against a known event before joining.

What this log cannot show: an export of violations is not an access log. A request that broke no rule is usually not
here, so "no line" never means "no request". The logged request text can be cut at a size limit, by the device or by the
log platform, so the end of a long request, often the body, is missing: the profile looks for several records of exactly
the same length among the longest.

The logged request holds everything the client sent: log-in fields, cookies, tokens. This tool never prints it. The
profile prints counts only; policy, host and device names are listed only with --names. --out writes one row per
request with the path and query string masked, the user name replaced by a label, and no body, cookie or header.
It holds client addresses: keep it with the evidence.

As a library (values are raw: mask before printing; 'raw' holds the full request text):

    from f5_asm_read import iter_events, iter_requests
    for e in iter_events(path, stats):       # time, when, id, src, spt, dst, dpt, xff, method, path, query, host, status,
        ...                                  # code, policy, violations, attack, rating, user, geo, device, request_len,
                                             # record_len, has_body, has_cookie, file, n, raw
    for r in iter_requests(paths, stats):    # id, time, when, src, xff, dst, dpt, host, method, path, query, status, code,
        ...                                  # policy, violations, attack, rating, user, geo, devices, lines, truncated

Limits: fields are found by their CEF labels (policy_name, full_request, attack_type ...) and, when a record has no
labels, by the usual positions (cs1 policy, cs3 request, cs4 attack type, cs5 forwarded address, cn1 response code).
A custom logging format that moves fields needs a look at one record first.
Exit code 0: all files read. 1: a file could not be read. 2: usage.
"""
import sys, os, re, csv, io, argparse, tempfile, contextlib
from collections import Counter, OrderedDict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import open_text, walk, parse_time, Cover, hid
from mask import mask, mask_url, mask_payload, csv_writer
csv.field_size_limit(10 ** 9)

BAR = re.compile(r'(?<!\\)\|')
KV = re.compile(r'(?:^|\s)([A-Za-z0-9_]+)=')
RANK = {'blocked': 3, 'alerted': 2, 'passed': 1}
COLS = ['time', 'support_id', 'src', 'forwarded_for', 'host', 'method', 'path', 'query', 'status', 'response_code', 'violations',
        'attack_types', 'policy', 'rating', 'user', 'request_cut', 'lines']


def unesc(s):
    return s.replace('\\r\\n', '\n').replace('\\n', '\n').replace('\\r', '\n').replace('\\=', '=').replace('\\|', '|').replace('\\\\', '\\')


def parse_cef(text):
    """Return (header parts, extension dict) for the CEF record in text, or None."""
    i = text.find('CEF:')
    if i < 0:
        return None
    parts = BAR.split(text[i:], 7)
    if len(parts) < 8:
        return None
    ext = parts[7]; pos = [(m.start(1), m.group(1)) for m in KV.finditer(ext)]; d = {}
    for j, (st, k) in enumerate(pos):
        if k not in d:
            d[k] = ext[st + len(k) + 1:(pos[j + 1][0] if j + 1 < len(pos) else len(ext))].strip()
    for k in [k for k in d if k.endswith('Label') and k[:-5] in d]:
        d['@' + d[k]] = d[k[:-5]]
    return parts, d


def iter_events(path, stats=None):
    """Yield one dict per CEF record. stats (a Counter) receives 'no_cef'."""
    stats = stats if stats is not None else Counter()
    is_csv = path.lower().endswith('.csv')
    fh, why = open_text(path, newline='' if is_csv else None)
    if fh is None:
        raise OSError(why)
    with fh:
        for n, row in enumerate(csv.reader(fh) if is_csv else fh, 1):
            text = next((c for c in row if 'CEF:' in c), '') if is_csv else row
            got = parse_cef(text)
            if not got:
                if (is_csv and n > 1) or (not is_csv and text.strip()):       # a CSV's first row is its header
                    stats['no_cef'] += 1
                continue
            parts, d = got
            g = lambda label, key: d.get('@' + label, d.get(key, ''))
            req = unesc(g('full_request', 'cs3'))
            head, sep, body = req.partition('\n\n')
            lines = head.split('\n'); first = lines[0].split(' ') if lines else []
            hdr = {}
            for ln in lines[1:]:
                k, _, v = ln.partition(':')
                hdr.setdefault(k.strip().lower(), v.strip())
            target = first[1] if len(first) > 1 else d.get('request', '')
            p, _, q = target.partition('?')
            when = parse_time(d.get('rt', ''))
            yield dict(time=when[0].strftime('%Y-%m-%d %H:%M:%S') if when else '', when=when[0] if when else None, id=d.get('externalId', ''),
                       src=d.get('src', ''), spt=d.get('spt', ''), dst=d.get('dst', ''), dpt=d.get('dpt', ''), xff=g('x_forwarded_for_header_value', 'cs5'),
                       method=d.get('requestMethod', '') or (first[0] if first else ''), path=p, query=q, host=hdr.get('host', '').lower(),
                       status=d.get('act', '').lower(), code=g('response_code', 'cn1'), policy=g('policy_name', 'cs1'),
                       violations=[v.strip() for v in unesc(parts[4]).split(',') if v.strip()],
                       attack=[v.strip() for v in (g('attack_type', 'cs4') or unesc(parts[5])).split(',') if v.strip()],
                       rating=g('violation_rating', 'cn2'), user=d.get('suser', ''), geo=g('geo_location', 'cs6'), device=d.get('dvchost', ''),
                       request_len=len(req), record_len=len(text), has_body=bool(sep and body.strip()), has_cookie='cookie' in hdr, file=path, n=n, raw=d)


def iter_requests(paths, stats=None):
    """Group records by support ID. Yields one dict per request, in order of first appearance."""
    stats = stats if stats is not None else Counter()
    reqs = OrderedDict(); lens = Counter()
    for p in paths:
        try:
            for e in iter_events(p, stats):
                stats['events'] += 1
                k = e['id']
                if not k:
                    stats['no_id'] += 1
                    k = '|'.join((e['time'], e['src'], e['path']))
                lens[e['record_len']] += 1
                stats['with_request'] += 1 if e['request_len'] else 0
                r = reqs.get(k)
                if r is None:
                    r = reqs[k] = {f: e[f] for f in ('id', 'time', 'when', 'src', 'xff', 'dst', 'dpt', 'host', 'method', 'path', 'query', 'status', 'code',
                                                      'policy', 'rating', 'user', 'geo')}
                    r.update(violations=set(), attack=set(), devices=set(), lines=0, lens=set())
                r['lines'] += 1
                r['violations'].update(e['violations']); r['attack'].update(e['attack']); r['devices'].add(e['device']); r['lens'].add(e['record_len'])
                if RANK.get(e['status'], 0) > RANK.get(r['status'], 0):
                    r['status'] = e['status']
                if e['time'] and (not r['time'] or e['time'] < r['time']):
                    r['time'], r['when'] = e['time'], e['when']
                for f in ('code', 'user', 'host', 'xff', 'policy'):
                    r[f] = r[f] or e[f]
            stats['files'] += 1
        except OSError as e:
            stats.setdefault('unread', []).append((p, str(e)))
    # A size limit shows as several records of exactly the same length among the longest: a round number, or many of them.
    tail = sorted(sorted(lens, reverse=True)[:20], key=lambda n: -lens[n])
    cut = next((n for n in tail if n >= 1000 and lens[n] >= 3 and (lens[n] >= 20 or n % 1000 == 0 or n % 1024 == 0)), 0)
    stats['cut_len'] = cut; stats['cut_events'] = lens[cut] if cut else 0
    for r in reqs.values():
        r['truncated'] = bool(cut and cut in r.pop('lens'))
        for f in ('violations', 'attack', 'devices'):
            r[f] = sorted(x for x in r[f] if x)
        yield r


def report(files, a):
    st = Counter(); cov = Cover(); status = Counter(); codes = Counter(); viol = Counter(); attack = Counter()
    pol = Counter(); hosts = Counter(); dev = Counter(); n = users = written = 0
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(COLS)
    for r in iter_requests(files, st):
        n += 1
        status[r['status'] or '(none)'] += 1
        codes['none recorded' if r['code'] in ('', '0') else r['code']] += 1
        pol[r['policy']] += 1; hosts[r['host']] += 1; users += 1 if r['user'] and r['user'].upper() != 'N/A' else 0
        if r['when']:
            cov.add(r['when'])
        for v in r['violations']:
            viol[v] += 1
        for v in r['attack']:
            attack[v] += 1
        for v in r['devices']:
            dev[v] += 1
        if w:
            w.writerow([r['time'], r['id'], r['src'], r['xff'], r['host'], r['method'], mask_url(r['path'], 300), mask_payload(r['query'], 400), r['status'],
                        r['code'], '; '.join(r['violations']), '; '.join(r['attack']), r['policy'] if a.names else '', r['rating'],
                        hid(r['user']) if r['user'] and r['user'].upper() != 'N/A' else '', 'yes' if r['truncated'] else '', r['lines']])
            written += 1
    if out:
        out.close()
    unread = st.get('unread', [])
    print('F5 ASM (CEF) log: %d files read, %s log lines with a CEF record, %s requests (support IDs)' % (st['files'], format(st['events'], ','), format(n, ',')))
    print('  count requests, not lines. An export of violations is not an access log: a request that broke no rule is NOT in it')
    for k, lab in (('no_cef', 'lines without a CEF record (not parsed)'), ('no_id', 'records without a support ID (grouped by second, source and path)')):
        if st[k]:
            print('  %s: %s' % (lab, format(st[k], ',')))
    print("  times are the device's local time; the record carries no zone")
    for line in cov.lines(what='requests'):
        print(line)
    print('  status by request: ' + ' | '.join('%s %s' % (k, format(v, ',')) for k, v in status.most_common()))
    through = sum(v for k, v in status.items() if k != 'blocked')
    if through:
        print('  -> %s requests were not blocked (alerted or passed): they reached the application. Follow them in the web server log' % format(through, ','))
    print('  response code by request: ' + ' | '.join('%s %s' % (k, format(v, ',')) for k, v in codes.most_common(8)))
    print('  violations by request: ' + (' | '.join('%s %s' % (k, format(v, ',')) for k, v in viol.most_common(12)) or 'none'))
    print('  attack types by request: ' + (' | '.join('%s %s' % (k, format(v, ',')) for k, v in attack.most_common(10)) or 'none'))
    print('  request text logged on %s lines; %s' % (format(st['with_request'], ','), (
        '%s records are exactly %s characters long, among the longest seen, which points to a size cut by the device or the log platform: '
        'the end of those requests, often the body, is missing' % (format(st['cut_events'], ','), format(st['cut_len'], ','))) if st['cut_len']
        else 'no sign of a size cut (no repeated length among the longest records)'))
    print('  user name present on %s requests (sensitive); policies %d; hosts %d; devices %d%s'
          % (format(users, ','), len([k for k in pol if k]), len([k for k in hosts if k]), len(dev), '' if a.names else ' (--names lists them)'))
    if a.names:
        for lab, c in (('policies', pol), ('hosts', hosts), ('devices', dev)):
            print('    %s: ' % lab + ', '.join('%s %s' % (k or '(none)', format(v, ',')) for k, v in c.most_common(40)))
    if w:
        print('  wrote %s requests to %s (client addresses inside: keep it with the evidence)' % (format(written, ','), a.out))
    for f, why in unread:
        print('  NOT READ: %s (%s)' % (f, why))
    return 1 if unread else 0


def self_test():
    def cef(sid, act, code, t, req, viol='Illegal meta character in value', attack='SQL-Injection', user='N/A'):
        req = req.replace('\\', '\\\\').replace('=', '\\=').replace('|', '\\|').replace('\r\n', '\\r\\n')
        return ('Mar  3 10:00:00 lb1 ASM:CEF:0|F5|ASM|16.1.0|%s|%s|5|dvchost=lb1.example.com dvc=192.0.2.10 cs1=/Common/app_policy cs1Label=policy_name '
                'externalId=%s act=%s cn1=%s cn1Label=response_code src=203.0.113.9 spt=5000 dst=192.0.2.20 dpt=443 requestMethod=POST app=HTTPS '
                'cs5=N/A cs5Label=x_forwarded_for_header_value rt=%s request=/app/login suser=%s cs3Label=full_request cs3=%s cn2=4 cn2Label=violation_rating'
                % (viol, attack, sid, act, code, t, user, req))
    full = 'POST /app/login?next=/home HTTP/1.1\r\nHost: www.example.com\r\nCookie: session=abc123\r\n\r\nuser=jane&password=Secret1'
    pad = lambda k: cef('2000', 'blocked', '0', 'Mar 03 2026 13:00:00', 'GET /a?x=' + 'A' * k + ' HTTP/1.1')
    long_req = 'GET /a?x=' + 'A' * (500 + 2048 - len(pad(500))) + ' HTTP/1.1'      # makes three records of exactly 2,048 characters
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'asm.log')
        with open(p, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join([cef('1001', 'alerted', '200', 'Mar 03 2026 10:00:01', full, user='jane.doe'),
                                cef('1001', 'blocked', '0', 'Mar 03 2026 10:00:01', full, viol='Attack signature detected,Illegal meta character in value'),
                                cef('1002', 'passed', '200', 'Mar 03 2026 10:00:02', 'GET /b HTTP/1.1\r\nHost: api.example.com'),
                                'a line with no record']) + '\n')
        c = os.path.join(d, 'export.csv')
        with open(c, 'w', newline='', encoding='utf-8') as fh:
            w = csv.writer(fh); w.writerow(['Event', 'Payload'])
            for i in range(3):
                w.writerow(['e', cef(str(2000 + i), 'blocked', '0', 'Mar 03 2026 13:00:0%d' % i, long_req)])
        st = Counter(); rs = {r['id']: r for r in iter_requests([p, c], st)}
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([d, '--out', outp])
        rep = buf.getvalue()
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        r1 = rs['1001']
        checks = [
            ('six records, five requests, one line without a record', st['events'] == 6 and len(rs) == 5 and st['no_cef'] == 1),
            ('worst status wins and violations are merged', r1['status'] == 'blocked' and len(r1['violations']) == 2 and r1['lines'] == 2),
            ('escaped characters restored; host, path and query from the request', r1['host'] == 'www.example.com' and r1['path'] == '/app/login' and r1['query'] == 'next=/home'),
            ('fields found by label', r1['policy'] == '/Common/app_policy' and r1['code'] == '200' and r1['user'] == 'jane.doe'),
            ('time read from rt', r1['time'] == '2026-03-03 10:00:01'),
            ('size cut found among the longest records', st['cut_len'] == 2048 and st['cut_events'] == 3 and rs['2000']['truncated'] and not r1['truncated']),
            ('profile: counts and warnings', '5 requests' in rep and 'blocked 4' in rep and 'passed 1' in rep and 'none recorded 3' in rep and 'size cut' in rep),
            ('profile holds no name, host, address or value', not re.search(r'example|app_policy|203\.0\.113|Secret1|jane|abc123', rep)),
            ('table: no body, cookie, password, user or policy name', not re.search(r'Secret1|abc123|jane|app_policy', table) and 'id-' in table and table.count('\n') == 6),
            ('exit code 0', rc == 0),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Read F5 ASM logs in CEF form: a profile by default, one masked row per request with --out.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--out')
    ap.add_argument('--names', action='store_true', help='list policy, host and device names'); ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    return report(walk(a.targets), a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
