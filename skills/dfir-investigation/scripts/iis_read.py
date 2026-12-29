#!/usr/bin/env python3
"""Read IIS W3C extended logs: a profile by default, a masked table on request. Standard library only.

Usage: python3 -I iis_read.py <file or folder> [...] [--sites] [--out rows.csv] [--path-regex RX] [--from T] [--to T]
       python3 -I iis_read.py --self-test

Counting unit: one row is one request that IIS answered. A request stopped by a firewall or load balancer in front
never reaches this log, and one refused by the HTTP driver before IIS goes to the HTTPERR log instead.

Time: the W3C format is written in UTC (the local-time setting changes only file names and rollover). The stamp is the
moment the request FINISHED. The request started at the stamp minus time-taken (milliseconds, send time included), so
join to a log that stamps the start of a request with an interval, never with equal times.

What this log cannot show: request bodies (a POST shows the path and nothing that was posted), most headers, and the
content of the reply. sc-bytes is a size, not a proof of what was returned. c-ip is the address that connected, which
behind a gateway is the gateway: use the forwarded-address column when the site logs one.

The profile prints counts only: files, sites, rows, period, rows per day, empty hours, status and method mix, which
columns are logged, the share of private client addresses and how many paths differ only by letter case. Site and host
names are shown only with --sites. --out writes one row per request with the user name replaced by a label, the query
string and path masked and the user agent cut; --path-regex, --from and --to ('YYYY-MM-DD HH:MM:SS') limit what is
written. The table holds client addresses: keep it with the evidence.

As a library (values are raw: mask before printing):

    from iis_read import iter_rows
    for r in iter_rows(path, stats):   # stats: a Counter that receives 'unparsed' and 'layouts'
        r['end'], r['start'], r['site'], r['method'], r['path'], r['query'], r['status'], r['substatus'], r['sc_bytes'],
        r['cs_bytes'], r['time_taken_ms'], r['client'], r['forwarded_for'], r['user'], r['agent'], r['file'], r['line']
        # plus every logged field under its own name, such as r['cs-uri-stem']; '-' becomes ''

Limits: the #Fields line is re-read each time it appears; a row with a different number of values than the current
#Fields line, or before any #Fields line, is counted as not parsed and never guessed at.
Exit code 0: all files read. 1: a file could not be read. 2: usage.
"""
import sys, os, re, csv, io, argparse, datetime, tempfile, contextlib
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import open_text, walk, WebStats, hid
from mask import mask, mask_url, mask_payload, csv_writer

FWD = re.compile(r'(?i)forward|x-?ff\b|original.?ip|true-client|cf-connecting|client.?ip')
COLS = ['end', 'start', 'site', 'host', 'method', 'path', 'query', 'status', 'substatus', 'win32', 'sc_bytes', 'cs_bytes',
        'time_taken_ms', 'client', 'forwarded_for', 'user', 'agent', 'file']


def _int(v):
    return int(v) if v and v.isdigit() else None


def iter_rows(path, stats=None):
    """Yield one dict per logged request. stats (a Counter) receives 'unparsed' and 'layouts'."""
    stats = stats if stats is not None else Counter()
    fh, why = open_text(path)
    if fh is None:
        raise OSError(why)
    site_dir = next((m.group(0).upper() for m in (re.search(r'(?i)w3svc\d+', p) for p in reversed(os.path.normpath(path).split(os.sep)[:-1])) if m), '')
    fields = None; fwd = None; hdate = ''
    with fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip('\r\n')
            if not line:
                continue
            if line[0] == '#':
                if line.startswith('#Fields:'):
                    fields = line.split()[1:]; stats['layouts'] += 1
                    fwd = next((f for f in fields if FWD.search(f) and f != 'c-ip'), None)
                elif line.startswith('#Date:'):
                    hdate = line[6:].strip()[:10]
                continue
            parts = line.split(' ')
            if fields is None or len(parts) != len(fields):
                stats['unparsed'] += 1
                continue
            r = {k: ('' if v == '-' else v) for k, v in zip(fields, parts)}
            try:
                end = datetime.datetime.strptime((r.get('date') or hdate) + ' ' + r.get('time', ''), '%Y-%m-%d %H:%M:%S')
            except ValueError:
                stats['unparsed'] += 1
                continue
            tt = _int(r.get('time-taken'))
            r.update(file=path, line=n, end=end, start=end - datetime.timedelta(milliseconds=tt) if tt is not None else None,
                     site=r.get('s-sitename') or site_dir, method=r.get('cs-method', ''), path=r.get('cs-uri-stem', ''),
                     query=r.get('cs-uri-query', ''), status=_int(r.get('sc-status')), substatus=r.get('sc-substatus', ''),
                     sc_bytes=_int(r.get('sc-bytes')), cs_bytes=_int(r.get('cs-bytes')), time_taken_ms=tt, client=r.get('c-ip', ''),
                     forwarded_field=fwd or '', forwarded_for=r.get(fwd, '') if fwd else '', user=r.get('cs-username', ''),
                     agent=r.get('cs(User-Agent)', ''))
            yield r


def report(files, a):
    st = Counter(); ws = WebStats(); sites = Counter(); hosts = Counter(); logged = Counter(); unread = []; nread = 0; written = 0
    rx = re.compile(a.path_regex, re.I) if a.path_regex else None
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(COLS)
    for f in files:
        try:
            for r in iter_rows(f, st):
                ws.add(r['end'], r['status'], r['method'], r['path'], r['query'], r['client'], r['user'], r['forwarded_for'])
                sites[r['site']] += 1
                if r.get('cs-host'):
                    hosts[r['cs-host'].lower()] += 1
                for k in ('time-taken', 'sc-bytes', 'cs-bytes', 'cs-username', 'cs(Cookie)'):
                    if k in r:
                        logged[k] += 1
                if r['forwarded_field']:
                    logged['forwarded'] += 1
                if w:
                    end = r['end'].strftime('%Y-%m-%d %H:%M:%S')
                    if (rx and not rx.search(r['path'])) or (a.t0 and end < a.t0) or (a.t1 and end > a.t1):
                        continue
                    w.writerow([end, r['start'].strftime('%Y-%m-%d %H:%M:%S.%f')[:-3] if r['start'] else '', r['site'], r.get('cs-host', ''),
                                r['method'], mask_url(r['path'], 300), mask_payload(r['query'], 500), r['status'], r['substatus'],
                                r.get('sc-win32-status', ''), r['sc_bytes'], r['cs_bytes'], r['time_taken_ms'], r['client'], r['forwarded_for'],
                                hid(r['user']), mask(r['agent'], 150), os.path.basename(f)])
                    written += 1
            nread += 1
        except OSError as e:
            unread.append((f, str(e)))
    if out:
        out.close()
    n = max(ws.n, 1)
    print('IIS W3C logs: %d files read, %s rows, %s lines not parsed, %d field layouts, %d sites, %d host names'
          % (nread, format(ws.n, ','), format(st['unparsed'], ','), st['layouts'], len(sites), len(hosts)))
    print('  time stamps are UTC and mark the END of each request; start = stamp minus time-taken')
    for line in ws.lines():
        print(line)
    print('  columns logged (share of rows): ' + ' | '.join(
        '%s %s' % (label, 'NOT logged' if not logged[k] else ('yes' if logged[k] == ws.n else '%.0f%%' % (100.0 * logged[k] / n)))
        for label, k in (('time-taken', 'time-taken'), ('sc-bytes', 'sc-bytes'), ('cs-bytes', 'cs-bytes'), ('user name', 'cs-username'),
                         ('forwarded address', 'forwarded'), ('cookie', 'cs(Cookie)'))))
    if logged['cs(Cookie)']:
        print('  the cookie column holds session tokens: treat every copy of these logs as holding live credentials')
    if a.sites:
        print('  sites: ' + ', '.join('%s %s' % (k or '(none)', format(v, ',')) for k, v in sites.most_common(30)))
        print('  hosts: ' + ', '.join('%s %s' % (k, format(v, ',')) for k, v in hosts.most_common(30)))
    print('  not in this log: request bodies, most headers, reply content, and any request stopped before IIS')
    if w:
        print('  wrote %s rows to %s (client addresses inside: keep it with the evidence)' % (format(written, ','), a.out))
    for f, why in unread:
        print('  NOT READ: %s (%s)' % (f, why))
    return 1 if unread else 0


def self_test():
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, 'W3SVC7'))
        p = os.path.join(d, 'W3SVC7', 'u_ex260303.log')
        text = '\r\n'.join([
            'orphan row before any header',
            '#Software: Microsoft Internet Information Services 10.0', '#Date: 2026-03-03 10:00:00',
            '#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs-username sc-status time-taken',
            '2026-03-03 10:00:05 GET /App/Page.aspx id=1 10.0.0.5 - 200 5000',
            '2026-03-03 10:00:06 POST /app/page.aspx user=jane&password=Secret1 10.0.0.5 jane.doe 500 250',
            'broken row',
            '#Fields: date time cs-method cs-uri-stem c-ip X-Forwarded-For sc-status',
            '2026-03-03 13:30:00 GET /b.aspx 10.0.0.5 203.0.113.9 404', ''])
        with open(p, 'wb') as fh:
            fh.write(text.encode('utf-16'))
        st = Counter(); rows = list(iter_rows(p, st))
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([d, '--out', outp, '--path-regex', 'page'])
        rep = buf.getvalue()
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        checks = [
            ('three rows parsed from a UTF-16 file', len(rows) == 3),
            ('two lines counted as not parsed', st['unparsed'] == 2),
            ('two field layouts', st['layouts'] == 2),
            ('start is the stamp minus time-taken', str(rows[0]['start']) == '2026-03-03 10:00:00'),
            ('site taken from the folder name', rows[0]['site'] == 'W3SVC7'),
            ('forwarded column found by name', rows[2]['forwarded_for'] == '203.0.113.9' and rows[0]['forwarded_for'] == ''),
            ('a dash is an empty value', rows[0]['user'] == '' and rows[1]['user'] == 'jane.doe'),
            ('profile: counts and the private-address warning', '3 rows' in rep and '2 lines not parsed' in rep and 'not the real client' in rep),
            ('profile: empty hours and letter case', 'hours with no rows inside the period: 2' in rep and '1 have more than one letter-case' in rep),
            ('profile holds no user name, value or address', not re.search(r'jane|Secret1|203\.0\.113|10\.0\.0\.5', rep)),
            ('table: filter kept two rows', table.count('\n') == 3),
            ('table: password and user name withheld', 'Secret1' not in table and 'jane.doe' not in table and 'id-' in table),
            ('exit code 0', rc == 0),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Read IIS W3C extended logs: a profile by default, a masked table with --out.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--out'); ap.add_argument('--path-regex')
    ap.add_argument('--from', dest='t0'); ap.add_argument('--to', dest='t1')
    ap.add_argument('--sites', action='store_true', help='list site and host names'); ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    return report(walk(a.targets), a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
