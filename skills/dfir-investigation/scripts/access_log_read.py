#!/usr/bin/env python3
"""Read Apache, Tomcat and Nginx access logs (common or combined format): a profile by default, a masked table on
request. Standard library only.

Usage: python3 -I access_log_read.py <file or folder> [...] [--time-unit s|ms|us] [--out rows.csv]
                                     [--path-regex RX] [--from T] [--to T]
       python3 -I access_log_read.py --self-test

Counting unit: one line is one request the server answered. Requests stopped in front of it are not here.

Time: the stamp carries its own offset from UTC, so both the logged time and UTC are given. Whether it marks the start
or the end of the request depends on the server and its format string, and the log does not say: Apache httpd stamps the
time the request was received unless the format says end:, Tomcat stamps the end unless the pattern says begin:, and
Nginx stamps the moment the line was written, which is the end. Read the server's log format setting before using the
stamp as a start or an end, and join to other logs with an interval.

Extra fields after the standard ones are kept. The first number among them is taken as the response time: a value with
a decimal point is read as seconds; a whole number has no unit in the log (Apache %D is microseconds, Tomcat %D is
milliseconds in versions before 10.1), so it is read as milliseconds unless --time-unit says otherwise, and the profile
says which was assumed.

What this log cannot show: request bodies, most headers and the content of the reply. The size is a size. The client
column holds whatever connected, which behind a proxy is the proxy.

The profile prints counts only. --out writes one row per request with the user name replaced by a label and the query
string, path, referrer and user agent masked; --path-regex, --from and --to ('YYYY-MM-DD HH:MM:SS', logged time) limit
what is written. The table holds client addresses: keep it with the evidence.

As a library (values are raw: mask before printing):

    from access_log_read import iter_rows
    for r in iter_rows(path, stats, unit='ms'):   # stats: a Counter that receives 'unparsed', 'bad_request', 'vhost'
        r['client'], r['ident'], r['user'], r['time_local'], r['offset_minutes'], r['time_utc'], r['method'], r['path'],
        r['query'], r['protocol'], r['status'], r['bytes'], r['referer'], r['agent'], r['extra'], r['time_taken_ms'],
        r['vhost'], r['file'], r['line']

Limits: a line that fits neither format is counted as not parsed. A request line that is not "METHOD target HTTP/x"
(a scanner sending bytes that are not HTTP) is kept whole in path, with an empty method, and counted.
Exit code 0: all files read. 1: a file could not be read. 2: usage.
"""
import sys, os, re, csv, io, argparse, datetime, tempfile, contextlib
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import open_text, walk, parse_time, WebStats, hid, MONTHS
from mask import mask, mask_url, mask_payload, csv_writer

Q = r'"((?:[^"\\]|\\.)*)"'
LINE = re.compile(r'^(\S+) (\S+) (\S+) \[([^\]]+)\] ' + Q + r' (\d{3}|-) (\d+|-)(?: ' + Q + ' ' + Q + r')?\s*(.*)$')
NUM = re.compile(r'^\d+(\.\d+)?$')
COLS = ['time_local', 'offset_minutes', 'time_utc', 'client', 'user', 'method', 'path', 'query', 'protocol', 'status', 'bytes',
        'time_taken_ms', 'referer', 'agent', 'vhost', 'file']
UNIT = {'s': 1000.0, 'ms': 1.0, 'us': 0.001}


def _time(ts):
    try:
        t = datetime.datetime(int(ts[7:11]), MONTHS[ts[3:6].lower()], int(ts[0:2]), int(ts[12:14]), int(ts[15:17]), int(ts[18:20]))
        z = ts[21:26]
        return t, ((int(z[1:3]) * 60 + int(z[3:5])) * (-1 if z[0] == '-' else 1) if len(z) == 5 else None)
    except (ValueError, KeyError, IndexError):
        r = parse_time(ts)
        return (r[0], r[1]) if r else (None, None)


def iter_rows(path, stats=None, unit=None):
    """Yield one dict per logged request. stats (a Counter) receives 'unparsed', 'bad_request', 'vhost', 'unit_assumed'."""
    stats = stats if stats is not None else Counter()
    fh, why = open_text(path)
    if fh is None:
        raise OSError(why)
    with fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip('\r\n')
            if not line:
                continue
            m = LINE.match(line); vhost = ''
            if not m and ' ' in line:                                # "host:port client ..." (virtual host first)
                vhost, rest = line.split(' ', 1)
                m = LINE.match(rest)
                stats['vhost'] += 1 if m else 0
            if not m:
                stats['unparsed'] += 1
                continue
            client, ident, user, ts, req, status, size, ref, agent, tail = m.groups()
            t, off = _time(ts)
            parts = req.split(' ')
            if len(parts) >= 3 and parts[-1].startswith('HTTP/'):
                method, target, proto = parts[0], ' '.join(parts[1:-1]), parts[-1]
            elif len(parts) == 2 and parts[0].isalpha():
                method, target, proto = parts[0], parts[1], ''
            else:
                method, target, proto = '', req, ''
                stats['bad_request'] += 1
            p, _, q = target.partition('?')
            extra = tail.split()
            took = next((x for x in extra if NUM.match(x)), None); ms = None
            if took is not None:
                u = unit or ('s' if '.' in took else 'ms')
                if not unit and '.' not in took:
                    stats['unit_assumed'] += 1
                ms = float(took) * UNIT[u]
            yield dict(client=client, ident='' if ident == '-' else ident, user='' if user == '-' else user, time_local=t, offset_minutes=off,
                       time_utc=(t - datetime.timedelta(minutes=off)) if t is not None and off is not None else None, method=method, path=p,
                       query=q, protocol=proto, status=int(status) if status != '-' else None, bytes=int(size) if size != '-' else None,
                       referer='' if ref in (None, '-') else ref, agent='' if agent in (None, '-') else agent, extra=extra,
                       time_taken_ms=ms, vhost=vhost, file=path, line=n)


def report(files, a):
    st = Counter(); ws = WebStats(); unread = []; nread = 0; written = 0; offs = Counter(); timed = combined = 0
    rx = re.compile(a.path_regex, re.I) if a.path_regex else None
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(COLS)
    fmt = lambda t: t.strftime('%Y-%m-%d %H:%M:%S') if t else ''
    for f in files:
        try:
            for r in iter_rows(f, st, a.time_unit):
                ws.add(r['time_local'], r['status'], r['method'], r['path'], r['query'], r['client'], r['user'])
                offs[r['offset_minutes']] += 1
                timed += r['time_taken_ms'] is not None
                combined += bool(r['agent'] or r['referer'])
                if w:
                    tl = fmt(r['time_local'])
                    if (rx and not rx.search(r['path'])) or (a.t0 and tl < a.t0) or (a.t1 and tl > a.t1):
                        continue
                    w.writerow([tl, r['offset_minutes'], fmt(r['time_utc']), r['client'], hid(r['user']), r['method'] if ws.method.get(r['method']) else 'other',
                                mask_url(r['path'], 300), mask_payload(r['query'], 500), r['protocol'], r['status'], r['bytes'],
                                '' if r['time_taken_ms'] is None else '%.3f' % r['time_taken_ms'], mask_url(r['referer'], 150), mask(r['agent'], 150),
                                r['vhost'], os.path.basename(f)])
                    written += 1
            nread += 1
        except OSError as e:
            unread.append((f, str(e)))
    if out:
        out.close()
    print('Access logs: %d files read, %s rows, %s lines not parsed, %s request lines that are not HTTP'
          % (nread, format(ws.n, ','), format(st['unparsed'], ','), format(st['bad_request'], ',')))
    print('  offset from UTC in the stamp: ' + (', '.join('%s on %s rows' % ('none' if k is None else '%+03d:%02d' % (int(k / 60), abs(k) % 60), format(v, ','))
                                                        for k, v in offs.most_common(4)) or 'no rows')
          + '; times below are as logged')
    print('  start or end of the request? Apache: start. Tomcat and Nginx: end. A custom format can change it: check the server setting')
    for line in ws.lines():
        print(line)
    print('  referrer or user agent logged on %s rows; response time logged on %s rows%s'
          % (format(combined, ','), format(timed, ','),
             '' if not timed else (' (unit set to %s)' % a.time_unit if a.time_unit else
                                   (' (whole numbers on %s rows: unit not stated, read as milliseconds; set --time-unit)' % format(st['unit_assumed'], ',')
                                    if st['unit_assumed'] else ' (decimal values, read as seconds)'))))
    print('  not in this log: request bodies, most headers, reply content, and any request stopped before the server')
    if w:
        print('  wrote %s rows to %s (client addresses inside: keep it with the evidence)' % (format(written, ','), a.out))
    for f, why in unread:
        print('  NOT READ: %s (%s)' % (f, why))
    return 1 if unread else 0


def self_test():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'access.log')
        lines = [
            '10.0.0.5 - - [03/Mar/2026:10:00:05 +0400] "GET /app/page?id=1 HTTP/1.1" 200 512',
            '203.0.113.9 - jane.doe [03/Mar/2026:10:00:06 +0400] "POST /app/login?user=jane&password=Secret1 HTTP/1.1" 302 - "https://example.com/a" "Mozilla/5.0 \\"x\\"" 250',
            'www.example.com:443 203.0.113.9 - - [03/Mar/2026:13:30:00 +0400] "GET /b HTTP/2.0" 404 10 "-" "curl/8" 0.125',
            '203.0.113.9 - - [03/Mar/2026:13:30:01 +0400] "\\x16\\x03\\x01" 400 226',
            'this line is not an access log line']
        with open(p, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(lines) + '\n')
        st = Counter(); rows = list(iter_rows(p, st))
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([p, '--out', outp])
        rep = buf.getvalue()
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        checks = [
            ('four rows parsed, one line not parsed', len(rows) == 4 and st['unparsed'] == 1),
            ('common format', rows[0]['status'] == 200 and rows[0]['bytes'] == 512 and rows[0]['query'] == 'id=1' and rows[0]['agent'] == ''),
            ('combined format with an escaped quote', rows[1]['agent'].startswith('Mozilla') and rows[1]['user'] == 'jane.doe' and rows[1]['bytes'] is None),
            ('UTC from the logged offset', str(rows[0]['time_utc']) == '2026-03-03 06:00:05' and rows[0]['offset_minutes'] == 240),
            ('whole-number response time read as milliseconds and flagged', rows[1]['time_taken_ms'] == 250.0 and st['unit_assumed'] == 1),
            ('decimal response time read as seconds', rows[2]['time_taken_ms'] == 125.0),
            ('virtual host in front', rows[2]['vhost'] == 'www.example.com:443' and rows[2]['path'] == '/b'),
            ('request line that is not HTTP is kept and counted', rows[3]['method'] == '' and st['bad_request'] == 1),
            ('profile: counts, offset and unit note', '4 rows' in rep and '+04:00 on 4 rows' in rep and 'set --time-unit' in rep),
            ('profile holds no user name, value or address', not re.search(r'jane|Secret1|203\.0\.113|10\.0\.0\.5|example\.com', rep)),
            ('table: password and user name withheld', 'Secret1' not in table and 'jane.doe' not in table and 'id-' in table),
            ('exit code 0', rc == 0),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Read Apache, Tomcat and Nginx access logs: a profile by default, a masked table with --out.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--out'); ap.add_argument('--path-regex')
    ap.add_argument('--from', dest='t0'); ap.add_argument('--to', dest='t1'); ap.add_argument('--time-unit', choices=['s', 'ms', 'us'])
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    return report(walk(a.targets), a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
