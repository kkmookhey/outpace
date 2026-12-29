#!/usr/bin/env python3
"""Read SQL Server trace files (.trc, such as the default trace): a profile by default, a table on request.
Standard library only.

Usage: python3 -I sql_trace_read.py <file or folder> [...] [--names] [--out events.csv]
       python3 -I sql_trace_read.py --self-test

READ THIS FIRST. The layout of this file type was worked out from files, not from a published specification:
    record        F6 FF | 06 | event class (2 bytes) | data length (4 bytes, counted AFTER these 9 bytes) | data
    data          columns, then an optional repeat list as the last thing in the record
    column        column ID (2 bytes) | length (1 byte; FF means a 4-byte length follows) | value
    repeat list   F3 FF | length (1 byte) | column IDs (2 bytes each): for these columns this record has the same value
                  as the last record OF THE SAME SESSION (session number, column 12) that carried the column, so the
                  value is not written again. Only columns that describe the session were ever listed: login, login
                  identifier, Windows user and domain, host, client process, application, system flag
    Records follow one another with no gap, and the file is padded with zeros after the last one.
How it was checked, on default trace files of one installation (over a hundred thousand records): every record ended
exactly where the next began; every column was consumed; the session number was written in full on every event; no
repeat list named a column its own record also carried; every repeated column had an earlier value in its own session;
every Windows login equalled the Windows domain and user of its record; an object that only one service creates carried
that service's login on every one of its ten thousand records; one application login always came from the same host.
Two earlier readings passed the count checks and failed those. Taking the list as belonging to the NEXT record left most
logins, hosts and applications empty. Taking the value from the record just before IN THE FILE gave about 2 events in
100 the login of another session whose record happened to be written just before (it put an application's login on a
server shutdown and on a system service's routine work). Right counts do not prove right values: test a reading with
facts that must hold whatever the reading, as above.
Column and event class numbers are the engine's documented trace numbers. The reader reports every record it could only
partly read, every place where it lost its position and every repeated column that had no earlier value in its session.
Before relying on a value, a count or above all an ABSENCE, compare with the engine's own reading of the same file
(SELECT ... FROM sys.fn_trace_gettable('<file>', 1) on any SQL Server): the record count per file, and a few rows.

What the default trace holds: schema changes (objects created, altered, deleted), security and audit events, failed
log-ins, configuration and server events, file growth. It does NOT record SELECT, INSERT, UPDATE or DELETE statements,
so it can show that a table was created or dropped and cannot show that data was read. It is kept in a few small files
that roll over, so busy servers lose the oldest days quickly: the profile prints the period each file covers.

Counting unit: one record. Object events come in pairs: subclass 0 is begin, 1 is commit, 2 is rollback. Count commits.

Time: the server's local time with no zone in the file. Prove the zone against a known event before joining.

The profile prints counts only. --out writes one row per record; database, object, login, host and application names
and the masked statement text are written only with --names, because they identify people and systems.

As a library (values are raw: mask before printing):

    from sql_trace_read import iter_events
    for e in iter_events(path, stats):   # stats: a Counter that receives 'partial', 'lost' and 'orphan_repeat'
        e['event_class'], e['event_name'], e['subclass'], e['time'], e['spid'], e['database'], e['object'],
        e['object_type'], e['login'], e['session_login'], e['host'], e['app'], e['text'], e['error'], e['severity'],
        e['success'], e['partial'], e['marker'] (a trace start, stop or rollover record, not an event),
        e['columns'] (ID -> value), e['repeated'] (IDs whose value came from the session's earlier record), e['file']

Exit code 0: all files read cleanly. 1: a file could not be read, a record was only partly read, the reader lost its
position, or a repeated column had no earlier value. 2: usage.
"""
import sys, os, re, csv, io, mmap, struct, argparse, tempfile, contextlib
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import walk, parse_time, Cover
from mask import mask, csv_writer

TEXT_COLS = {1, 6, 7, 8, 10, 11, 26, 34, 35, 36, 37, 38, 39, 40, 42, 45, 46, 47, 59, 64}
TIME_COLS = {14, 15}
BIN_COLS = {2, 41, 43, 54, 63, 65}        # binary data, login identifiers, GUID, handles: kept whole, as hexadecimal text
KEYS = {'text': 1, 'host': 8, 'app': 10, 'login': 11, 'spid': 12, 'time': 14, 'severity': 20, 'subclass': 21, 'success': 23, 'object_type': 28,
        'error': 31, 'object': 34, 'database': 35, 'session_login': 64}
EVENTS = {14: 'Audit Login', 15: 'Audit Logout', 18: 'Audit Server Starts And Stops', 20: 'Audit Login Failed', 22: 'ErrorLog', 46: 'Object:Created',
          47: 'Object:Deleted', 55: 'Hash Warning', 69: 'Sort Warnings', 79: 'Missing Column Statistics', 80: 'Missing Join Predicate',
          81: 'Server Memory Change', 92: 'Data File Auto Grow', 93: 'Log File Auto Grow', 94: 'Data File Auto Shrink', 95: 'Log File Auto Shrink',
          102: 'Audit Database Scope GDR', 103: 'Audit Schema Object GDR', 104: 'Audit Addlogin', 105: 'Audit Login GDR',
          106: 'Audit Login Change Property', 107: 'Audit Login Change Password', 108: 'Audit Add Login to Server Role', 109: 'Audit Add DB User',
          110: 'Audit Add Member to DB Role', 111: 'Audit Add Role', 115: 'Audit Backup/Restore', 116: 'Audit DBCC', 117: 'Audit Change Audit',
          128: 'Audit Database Management', 129: 'Audit Database Object Management', 130: 'Audit Database Principal Management',
          131: 'Audit Schema Object Management', 132: 'Audit Server Principal Impersonation', 133: 'Audit Database Principal Impersonation',
          134: 'Audit Server Object Take Ownership', 135: 'Audit Database Object Take Ownership', 152: 'Audit Change Database Owner',
          153: 'Audit Schema Object Take Ownership', 164: 'Object:Altered', 167: 'Database Mirroring State Change', 170: 'Audit Server Scope GDR',
          171: 'Audit Server Object GDR', 172: 'Audit Database Object GDR', 173: 'Audit Server Operation', 175: 'Audit Server Alter Trace',
          176: 'Audit Server Object Management', 177: 'Audit Server Principal Management', 178: 'Audit Database Operation',
          180: 'Audit Database Object Access'}
SUB = {0: 'begin', 1: 'commit', 2: 'rollback'}
MARK = b'\xf6\xff\x06'
COLS = ['time', 'file', 'event_class', 'event_name', 'subclass', 'spid', 'error', 'severity', 'success', 'object_type', 'text_length',
        'database', 'object', 'login', 'session_login', 'host', 'app', 'text']


def _dec(cid, b):
    if cid in TEXT_COLS:
        return b.decode('utf-16-le', errors='replace')
    if cid in TIME_COLS and len(b) == 16:
        y, mo, dow, d, h, mi, s, ms = struct.unpack('<8H', b)
        return '%04d-%02d-%02d %02d:%02d:%02d.%03d' % (y, mo, d, h, mi, s, ms)
    if cid in BIN_COLS:
        return b.hex()
    if len(b) in (1, 2, 4, 8):
        return struct.unpack({1: '<B', 2: '<H', 4: '<i', 8: '<q'}[len(b)], b)[0]
    return b.hex()[:40]


def iter_events(path, stats=None):
    """Yield one dict per trace record. stats (a Counter) receives 'partial' (record only partly read), 'lost' (places
    where the reader had to search for the next record) and 'orphan_repeat' (a repeated column had no earlier value in
    its session, so it stays empty)."""
    stats = stats if stats is not None else Counter()
    with open(path, 'rb') as f:
        if os.fstat(f.fileno()).st_size < 16:
            raise OSError('too short to be a trace file')
        raw = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        n = len(raw); pos = raw.find(MARK); sessions = {}                 # session number -> the latest value of each of its columns
        if pos < 0:
            raise OSError('no trace record found')
        while 0 <= pos <= n - 9:
            if raw[pos:pos + 3] != MARK:
                nxt = raw.find(MARK, pos + 1)
                if nxt < 0:
                    if raw[pos:pos + 4096].strip(b'\x00'):         # zeros after the last record are padding, anything else is not
                        stats['lost'] += 1
                    break
                stats['lost'] += 1
                pos = nxt
                continue
            ev, ln = struct.unpack('<HI', raw[pos + 3:pos + 9]); p = pos + 9; end = p + ln
            if end > n:
                stats['lost'] += 1                                 # the last record runs past the end: the file was cut
                break
            cols = {}; rep = []; ok = True
            while p < end:
                if p + 3 > end:
                    ok = False
                    break
                cid = struct.unpack('<H', raw[p:p + 2])[0]; size = raw[p + 2]; p += 3
                if cid == 0xfff3:                                  # repeat list: must be the last thing in the record
                    if size % 2 or p + size != end:
                        ok = False
                        break
                    rep = list(struct.unpack('<%dH' % (size // 2), raw[p:p + size])); p += size
                    continue
                if size == 0xFF:
                    if p + 4 > end:
                        ok = False
                        break
                    size = struct.unpack('<I', raw[p:p + 4])[0]; p += 4
                if cid > 70 or p + size > end:
                    ok = False
                    break
                cols[cid] = _dec(cid, raw[p:p + size]); p += size
            marker = ev >= 65500                                   # trace start, stop, pause, rollover: other fields inside
            stats['partial'] += 0 if ok or marker else 1
            spid = cols.get(12)                                    # a repeated value is the SESSION's last value, not the last one in the file
            known = sessions.setdefault(spid, {}) if spid is not None and not marker else {}
            stats['orphan_repeat'] += sum(1 for c in rep if c not in known)
            full = {c: known[c] for c in rep if c in known}
            full.update(cols)
            known.update(full)
            e = {k: full.get(c) for k, c in KEYS.items()}
            e.update(event_class=ev, event_name=EVENTS.get(ev, 'trace file marker (start, stop, pause or rollover)' if marker else ''),
                     partial=not ok and not marker, marker=marker, columns=full, repeated=set(rep) - set(cols), file=path)
            yield e
            pos = end
    finally:
        raw.close()


def report(files, a):
    st = Counter(); cov = Cover(); cls = Counter(); sub = Counter(); per_file = []; unread = []; total = written = 0
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(COLS)
    for f in files:
        fst = Counter(); n = 0; first = last = None
        try:
            for e in iter_events(f, fst):
                n += 1
                cls[e['event_class']] += 1
                if e['event_class'] in (46, 47, 164):
                    sub[(e['event_class'], e['subclass'])] += 1
                t = e['time']
                if isinstance(t, str) and t:
                    first = t if first is None or t < first else first; last = t if last is None or t > last else last
                    when = parse_time(t)
                    if when:
                        cov.add(when[0])
                if w:
                    row = [t or '', os.path.basename(f), e['event_class'], e['event_name'], e['subclass'], e['spid'], e['error'], e['severity'], e['success'],
                           e['object_type'], len(e['text'] or '')]
                    w.writerow(row + ([e['database'], e['object'], e['login'], e['session_login'], e['host'], e['app'], mask(e['text'] or '', 200)]
                                      if a.names else [''] * 7))
                    written += 1
            per_file.append((os.path.basename(f), os.path.getsize(f), n, first, last, fst['partial'], fst['lost']))
            total += n; st.update(fst)
        except OSError as e:
            unread.append((f, str(e)))
    if out:
        out.close()
    print('SQL Server trace files: %d read, %s records; %s records only partly read; %s places where the reader lost its position; '
          '%s repeated columns with no earlier value in their session'
          % (len(per_file), format(total, ','), format(st['partial'], ','), format(st['lost'], ','), format(st['orphan_repeat'], ',')))
    print('  layout worked out from files, not from a specification: compare the record count per file, and a few rows, with the')
    print('  engine\'s own reading (sys.fn_trace_gettable) before relying on a value, a count or an absence')
    print('  a default trace holds schema, security and configuration events. It does NOT record reads or ordinary data changes')
    print('  times are the server\'s local time; the file carries no zone')
    for name, size, n, first, last, part, lost in per_file:
        print('    %-28s %12s bytes %9s records  %s to %s%s' % (name, format(size, ','), format(n, ','), (first or '?')[:19], (last or '?')[:19],
                                                                 '  (partly read %d, lost position %d)' % (part, lost) if part or lost else ''))
    for line in cov.lines(what='records'):
        print(line)
    print('  records by event class:')
    for ev, c in cls.most_common(40):
        pairs = ''
        if ev in (46, 47, 164):
            pairs = '  (' + ', '.join('%s %s' % (SUB.get(s, 'subclass %s' % s), format(v, ',')) for (e2, s), v in sorted(sub.items(), key=lambda x: str(x[0])) if e2 == ev) + ': count commits)'
        print('    %9s  %3d %s%s' % (format(c, ','), ev, EVENTS.get(ev, 'trace file marker (start, stop, pause or rollover)' if ev >= 65500 else '(name not in this reader)'), pairs))
    if w:
        print('  wrote %s records to %s%s' % (format(written, ','), a.out, ' with names and masked text: keep it with the evidence' if a.names else ' without names or text'))
    for f, why in unread:
        print('  NOT READ: %s (%s)' % (f, why))
    return 1 if unread or st['lost'] or st['partial'] or st['orphan_repeat'] else 0


def self_test():
    u = lambda s: s.encode('utf-16-le')
    when = lambda sec: struct.pack('<8H', 2026, 3, 2, 3, 10, 0, sec, 0)

    def rec(ev, cols, same=()):
        body = b''.join(struct.pack('<H', c) + (bytes([len(b)]) if len(b) < 255 else b'\xff' + struct.pack('<I', len(b))) + b for c, b in cols)
        if same:
            body += b'\xf3\xff' + bytes([2 * len(same)]) + struct.pack('<%dH' % len(same), *same)
        return MARK + struct.pack('<HI', ev, len(body)) + body

    i32 = lambda v: struct.pack('<i', v)
    blob = (b'\xff\xfe' + u('Microsoft SQL Server') + b'\x00' * 40
            + rec(65534, [(14, when(0))])
            + rec(46, [(8, u('apphost')), (11, u('app_user')), (12, i32(55)), (14, when(1)), (21, i32(0)), (34, u('tmp_x')), (35, u('Sales'))])
            + rec(46, [(8, u('dbhost')), (11, u('svc_job')), (12, i32(60)), (14, when(1)), (21, i32(0)), (34, u('job_tab')), (35, u('Sales'))])    # another session, written in between
            + rec(46, [(12, i32(55)), (14, when(2)), (21, i32(1)), (34, u('tmp_x')), (35, u('Sales'))], same=(8, 11))
            + rec(20, [(1, u('Login failed for user. ' + 'x' * 300)), (12, i32(70)), (14, when(3)), (31, i32(18456))])
            + b'\x00\x01\x02\x03 damaged stretch '
            + rec(164, [(12, i32(71)), (14, when(4)), (21, i32(1)), (34, u('orders'))], same=(11,))
            + b'\x00' * 512)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'log_1.trc')
        with open(p, 'wb') as fh:
            fh.write(blob)
        with open(os.path.join(d, 'empty.trc'), 'wb') as fh:
            fh.write(b'')
        st = Counter(); ev = list(iter_events(p, st))
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([d, '--out', outp])
        rep = buf.getvalue()
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        m, a, j, c, f, dd = ev if len(ev) == 6 else [None] * 6
        checks = [
            ('six records read, the first a trace marker', len(ev) == 6 and m['marker'] and not a['marker']),
            ('columns decoded', a['login'] == 'app_user' and a['database'] == 'Sales' and a['spid'] == 55 and a['time'] == '2026-03-03 10:00:01.000'),
            ('a repeated value comes from the same session, not from the record before in the file', c['login'] == 'app_user' and c['host'] == 'apphost'
             and j['login'] == 'svc_job' and c['repeated'] == {8, 11}),
            ('begin and commit told apart', a['subclass'] == 0 and c['subclass'] == 1),
            ('nothing is carried without a repeat list', f['login'] is None and f['object'] is None),
            ('long value with a four-byte length', len(f['text']) == 323 and f['error'] == 18456 and f['event_name'] == 'Audit Login Failed'),
            ('damaged stretch counted once, next record found, padding not counted', st['lost'] == 1 and dd['event_class'] == 164 and dd['object'] == 'orders'),
            ('a repeated column with no earlier value in its session is counted, not filled', st['orphan_repeat'] == 1 and dd['login'] is None and st['partial'] == 0),
            ('profile: counts, pairs and the cautions', '6 records' in rep and 'begin 2, commit 1' in rep and 'fn_trace_gettable' in rep and 'does NOT record reads' in rep),
            ('unreadable file listed, exit code 1', 'NOT READ' in rep and rc == 1),
            ('profile and table hold no name', not re.search(r'app_user|svc_job|apphost|dbhost|Sales|tmp_x|job_tab|orders', rep + table)),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Read SQL Server trace files: a profile by default, a table with --out.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--out')
    ap.add_argument('--names', action='store_true', help='write database, object, login, host, application names and masked text to --out')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    return report([f for f in walk(a.targets) if len(a.targets) == 1 and os.path.isfile(a.targets[0]) or f.lower().endswith('.trc')], a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
