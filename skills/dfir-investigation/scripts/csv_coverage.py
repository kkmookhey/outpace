#!/usr/bin/env python3
"""Coverage and clock checks for logs exported as CSV (EDR hunting tables, SIEM exports, any table with a time column).
Standard library only.

Usage: python3 -I csv_coverage.py <csv or folder> [...] [--time COLUMN] [--group COLUMN] [--show-groups] [--dayfirst]
       python3 -I csv_coverage.py --offset A.csv B.csv --key COLUMN[,COLUMN...] [--time COLUMN]
       python3 -I csv_coverage.py --self-test

Run it on every export before using it. An export is a copy made by a tool with its own limits and its own clock, and
"no rows" means nothing until the export is known to cover the host and the hour in question.

Coverage mode, per file: rows, the time column and how its values are written (and whether they carry a zone), values
that could not be read, period, rows per day, hours with no rows, row order, repeated rows, a hint when the period
starts and ends at the same odd clock time (times written in another zone than the query's), and a flag when the row
count looks like an export limit (a round number, a spreadsheet's row limit, or the same count in several files). With
a group column (device, host, computer) the same is given per group, because one export often covers some hosts for
days and others for hours. Groups are numbered unless --show-groups is given. The time and group columns are guessed
from common names when not given, and the report says so.

Offset mode proves a clock difference between two exports of the same events. Give key columns that identify an event
whatever its time (device and report ID, process ID and file hash, record number). Every row of B is compared with
every row of A that has the same key and the differences are counted: a difference found for nearly every row is the
clock or zone offset of B against A. The report says how many rows it used and names the next most common difference;
keys that repeat at regular intervals fit more than one offset, and the report then says it proves nothing.

Time: values are compared as written. A value such as 3/4/2026 is read as month first unless a value in the same column
settles it or --dayfirst is given, and the report says when that choice was made.

Limits: repeated rows are counted over the first three million rows of a run. The first row of each file must be the header.
Exit code 0: all files read. 1: a file could not be read, or its time column was not found or not readable. 2: usage.
"""
import sys, os, re, csv, io, hashlib, argparse, datetime, tempfile, contextlib
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import open_text, walk, parse_time, Cover
csv.field_size_limit(10 ** 9)

TIME_NAMES = ('timestamp', 'timegenerated', 'eventtime', 'time', 'datetime', 'createdtime', 'starttime', 'utctime', 'logtime', 'firstseen', 'date')
GROUP_NAMES = ('devicename', 'computername', 'computer', 'hostname', 'host', 'device', 'machinename', 'agentname')
LIMITS = {10000, 30000, 50000, 65535, 100000, 500000, 1000000, 1048575}
norm = lambda h: re.sub(r'[^a-z0-9]', '', (h or '').lower())


def find(header, wanted, names, any_time=False):
    """Column index for a name given by the user, or guessed from common names (any_time: else the first column with
    'time' in its name). Returns (index or None, guessed?)."""
    keys = [norm(h) for h in header]
    if wanted:
        return (keys.index(norm(wanted)) if norm(wanted) in keys else None), False
    for n in names:
        if n in keys:
            return keys.index(n), True
    return (next((i for i, k in enumerate(keys) if 'time' in k), None) if any_time else None), True


def rows(path):
    fh, why = open_text(path, newline='')
    if fh is None:
        raise OSError(why)
    with fh:
        rd = csv.reader(fh)
        header = next(rd, None)
        if header is None:
            raise OSError('empty file')
        yield header
        for row in rd:
            yield row


def _zone_hint(cov):
    """An export is usually cut at midnight in the zone of the query. When a busy export starts and ends within minutes of
    the same clock time and that time is not midnight, its times are probably written in another zone."""
    if cov.n < 200 or (cov.last - cov.first).total_seconds() < 23 * 3600:
        return None
    a = cov.first.hour * 3600 + cov.first.minute * 60 + cov.first.second; b = cov.last.hour * 3600 + cov.last.minute * 60 + cov.last.second
    edge = round(a / 900.0) * 900 % 86400
    near = lambda x: min((x - edge) % 86400, (edge - x) % 86400) <= 300
    if not edge or not (near(a) and near(b)):
        return None
    back = 86400 - edge
    return ('  the period starts and ends within minutes of %02d:%02d. An export cut at midnight in the zone of the query looks like this when\n'
            '  the times are written in another zone: %d h %02d min ahead of it, or %d h %02d min behind. Settle the zone before using these times'
            % (edge // 3600, edge % 3600 // 60, edge // 3600, edge % 3600 // 60, back // 3600, back % 3600 // 60))


def coverage(files, a):
    seen = {}; counts = Counter(); failed = 0; gnames = {}; total = 0
    for fi, f in enumerate(files):
        try:
            it = rows(f); header = next(it)
        except OSError as e:
            print('%s: NOT READ (%s)' % (os.path.basename(f), e)); failed += 1
            continue
        ti, tguess = find(header, a.time, TIME_NAMES, any_time=True); gi, gguess = find(header, a.group, GROUP_NAMES)
        cov = Cover(); forms = Counter(); zones = Counter(); unread = 0; n = dup_here = dup_earlier = 0; order = set(); prev = None
        groups = defaultdict(lambda: [0, Cover()])
        for row in it:
            n += 1; total += 1
            if total <= 3000000:
                h = hashlib.blake2b('\x1f'.join(row).encode('utf-8', 'replace'), digest_size=8).digest()
                was = seen.get(h)
                if was is None:
                    seen[h] = fi
                elif was == fi:
                    dup_here += 1
                else:
                    dup_earlier += 1
            if ti is None or ti >= len(row):
                continue
            got = parse_time(row[ti], dayfirst=True if a.dayfirst else None)
            if not got:
                unread += 1
                continue
            t, off, form = got
            cov.add(t); forms[form] += 1; zones['none' if off is None else 'UTC%+03d:%02d' % (int(off / 60), abs(off) % 60)] += 1
            if prev is not None and t != prev:
                order.add('ascending' if t > prev else 'descending')
            prev = t
            if gi is not None and gi < len(row):
                g = groups[row[gi].strip().lower()]
                g[0] += 1
                if len(groups) <= 2000:
                    g[1].add(t)
        counts[n] += 1
        print('%s: %s rows, %d columns' % (os.path.basename(f), format(n, ','), len(header)))
        if ti is None:
            print('  NO TIME COLUMN FOUND: name it with --time'); failed += 1
            continue
        print('  time column: %s%s; written as: %s; zone in the value: %s; values not read as a time: %s'
              % (header[ti], ' (guessed)' if tguess else '', ' | '.join('%s x%s' % (k, format(v, ',')) for k, v in forms.most_common(3)) or 'nothing readable',
                 ' | '.join('%s x%s' % (k, format(v, ',')) for k, v in zones.most_common(3)) or '-', format(unread, ',')))
        if any('read as month first' in k for k in forms):
            print('  some dates could be day first or month first and were read as month first: settle it and use --dayfirst if needed')
        for line in cov.lines():
            print(line)
        if n and not cov.n:
            print('  NO VALUE OF THE TIME COLUMN COULD BE READ: name another column with --time, or convert the column first'); failed += 1
        hint = _zone_hint(cov)
        if hint:
            print(hint)
        print('  row order: %s; rows repeated inside this file: %s; rows repeating an earlier file: %s'
              % ('all one time' if not order else order.pop() if len(order) == 1 else 'mixed', format(dup_here, ','), format(dup_earlier, ',')))
        if n in LIMITS or (n >= 10000 and n % 10000 == 0):
            print('  ROW COUNT %s IS A ROUND NUMBER: the export may have stopped at a limit. Ask for it in smaller time slices' % format(n, ','))
        if gi is not None and groups:
            print('  group column: %s%s; %d groups%s' % (header[gi], ' (guessed)' if gguess else '', len(groups), '' if a.show_groups else ' (numbered; --show-groups names them)'))
            for i, (name, (c, gc)) in enumerate(sorted(groups.items(), key=lambda kv: -kv[1][0])[:30], 1):
                label = (name or '(empty)') if a.show_groups else 'group %d' % gnames.setdefault(name, len(gnames) + 1)
                gaps = gc.empty_hours() or []
                print('    %-28s %9s rows  %s to %s  days %3d  empty hours %s' % (label[:28], format(c, ','), gc.first.strftime('%m-%d %H:%M') if gc.first else '?',
                      gc.last.strftime('%m-%d %H:%M') if gc.last else '?', len(gc.per_day()), sum(x[2] for x in gaps)))
            if len(groups) > 30:
                print('    ... and %d more groups' % (len(groups) - 30))
    same = [k for k, v in counts.items() if v > 1 and k >= 1000]
    if same:
        print('SEVERAL FILES HAVE EXACTLY THE SAME ROW COUNT (%s): that is what an export limit looks like' % ', '.join(format(k, ',') for k in same))
    if total > 3000000:
        print('repeated rows were counted over the first 3,000,000 rows only')
    return 1 if failed else 0


REPEAT_CAP = 200      # a key that repeats more often than this in A does not identify an event: left out
TOL = 2               # seconds: two exports of one event can differ by a second or two in rounding


def _hms(d):
    s = abs(d)
    return '%s%02d:%02d:%02d' % ('-' if d < 0 else '+', s // 3600, s % 3600 // 60, s % 60)


def offset(pa, pb, a):
    """Every row of B is compared with every row of A that has the same key, and the differences are counted. The
    true offset is the difference found for nearly every row. Taking only the nearest row would be wrong: when a key
    repeats, the nearest row is often another event, and the answer drifts toward zero."""
    keys = [k.strip() for k in a.key.split(',') if k.strip()]

    def load(path):
        it = rows(path); header = next(it); nk = [norm(h) for h in header]
        ki = [nk.index(norm(k)) if norm(k) in nk else None for k in keys]; ti, guessed = find(header, a.time, TIME_NAMES, any_time=True)
        if None in ki or ti is None:
            raise OSError('key or time column not found in %s' % os.path.basename(path))
        for row in it:
            if len(row) > max(ki + [ti]):
                k = tuple(row[i].strip() for i in ki); got = parse_time(row[ti], dayfirst=True if a.dayfirst else None)
                if all(k) and got:
                    yield k, got[0]
    try:
        index = defaultdict(list); na = 0
        for k, t in load(pa):
            na += 1
            index[k].append(t)
        busy = [k for k, v in index.items() if len(v) > REPEAT_CAP]
        for k in busy:
            del index[k]
        diffs = Counter(); nb = shared = 0
        for k, t in load(pb):
            nb += 1
            ts = index.get(k)
            if ts:
                shared += 1
                diffs.update({round((t - ta).total_seconds()) for ta in ts})
        print('offset of B against A (B minus A), from rows with the same %s' % ' + '.join(keys))
        print('  rows with a key and a time: A %s (%s keys), B %s; rows of B whose key is also in A: %s'
              % (format(na, ','), format(len(index) + len(busy), ','), format(nb, ','), format(shared, ',')))
        if busy:
            print('  keys left out because they repeat more than %d times in A: %s' % (REPEAT_CAP, format(len(busy), ',')))
        if not diffs:
            print('  no pair found: the key columns do not identify the same events in both files')
            return 0
        score = lambda d: sum(diffs.get(d + j, 0) for j in range(-TOL, TOL + 1))
        best = max(diffs, key=lambda d: (score(d), diffs[d]))
        rival = max((d for d in diffs if abs(d - best) > 60), key=lambda d: (score(d), diffs[d]), default=None)
        support = 0
        for k, t in load(pb):                                  # second pass: rows of B that have a partner in A at that difference
            ts = index.get(k)
            if ts and any(abs((t - ta).total_seconds() - best) <= TOL for ta in ts):
                support += 1
    except OSError as e:
        print('NOT READ: %s' % e)
        return 1
    print('  most common difference: %s, found for %s of those %s rows (%.1f%%), within %d seconds'
          % (_hms(best), format(support, ','), format(shared, ','), 100.0 * support / shared, TOL))
    print('  next most common, more than a minute away: %s' % ('none' if rival is None else '%s, on %s pairs' % (_hms(rival), format(score(rival), ','))))
    if shared < 20:
        print('  too few rows share a key: this does not prove an offset')
    elif rival is not None and score(rival) > 0.5 * score(best):
        print('  more than one difference fits, because the same keys repeat at intervals: this does not prove an offset.')
        print('  Choose key columns that identify one event (a record or report number, a process ID with a file hash)')
    elif support >= 0.8 * shared:
        print('  PROVEN within %d seconds: that difference is the clock or zone offset of B against A' % TOL)
    else:
        print('  no single difference fits most rows: this does not prove an offset')
    return 0


def self_test():
    with tempfile.TemporaryDirectory() as d:
        pa = os.path.join(d, 'a.csv'); pb = os.path.join(d, 'b.csv'); pc = os.path.join(d, 'c.csv')
        t0 = datetime.datetime(2026, 3, 3, 9, 0)
        with open(pa, 'w', newline='', encoding='utf-8-sig') as fh:
            w = csv.writer(fh); w.writerow(['Timestamp', 'DeviceName', 'ReportId', 'FileName'])
            for i in range(30):
                w.writerow([(t0 + datetime.timedelta(minutes=10 * i if i < 20 else 10 * i + 240)).strftime('%Y-%m-%dT%H:%M:%SZ'), 'host-a' if i % 3 else 'host-b', 1000 + i, 'x.exe'])
            w.writerow([(t0 + datetime.timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ'), 'host-a', 1001, 'x.exe'])       # a repeated row
            w.writerow(['not a time', 'host-a', 1, 'x.exe'])
        with open(pb, 'w', newline='', encoding='utf-8') as fh:
            w = csv.writer(fh); w.writerow(['Time', 'Computer', 'ReportId'])
            for i in range(30):
                w.writerow([(t0 + datetime.timedelta(minutes=10 * i if i < 20 else 10 * i + 240) + datetime.timedelta(minutes=90)).strftime('%b %d, %Y %I:%M:%S %p'), 'HOST-A', 1000 + i])
        with open(pc, 'w', newline='', encoding='utf-8') as fh:
            w = csv.writer(fh); w.writerow(['Timestamp', 'DeviceName'])
            for i in range(10000):
                w.writerow(['2026-03-03 10:00:%02d' % (i % 60), 'host-c'])
        pd_, pe = os.path.join(d, 'd.csv'), os.path.join(d, 'e.csv')
        for path, shift in ((pd_, 0), (pe, 90)):                    # one job name every ten minutes: the key does not identify an event
            with open(path, 'w', newline='', encoding='utf-8') as fh:
                w = csv.writer(fh); w.writerow(['Time', 'Job'])
                for i in range(40):
                    w.writerow([(t0 + datetime.timedelta(minutes=10 * i + shift)).strftime('%Y-%m-%d %H:%M:%S'), 'nightly'])
        out = []
        for argv in ([pa], [pc], ['--offset', pa, pb, '--key', 'ReportId'], [os.path.join(d, 'missing.csv')], ['--offset', pd_, pe, '--key', 'Job']):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(argv)
            out.append((rc, buf.getvalue()))
        (ra, A), (rc_, C), (ro, O), (rm, M), (r2, O2) = out
        checks = [
            ('rows, guessed columns and time form', '32 rows, 4 columns' in A and 'time column: Timestamp (guessed)' in A and 'YYYY-MM-DD with zone x31' in A and 'UTC+00:00 x31' in A),
            ('unreadable time counted, repeated row counted', 'values not read as a time: 1' in A and 'rows repeated inside this file: 1' in A),
            ('gap of four hours found', 'hours with no rows inside the period: 3' in A or 'hours with no rows inside the period: 4' in A),
            ('groups numbered, not named', 'group 1' in A and 'host-a' not in A and '2 groups' in A),
            ('round row count flagged', 'ROW COUNT 10,000 IS A ROUND NUMBER' in C),
            ('offset of ninety minutes proven from thirty rows', 'most common difference: +01:30:00, found for 30 of those 30 rows' in O and 'PROVEN' in O and 'clock or zone offset' in O),
            ('a key that repeats at intervals proves nothing', 'most common difference: +01:30:00' in O2 and 'does not prove an offset' in O2 and 'PROVEN' not in O2),
            ('missing file reported, exit code 1', 'NOT READ' in M and rm == 1 and ra == 0 and ro == 0),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Coverage and clock checks for logs exported as CSV.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--time'); ap.add_argument('--group'); ap.add_argument('--show-groups', action='store_true')
    ap.add_argument('--dayfirst', action='store_true'); ap.add_argument('--offset', nargs=2, metavar=('A.csv', 'B.csv')); ap.add_argument('--key')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.offset:
        if not a.key:
            ap.error('--offset needs --key')
        return offset(a.offset[0], a.offset[1], a)
    if not a.targets:
        ap.print_usage(); return 2
    return coverage([f for f in walk(a.targets) if len(a.targets) == 1 and os.path.isfile(a.targets[0]) or f.lower().endswith(('.csv', '.csv.gz', '.tsv'))], a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
