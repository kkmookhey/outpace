#!/usr/bin/env python3
"""Read SQL Server error logs (ERRORLOG, ERRORLOG.1 ...): a profile by default, a masked table on request.
Standard library only.

Usage: python3 -I sql_errorlog_read.py <file or folder> [...] [--names] [--out entries.csv]
       python3 -I sql_errorlog_read.py --self-test

Counting unit: one entry is one stamped line plus the unstamped lines that follow it. A failed log-in writes two
entries (the error number line, then the message): this reader counts the message as the failure and the number line
separately, so failures are not counted twice.

Time: the server's local time with no zone on the entry. The start-up header of each log states the server's offset
("UTC adjustment"), and the profile reports it when it is there.

Each entry gets one plain-words class (first match wins): risky option changed (command shell, OLE automation, CLR,
ad hoc queries, external scripts, advanced options), configuration option changed, log-in failed, log-in succeeded,
backup or restore, error log cycled or trace changed, server started or stopped, database started or recovered,
integrity check, stack dump or severe error, error number line, other.

What this log shows well: option changes with old and new value, every backup and restore with its target (a backup to
a network path or an odd folder is a way to take a whole database), failed log-ins with the client address, restarts.
What it cannot show: statements that were run, data that was read, successful log-ins unless that audit setting is on.
A new file starts at each restart or when someone cycles the log, and only a few files are kept.

The profile prints counts only. --out writes one row per entry with e-mail addresses and long numbers masked; text in
quotes (names, option values) and client addresses are withheld unless --names is given.

As a library (values are raw: mask before printing):

    from sql_errorlog_read import iter_entries, classify
    for e in iter_entries(path, stats):   # stats: a Counter that receives 'orphan' (lines before the first stamped entry)
        e['time'], e['source'], e['text'], e['class'], e['file'], e['line']

Limits: classes are found by the engine's English message text. A server set to another language needs other patterns.
Exit code 0: all files read. 1: a file could not be read. 2: usage.
"""
import sys, os, re, csv, io, argparse, tempfile, contextlib
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import open_text, walk, parse_time, Cover
from mask import mask, csv_writer

LINE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+ (\S+)\s+(.*)$')
RISKY = r"Configuration option '(xp_cmdshell|Ole Automation Procedures|clr enabled|clr strict security|Ad Hoc Distributed Queries|external scripts enabled|show advanced options|cross db ownership chaining|remote admin connections)'"
CLASSES = [(name, re.compile(rx, re.I | re.S)) for name, rx in [
    ('risky option changed', RISKY),
    ('configuration option changed', r"Configuration option '"),
    ('log-in failed', r'Login failed for user'),
    ('log-in succeeded', r'Login succeeded for user'),
    ('backup or restore', r'Database backed up|Log was backed up|Database differential changes were backed up|Database was restored|Log was restored|'
                          r'\b(BACKUP|RESTORE)\b.{0,40}\b(DATABASE|LOG)\b|BACKUP failed|RESTORE failed|Restore is complete'),
    ('error log cycled or trace changed', r'error log has been reinitialized|SQL Trace (ID \d+ )?was (started|stopped)|SQL Trace stopped|Audit: Server Audit'),
    ('server started or stopped', r'SQL Server is (starting|now ready|terminating)|Server process ID is|SQL Server shutdown|Microsoft SQL Server \d{4}'),
    ('database started or recovered', r'Starting up database|Recovery of database|Recovery is complete|Recovery completed for database'),
    ('integrity check', r'DBCC CHECK(DB|TABLE|ALLOC|CATALOG)'),
    ('stack dump or severe error', r'Stack Dump|SqlDumpExceptionHandler|EXCEPTION_ACCESS_VIOLATION|Severity: (1[7-9]|2\d)\b|non-yielding'),
    ('error number line', r'^Error: \d+, Severity: \d+, State: \d+'),
]]
ORDER = [n for n, _ in CLASSES] + ['other']
COLS = ['time', 'file', 'source', 'class', 'text']


def classify(text):
    for name, rx in CLASSES:
        if rx.search(text):
            return name
    return 'other'


def iter_entries(path, stats=None):
    """Yield one dict per entry (a stamped line with the lines that continue it)."""
    stats = stats if stats is not None else Counter()
    fh, why = open_text(path)
    if fh is None:
        raise OSError(why)
    cur = None
    with fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip('\r\n')
            m = LINE.match(line)
            if m:
                if cur:
                    cur['class'] = classify(cur['text'])
                    yield cur
                cur = dict(time=m.group(1), source=m.group(2), text=m.group(3), file=path, line=n)
            elif cur is not None:
                if line.strip():
                    cur['text'] += '\n' + line
            elif line.strip():
                stats['orphan'] += 1
    if cur:
        cur['class'] = classify(cur['text'])
        yield cur


def _safe(text, names):
    """The message for the table. Unless --names: quoted values, client addresses, braced lists and database names are
    withheld, on the whole message before it is cut, so a value that the cut would halve is withheld too."""
    t = text or ''
    if not names:
        t = re.sub(r"'[^']*(?:'|$)", "'…'", t)
        t = re.sub(r'\[CLIENT:[^\]]*(?:\]|$)', '[CLIENT: withheld]', t)
        t = re.sub(r'\{[^}]*(?:\}|$)', '{…}', t)
        t = re.sub(r'(?i)\b(database: )[^,\s]+', r'\1…', t)
    return mask(t, 400)


def report(files, a):
    st = Counter(); cov = Cover(); cls = Counter(); per_file = []; unread = []; total = written = 0
    utc = Counter(); states = Counter(); clients = set(); bk = Counter(); risky = Counter(); src = Counter()
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(COLS)
    for f in files:
        n = 0; first = last = None
        try:
            for e in iter_entries(f, st):
                n += 1; c = e['class']; t = e['text']
                cls[c] += 1
                src['spid' if re.match(r'(?i)spid\d+', e['source']) else e['source'][:12]] += 1
                first = first or e['time']; last = e['time']
                when = parse_time(e['time'])
                if when:
                    cov.add(when[0])
                m = re.search(r'UTC adjustment: ([+-]?\d+:\d+)', t)
                if m:
                    utc[m.group(1)] += 1
                m = re.match(r'Error: 18456, Severity: \d+, State: (\d+)', t)
                if m:
                    states[m.group(1)] += 1
                if c == 'log-in failed':
                    m = re.search(r'\[CLIENT: ([^\]]*)\]', t)
                    clients.add(m.group(1).strip() if m else '')
                elif c == 'backup or restore':
                    bk['entries'] += 1
                    bk['to or from a network path'] += 1 if re.search(r"['{]\s*\\\\", t) else 0      # a quote or brace, then two backslashes
                    bk['disk'] += 1 if re.search(r'TYPE=DISK', t, re.I) else 0
                    bk['virtual device (backup software)'] += 1 if re.search(r'TYPE=VIRTUAL_DEVICE', t, re.I) else 0
                    bk['URL'] += 1 if re.search(r'TYPE=URL', t, re.I) else 0
                    bk['failed'] += 1 if re.search(r'failed', t, re.I) else 0
                elif c == 'risky option changed':
                    m = re.search(RISKY + r' changed from (\d+) to (\d+)', t, re.I)
                    risky[(m.group(1).lower(), m.group(2), m.group(3)) if m else ('(form not read)', '', '')] += 1
                if w:
                    w.writerow([e['time'], os.path.basename(f), e['source'], c, _safe(t, a.names)])
                    written += 1
            per_file.append((os.path.basename(f), n, first, last)); total += n
        except OSError as e:
            unread.append((f, str(e)))
    if out:
        out.close()
    print('SQL Server error logs: %d files read, %s entries, %s lines before any stamped entry' % (len(per_file), format(total, ','), format(st['orphan'], ',')))
    print("  times are the server's local time with no zone on the entry; offset stated in the start-up header: "
          + (', '.join('UTC adjustment %s (%d times)' % kv for kv in utc.most_common(3)) or 'not found in these files'))
    for name, n, first, last in per_file:
        print('    %-18s %9s entries  %s to %s' % (name, format(n, ','), first or '?', last or '?'))
    for line in cov.lines(what='entries'):
        print(line)
    print('  entries by class: ' + ' | '.join('%s %s' % (k, format(cls[k], ',')) for k in ORDER if cls[k]))
    if risky:
        print('  risky option changes (option, from, to, times): ' + ' | '.join('%s %s->%s x%d' % (k[0], k[1], k[2], v) for k, v in risky.most_common(12)))
    if bk:
        print('  backup or restore: ' + ' | '.join('%s %s' % (k, format(v, ',')) for k, v in bk.items()) + '  (read the targets with --names: a backup to an unusual place can carry a whole database away)')
    if cls['log-in failed'] or states:
        print('  failed log-ins: %s from %d client addresses; state on the error line: %s  (5 = no such login, 8 = wrong password; see the vendor table for others)'
              % (format(cls['log-in failed'], ','), len(clients - {''}), ' | '.join('%s x%s' % (k, format(v, ',')) for k, v in states.most_common(6)) or 'none'))
    print('  not in this log: statements run, data read, and successful log-ins unless that audit setting is on')
    if w:
        print('  wrote %s entries to %s%s' % (format(written, ','), a.out, ' with names and client addresses: keep it with the evidence' if a.names else ' with quoted text and client addresses withheld'))
    for f, why in unread:
        print('  NOT READ: %s (%s)' % (f, why))
    return 1 if unread else 0


def self_test():
    lines = [
        'Microsoft SQL Server header text that carries no stamp',
        '2026-03-03 10:00:00.01 Server      UTC adjustment: 4:00',
        '2026-03-03 10:00:01.10 Logon       Error: 18456, Severity: 14, State: 8.',
        "2026-03-03 10:00:01.10 Logon       Login failed for user 'app_user'. Reason: Password did not match that for the login provided. [CLIENT: 203.0.113.9]",
        "2026-03-03 10:05:00.00 spid55      Configuration option 'show advanced options' changed from 0 to 1. Run the RECONFIGURE statement to install.",
        "2026-03-03 10:05:01.00 spid55      Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install.",
        "2026-03-03 10:06:00.00 spid55      Configuration option 'max degree of parallelism' changed from 0 to 4. Run the RECONFIGURE statement to install.",
        "2026-03-03 13:00:00.00 Backup      Database backed up. Database: Sales, creation date(time): 2020/01/01(10:00:00), pages dumped: 1000, first LSN: 1:1:1, last LSN: 1:2:1, number of dump devices: 1, device information: (FILE=1, TYPE=DISK: {'\\\\fileserver\\share\\sales.bak'}). This is an informational message only.",
        '2026-03-03 13:10:00.00 spid60      Error: 824, Severity: 24, State: 2.',
        '2026-03-03 13:10:00.00 spid60      A message that',
        '   continues on a second line',
        '2026-03-03 13:20:00.00 spid7s      The error log has been reinitialized. See the previous log for older entries.']
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'ERRORLOG.1')
        with open(p, 'wb') as fh:
            fh.write(('\r\n'.join(lines) + '\r\n').encode('utf-16'))
        st = Counter(); es = list(iter_entries(p, st)); c = [e['class'] for e in es]
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([d, '--out', outp])
        rep = buf.getvalue()
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        checks = [
            ('ten entries from a UTF-16 file, one line before the first stamp', len(es) == 10 and st['orphan'] == 1),
            ('continuation line joined', es[8]['text'].endswith('continues on a second line')),
            ('failure counted once, number line apart', c[1] == 'error number line' and c[2] == 'log-in failed'),
            ('risky and ordinary option changes told apart', c[3] == c[4] == 'risky option changed' and c[5] == 'configuration option changed'),
            ('backup, severe error and log cycle', c[6] == 'backup or restore' and c[7] == 'stack dump or severe error' and c[9] == 'error log cycled or trace changed'),
            ('profile: offset, states, risky options, network path', 'UTC adjustment 4:00' in rep and '8 x1' in rep and 'xp_cmdshell 0->1 x1' in rep and 'to or from a network path 1' in rep),
            ('profile holds no name or address', not re.search(r'app_user|203\.0\.113|fileserver|Sales', rep)),
            ('table: quoted text, device path, database name and client address withheld', not re.search(r'app_user|203\.0\.113|fileserver|Sales', table) and 'withheld' in table),
            ('a quoted value or client address cut off at the end is still withheld',
             'qqqq' not in _safe("Login failed for user '" + 'q' * 500 + "'. Reason: x", False)
             and '203.0.113' not in _safe('Login failed. [CLIENT: 203.0.113.9', False)),
            ('exit code 0', rc == 0),
        ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Read SQL Server error logs: a profile by default, a masked table with --out.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--out')
    ap.add_argument('--names', action='store_true', help='keep quoted text and client addresses in --out'); ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    files = [f for f in walk(a.targets) if len(a.targets) == 1 and os.path.isfile(a.targets[0]) or re.match(r'(?i)errorlog(\.\d+)?(\.txt|\.log)?$', os.path.basename(f))]
    return report(files, a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
