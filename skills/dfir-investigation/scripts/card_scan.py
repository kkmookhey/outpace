#!/usr/bin/env python3
"""Find card-number-like values in text logs before anyone writes "no card data was seen". Standard library only.

Usage: python3 -I card_scan.py <file or folder> [...]
       python3 -I card_scan.py --self-test

It reports two things, as counts only:

- Masked values: digits around a run of x, X, * or #, grouped by the digits shown and the shape, with the field name in
  front of them when there is one (a name followed by : or =).
- Unmasked runs of 13 to 19 digits that start with 2 to 6, written together or in groups split by spaces or dashes, with
  how many pass the Luhn check. About 1 in 10 ordinary identifiers passes by chance, so the share matters more than the
  count: near 100% means card numbers. A first-six-digit prefix whose runs nearly all pass is listed even when the overall
  share is low, because a few real card numbers can hide among many identifiers.

It prints first six digits, lengths, shapes, counts, file names and line numbers. It never prints a full value or the
text around one, so the output can be pasted into notes. A hit needs a person to decide what it is: ask the customer
whether the first six digits are theirs.

It reads plain text, UTF-16 text and .gz files. Every file it could not read is listed, because an unread file is not a
clean file: extract archives first, and read spreadsheets with xlsx_read.py.
Exit code 0: every file was read and nothing was found. 1: something was found, or a file could not be read. 2: usage.
"""
import sys, os, re, gzip
from collections import Counter, defaultdict

MASKED = re.compile(r'(?<![\w.])(\d{4,6})[- ]?([xX*#]{2,4}[- ]?[xX*#]{2,8}[- ]?[xX*#]{0,4})[- ]?(\d{0,4})(?![\w])')
PLAIN = re.compile(r'(?<![\w.])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}|\d{4}([ -])\d{6}\2\d{5})(?!\w|\.\d)')
FIELD = re.compile(r'''([A-Za-z_][\w.]{2,30})["']?\s*[:=]\s*["']?$''')
STAMP = re.compile(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}')


def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def open_text(path):
    """Return (file object, None), or (None, reason) when the file cannot be read as text."""
    try:
        if path.lower().endswith('.gz'):
            return gzip.open(path, 'rt', encoding='utf-8', errors='replace'), None
        with open(path, 'rb') as fh:
            head = fh.read(4096)
        nul = head.count(b'\x00')
        if head.startswith((b'\xff\xfe', b'\xfe\xff')):
            enc = 'utf-16'
        elif nul > len(head) // 4 and head[1:2] == b'\x00':     # UTF-16 without a byte-order mark
            enc = 'utf-16-le'
        elif nul > len(head) // 4 and head[0:1] == b'\x00':
            enc = 'utf-16-be'
        elif nul:
            return None, 'binary or archive'
        else:
            enc = 'utf-8'
        return open(path, encoding=enc, errors='replace'), None
    except OSError as e:
        return None, type(e).__name__


def scan(target):
    """Scan one file or folder. Returns a dict of counters; nothing in it holds a full value except the two sets used
    to count distinct values, which are never printed."""
    r = dict(read=0, unread=[], masked=defaultdict(lambda: dict(n=0, values=set(), fields=Counter(), first='', last='', where='')),
             cand=Counter(), valid=Counter(), distinct=defaultdict(set), pre_cand=Counter(), pre_valid=Counter(), files_hit=set())
    if os.path.isdir(target):
        paths = [os.path.join(root, f) for root, dirs, fs in os.walk(target) for f in sorted(fs) if not f.startswith('.')]
    else:
        paths = [target]
    for p in sorted(paths):
        fh, why = open_text(p)
        name = os.path.basename(p)
        if fh is None:
            r['unread'].append('%s (%s)' % (name, why)); continue
        stamp = ''
        try:
            with fh:
                for n, line in enumerate(fh, start=1):
                    m = STAMP.search(line)
                    if m:
                        stamp = m.group(0)
                    for mm in MASKED.finditer(line):
                        key = (mm.group(1), len(re.sub(r'[- ]', '', mm.group(2))), len(mm.group(3)))
                        g = r['masked'][key]
                        g['n'] += 1; g['values'].add(mm.group(0)); g['last'] = stamp
                        if g['n'] == 1:
                            g['first'] = stamp; g['where'] = '%s line %d' % (name, n)
                        f = FIELD.search(line[max(0, mm.start() - 60):mm.start()])
                        g['fields'][f.group(1) if f else '(no field name)'] += 1
                        r['files_hit'].add(name)
                    for mm in PLAIN.finditer(line):
                        digits = re.sub(r'[ -]', '', mm.group(0))
                        if digits[0] not in '23456':
                            continue
                        k = len(digits); pre = (k, digits[:6])
                        r['cand'][k] += 1; r['pre_cand'][pre] += 1
                        if luhn(digits):
                            r['valid'][k] += 1; r['pre_valid'][pre] += 1; r['distinct'][k].add(digits); r['files_hit'].add(name)
            r['read'] += 1
        except (OSError, EOFError, UnicodeError) as e:      # for example a truncated .gz
            r['unread'].append('%s (%s part-way through)' % (name, type(e).__name__))
    return r


def report(target, r):
    print('## %s: %d files read, %d not read' % (target, r['read'], len(r['unread'])))
    if r['unread']:
        print('   NOT READ, so not cleared: ' + ', '.join(r['unread'][:20]) + (' and %d more' % (len(r['unread']) - 20) if len(r['unread']) > 20 else ''))
    total = sum(g['n'] for g in r['masked'].values())
    print('   Masked card-like values: %d occurrences in %d groups' % (total, len(r['masked'])))
    for (shown, hidden, tail), g in sorted(r['masked'].items(), key=lambda kv: -kv[1]['n'])[:15]:
        fields = ', '.join('%s x%d' % fc for fc in g['fields'].most_common(3))
        when = (' | first %s, last %s' % (g['first'], g['last'])) if g['first'] else ''
        print('     starts %s, %d masked, %d shown at the end: %d occurrences, %d distinct | field: %s%s | first at %s'
              % (shown, hidden, tail, g['n'], len(g['values']), fields, when, g['where']))
    print('   Unmasked runs of 13 to 19 digits starting 2 to 6: %d, of which %d pass the Luhn check' % (sum(r['cand'].values()), sum(r['valid'].values())))
    for k in sorted(r['cand']):
        c, v = r['cand'][k], r['valid'][k]
        share = v / c
        verdict = ('too few to tell, look at them' if c < 20 and v else
                   'LIKELY CARD NUMBERS' if share >= 0.5 else
                   'about what ordinary identifiers give by chance; a few card numbers could still be among them' if share <= 0.2 else
                   'mixed, some may be card numbers')
        print('     %d digits: %d runs, %d pass (%.0f%%), %d distinct: %s' % (k, c, v, 100 * share, len(r['distinct'][k]), verdict))
    strong = [(pre, r['pre_valid'][pre], n) for pre, n in r['pre_cand'].items() if r['pre_valid'][pre] >= 3 and r['pre_valid'][pre] >= 0.9 * n]
    for (k, six), v, n in sorted(strong, key=lambda t: -t[1])[:10]:
        print('     first six %s (%d digits): %d of %d runs pass. A prefix whose runs nearly all pass points to card numbers' % (six, k, v, n))
    found = bool(total or sum(r['valid'].values()))
    print('   Result: %s' % ('card-like values in %d file(s). A person decides what they are.' % len(r['files_hit']) if found else
                             'nothing card-like in the files read.' + (' Files were not read, so this is not a clearance.' if r['unread'] else '')))
    return found or bool(r['unread'])


def self_test():
    import tempfile, random

    def with_check(body):                   # build Luhn-valid test values in code, so no card number sits in this file
        return next(body + d for d in '0123456789' if luhn(body + d))

    visa, amex, mc, other = (with_check(b) for b in ('411111' + '0' * 9, '378282' + '0' * 8, '555555' + '0' * 9, '401288' + '0' * 9))
    rnd = random.Random(1)
    ids = [str(rnd.randrange(2 * 10 ** 15, 7 * 10 ** 15)) for _ in range(200)]
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, 'a.log'), 'w', encoding='utf-8') as fh:
            fh.write('2026-03-03 10:00:01 INFO CardNo: 411111XXXXXX1111 ok\n')
            fh.write('2026-03-03 10:00:02 paid with %s %s %s %s\n' % (visa[:4], visa[4:8], visa[8:12], visa[12:]))
            fh.write('2026-03-03 10:00:03 amex %s-%s-%s\n' % (amex[:4], amex[4:10], amex[10:]))
            fh.write('amount 1234567890123.45 ref 12345678901234567890123 epoch 1798300000000\n')
            fh.write(''.join('txn id=%s\n' % i for i in ids))
        with open(os.path.join(d, 'b.log'), 'w', encoding='utf-16') as fh:
            fh.write('pan=%s\n' % mc)
        with gzip.open(os.path.join(d, 'c.log.gz'), 'wt', encoding='utf-8') as fh:
            fh.write('card %s\n' % other)
        with open(os.path.join(d, 'd.bin'), 'wb') as fh:
            fh.write(b'PK\x03\x04\x00\x00binary')
        r = scan(d)
        report('(self-test files)', r)
    by_chance = sum(luhn(i) for i in ids)
    checks = [
        ('masked value found once', sum(g['n'] for g in r['masked'].values()) == 1),
        ('its field name is CardNo', r['masked'][('411111', 6, 4)]['fields']['CardNo'] == 1),
        ('spaced 16-digit number found', r['pre_valid'][(16, '411111')] == 1),
        ('dashed 15-digit number found', r['pre_valid'][(15, '378282')] == 1),
        ('UTF-16 file read', r['pre_valid'][(16, '555555')] == 1),
        ('.gz file read', r['pre_valid'][(16, '401288')] == 1),
        ('binary file listed as not read', len(r['unread']) == 1 and r['read'] == 3),
        ('decimal, 23-digit and 13-digit epoch values ignored', r['cand'][13] == 0 and r['cand'][19] == 0),
        ('identifiers pass at the chance rate', r['valid'][16] == by_chance + 3 and r['cand'][16] == len(ids) + 3),
    ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__); return 2
    if argv[0] == '--self-test':
        return self_test()
    flagged = False
    for target in argv:
        if not os.path.exists(target):
            print('## %s: not found' % target); flagged = True; continue
        flagged |= report(target, scan(target))
    return 1 if flagged else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
