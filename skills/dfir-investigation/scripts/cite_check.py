#!/usr/bin/env python3
"""Check a report's file-and-line citations against the source files. Standard library only.

Usage: python3 -I cite_check.py <report.md|.txt|.docx> <source file or folder> [...]
       python3 -I cite_check.py --self-test

A citation is one of:
  name.ext:123          name.ext:120-128
  name.ext line 123     name.ext, lines 120-128     name.ext lines 120 to 128
  line 123, lines 120-128 with no file name: the last file named earlier on the same line of the report
A quoted fragment on the same report line ("...", '...', “...” or `...`), the first one after the citation, is checked
too: it must occur in the cited line or range (case and runs of spaces ignored). Host and port pairs in addresses
(example.org:443, //host:8080) are not citations.

For each citation it prints the report line, the source and one result:
  found                   the line exists, and the fragment, if any, is in it
  line out of range       the source has fewer lines
  quote not at that line  the fragment is not in the cited line or range; the nearest line where it does occur is given
  quote not in file       the fragment occurs nowhere in the source
  file not supplied       a source with that name was not given
  no file named           a bare line reference with no file named before it on the same line
It prints line numbers, file names and counts, never the report's text or the source's.

Source files are matched by name (case ignored); two sources with the same name are refused. They are read as text:
UTF-8, UTF-16 and .gz. Line numbers count from 1, as an editor shows them.

Exit code 0: every citation found. 1: any other result except a file not supplied. 3: only files not supplied (the rest
found). 2: usage, or a report that cannot be read.
"""
import sys, os, re, html, zipfile, tempfile, io, contextlib, bisect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import walk, open_text

NAME = r'(?<![/\w.@:-])([\w][\w.-]*\.[A-Za-z][A-Za-z0-9]{0,5})'
NUM = r'(\d{1,9})(?:\s*(?:-|–|to)\s*(\d{1,9}))?'
CITE = re.compile(NAME + r'(?::' + NUM + r'(?![\d/:])|,?\s+lines?\s+' + NUM + r')|\blines?\s+' + NUM, re.I)
QUOTE = re.compile(r'"([^"]{3,200})"|“([^”]{3,200})”|`([^`]{3,200})`|(?<![\w])\'([^\']{3,200})\'(?![\w])')
SPACE = re.compile(r'\s+')
MAX_PART = 50 * 1024 * 1024
MAX_TOTAL = 100 * 1024 * 1024
TOKENS = re.compile(r'<w:(?:t|delText)(?:\s[^<>]*)?>([^<]*)</w:(?:t|delText)>|</w:p>|<w:tab/>|<w:br/>')


def norm(s):
    return SPACE.sub(' ', s).strip().lower()


def docx_lines(path):
    """Paragraphs of the body, footnotes and endnotes. Refuses compression other than stored or deflate, parts that
    declare a DTD or an entity, and more than MAX_TOTAL bytes of text parts."""
    budget = MAX_TOTAL
    out = []
    with zipfile.ZipFile(path) as z:
        names = [i for i in z.infolist() if i.filename in ('word/document.xml', 'word/footnotes.xml', 'word/endnotes.xml')]
        for info in names:
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError('a part uses a compression method this reader does not accept')
            if info.file_size > MAX_PART or info.file_size > budget:
                raise ValueError('a part is larger than this reader accepts')
            budget -= info.file_size
            data = z.open(info).read(info.file_size + 1)
            if len(data) > info.file_size:
                raise ValueError('a part is larger than its declared size')
            xml = data.decode('utf-8', 'replace')
            if '<!DOCTYPE' in xml or '<!ENTITY' in xml:
                raise ValueError('a part declares a DTD or an entity')
            cur = []
            for m in TOKENS.finditer(xml):
                tok = m.group(0)
                if m.group(1) is not None:
                    cur.append(html.unescape(m.group(1)))
                elif tok == '</w:p>':
                    out.append(''.join(cur)); cur = []
                else:
                    cur.append(' ')
            if cur:
                out.append(''.join(cur))
    return out


def report_lines(path):
    if path.lower().endswith(('.docx', '.docm')):
        return docx_lines(path)
    fh, why = open_text(path)
    if fh is None:
        raise ValueError(why)
    with fh:
        return fh.read().splitlines()


def citations(lines):
    """[(report line, file name or None, first, last, fragment or None)]"""
    out = []
    for i, line in enumerate(lines, 1):
        last_file = None
        hits = list(CITE.finditer(line))
        for k, m in enumerate(hits):
            name = m.group(1)
            if name:
                a, b = (m.group(2), m.group(3)) if m.group(2) else (m.group(4), m.group(5))
                last_file = name
            else:
                a, b = m.group(6), m.group(7)
                name = last_file
            first, last = int(a), int(b or a)
            if last < first:
                first, last = last, first
            end = hits[k + 1].start() if k + 1 < len(hits) else len(line)
            q = QUOTE.search(line, m.end(), end)
            frag = next((g for g in q.groups() if g), None) if q else None
            out.append((i, name, first, last, norm(frag) if frag else None))
    return out


def scan_source(path, wanted, fragments):
    """Line count, the text of each wanted line, and every line number where each fragment occurs."""
    fh, why = open_text(path)
    if fh is None:
        raise ValueError(why)
    text, where, n = {}, {f: [] for f in fragments}, 0
    with fh:
        for n, line in enumerate(fh, 1):
            low = None
            if n in wanted:
                low = norm(line); text[n] = low
            if fragments:
                low = low if low is not None else norm(line)
                for f in fragments:
                    if f in low and len(where[f]) < 100000:
                        where[f].append(n)
    return n, text, where


def main(argv):
    if argv[:1] == ['--self-test']:
        return self_test()
    if len(argv) < 2 or argv[0].startswith('-'):
        print(__doc__.split('\n\n')[0]); return 2
    try:
        lines = report_lines(argv[0])
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        print('cite_check: the report cannot be read: %s' % e); return 2
    sources, dup = {}, set()
    for p in walk(argv[1:]):
        k = os.path.basename(p).lower()
        if k in sources:
            dup.add(k)
        sources[k] = p
    if dup:
        print('cite_check: two sources share a name (%s): give one of each' % ', '.join(sorted(dup))); return 2
    cites = citations(lines)
    per = {}
    for c in cites:
        if c[1] and c[1].lower() in sources:
            w = per.setdefault(c[1].lower(), (set(), set()))
            if c[3] - c[2] <= 10000:
                w[0].update(range(c[2], c[3] + 1))
            if c[4]:
                w[1].add(c[4])
    facts, unread = {}, {}
    for k, (wanted, frags) in per.items():
        try:
            facts[k] = scan_source(sources[k], wanted, frags)
        except ValueError as e:
            unread[k] = str(e)
    counts = {}
    print('cite_check: %d report lines, %d citations, %d sources given' % (len(lines), len(cites), len(sources)))
    for i, name, a, b, frag in cites:
        ref = '%d' % a if a == b else '%d-%d' % (a, b)
        k = name.lower() if name else None
        if name is None:
            res = 'no file named'
        elif k not in sources:
            res = 'file not supplied'
        elif k in unread:
            res = 'source not readable (%s)' % unread[k]
        else:
            n, text, where = facts[k]
            if b > n:
                res = 'line out of range (the source has %d lines)' % n
            elif frag and b - a > 10000:
                res = 'range too wide to check the quote'
            elif frag and not any(frag in text.get(x, '') for x in range(a, b + 1)):
                hits = where.get(frag) or []
                if not hits:
                    res = 'quote not in file'
                else:
                    j = bisect.bisect_left(hits, a)
                    near = min((h for h in hits[max(0, j - 1):j + 1]), key=lambda h: abs(h - a))
                    res = 'quote not at that line (nearest at line %d; on %d line%s in all)' % (near, len(hits), '' if len(hits) == 1 else 's')
            else:
                res = 'found' + (' with quote' if frag else '')
        key = res.split(' (')[0].replace(' with quote', '')
        counts[key] = counts.get(key, 0) + 1
        print('  report line %-6d %-28s %-12s %s' % (i, (name or '-')[:28], ref, res))
    print('\nSUMMARY: ' + ', '.join('%s %d' % kv for kv in sorted(counts.items())) if counts else '\nSUMMARY: no citation found')
    other = [k for k in counts if k not in ('found', 'file not supplied')]
    if other:
        return 1
    return 3 if counts.get('file not supplied') else 0


def self_test():
    src = ['GET /a 200', 'POST /enrol 500 error branch', 'GET /b 200', 'alpha  Beta gamma', 'line five', 'line six',
           'the gamma ray', 'eight', 'nine', 'ten']
    report = ['Finding 1. The request ran (app.log:4, "alpha beta"). Confidential wording here.',
              'See app.log:99 and app.log line 2 "gamma ray". Also app.log, lines 5-6 and then lines 8 to 9.',
              'The appliance answered on https://edge.example.org:443/api and //host:8080 too.',
              'Missing source: other.log:5.',
              'A quote never there: app.log:7 "delta".',
              'Orphan: line 3.']
    checks = []
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, 'src'))
        with open(os.path.join(d, 'src', 'app.log'), 'w') as fh:
            fh.write('\n'.join(src) + '\n')
        md = os.path.join(d, 'r.md')
        with open(md, 'w') as fh:
            fh.write('\n'.join(report) + '\n')
        dx = os.path.join(d, 'r.docx')
        with zipfile.ZipFile(dx, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('word/document.xml', '<w:document><w:body>' + ''.join(
                '<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>' % html.escape(l, quote=False) for l in report) + '</w:body></w:document>')
        outs = []
        for rep in (md, dx):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([rep, os.path.join(d, 'src')])
            outs.append((rc, buf.getvalue()))
        bomb = os.path.join(d, 'b.docx')
        with zipfile.ZipFile(bomb, 'w', zipfile.ZIP_BZIP2) as z:
            z.writestr('word/document.xml', '<w:document/>')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_bomb = main([bomb, os.path.join(d, 'src')])
    (rc, out), (rc_dx, out_dx) = outs
    body = out.split('\n', 1)[1]
    checks = [
        ('eight citations found, addresses with ports left alone', '6 report lines, 8 citations' in out),
        ('a good citation with its quote is found', 'report line 1      app.log                      4            found with quote' in out),
        ('a line past the end is reported with the length', 'line out of range (the source has 10 lines)' in out),
        ('a misplaced quote gives the nearest line that holds it', 'quote not at that line (nearest at line 7' in out),
        ('a bare range takes the file named before it', 'app.log                      8-9' in out),
        ('a missing source and an orphan reference are reported', 'file not supplied' in out and 'no file named' in out),
        ('a quote found nowhere is reported', 'quote not in file' in out),
        ('exit code 1 when anything does not match', rc == 1),
        ('a Word report gives the same result', out_dx.split('\n', 1)[1] == body and rc_dx == 1),
        ('no report text is printed', 'Confidential' not in out and 'Orphan' not in out and 'alpha' not in out.lower()),
        ('a Word file with an unusual compression method is refused', rc_bomb == 2),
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
