#!/usr/bin/env python3
"""Check a workbook you built before it is issued. Standard library only.

Usage: python3 -I check_xlsx.py [--big] <file.xlsx> [<file.xlsx> ...]

For each file: the zip is intact, every part parses as XML, every shared-string index resolves, no cell holds an error
value, and every formula of the form SUM(A1:B9) equals its cached value when recomputed from the cells. Other formulas
are listed as not checked. Exit code 0 when every file is clean, 1 otherwise.

Before anything is decompressed, a file whose parts would expand beyond 4 GB, or that has more than 20,000 parts, is
refused (--big lifts both limits). Reads cannot run past those sizes: Python stops each part at its declared size.

Why the SUM check: a writer that stores formulas with cached values (xlsx_write.py does) can store a total that no longer
matches the rows after a late change, and most viewers show the cached value without recalculating.

This does not look at content. Run privacy_scan.py on the same files, then open them in a spreadsheet program or convert
them with LibreOffice and confirm there are no error cells (see references/tooling.md).
"""
import sys, re, zipfile
import xml.etree.ElementTree as ET

M = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
R = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'
SUM = re.compile(r'^SUM\(\$?([A-Z]+)\$?(\d+):\$?([A-Z]+)\$?(\d+)\)$')
REF = re.compile(r'([A-Z]+)(\d+)')

# Untrusted XML: the standard-library parser is exposed to entity-expansion attacks, and defusedxml may not be installed.
# No genuine workbook part declares a DTD or an entity, so any part that does is refused before it reaches the parser.
_MARKS = [m.encode(enc) for m in ('<!DOCTYPE', '<!ENTITY') for enc in ('utf-8', 'utf-16-le', 'utf-16-be')]
_KEEP = max(len(m) for m in _MARKS) - 1
MAX_BYTES = 4 * 1024 ** 3      # refuse archives that expand beyond this unless told otherwise (zip bombs)
MAX_PARTS = 20000


def refuse_dtd(data):
    for m in _MARKS:
        if m in data:
            raise ValueError('refused: an XML part declares a DTD or an entity, which no genuine workbook does')
    return data


class Guarded:
    """File wrapper for ET.iterparse that applies refuse_dtd to everything read, across chunk boundaries."""
    def __init__(self, fh):
        self.fh = fh; self.tail = b''

    def read(self, n=-1):
        data = self.fh.read(n)
        refuse_dtd(self.tail + data)
        self.tail = (self.tail + data)[-_KEEP:]
        return data


def check_size(z, limit=None):
    total = sum(i.file_size for i in z.infolist())
    if total > (MAX_BYTES if limit is None else limit):
        raise ValueError('refused: the archive expands to %.1f GB; pass --big if that is expected' % (total / 1024 ** 3))
    return total



def colnum(letters):
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n


def check(path):
    problems = 0
    print('\n=== %s' % path.rsplit('/', 1)[-1])
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        print('  NOT A ZIP FILE'); return 1
    try:                                    # limits first: testzip and every read below decompress
        check_size(z)
        if len(z.infolist()) > MAX_PARTS:
            raise ValueError('refused: %d parts; pass --big if that is expected' % len(z.infolist()))
    except ValueError as e:
        print('  %s' % e); return 1
    bad = z.testzip()
    print('  zip test: %s | parts: %d' % ('ok' if bad is None else 'CORRUPT ' + bad, len(z.namelist())))
    problems += bad is not None
    nsst = 0
    for name in z.namelist():
        if not name.endswith(('.xml', '.rels')):
            continue
        try:
            if name == 'xl/sharedStrings.xml':
                with z.open(name) as fh:
                    for ev, el in ET.iterparse(Guarded(fh)):
                        if el.tag == M + 'si':
                            nsst += 1; el.clear()
            elif not name.startswith('xl/worksheets/'):
                ET.fromstring(refuse_dtd(z.read(name)))
        except (ET.ParseError, ValueError) as e:
            print('  XML ERROR in %s: %s' % (name, e)); problems += 1
    try:
        wb = ET.fromstring(refuse_dtd(z.read('xl/workbook.xml')))
        rels = {r.get('Id'): r.get('Target') for r in ET.fromstring(refuse_dtd(z.read('xl/_rels/workbook.xml.rels')))}
    except (ET.ParseError, ValueError, KeyError) as e:
        print('  CANNOT READ THE WORKBOOK: %s' % e); return 1
    print('  shared strings: %d' % nsst)
    for s in wb.find(M + 'sheets'):
        target = rels[s.get(R + 'id')].lstrip('/')
        if not target.startswith('xl/'):
            target = 'xl/' + target
        vals = {}; forms = []; nrows = ncells = errs = 0
        try:
            with z.open(target) as fh:
                for ev, el in ET.iterparse(Guarded(fh)):
                    if el.tag == M + 'c':
                        ncells += 1
                        ref = el.get('r'); v = el.find(M + 'v'); f = el.find(M + 'f'); t = el.get('t')
                        if t == 'e':
                            errs += 1
                        elif t == 's':
                            if v is None or not (v.text or '').isdigit() or int(v.text) >= nsst:
                                errs += 1
                        elif v is not None and v.text is not None and t not in ('str', 'inlineStr', 'b'):
                            try:
                                vals[ref] = float(v.text)
                            except ValueError:
                                errs += 1
                        if f is not None:
                            forms.append((ref, f.text or '', v.text if v is not None else None))
                    elif el.tag == M + 'row':
                        nrows += 1; el.clear()
        except (ET.ParseError, ValueError) as e:
            print('  XML ERROR in %s: %s' % (target, e)); problems += 1; continue
        mism = unchecked = 0
        for ref, ftxt, cached in forms:
            m = SUM.match(ftxt.replace(' ', ''))
            if not m:
                unchecked += 1
                if unchecked <= 3:
                    print('    not checked: %s =%s' % (ref, ftxt[:60]))
                continue
            if cached is None:
                mism += 1; print('    NO CACHED VALUE %s =%s' % (ref, ftxt)); continue
            c1, r1, c2, r2 = colnum(m.group(1)), int(m.group(2)), colnum(m.group(3)), int(m.group(4))
            tot = 0.0
            for rr, vv in vals.items():
                mm = REF.match(rr); cc, rw = colnum(mm.group(1)), int(mm.group(2))
                if c1 <= cc <= c2 and r1 <= rw <= r2 and rr != ref:
                    tot += vv
            if abs(tot - float(cached)) > 1e-6:
                mism += 1; print('    MISMATCH %s =%s cached %s computed %s' % (ref, ftxt, cached, tot))
        problems += mism + errs
        print('  sheet %-28s rows %7d cells %8d | formulas %d, mismatches %d, not checked %d | error cells %d'
              % (s.get('name')[:28], nrows, ncells, len(forms), mism, unchecked, errs))
    print('  result: %s' % ('clean' if not problems else '%d PROBLEM(S)' % problems))
    return 1 if problems else 0


if __name__ == '__main__':
    args = sys.argv[1:]
    if '--big' in args:
        args.remove('--big')
        MAX_BYTES = MAX_PARTS = float('inf')
    if not args:
        print(__doc__); sys.exit(2)
    sys.exit(max(check(p) for p in args))
