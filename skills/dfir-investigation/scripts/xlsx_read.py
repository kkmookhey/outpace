#!/usr/bin/env python3
"""Read .xlsx files with the Python standard library only (no macros run, no formulas evaluated, cached values are read).

Usage: python3 -I xlsx_read.py <file.xlsx> [--header] [--rows N] [--raw] [--sheet NAME] [--iso-dates] [--big]
       python3 -I xlsx_read.py <file.xlsx> --to-csv <folder> [--sheet NAME] [--big]

By default it prints the shape of each sheet and nothing of its content: rows, columns, how many cells are filled in
each column and the forms of the values there (letters shown as a or A, digits as 9). That is enough to plan an extractor,
and it keeps customer data, credentials and tokens out of your tool output.

--header   also print the text of the first row (column names; check the file really has a header row first)
--rows N   print the first N rows as value shapes
--raw      with --rows, print the values themselves. Evidence spreadsheets hold personal data: keep N small
--sheet    limit to one sheet
--iso-dates  show date-styled cells as 'YYYY-MM-DD HH:MM:SS' text and not as serial numbers
--to-csv   write one UTF-8 CSV per sheet (<name>__s1.csv, ...) with dates as ISO text, for extractors to read.
           The CSV holds the same private data as the workbook: write it next to the evidence, never into a
           deliverables folder, and do not open it in a spreadsheet program (text that begins with = would run)
--big      read an archive that expands beyond 4 GB (refused by default, as a zip-bomb guard)

As a library:

    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # needed under python3 -I
    from xlsx_read import sheet_names, iter_rows
    for row in iter_rows(path, 'Sheet1', iso_dates=True):   # lists of strings, '' for empty cells; streams large exports
        ...

Numbers come back as their stored text. Dates come back as the stored serial number (days since 1899-12-30) unless
iso_dates is set, which turns cells with a date or time format into 'YYYY-MM-DD HH:MM:SS' text (milliseconds added when
present). The text is the wall-clock value in the sheet: a workbook stores no time zone, so find out which zone the
export used before joining it to another log.
A spreadsheet from someone else is untrusted input. This reader only parses XML, and it refuses any part that declares a
DTD or an entity, which closes entity-expansion and external-entity attacks without a third-party parser. Never open such
a file in an office program on the analysis machine.
--to-csv writes a text cell that starts with = + - @, a tab or a carriage return with a leading apostrophe, so a
spreadsheet that opens the CSV shows the text instead of running it.
"""
import sys, os, re, csv, zipfile, collections, datetime
import xml.etree.ElementTree as ET

M = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
R = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'

# Untrusted XML: the standard-library parser is exposed to entity-expansion attacks, and defusedxml may not be installed.
# No genuine workbook part declares a DTD or an entity, so any part that does is refused before it reaches the parser.
_MARKS = [m.encode(enc) for m in ('<!DOCTYPE', '<!ENTITY') for enc in ('utf-8', 'utf-16-le', 'utf-16-be')]
_KEEP = max(len(m) for m in _MARKS) - 1
MAX_BYTES = 4 * 1024 ** 3      # refuse archives that expand beyond this unless told otherwise (zip bombs)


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
    odd = [i.filename for i in z.infolist() if i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)]
    if odd:
        raise ValueError('refused: %d part(s) use a compression a workbook does not use' % len(odd))
    total = sum(i.file_size for i in z.infolist())
    if total > (MAX_BYTES if limit is None else limit):
        raise ValueError('refused: the archive expands to %.1f GB; pass --big if that is expected' % (total / 1024 ** 3))
    return total


BIG = None                     # set to float('inf') by --big
MAX_COL = 16384                # column XFD


def _col(ref):
    n = 0
    for ch in ref:
        if 'A' <= ch <= 'Z':
            n = n * 26 + ord(ch) - 64
        else:
            break
        if n > MAX_COL:
            raise ValueError('refused: a cell reference beyond column XFD, the last column a workbook can have')
    return n


def _shared(z):
    out = []
    if 'xl/sharedStrings.xml' in z.namelist():
        with z.open('xl/sharedStrings.xml') as fh:
            for ev, el in ET.iterparse(Guarded(fh)):
                if el.tag == M + 'si':
                    out.append(''.join(t.text or '' for t in el.iter(M + 't')))
                    el.clear()
    return out


def _sheets(z):
    wb = ET.fromstring(refuse_dtd(z.read('xl/workbook.xml')))
    rels = ET.fromstring(refuse_dtd(z.read('xl/_rels/workbook.xml.rels')))
    relmap = {r.get('Id'): r.get('Target') for r in rels}
    out = []
    for s in wb.find(M + 'sheets'):
        target = relmap[s.get(R + 'id')].lstrip('/')
        if not target.startswith('xl/'):
            target = 'xl/' + target
        out.append((s.get('name'), target))
    return out


def sheet_names(path):
    with zipfile.ZipFile(path) as z:
        check_size(z, BIG)
        return [n for n, _ in _sheets(z)]


def _date_styles(z):
    """Indexes of the cell styles whose number format is a date or a time."""
    if 'xl/styles.xml' not in z.namelist():
        return set()
    root = ET.fromstring(refuse_dtd(z.read('xl/styles.xml')))
    custom = {}
    for n in root.find(M + 'numFmts') if root.find(M + 'numFmts') is not None else ():
        if (n.get('numFmtId') or '').isdigit():
            custom[int(n.get('numFmtId'))] = n.get('formatCode') or ''
    out = set()
    for i, xf in enumerate(root.find(M + 'cellXfs') if root.find(M + 'cellXfs') is not None else ()):
        fid = int(xf.get('numFmtId')) if (xf.get('numFmtId') or '').isdigit() else 0
        code = re.sub(r'"[^"]*"|\[[^\]]*\]|\\.', '', custom.get(fid, ''))     # drop quoted text, [..] parts and escapes
        if 14 <= fid <= 22 or 45 <= fid <= 47 or re.search(r'[dyhs]', code, re.I):
            out.add(i)
    return out


def _date1904(z):
    pr = ET.fromstring(refuse_dtd(z.read('xl/workbook.xml'))).find(M + 'workbookPr')
    return pr is not None and (pr.get('date1904') or '').lower() in ('1', 'true')


def iso_from_serial(serial, date1904=False):
    """Excel serial day number to 'YYYY-MM-DD HH:MM:SS' (rounded to the millisecond, shown only when not zero)."""
    base = datetime.datetime(1904, 1, 1) if date1904 else datetime.datetime(1899, 12, 30)
    t = base + datetime.timedelta(milliseconds=round(float(serial) * 86400000))
    return t.strftime('%Y-%m-%d %H:%M:%S') + ('.%03d' % (t.microsecond // 1000) if t.microsecond else '')


def iter_rows(path, sheet=None, iso_dates=False):
    """Yield each row of a sheet (the first sheet by default) as a list of strings."""
    with zipfile.ZipFile(path) as z:
        check_size(z, BIG)
        shared = _shared(z)
        sheets = _sheets(z)
        dates = _date_styles(z) if iso_dates else set()
        d1904 = _date1904(z) if iso_dates else False
        target = dict(sheets)[sheet] if sheet else sheets[0][1]
        with z.open(target) as fh:
            for ev, el in ET.iterparse(Guarded(fh)):
                if el.tag != M + 'row':
                    continue
                cells = {}
                for i, c in enumerate(el.findall(M + 'c')):
                    ci = _col(c.get('r') or '') or i + 1
                    t = c.get('t')
                    v = c.find(M + 'v')
                    if t == 's' and v is not None and v.text is not None:
                        val = shared[int(v.text)]
                    elif t == 'inlineStr':
                        val = ''.join(x.text or '' for x in c.iter(M + 't'))
                    else:
                        val = v.text if v is not None and v.text is not None else ''
                        if dates and val and t in (None, 'n') and (c.get('s') or '').isdigit() and int(c.get('s')) in dates:
                            try:
                                val = iso_from_serial(val, d1904)
                            except (ValueError, OverflowError):
                                pass                    # not a number after all: keep the stored text
                    if val != '':
                        cells[ci] = val
                el.clear()
                if cells:
                    yield [cells.get(i, '') for i in range(1, max(cells) + 1)]


def shape(s, n=40):
    t = re.sub(r'[a-z]', 'a', re.sub(r'[A-Z]', 'A', re.sub(r'\d', '9', str(s))))
    t = re.sub(r'[^\x00-\x7f]', 'u', t)
    t = re.sub(r'(.)\1{3,}', lambda m: '%s{%d}' % (m.group(1), len(m.group(0))), t)
    return t if len(t) <= n else t[:n - 1] + '…'


def _csv_safe(v):
    """Text that a spreadsheet would run as a formula gets a leading apostrophe; plain numbers and a lone - are left alone."""
    if isinstance(v, str) and v[:1] in ('=', '+', '-', '@', '\t', '\r') and not re.match(r'(?:[+-]?\d+(?:\.\d+)?|-)\Z', v):
        return "'" + v
    return v


def main(argv):
    if not argv or argv[0].startswith('-'):
        print(__doc__); return 2
    global BIG
    path = argv[0]; header = '--header' in argv; raw = '--raw' in argv
    if '--big' in argv:
        BIG = float('inf')
    nrows = int(argv[argv.index('--rows') + 1]) if '--rows' in argv else 0
    only = argv[argv.index('--sheet') + 1] if '--sheet' in argv else None
    iso = '--iso-dates' in argv
    if '--to-csv' in argv:
        outdir = argv[argv.index('--to-csv') + 1]
        os.makedirs(outdir, exist_ok=True)
        base = os.path.splitext(os.path.basename(path))[0]
        for i, name in enumerate(sheet_names(path), 1):
            if only and name != only:
                continue
            out = os.path.join(outdir, '%s__s%d.csv' % (base, i)); n = 0
            with open(out, 'w', newline='', encoding='utf-8') as fh:
                w = csv.writer(fh)
                for row in iter_rows(path, name, iso_dates=True):
                    w.writerow([_csv_safe(c) for c in row]); n += 1
            print('sheet %d: %d rows, %d bytes -> %s' % (i, n, os.path.getsize(out), out))
        return 0
    for name in sheet_names(path):
        if only and name != only:
            continue
        filled = collections.Counter(); shapes = collections.defaultdict(collections.Counter); first = None; n = 0; width = 0; shown = []
        for row in iter_rows(path, name, iso_dates=iso):
            n += 1
            if first is None:
                first = row
            width = max(width, len(row))
            if len(shown) < nrows:
                shown.append(row)
            for i, v in enumerate(row):
                if v != '':
                    filled[i] += 1
                    if len(shapes[i]) < 200:
                        shapes[i][shape(v)] += 1
        print('\n===== sheet %r: %d rows, %d columns' % (name, n, width))
        for i in range(width):
            col = ''
            k = i + 1
            while k:
                k, r = divmod(k - 1, 26); col = chr(65 + r) + col
            top = ', '.join('%s x%d' % (s, c) for s, c in shapes[i].most_common(3))
            head = (' | header: %s' % (first[i] if first and i < len(first) else '')[:60]) if header else ''
            print('  %-3s filled %7d%s | forms: %s' % (col, filled[i], head, top))
        for j, row in enumerate(shown):
            print('  row %d: %s' % (j + 1, ' | '.join((v if raw else shape(v))[:80] for v in row)))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, KeyError, IndexError, OSError, zipfile.BadZipFile, ET.ParseError) as e:
        sys.exit('xlsx_read: %s' % (e or type(e).__name__))
