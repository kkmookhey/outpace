#!/usr/bin/env python3
"""Scan outputs for private data, and for numbers or phrases that a later version replaced, before anything is issued.

Usage: python3 -I privacy_scan.py [--extra patterns.json] [--allow allowed.txt] <file or folder> [...]
       python3 -I privacy_scan.py --self-test

What it reads:
- .docx, .xlsx and .pptx: every part that can hold text: body, tracked changes, comments and the names of their
  authors, notes, headers and footers, charts, text boxes, custom XML, sheet names, cells that hold numbers, pivot
  caches, table column names, link targets, the folder a workbook was last saved in, document variables, mail-merge
  sources, printer names and document properties. Pictures and other media are listed for you to look at. Embedded
  files and macros are reported as PARTS NOT SCANNED: extract them and scan them;
- .pdf, when the pdftotext program is present (pdfinfo, when present, adds the properties). A value that wraps across
  lines in a PDF is not matched, so scan the Word or Excel source as well;
- any other file as text (UTF-8 or UTF-16);
- every file name.
Images and other binary files are listed as not scanned: look at those yourself. Folders whose names begin with . or _
are skipped, so an internal _build folder next to the deliverables is left out.

For each pattern it prints a count and up to five examples with letters and digits blanked, so the scan does not spill
what it finds. Document properties (creator, last modified by, company, manager, author) are shown by shape for the
same reason: Aa{4} Aa{6} is probably a person's name.

--extra   JSON object {"label": "regular expression", ...} for what is specific to the case: national phone and identity
          number formats, staff and customer names, internal host-name schemes, and superseded figures or phrases, for
          example {"old count": "\\\\b(1,?482|317)\\\\b", "old wording": "(?i)first response at 09:40"}.
--allow   text file with one literal string per line that may appear (a public GUID, the customer's public domain).

Exit code 0: every file was scanned and none of the configured patterns matched in the text it could read, which is
not proof that the files are clean. 1: something matched, a file could not be scanned, or an
office file holds embedded files or macros that were not scanned. 2: usage error. Binary files and pictures that are
only listed do not change the exit code.

A hit is a prompt to look, not proof of a leak: a long digit run can be a count. No hits is not proof of a clean file
either: names and free text have no shape, so list the names you know in --extra and read the pages as well.
Standard library only. Office files are read with regular expressions, not an XML parser.
"""
import sys, os, re, json, zipfile, html, shutil, subprocess, warnings

PATTERNS = [
    ('e-mail address',          r'[\w.+-]+@[\w-]+\.[A-Za-z]{2,}'),
    ('digit run of 9 or more',  r'(?<![\w.,:/-])\d{9,}(?![\w])'),
    ('masked card-like value',  r'(?<![\w.])\d{4,6}[- ]?[xX*#]{4,}[- ]?\d{2,4}(?![\w])'),
    ('password-like value',     r'(?i)\b(password|passwd|pwd|pass|secret|token|api_?key|pin|otp)\s*[=:]\s*(?!<)[^\s&<,;)\'"]{3,}'),
    ('cookie or session value', r'(?i)\b(ASP\.NET_SessionId|JSESSIONID|PHPSESSID|XSRF-TOKEN|[\w.]*Cookie[\w.]*|session_?id)\s*=\s*(?!<)[^\s;,<]{8,}'),
    ('authorization header',    r'(?i)\b(bearer|basic)\s+[A-Za-z0-9+/_\-=.]{16,}'),
    ('JSON web token',          r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}'),
    ('private key block',       r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
    ('cloud access key',        r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    ('cloud tenant or subscription', r'(?i)/subscriptions/[0-9a-f-]{8,}|subscription\s*id\s*[:=]|tenant\s*id\s*[:=]|/resourcegroups/|arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}'),
    ('user profile path',       r'(?i)(?:[A-Z]:\\Users\\(?!Public\b|Default\b|All Users\b)[^\\\s"<>|]+|/(?:home|Users)/(?!Shared\b)[^/\s"<>|]+)'),
    ('long token',              r'(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{40,}={0,2}(?![A-Za-z0-9+/_\-])'),
    ('GUID',                    r'\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b'),
]
OFFICE = ('.docx', '.docm', '.xlsx', '.xlsm', '.pptx', '.pptm')
MAX_PART = 512 * 1024 ** 2          # largest part of an office file that is read into memory
MAX_TOTAL = 1024 ** 3               # all parts of one office file together
_TAG = re.compile(r'<[^>]+>')
_PEND = re.compile(r'</w:p>|<w:br[^>]*/>|</si>|</a:p>|<a:br[^>]*/>|</comment>|</c:v>')
_NO_TEXT = ('styles.xml', 'settings.xml', 'numbering.xml', 'fonttable.xml', 'websettings.xml', 'calcchain.xml',
            'styleswitheffects.xml', 'tablestyles.xml', 'presprops.xml', 'viewprops.xml', '[content_types].xml')
_PICTURE = ('.png', '.jpg', '.jpeg', '.gif', '.bmp', '.tif', '.tiff', '.emf', '.wmf', '.svg')
_WHO = re.compile(r'\b(?:\w+:)?(?:author|initials|displayName|userId)="([^"]*)"')
_SAID = re.compile(r'\b(?:\w+:)?(?:descr|title|tooltip|prompt|promptTitle|error|errorTitle|alt)="([^"]*)"')   # alt text, tips, validation messages
_ATTR_V = re.compile(r'\b(?:v|val|name|caption)="([^"]*)"')
_WORD_SETTINGS = re.compile(r'<w:(?:docVar|connectString|query)\b[^>]*\bw:val="([^"]*)"')
_ABS_PATH = re.compile(r'<\w+:absPath\b[^>]*\burl="([^"]*)"')
_CELL = re.compile(r'<c\b([^>]*?)(?<!/)>(.*?)</c>', re.S)
_PROP = re.compile(r'<(dc:creator|cp:lastModifiedBy|Company|Manager)>([^<]*)<')


class Skip(Exception):
    """A file that holds no text this script reads (an image, an archive)."""


def blank(s):
    """Letters become x and digits 9, in any script, so an example shows where a hit is without showing what it is."""
    return ''.join('9' if ch.isdigit() else 'x' if ch.isalpha() or ord(ch) > 127 else ch for ch in s)


def shape(s, n=40):
    t = ''.join('9' if ch.isdigit() else ('A' if ch.isupper() else 'a') if ch.isalpha() else 'u' if ord(ch) > 127 else ch for ch in s)
    t = re.sub(r'(.)\1{3,}', lambda m: '%s{%d}' % (m.group(1), len(m.group(0))), t)
    return (t if len(t) <= n else t[:n - 3] + '...') or '(empty)'


def office_parts(path, props, unscanned=None):
    """Yield (part, text) for every part of an office file that can hold text, including author names, user ids and
    other values kept in attributes. Parts that are not text go to unscanned as ('picture', name) or ('object', name)."""
    unscanned = [] if unscanned is None else unscanned
    z = zipfile.ZipFile(path)
    names = [i.filename for i in z.infolist()]
    if len(names) != len(set(names)):
        raise ValueError('the file holds two parts with the same name')

    def read(info, limit):
        """The part's own bytes, at most limit: read from this entry, never looked up again by name."""
        with z.open(info) as fh:
            return fh.read(limit)
    budget = MAX_TOTAL
    for info in z.infolist():
        name = info.filename
        low = name.lower()
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError('part %s uses a compression method office files do not use' % name)
        if info.is_dir() or (low.endswith(_NO_TEXT) and low != 'word/settings.xml') or '/theme/' in low or '/fonts/' in low:
            continue
        if not low.endswith(('.xml', '.rels', '.vml')):
            if '/media/' in low or low.endswith(_PICTURE):
                unscanned.append(('picture', name))
            elif '/printersettings/' in low and info.file_size <= MAX_PART:
                yield name, read(info, 64).decode('utf-16-le', 'replace').split('\x00')[0]   # the printer name: 32 UTF-16 characters
            else:
                unscanned.append(('object', name))                               # embedded files, macros, controls
            continue
        if info.file_size > MAX_PART:
            raise ValueError('part %s is larger than %d MB' % (name, MAX_PART >> 20))
        budget -= info.file_size
        if budget < 0:
            raise ValueError('the parts together are larger than %d MB' % (MAX_TOTAL >> 20))
        data = read(info, info.file_size + 1)
        if len(data) > info.file_size:
            raise ValueError('part %s is larger than its header says' % name)
        t = data.decode('utf-8', 'replace')
        who = '\n'.join(html.unescape(m) for m in _WHO.findall(t) + _SAID.findall(t))
        if who:
            yield name, who
        if low.endswith('.rels'):                   # hyperlinks keep their address here, not in the text
            yield name, '\n'.join(html.unescape(m) for m in re.findall(r'<Relationship\b(?=[^>]*TargetMode="External")[^>]*\bTarget="([^"]*)"', t))
        elif low == 'word/settings.xml':            # only document variables and mail-merge sources: the rest is layout
            yield name, '\n'.join(html.unescape(m) for m in _WORD_SETTINGS.findall(t))
        elif low == 'xl/workbook.xml':
            yield name, '\n'.join(html.unescape(m) for m in re.findall(r'<sheet\b[^>]*\bname="([^"]*)"', t) + _ABS_PATH.findall(t))
            yield name, html.unescape(_TAG.sub(' ', t))
        elif low.startswith('xl/worksheets/'):
            # Cells that point into the shared strings are dropped (that part is scanned once). What is left holds the
            # numbers, cached formula results and in-line text. Tags become spaces so neighbouring numbers do not join.
            t = _CELL.sub(lambda m: ' ' if 't="s"' in m.group(1) else ' %s ' % m.group(2), t)
            yield name, html.unescape(_TAG.sub(' ', t))
        elif any(k in low for k in ('/pivotcache/', '/tables/', '/slicercaches/', '/tags/', 'authors')):
            yield name, '\n'.join(html.unescape(m) for m in _ATTR_V.findall(t))   # values and names sit in attributes here
        else:
            if low.startswith('docprops/'):
                props += [(k.split(':')[-1], html.unescape(v)) for k, v in _PROP.findall(t)]
            yield name, html.unescape(_TAG.sub('', _PEND.sub('\n', t)))


def texts(path, props, unscanned=None):
    """Yield (where, text) for one file. Raises Skip for binary files and other errors for files that cannot be read."""
    low = path.lower()
    if low.endswith(OFFICE):
        yield from office_parts(path, props, unscanned)
        return
    if low.endswith('.pdf'):
        exe = shutil.which('pdftotext')
        if not exe:
            raise ValueError('pdftotext not found: convert the PDF to text and scan that')
        out = subprocess.run([exe, '-layout', path, '-'], capture_output=True, timeout=600)
        if out.returncode:
            raise ValueError('pdftotext could not read it')
        yield 'text', out.stdout.decode('utf-8', 'replace')
        exe = shutil.which('pdfinfo')
        if exe:
            meta = subprocess.run([exe, path], capture_output=True, timeout=120).stdout.decode('utf-8', 'replace')
            for line in meta.splitlines():
                k, _, v = line.partition(':')
                if k in ('Title', 'Subject', 'Keywords', 'Author'):
                    yield 'properties', v.strip()
                    if k == 'Author':
                        props.append((k, v.strip()))
        return
    with open(path, 'rb') as fh:
        head = fh.read(4096)
    nul = head.count(b'\x00')
    if head.startswith((b'\xff\xfe', b'\xfe\xff')):
        enc = 'utf-16'
    elif nul > len(head) // 4 and head[1:2] == b'\x00':         # UTF-16 without a byte-order mark
        enc = 'utf-16-le'
    elif nul > len(head) // 4 and head[0:1] == b'\x00':
        enc = 'utf-16-be'
    elif nul or head.startswith((b'\x89PNG', b'\xff\xd8', b'GIF8', b'PK\x03\x04', b'\x1f\x8b')):
        raise Skip('binary')
    else:
        enc = 'utf-8'
    with open(path, encoding=enc, errors='replace') as fh:
        buf = []
        for line in fh:
            buf.append(line)
            if len(buf) >= 5000:
                yield 'text', ''.join(buf); buf = []
        if buf:
            yield 'text', ''.join(buf)


def scan_text(text, patterns, allowed, hits, examples):
    for label, rx in patterns:
        for m in rx.finditer(text):
            s = m.group(0)
            if s in allowed or s.lower() in allowed:
                continue
            hits[label] = hits.get(label, 0) + 1
            ex = examples.setdefault(label, [])
            if len(ex) < 5:
                a = max(0, m.start() - 30); b = min(len(text), m.end() + 15)
                ex.append(blank(text[a:b]).replace('\n', ' / '))


def main(argv):
    if argv == ['--self-test']:
        return self_test()
    extra, allowed, targets = {}, set(), []
    i = 0
    while i < len(argv):
        if argv[i] in ('--extra', '--allow') and i + 1 < len(argv):
            try:
                with open(argv[i + 1], encoding='utf-8') as fh:
                    if argv[i] == '--extra':
                        extra = json.load(fh)
                    else:
                        allowed = {ln.strip() for ln in fh if ln.strip()}
                        allowed |= {a.lower() for a in allowed}
            except (OSError, ValueError) as e:
                print('cannot read %s: %s' % (argv[i + 1], e)); return 2
            i += 2
        elif argv[i] in ('-h', '--help'):
            print(__doc__); return 2
        else:
            targets.append(argv[i]); i += 1
    if not targets:
        print(__doc__); return 2
    patterns = []
    for label, rx in PATTERNS + list(extra.items()):
        try:
            patterns.append((label, re.compile(rx)))
        except (re.error, TypeError) as e:
            print('pattern %r is not a valid regular expression: %s' % (label, e)); return 2
    files = []
    for t in targets:
        if os.path.isdir(t):
            for root, dirs, fs in os.walk(t):
                dirs[:] = sorted(d for d in dirs if not d.startswith(('.', '_')))
                files += [os.path.join(root, f) for f in sorted(fs) if not f.startswith(('.', '~$'))]
        else:
            files.append(t)
    total = scanned = skipped = failed = partial = 0
    for path in files:
        hits, examples, props, unscanned = {}, {}, [], []
        name = os.path.basename(path)
        scan_text(name, patterns, allowed, hits, examples)
        note, whole = '', True
        try:
            for where, text in texts(path, props, unscanned):
                scan_text(text, patterns, allowed, hits, examples)
            scanned += 1
        except Skip:
            skipped += 1; whole = False; note = ' [NOT SCANNED: binary file, only its name was checked]'
        except Exception as e:              # an unreadable file must be visible, never silently clean
            failed += 1; whole = False; note = ' [NOT SCANNED: %s]' % (str(e) or type(e).__name__)
        objects = [part for kind, part in unscanned if kind == 'object']
        pictures = sum(1 for kind, part in unscanned if kind == 'picture')
        if objects and whole:
            partial += 1
            note += ' [PARTS NOT SCANNED: %d embedded files or macros, such as %s: extract and scan them]' % (len(objects), objects[0])
        if pictures:
            note += ' [%d pictures or media files not scanned: look at them yourself]' % pictures
        n = sum(hits.values()); total += n
        print('\n=== %s%s: %s' % (name, note, ('%d hits' % n) if n else ('no hits' if whole else 'no hits in the name')))
        for label, count in sorted(hits.items(), key=lambda kv: -kv[1]):
            print('  %-30s %d' % (label, count))
            for e in examples[label]:
                print('      ... %s ...' % e)
        if props:
            print('  properties by shape: ' + '; '.join('%s = %s' % (k, shape(v)) for k, v in props))
    print('\nTOTAL: %d hits. %d files scanned, %d of them with parts not scanned, %d binary files listed only, %d could not be scanned.'
          % (total, scanned, partial, skipped, failed))
    if not total:
        print('Names and free text are not covered: read the pages too.')
    return 1 if total or failed or partial else 0


def self_test():
    import tempfile, io, contextlib
    with tempfile.TemporaryDirectory() as d:
        doc, book, clean, extra = (os.path.join(d, n) for n in ('report.docx', 'table.xlsx', 'clean.txt', 'extra.json'))
        pic, odd = os.path.join(d, 'picture.docx'), os.path.join(d, 'odd.docx')
        with zipfile.ZipFile(pic, 'w') as z:
            z.writestr('word/document.xml', '<w:document><w:body><w:p><w:r><w:drawing><wp:inline><wp:docPr id="1" name="Picture 1" '
                                            'descr="Screenshot sent by someone@example.org"/></wp:inline></w:drawing></w:r></w:p></w:body></w:document>')
        with zipfile.ZipFile(odd, 'w', zipfile.ZIP_BZIP2) as z:
            z.writestr('word/document.xml', '<w:document/>')
        twin = os.path.join(d, 'twin.docx')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')                  # zipfile warns about the duplicate name, which is the point
            with zipfile.ZipFile(twin, 'w') as z:
                z.writestr('word/document.xml', '<w:document/>')
                z.writestr('word/document.xml', '<w:document><w:t>someone@example.org</w:t></w:document>')
        with zipfile.ZipFile(doc, 'w') as z:
            z.writestr('[Content_Types].xml', '<Types/>')
            z.writestr('word/document.xml', '<w:document><w:body><w:p><w:r><w:t>Contact jane.doe@exam</w:t></w:r>'
                                            '<w:r><w:t>ple.com today</w:t></w:r></w:p></w:body></w:document>')
            z.writestr('word/comments.xml', '<w:comments><w:comment w:id="0" w:author="Reviewer Quill" w:initials="RQ">'
                                            '<w:p><w:r><w:t>ok</w:t></w:r></w:p></w:comment></w:comments>')
            z.writestr('word/charts/chart1.xml', '<c:chartSpace><c:pt><c:v>1234</c:v></c:pt><c:pt><c:v>56789</c:v></c:pt></c:chartSpace>')
            z.writestr('word/media/image1.png', b'\x89PNG\r\n')
            z.writestr('word/embeddings/oleObject1.bin', b'\xd0\xcf\x11\xe0')
            z.writestr('word/settings.xml', '<w:settings><w:docVars><w:docVar w:name="owner" w:val="Reviewer Quill"/></w:docVars>'
                                            '<w15:docId w15:val="{6F9619FF-8B86-D011-B42D-00C04FC964FF}"/></w:settings>')
        with zipfile.ZipFile(book, 'w') as z:
            z.writestr('xl/workbook.xml', '<workbook><mc:AlternateContent><mc:Choice Requires="x15"><x15ac:absPath url="C:\\Users\\someone\\Documents\\"/>'
                                          '</mc:Choice></mc:AlternateContent><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>')
            z.writestr('xl/pivotCache/pivotCacheRecords1.xml', '<pivotCacheRecords><r><s v="Reviewer Quill"/><n v="1"/></r></pivotCacheRecords>')
            z.writestr('xl/persons/person.xml', '<personList><person displayName="Someone" userId="someone@example.org"/></personList>')
        with open(clean, 'w', encoding='utf-8') as fh:
            fh.write('nothing private here\n')
        with open(extra, 'w', encoding='utf-8') as fh:
            json.dump({'reviewer name': 'Reviewer Quill'}, fh)
        runs = []
        for args in (['--extra', extra, doc], ['--extra', extra, book], [clean], [pic], [odd], [twin]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(args)
            runs.append((rc, buf.getvalue()))
    (rc_doc, out_doc), (rc_book, out_book), (rc_clean, out_clean), (rc_pic, out_pic), (rc_odd, out_odd), (rc_twin, out_twin) = runs
    checks = [
        ('a value split across two runs of a paragraph is read whole', 'e-mail address' in out_doc),
        ('the author of a comment and a document variable are read, layout settings are not', out_doc.count('reviewer name') == 1
         and 'reviewer name                  2' in out_doc and 'GUID' not in out_doc),
        ('chart values do not join into one long number', 'digit run' not in out_doc),
        ('an embedded file is reported as not scanned, a picture is listed', 'PARTS NOT SCANNED: 1' in out_doc and '1 pictures or media files not scanned' in out_doc),
        ('pivot cache values, a person list and the folder the workbook was saved in are read',
         'reviewer name' in out_book and 'e-mail address' in out_book and 'user profile path' in out_book),
        ('exit codes: 1 with hits or unscanned parts, 0 for a clean file', rc_doc == 1 and rc_book == 1 and rc_clean == 0),
        ('an address in a picture description (alt text) is found', 'e-mail address' in out_pic and rc_pic == 1),
        ('a part with an unusual compression method is not read and is reported', 'NOT SCANNED: part' in out_odd and rc_odd == 1),
        ('a file with two parts of the same name is not scanned and is reported', 'same name' in out_twin and rc_twin == 1),
    ]
    bad = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad else '%d failed' % len(bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
