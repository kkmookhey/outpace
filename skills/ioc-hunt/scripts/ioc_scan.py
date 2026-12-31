#!/usr/bin/env python3
"""Search logs, exports and collected files for the indicators in this feed. Standard library only.

Usage: python3 -I ioc_scan.py <file or folder> [...] [--where] [--out hits.csv] [--json] [--indicators FILE]
       python3 -I ioc_scan.py --list                 print the indicators in the feed
       python3 -I ioc_scan.py --make-sample <dir>    write a small made-up incident to try the scanner on
       python3 -I ioc_scan.py --self-test

What it reads. Every regular file under the paths given: text in ASCII-compatible encodings and UTF-16; gzip, bzip2 and
xz files; the members of zip and tar archives, read as streams and never extracted to disk (office documents are zip
archives, so spreadsheets are read this way too). A file's first bytes decide what it is, not its name. A zip inside an
archive, such as an office file in a SharePoint or OneDrive download, is opened in memory and its members are read, one
level down and up to 256 MB. Anything deeper or larger, a tar, 7z or rar file inside an archive, and a file whose name
says it is compressed or an archive when its first bytes do not are listed as NOT READ: extract them and scan again.
Binary files such as .evtx or SQL trace files are
searched as raw bytes with NUL bytes removed, which finds plain and UTF-16 strings in them but not values stored as
numbers. Every file read is also hashed (SHA-256) and its name is tested, so the file-hash and file-name indicators work
on files collected from a host. A file it could not read is listed as NOT READ: an unread file is not a clean file.
Symbolic links are not followed. File names are printed with control characters replaced by ?.

What it counts. One hit is one occurrence of an indicator in the bytes of a file: not one line and not one event.
- Addresses, domain names and hashes count only as whole values: an address does not match inside a longer number,
  and a domain name matches itself and its sub-domains.
- Patterns (markers, names, strings) count every occurrence, and separately the STANDALONE ones: those not glued to a
  letter or digit on their left. A pattern that occurs only inside longer tokens is usually chance inside encoded data,
  so it is reported apart as EMBEDDED ONLY and is not treated as found.

Tiers. PRIMARY indicators are attacker-controlled or specific to the campaign. CONTEXT indicators are shared services,
generic attack techniques and patterns prone to false positives: they need a look, not an alarm.

Output. Counts only by default: indicator, hits, files, and the first and last time written on the lines that hit.
Nothing from a log line is printed. --where adds file names and line numbers. --out writes one row per hit (at most
10,000 per indicator) holding the matched text, never the line. --json prints the same summary as JSON. Times are copied
as written: no time zone is read or converted, so compare times across sources only once you know each source's zone.

What a result means. A hit is a lead to investigate, not proof of compromise: addresses get reassigned and shared
services have honest users. No hits does not clear anyone: these strings are cheap for an operator to change, a value can
be written in a form this search does not undo (base64, compression, an address as a number), and a log that was never
collected cannot hit. A match longer than 4,096 bytes can be missed where a very long line is cut.

Exit code 0: everything was read and no primary indicator was found. 1: a primary indicator was found. 2: usage error.
3: no primary indicator was found, but something could not be read.
"""
import sys, os, io, re, json, csv, gzip, bz2, lzma, zlib, zipfile, tarfile, hashlib, stat, time, datetime, random

PIECE = 4 << 20         # bytes read at a time
LONG = 1 << 20          # a line longer than this is cut into pieces
MARGIN = 4096           # a match shorter than this is always found whole
CTX = 16                # bytes kept before a cut, to judge what stands left of a match
MAX_ROWS = 10000        # rows kept per indicator for --where and --out
NEST_MAX = 256 << 20    # a zip inside an archive is read in memory up to this size
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FEED = os.path.join(os.path.dirname(HERE), 'indicators', 'indicators.json')

ESC = re.compile(rb'(?:%[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[nrt])$')
ISO = re.compile(rb'(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)')
CLF = re.compile(rb'(\d\d)/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d)')
MONTHS = dict((m, '%02d' % (n + 1)) for n, m in enumerate(b'jan feb mar apr may jun jul aug sep oct nov dec'.split()))
HEX = b'0123456789abcdef'
LABEL = b'abcdefghijklmnopqrstuvwxyz0123456789-_'
WORD = LABEL.replace(b'-', b'') + b'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
TAR_EXT = ('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz')
NESTED = TAR_EXT + ('.zip', '.7z', '.rar')
UNREADABLE = (OSError, EOFError, zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error, ValueError, RuntimeError)
TYPES = ('ipv4', 'domain', 'sha256', 'filename', 'db-object', 'username', 'email', 'text', 'marker', 'log-regex')
ARCHIVES = ('zip', '7z', 'rar', 'tar')
SQUEEZED = ('.gz', '.bz2', '.xz')
OPEN = {'gzip': gzip.open, 'bzip2': bz2.open, 'xz': lzma.open}
WRAP = {'gzip': lambda fh: gzip.GzipFile(fileobj=fh), 'bzip2': bz2.BZ2File, 'xz': lzma.LZMAFile}
CONTROL = re.compile('[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]')   # and marks that reverse text direction


class Unread(Exception):
    """A file or archive member this script does not read, with the reason."""


def one(c, group):
    return bool(c) and c in group


def left_ok(hay, s, name_like):
    """True when the match at s is not glued to a letter or digit on its left (for a file name: or to _ . -)."""
    if s == 0 or not hay[s:s + 1].isalnum():
        return True
    b = hay[s - 1:s]
    if b.isalnum() or (name_like and b in b'_.-'):
        return bool(ESC.search(hay[max(0, s - 6):s]))       # an escape such as %27 or \n ends the token before it
    return True


def domain_ok(hay, s, e):
    b = hay[s - 1:s] if s else b''
    a = hay[e:e + 1]
    if one(b, LABEL) or one(a, LABEL):
        return False                                        # part of a longer label
    return not (a == b'.' and hay[e + 1:e + 2].isalnum())   # or of a longer name


class Ind(object):
    """One indicator: what to search for, how to judge a match, and the counts."""

    def __init__(self, d):
        self.d = d
        self.id, self.type, self.value = d['id'], d['type'], d['value']
        self.tier = d.get('tier', 'primary')
        self.case = bool(d.get('case_sensitive'))
        self.anchors = [a.encode('ascii') for a in d.get('anchors', ())]
        self.name_rx = re.compile(d['name_regex'], re.I) if d.get('name_regex') else None
        self.rx = self.mode = self.lit = None
        self.why = ''
        self.specific = ()
        self.clear()
        if d.get('scan') is False:
            self.why = d.get('scan_note', 'not searched as text')
        elif self.type == 'ipv4':
            self._literal(self.value, 'ip')
        elif self.type == 'sha256':
            self._literal(self.value, 'sha')
        elif self.type == 'domain' and not d.get('regex'):
            self._literal(self.value[2:] if self.value.startswith('*.') else self.value, 'domain')
        else:
            body = d.get('scan_regex') or d.get('regex')
            if not body:
                self.why = 'no pattern to search for'
                return
            self.mode = 'name' if self.type == 'filename' else 'plain'
            if body.startswith('\\b') and body.endswith('\\b') and len(body) > 4:
                body, self.mode = body[2:-2], 'word'        # word boundaries are checked in code, which is faster
            self.rx = re.compile(body.encode('ascii'), re.M)

    def _literal(self, text, mode):
        self.lit, self.mode = text.lower().encode('ascii'), mode
        self.rx = re.compile(re.escape(self.lit))
        self.anchors = [self.lit]

    def clear(self):
        self.hits = self.alone = 0
        self.files = {}             # shown name -> [hits, standalone]
        self.first = self.last = ''
        self.rows = []              # (shown name, line, matched text, time, standalone)
        self.named = []             # files whose name matches
        self.hashed = []            # files whose SHA-256 matches

    def judge(self, hay, s, e):
        """0: the match does not count. 1: it sits inside a longer token. 2: it stands alone."""
        m = self.mode
        if m in ('ip', 'sha', 'word'):
            b = hay[s - 1:s] if s else b''
            a = hay[e:e + 1]
            if m == 'sha':
                return 0 if one(b, HEX) or one(a, HEX) else 2
            if m == 'word':
                return 0 if one(b, WORD) or one(a, WORD) else 2
            if b.isdigit() or a.isdigit():
                return 0
            if b == b'.' and s > 1 and hay[s - 2:s - 1].isdigit():
                return 0
            return 0 if a == b'.' and hay[e + 1:e + 2].isdigit() else 2
        if m == 'domain':
            if not domain_ok(hay, s, e):
                return 0
            for pre in self.specific:       # a longer indicator ends at the same place: the hit belongs to it
                if s >= len(pre) and hay[s - len(pre):s] == pre and domain_ok(hay, s - len(pre), e):
                    return 0
            return 2
        return 2 if left_ok(hay, s, m == 'name') else 1

    @property
    def found(self):
        return bool(self.alone or self.named or self.hashed)

    @property
    def searched(self):
        return self.rx is not None or self.name_rx is not None


def load_feed(path):
    """Return (feed block, list of indicator dicts with their group's values filled in)."""
    with open(path, encoding='utf-8') as fh:
        doc = json.load(fh)
    groups = doc.get('groups', {})
    out = []
    for raw in doc['indicators']:
        d = dict(groups.get(raw.get('group'), {}))
        d.update(raw)
        out.append(d)
    return doc['feed'], out


def build(dicts):
    inds = [Ind(d) for d in dicts]
    doms = [i for i in inds if i.mode == 'domain']
    for w in doms:
        w.specific = tuple(o.lit[:-len(w.lit)] for o in doms if o is not w and o.lit.endswith(b'.' + w.lit))
    return inds


def probe(ind, text):
    """Hits and standalone hits for one indicator in one line of text, through the code that reads files."""
    ind.clear()
    scan = Scan([ind])
    data = text.encode('utf-8') + b'\n'
    scan.buffer(data, 0, len(data), 'probe', 0)
    hits = (ind.hits, ind.alone)
    ind.clear()
    return hits


def stamp(raw, s):
    """The first date and time written on the line that holds position s, as 'YYYY-MM-DD HH:MM:SS', or ''."""
    lo = max(0, s - 2048)
    i = raw.rfind(b'\n', lo, s)
    j = raw.find(b'\n', s, s + 1024)
    seg = raw[(i + 1 if i >= 0 else lo):(j if j >= 0 else s + 1024)]
    m = ISO.search(seg)
    if m:
        return '%s-%s-%s %s:%s:%s' % tuple(g.decode('ascii') for g in m.groups())
    m = CLF.search(seg)
    if m and m.group(2).lower() in MONTHS:
        d, mon, y, hh, mm, ss = m.groups()
        return '%s-%s-%s %s:%s:%s' % (y.decode(), MONTHS[mon.lower()], d.decode(), hh.decode(), mm.decode(), ss.decode())
    return ''


def read_head(fh, n=512):
    """Up to n bytes from the start of a stream."""
    head = b''
    while len(head) < n:
        piece = fh.read(n - len(head))
        if not piece:
            break
        head += piece
    return head


def sniff(head):
    """What a stream's first bytes say it is: gzip, bzip2, xz, zip, 7z, rar, tar, or '' for anything else."""
    if head[:3] == b'\x1f\x8b\x08':
        return 'gzip'
    if len(head) >= 10 and head[:3] == b'BZh' and head[3:4] in b'123456789' and head[4:10] in (b'1AY&SY', b'\x17rE8P\x90'):
        return 'bzip2'
    if head[:6] == b'\xfd7zXZ\x00':
        return 'xz'
    if head[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
        return 'zip'
    if head[:6] == b"7z\xbc\xaf'\x1c":
        return '7z'
    if head[:4] == b'Rar!':
        return 'rar'
    if head[257:262] == b'ustar':
        return 'tar'
    return ''


class Chain(object):
    """A stream that first gives back the bytes already read from its start, then the rest."""

    def __init__(self, head, fh):
        self.head, self.fh = head, fh

    def read(self, n=-1):
        if not self.head:
            return self.fh.read(n)
        if n is None or n < 0:
            data, self.head = self.head + self.fh.read(), b''
            return data
        data, self.head = self.head[:n], self.head[n:]
        if len(data) < n:
            data += self.fh.read(n - len(data))
        return data

    def close(self):
        self.fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class Tee(object):
    """A raw stream that hashes every byte read through it. Closing it reads whatever is left, so that the hash is of the
    whole member, as it would be extracted, even when its content was refused part-way."""

    def __init__(self, fh):
        self.fh, self.digest, self.complete, self.closed = fh, hashlib.sha256(), False, False

    def read(self, n=-1):
        data = self.fh.read(n)
        self.digest.update(data)
        return data

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            while True:
                block = self.fh.read(PIECE)
                if not block:
                    break
                self.digest.update(block)
            self.complete = True
        except UNREADABLE:
            pass                                    # the read error is listed by whoever was reading it
        finally:
            self.fh.close()

    def hexdigest(self):
        return self.digest.hexdigest() if self.complete else None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def file_hash(path):
    """SHA-256 of a file as it is on disk, or None if it cannot be read."""
    digest = hashlib.sha256()
    try:
        with open(path, 'rb') as fh:
            for block in iter(lambda: fh.read(PIECE), b''):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


def printable(name):
    """A name from the evidence, safe to print: bytes that are not UTF-8 become U+FFFD, and control characters and the
    marks that reverse text direction (which can make invoice.exe look like a picture) become ?."""
    try:
        name = name.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')
    except UnicodeError:
        name = name.encode('utf-8', 'replace').decode('utf-8')
    return CONTROL.sub('?', name)


class Nested(object):
    """A zip found inside an archive, held in memory so that its members can be read."""

    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.data = b''


def size_text(n):
    return '%d MB' % (n >> 20) if n >= 1 << 20 else '%d bytes' % n


def inner(name, fh, size=None, level=1):
    """The stream to read for an archive member: itself, or its gzip, bzip2 or xz content, as its first bytes say. A zip
    member of a top-level archive (level 1) up to NEST_MAX bytes comes back as Nested, to be opened in memory. Any other
    archive inside it is refused whether its first bytes or its name say so, and so is a member whose name says it is
    compressed when its bytes do not: neither may pass as text that holds no indicator."""
    low = name.lower()
    head = read_head(fh)
    kind = sniff(head)
    stream = Chain(head, fh)
    if kind in WRAP:
        stream = WRAP[kind](stream)
        head = read_head(stream)
        stream = Chain(head, stream)
        if sniff(head):                     # compressed twice, or an archive inside: not text, so never read as text
            kind = '%s inside %s' % (sniff(head), kind)
    if kind == 'zip' and level == 1 and size is not None:
        too_big = Unread('zip inside an archive, larger than %s: extract it first' % size_text(NEST_MAX))
        if size > NEST_MAX:
            stream.close()
            raise too_big
        parts, total = [], 0
        while True:                         # count what is produced, not what the archive declares
            piece = stream.read(PIECE)
            if not piece:
                break
            total += len(piece)
            if total > NEST_MAX:
                stream.close()
                raise too_big
            parts.append(piece)
        stream.close()
        return Nested(b''.join(parts))
    if kind in ARCHIVES or ' inside ' in kind or low.endswith(NESTED):
        stream.close()
        raise Unread('archive %s (%s): extract it first' % ('inside an archive' if level == 1 else 'two levels down',
                                                             kind if kind not in WRAP and kind else 'by its name'))
    if not kind and low.endswith(SQUEEZED):
        stream.close()
        raise Unread('named as compressed, but its first bytes are not gzip, bzip2 or xz')
    return stream


def zip_raw(z, info):
    """A zip member's own bytes, as they would be extracted."""
    if info.flag_bits & 1:
        raise Unread('encrypted archive member')
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        # Python decompresses bzip2 and LZMA zip members without an output limit, so a small member could fill memory
        raise Unread('zip member compressed with bzip2, LZMA or another method this scanner does not use: extract it first')
    return z.open(info)


def zip_member(z, info, level=1):
    return inner(info.filename, zip_raw(z, info), info.file_size, level)


def members(path):
    """Yield (member name, function that opens the member's own bytes, size) for each member of an archive, or ('',
    function that opens the content to search, None) for any other file. The first bytes decide what a file is. A tar
    inside gzip, bzip2 or xz is read as a tar; another archive inside one is refused."""
    low = path.lower()
    with open(path, 'rb') as fh:
        head = read_head(fh)
    kind = sniff(head)
    if kind in OPEN:
        inside = ''
        try:
            with OPEN[kind](path, 'rb') as fh:
                inside = sniff(read_head(fh))
        except UNREADABLE:
            pass                                    # read below as a stream, which lists it as stopped part-way
        if inside == 'tar':
            kind = 'tar'
        elif inside:                        # compressed twice, or another archive inside: not text
            raise Unread('%s inside %s: unpack it and scan again' % (inside, kind))
    elif not kind and low.endswith(TAR_EXT):
        kind = 'tar'                                # an old tar without the ustar mark: tarfile decides
    if kind == 'tar':
        tf = tarfile.open(path, 'r|*')
        try:
            for ti in tf:
                if ti.isfile():
                    yield ti.name, (lambda ti=ti: tf.extractfile(ti)), ti.size
        finally:
            tf.close()
    elif kind == 'zip':
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if not info.is_dir():
                    yield info.filename, (lambda info=info: zip_raw(z, info)), info.file_size
    elif kind in OPEN:
        yield '', (lambda: OPEN[kind](path, 'rb')), None
    elif kind in ('7z', 'rar'):
        raise Unread('%s archive: extract it first' % kind)
    elif low.endswith(SQUEEZED + ('.zip', '.7z', '.rar')):
        raise Unread('named as compressed or an archive, but its first bytes are neither')
    else:
        yield '', (lambda: open(path, 'rb')), None


class Scan(object):
    def __init__(self, inds, locate=False):
        self.inds = inds
        self.live = [i for i in inds if i.rx is not None]
        self.namers = [i for i in inds if i.name_rx is not None]
        self.hashes = dict((i.value.lower(), i) for i in inds if i.type == 'sha256')
        self.locate = locate
        self.files = self.members = self.bytes = self.binary = self.own = 0
        self.unread = []
        for i in inds:
            i.clear()

    def buffer(self, raw, lo, hi, shown, line):
        """Search raw[lo:hi]; bytes outside that range are context only. Returns the line count after it."""
        low = raw.lower()
        found = []
        for ind in self.live:
            for a in ind.anchors:
                if a in low:
                    break
            else:
                if ind.anchors:
                    continue
            hay = raw if ind.case else low
            for m in ind.rx.finditer(hay, lo):
                s = m.start()
                if s >= hi:
                    break
                k = ind.judge(hay, s, m.end())
                if k:
                    found.append((s, m.end(), k, ind))
        if found:
            if self.locate:
                found.sort(key=lambda f: f[0])
            pos, n = lo, line
            for s, e, k, ind in found:
                ind.hits += 1
                per = ind.files.setdefault(shown, [0, 0])
                per[0] += 1
                when = ''
                if k == 2:
                    ind.alone += 1
                    per[1] += 1
                    when = stamp(raw, s)
                    if when:
                        if not ind.first or when < ind.first:
                            ind.first = when
                        if when > ind.last:
                            ind.last = when
                if self.locate and len(ind.rows) < MAX_ROWS:
                    n += raw.count(b'\n', pos, s)
                    pos = s
                    ind.rows.append((shown, n + 1, raw[s:e][:120].decode('latin-1').strip(), when, k == 2))
        return line + raw.count(b'\n', lo, hi)

    def stream(self, shown, fh):
        digest = hashlib.sha256()
        buf, lo, line, size, binary = b'', 0, 0, 0, False
        while True:
            block = fh.read(PIECE)
            if not block:
                break
            size += len(block)
            digest.update(block)
            if b'\x00' in block:            # UTF-16 text, or a binary file: drop the NUL bytes and search what is left
                binary = True
                block = block.replace(b'\x00', b'')
            buf = buf + block if buf else block
            nl = buf.rfind(b'\n')
            if nl + 1 > lo and len(buf) - nl <= LONG:
                hi = keep = nl + 1          # whole lines; the unfinished last line waits for the next block
                nxt = 0
            elif len(buf) > lo + MARGIN + CTX:
                hi = len(buf) - MARGIN      # no line end in reach: cut, and let matches near the cut wait
                keep, nxt = hi - CTX, CTX
            else:
                continue
            line = self.buffer(buf, lo, hi, shown, line)
            buf, lo = buf[keep:], nxt
        if len(buf) > lo:
            self.buffer(buf, lo, len(buf), shown, line)
        self.bytes += size
        self.binary += binary
        return digest.hexdigest()

    def hit_hash(self, digest, shown):
        ind = self.hashes.get(digest) if digest else None
        if ind is not None:
            ind.hashed.append(shown)

    def names(self, name, shown):
        for ind in self.namers:
            if ind.name_rx.fullmatch(name):
                ind.named.append(shown)

    def file(self, path, shown):
        """A file given to scan, or found in a folder: hashed as it is on disk, then its content searched. A compressed
        file is also hashed as its decompressed content, listed as "(decompressed)"."""
        self.files += 1
        self.names(os.path.basename(path), shown)
        try:
            with open(path, 'rb') as fh:
                kind = sniff(read_head(fh))
        except UNREADABLE as e:
            self.unread.append((shown, type(e).__name__))
            return
        whole = bool(kind) or path.lower().endswith(SQUEEZED + ('.zip', '.7z', '.rar') + TAR_EXT)
        if whole:                           # not searched as itself, so hashed as itself here
            self.hit_hash(file_hash(path), shown)
        try:
            for label, opener, size in members(path):
                if label:
                    self.member(shown + '!' + printable(label), label, opener, size, 1)
                    continue
                try:
                    with opener() as fh:
                        digest = self.stream(shown, fh)
                    self.hit_hash(digest, shown + (' (decompressed)' if whole else ''))
                except (MemoryError,) + UNREADABLE as e:
                    self.unread.append((shown, 'stopped part-way: %s' % type(e).__name__))
        except Unread as e:
            self.unread.append((shown, str(e)))
        except UNREADABLE as e:
            self.unread.append((shown, type(e).__name__))

    def member(self, tag, label, raw_open, size, level):
        """One archive member: hashed as its own bytes, then its content read as inner() decides; a member that is
        compressed is also hashed as its decompressed content, listed as "(decompressed)"."""
        self.members += 1
        self.names(label.rsplit('/', 1)[-1], tag)
        try:
            tee = Tee(raw_open())
        except Unread as e:
            self.unread.append((tag, str(e)))
            return
        except UNREADABLE as e:
            self.unread.append((tag, 'stopped part-way: %s' % type(e).__name__))
            return
        digest = None
        try:
            with inner(label, tee, size, level) as fh:
                if isinstance(fh, Nested):
                    self.nested(tag, fh.data)
                else:
                    digest = self.stream(tag, fh)
        except Unread as e:
            self.unread.append((tag, str(e)))
        except (MemoryError,) + UNREADABLE as e:
            self.unread.append((tag, 'stopped part-way: %s' % type(e).__name__))
        finally:
            tee.close()
        raw = tee.hexdigest()
        self.hit_hash(raw, tag)
        if digest and digest != raw:
            self.hit_hash(digest, tag + ' (decompressed)')

    def nested(self, tag, data):
        """A zip inside an archive, an office file among them: each of its members, one level down. Its own hash was
        taken by member()."""
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if not info.is_dir():
                    self.member(tag + '!' + printable(info.filename), info.filename,
                                lambda info=info: zip_raw(z, info), info.file_size, 2)

    def run(self, targets):
        """Every file under the targets. A folder that cannot be entered, a link to a folder and a target that is itself
        a link are listed as not read, so that exit code 0 still means everything given was read."""
        own = os.path.realpath(os.path.dirname(HERE)) + os.sep
        for t in targets:
            try:
                st = os.lstat(t)
            except OSError as e:
                self.unread.append((printable(t), type(e).__name__))
                continue
            if stat.S_ISLNK(st.st_mode):
                self.unread.append((printable(t), 'symbolic link given to scan, not followed: give the file or folder it points to'))
                continue
            if stat.S_ISDIR(st.st_mode):
                base = os.path.dirname(os.path.abspath(t))
                rel = lambda q: printable(os.path.relpath(os.path.abspath(q), base))
                paths = []

                def failed(e):
                    self.unread.append((rel(e.filename) if e.filename else printable(t), 'folder not read: %s' % type(e).__name__))
                for root, dirs, files in os.walk(t, onerror=failed):
                    dirs.sort()
                    for name in dirs:
                        if os.path.islink(os.path.join(root, name)):
                            self.unread.append((rel(os.path.join(root, name)), 'symbolic link to a folder, not followed'))
                    paths += [os.path.join(root, f) for f in sorted(files)]
                pairs = [(q, rel(q)) for q in paths]
            else:
                pairs = [(t, printable(os.path.basename(t)))]
            for path, shown in pairs:
                try:
                    st = os.lstat(path)
                except OSError as e:
                    self.unread.append((shown, type(e).__name__))
                    continue
                if not stat.S_ISREG(st.st_mode):
                    self.unread.append((shown, 'symbolic link or special file, not followed'))
                elif os.path.realpath(path).startswith(own):
                    self.own += 1           # this tool's own indicator files would match everything
                else:
                    self.file(path, shown)

    def code(self):
        if any(i.found and i.tier == 'primary' for i in self.inds):
            return 1
        return 3 if self.unread else 0


def num(n):
    return '{:,}'.format(n)


def plural(n, word):
    return '%s %s%s' % (num(n), word, '' if n == 1 else 's')


def about(d):
    """What the indicator is and what to do about it, as one line."""
    parts = [x.strip() for x in (d.get('role', ''), d.get('action_note', '')) if x and x.strip()]
    return ' '.join(x if x[-1] in '.!?' else x + '.' for x in parts)


def summary(scan, feed):
    """The result as a dict of counts: what --json prints and what the text report is drawn from."""
    def row(i):
        return dict(id=i.id, type=i.type, value=i.value, tier=i.tier, action=i.d.get('action', ''), hits=i.hits,
                    standalone=i.alone, files=len(i.files), first=i.first, last=i.last,
                    files_with_this_name=len(i.named), files_with_this_hash=len(i.hashed))
    inds = scan.inds
    return dict(
        feed=dict(name=feed['name'], version=feed['version'], updated=feed['updated'], indicators=len(inds)),
        read=dict(files=scan.files, archive_members=scan.members, bytes=scan.bytes, binary_or_utf16=scan.binary,
                  own_files_skipped=scan.own, not_read=len(scan.unread)),
        found=[row(i) for i in inds if i.found],
        embedded_only=[row(i) for i in inds if i.hits and not i.found],
        not_found=[i.id for i in inds if i.searched and not i.hits and not i.found],
        not_searched=[dict(id=i.id, value=i.value, why=i.why) for i in inds if not i.searched],
        not_read=[dict(file=f, why=w) for f, w in scan.unread],
        exit_code=scan.code())


def report(scan, feed, elapsed, where):
    inds = scan.inds
    w = max([len(i.id) for i in inds] + [6])
    print('ioc_scan: feed %s %s, updated %s: %d indicators, %d searched' % (
        feed['name'], feed['version'], feed['updated'], len(inds), sum(i.searched for i in inds)))
    size = '%.1f MB' % (scan.bytes / 1e6) if scan.bytes >= 1e6 else '%.1f KB' % (scan.bytes / 1e3)
    print('Read %s%s, %s in %.1f s%s. Not read: %d.' % (
        plural(scan.files, 'file'), (' and %s' % plural(scan.members, 'archive member')) if scan.members else '', size, elapsed,
        (' (%d binary or UTF-16, searched with NUL bytes removed)' % scan.binary) if scan.binary else '', len(scan.unread)))
    if scan.own:
        print('Skipped %d of this tool\'s own files, which hold every indicator.' % scan.own)

    said = ['']

    def show(i):
        value = i.value if len(i.value) <= 64 else i.value[:61] + '...'
        parts = []
        if i.hits:
            parts.append('%s%s in %s' % (plural(i.hits, 'hit'), '' if i.alone == i.hits else ' (%s standalone)' % num(i.alone),
                                         plural(len(i.files), 'file')))
        if i.named:
            parts.append('%s with this name' % plural(len(i.named), 'file'))
        if i.hashed:
            parts.append('%s with this hash' % plural(len(i.hashed), 'file'))
        when = '' if not i.alone else '   no time on the lines that hit' if not i.first else (
            '   at %s' % i.first if i.first == i.last else '   %s to %s' % (i.first, i.last))
        print('  %-*s  %s   %s%s' % (w, i.id, value, '; '.join(parts), when))
        note = about(i.d)
        if note:
            print('  %-*s  %s' % (w, '', '(as above)' if note == said[0] else note))
            said[0] = note
        if where:
            for name in sorted(i.files):
                lines = []
                for r in i.rows:
                    if r[0] == name and str(r[1]) not in lines:
                        lines.append(str(r[1]))
                more = len(lines) > 8 or len(i.rows) >= MAX_ROWS
                print('  %-*s    %s: %s, line%s %s%s' % (w, '', name, plural(i.files[name][0], 'hit'), '' if len(lines) == 1 else 's',
                                                        ', '.join(lines[:8]), ' ...' if more else ''))
            for name in i.named:
                print('  %-*s    name: %s' % (w, '', name))
            for name in i.hashed:
                print('  %-*s    hash: %s' % (w, '', name))

    for tier, title in (('primary', 'PRIMARY, found: attacker-controlled or campaign-specific. Each one needs an investigation.'),
                        ('context', 'CONTEXT, found: shared services, generic techniques, patterns prone to false positives. Read before acting.')):
        hit = [i for i in inds if i.found and i.tier == tier]
        if hit:
            print('\n' + title)
            for i in hit:
                show(i)
    inside = [i for i in inds if i.hits and not i.found]
    if inside:
        print('\nEMBEDDED ONLY: the pattern occurs only inside longer tokens, usually chance in encoded data. Not treated as found.')
        for i in inside:
            print('  %-*s  %s   %s in %s' % (w, i.id, i.value, plural(i.hits, 'hit'), plural(len(i.files), 'file')))
    clean = [i.id for i in inds if i.searched and not i.hits and not i.found]
    print('\nNOT FOUND: %d indicators searched and not found%s' % (len(clean), ': ' + ' '.join(clean) if where and clean else '.'))
    skipped = [i for i in inds if not i.searched]
    if skipped:
        print('NOT SEARCHED AS TEXT: ' + '; '.join('%s %s (%s)' % (i.id, i.value if len(i.value) < 40 else i.value[:37] + '...', i.why) for i in skipped))
    if scan.unread:
        print('NOT READ, so not cleared (%d):' % len(scan.unread))
        for name, why in scan.unread[:50]:
            print('  %s: %s' % (name, why))
        if len(scan.unread) > 50:
            print('  and %d more' % (len(scan.unread) - 50))
    stale = stale_addresses(feed, inds)
    if stale:
        print('Review dates: %d address indicators are older than %s days. Check who holds an address now before blocking it.'
              % (stale, feed.get('address_review_days')))
    print('Times are copied as written in each log. Time zones differ between sources and were not converted.')
    code = scan.code()
    print('\nResult: ' + {
        0: 'no primary indicator in the files read. This does not clear the environment: the strings are cheap to change.',
        1: 'at least one primary indicator found. Treat each as a lead: preserve the logs, then investigate.',
        3: 'no primary indicator in the files read, but some files were not read. Read those before you rely on this.'}[code])
    return code


def stale_addresses(feed, inds):
    days = feed.get('address_review_days')
    if not days:
        return 0
    today = datetime.date.today()
    n = 0
    for i in inds:
        if i.type == 'ipv4' and i.d.get('added'):
            try:
                added = datetime.date(*[int(x) for x in i.d['added'].split('-')])
            except (ValueError, TypeError):
                continue
            n += (today - added).days > days
    return n


def cell(v):
    """A CSV cell that a spreadsheet shows and does not run: text that starts with = + - @, a tab or a carriage return
    gets a leading apostrophe, unless it is a plain number or a lone -. File names and matched text come from the evidence."""
    if isinstance(v, str) and v[:1] in ('=', '+', '-', '@', '\t', '\r') and not re.match(r'(?:[+-]?\d+(?:\.\d+)?|-)\Z', v):
        return "'" + v
    return v


def write_rows(path, inds):
    n = 0
    with open(path, 'w', newline='', encoding='utf-8') as fh:
        out = csv.writer(fh)
        out.writerow(['indicator_id', 'type', 'tier', 'indicator', 'file', 'line', 'matched_text', 'standalone', 'time_as_written'])
        for i in inds:
            rows = [[name, line, text, 'yes' if alone else 'no', when] for name, line, text, when, alone in i.rows]
            rows += [[name, '', '(file name)', 'yes', ''] for name in i.named]
            rows += [[name, '', '(file hash)', 'yes', ''] for name in i.hashed]
            for r in rows:
                out.writerow([cell(c) for c in [i.id, i.type, i.tier, i.value] + r])
            n += len(rows)
    return n


def listing(feed, inds):
    print('%s %s, updated %s, TLP:%s. Source: %s' % (feed['name'], feed['version'], feed['updated'], feed['tlp'], feed['source']))
    for i in inds:
        print('%-8s %-9s %-8s %-6s %s' % (i.id, i.type, i.tier, i.d.get('action', ''), i.value))
        print('%-8s   %s' % ('', about(i.d)))
    for c in feed.get('caveats', ()):
        print('- ' + c)


# ---- a made-up incident, to try the scanner on and to test it -------------------------------------------------------

def make_sample(root, inds):
    """Write synthetic logs under root. Returns {indicator id: [hits, standalone]} that a scan of root must report."""
    v = dict((i.id, i.value) for i in inds)
    want = {}

    def hit(*ids, **kw):
        for i in ids:
            w = want.setdefault(i, [0, 0])
            w[0] += 1
            w[1] += 0 if kw.get('inside') else 1

    def put(rel, data):
        path = os.path.join(root, *rel.split('/'))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as fh:
            fh.write(data)
        return path

    def clf(ip, when, request, status, size):
        return '%s - - [02/Mar/2026:%s +0000] "%s HTTP/1.1" %d %d "-" "python-requests/2.31"' % (ip, when, request, status, size)

    web = ['198.51.100.7 - - [02/Mar/2026:08:59:58 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"',
           '198.51.100.8 - - [02/Mar/2026:09:00:01 +0000] "GET /products HTTP/1.1" 200 8841 "-" "Mozilla/5.0"']
    web.append(clf(v['ip-11'], '09:00:07', 'GET /search?id=1%u0027+OR+1=1--', 403, 512)); hit('ip-11', 'enc-02')
    web.append(clf(v['ip-11'], '09:00:08', 'GET /search?id=1%25u0027+OR+1=1--', 200, 9120)); hit('ip-11', 'enc-01')
    web.append(clf(v['ip-11'], '09:00:09', 'GET /download?f=..%2f..%2fweb.config', 200, 2210)); hit('ip-11', 'rx-03', 'rx-03')
    web.append(clf(v['ip-04'], '09:04:10', 'POST /upload.aspx?note=Authorized+security+assessment+test', 200, 88)); hit('ip-04', 'text-01')
    web.append(clf(v['ip-04'], '09:04:12', 'GET /uploads/artx20417.aspx?c=whoami', 200, 61)); hit('ip-04', 'file-01', 'mark-01')
    web.append(clf(v['ip-04'], '09:06:30', 'GET /images/zroot.aspx?c=ipconfig', 200, 940)); hit('ip-04', 'file-03')
    web.append(clf(v['ip-01'], '09:15:00', 'POST /api/login?user=zzlockprobe3', 401, 40)); hit('ip-01', 'user-01')
    web.append(clf(v['ip-01'], '09:15:01', 'POST /api/login?user=zzz_noexist_41', 401, 40)); hit('ip-01', 'user-02')
    put('web/access.log', ('\n'.join(web) + '\n').encode())

    dns = ['2026-03-02 09:05:01 client 192.0.2.10 query: www.example.org IN A',
           '2026-03-02 09:05:02 client 192.0.2.10 query: %s IN A' % v['dom-01'],
           '2026-03-02 09:05:03 client 192.0.2.10 query: cdn7.%s IN A' % v['dom-02'][2:],
           '2026-03-02 09:05:09 client 192.0.2.20 query: k3x9.%s IN A' % v['svc-01'][2:],
           '2026-03-02 09:07:44 client 192.0.2.20 query: 1f8b0800000000000003abcdef0123456789.t.example.net IN A']
    hit('dom-01', 'dom-02', 'svc-01', 'rx-04')
    put('dns/resolver.log', ('\n'.join(dns) + '\n').encode())

    fw = ['time,src,dst,dport,proto,action',
          '2026-03-02 09:05:02,192.0.2.10,%s,8446,tcp,allow' % v['ip-08'],
          '2026-03-02 09:05:32,192.0.2.10,%s,8446,tcp,allow' % v['ip-08'],
          '2026-03-02 09:06:02,192.0.2.10,%s,53,udp,deny' % v['ip-08'],
          '2026-03-02 09:06:10,192.0.2.10,198.51.100.53,53,udp,allow',
          '2026-03-02 09:06:11,192.0.2.10,1%s,443,tcp,allow' % v['ip-08']]     # a longer address: must not count
    hit('ip-08', 'ip-08', 'ip-08')
    put('firewall/export.csv', ('\n'.join(fw) + '\n').encode())

    edr = [json.dumps({'time': '2026-03-02T09:12:00Z', 'host': 'web01.example.org', 'image': 'C:\\Windows\\Temp\\zqldr.exe',
                       'sha256': v['sha-02'].upper(), 'parent': 'w3wp.exe'}),
           json.dumps({'time': '2026-03-02T10:00:00Z', 'host': 'web01.example.org', 'user': 'SYSTEM',
                       'image': 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe',
                       'cmd': 'MSBuild.exe C:\\ProgramData\\kq3x9.proj'})]
    hit('file-10', 'sha-02', 'cmd-01')
    put('edr/process.jsonl.gz', gzip.compress(('\n'.join(edr) + '\n').encode(), mtime=0))

    app = [json.dumps({'time': '2026-03-02T09:10:00Z', 'path': '/feedback', 'body': '<script>i48213qx</script>'}),
           json.dumps({'time': '2026-03-02T09:11:00Z', 'path': '/soap',
                       'response': '<pre>zzab12RCE\nnt authority\\system\nzzab12RCE</pre>'})]
    hit('rx-02', 'mark-04', 'mark-04')
    put('app/requests.jsonl', ('\n'.join(app) + '\n').encode())

    put('app/audit-utf16.log', ('2026-03-02 09:20:00 login blocked source %s reason policy\r\n' % v['ip-12']).encode('utf-16'))
    hit('ip-12')

    put('noise/tokens.log', b'2026-03-02 09:30:00 session=QWxhzz1234dGVzdA== ok\n2026-03-02 09:30:01 session=bXlzz98765aGVsbG8= ok\n')
    hit('mark-02', 'mark-02', inside=True)

    put('clean/app.log', b'2026-03-02 09:00:00 INFO service started\n2026-03-02 09:00:05 INFO 12 jobs queued\n')

    iis = '#Fields: date time c-ip cs-method cs-uri-stem sc-status\n' + ''.join(
        '2026-03-02 09:01:0%d %s POST /api/login 401\n' % (n, v['ip-01']) for n in (0, 1))
    hit('ip-01', 'ip-01')
    zpath = os.path.join(root, 'archive', 'iis-logs.zip')
    os.makedirs(os.path.dirname(zpath), exist_ok=True)
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo('W3SVC1/u_ex260302.log', (2026, 3, 2, 0, 0, 0)), iis)

    put('webroot/images/zroot.aspx', b'synthetic placeholder, not a web shell\n')
    put('evidence/disk-image.7z', b"7z\xbc\xaf'\x1c" + b'\x00' * 26)
    put('README.txt', b'SYNTHETIC SAMPLE. Every host, address and event here is made up to show what the scanner reports.\n'
                      b'Victim-side names use example.org and the documentation address ranges.\n')
    return want


def self_test(feed, dicts):
    global NEST_MAX
    import tempfile
    checks = []

    def ok(name, cond):
        checks.append((name, bool(cond)))

    inds = build(dicts)
    by = dict((i.id, i) for i in inds)

    count = probe

    # 1. every indicator's own test strings, through the same code that reads files
    bad = []
    for i in inds:
        d = i.d
        if i.rx is None:
            continue
        yes, no, inside = list(d.get('match', ())), list(d.get('no_match', ())), list(d.get('embedded', ()))
        if i.mode == 'ip':
            yes += [i.value, 'src=%s:443' % i.value, '::ffff:' + i.value]
            no += ['1' + i.value, i.value + '0', i.value + '.1', '1.' + i.value]
        elif i.mode == 'sha':
            yes += [i.value, i.value.upper()]
            no += [i.value + '0', 'a' + i.value]
        elif i.mode == 'domain':
            name = i.lit.decode()
            yes += [name, 'x.' + name, name + '.', name.upper()]
            no += ['x' + name, name + 'x', name + '.example.net']
        elif not yes:
            bad.append('%s has no match strings' % i.id)
        for t in yes:
            if count(i, t)[1] < 1:
                bad.append('%s misses %r' % (i.id, t))
        for t in no:
            if count(i, t)[0]:
                bad.append('%s wrongly hits %r' % (i.id, t))
        for t in inside:
            h, a = count(i, t)
            if not h or a:
                bad.append('%s should hit %r as embedded only' % (i.id, t))
        if i.mode in ('plain', 'name', 'word') and i.rx.search(b''):
            bad.append('%s matches the empty string' % i.id)
        for t in d.get('match', ()):                    # the published pattern itself must agree with its test strings
            if d.get('regex') and not re.search(d['regex'], t, 0 if i.case else re.I):
                bad.append('%s: its published pattern misses %r' % (i.id, t))
            if i.anchors and not any(a in t.lower().encode() for a in i.anchors):
                bad.append('%s: no anchor occurs in %r' % (i.id, t))
        for t in d.get('no_match', ()):
            if d.get('regex') and i.mode != 'name' and re.search(d['regex'], t, 0 if i.case else re.I) and count(i, t)[0]:
                bad.append('%s: pattern and scanner both hit %r' % (i.id, t))
    for b in bad[:20]:
        print('     ' + b)
    ok('every indicator passes its own test strings (%d indicators)' % sum(i.rx is not None for i in inds), not bad)

    # 2. the combined pattern is exactly its parts
    for i in inds:
        if i.d.get('parts'):
            alts = ['(?-i:%s)' % by[p].d['regex'] if by[p].case else by[p].d['regex'] for p in i.d['parts']]
            ok('%s equals its %d parts joined' % (i.id, len(alts)), i.value == '(?i)(' + '|'.join(alts) + ')')
        elif i.type == 'log-regex':
            ok('%s value is (?i) plus its pattern' % i.id, i.value == '(?i)' + i.d.get('regex', ''))

    with tempfile.TemporaryDirectory() as d:
        # 3. the made-up incident
        root = os.path.join(d, 'sample')
        want = make_sample(root, inds)
        scan = Scan(inds, locate=True)
        scan.run([root])
        got = dict((i.id, [i.hits, i.alone]) for i in inds if i.hits)
        ok('sample: counts per indicator are as built (%d indicators hit)' % len(want), got == want)
        if got != want:
            for k in sorted(set(got) | set(want)):
                if got.get(k) != want.get(k):
                    print('     %s: expected %s, got %s' % (k, want.get(k), got.get(k)))
        ok('sample: the file named zroot.aspx is reported by name', by['file-03'].named == [os.path.join('sample', 'webroot', 'images', 'zroot.aspx')])
        ok('sample: the 7z file is listed as not read', len(scan.unread) == 1 and '7z' in scan.unread[0][1])
        ok('sample: zip member, .gz and UTF-16 were read', scan.members == 1 and by['sha-02'].alone == 1 and by['ip-12'].alone == 1)
        ok('sample: times read from ISO and web-server forms', by['ip-08'].first == '2026-03-02 09:05:02' and by['ip-08'].last == '2026-03-02 09:06:02'
           and by['ip-11'].first == '2026-03-02 09:00:07' and by['ip-01'].first == '2026-03-02 09:01:00')
        ok('sample: a marker inside encoded data is embedded only', by['mark-02'].hits == 2 and not by['mark-02'].found)
        ok('sample: line numbers', [r[1] for r in by['ip-08'].rows] == [2, 3, 4] and by['ip-01'].rows[0][:2] == (os.path.join('sample', 'archive', 'iis-logs.zip') + '!W3SVC1/u_ex260302.log', 2))
        ok('sample: exit code 1', scan.code() == 1)
        rows = os.path.join(d, 'hits.csv')
        n = write_rows(rows, inds)
        with open(rows, encoding='utf-8') as fh:
            text = fh.read()
        ok('sample: --out holds matched text, not lines', n == sum(len(i.rows) + len(i.named) + len(i.hashed) for i in inds)
           and 'zzlockprobe' in text and 'POST /api/login' not in text and 'python-requests' not in text)
        s = summary(scan, feed)
        ok('sample: --json summary agrees', s['exit_code'] == 1 and len(s['found']) == sum(i.found for i in inds)
           and [e['id'] for e in s['embedded_only']] == ['mark-02'] and json.loads(json.dumps(s)) == s)

        # 4. clean folder, and a clean folder with something unread
        scan = Scan(inds)
        scan.run([os.path.join(root, 'clean')])
        ok('clean folder: exit code 0', scan.code() == 0 and scan.files == 1 and not any(i.hits for i in inds))
        scan = Scan(inds)
        scan.run([os.path.join(root, 'clean'), os.path.join(root, 'evidence')])
        ok('clean folder plus an unread file: exit code 3', scan.code() == 3)

        # 5. long lines cut into pieces, a binary file, a hash, a link
        ip = by['ip-01'].value.encode()
        blob = bytearray(b'ab ' * PIECE)                    # one line of 12 MB with no line end until its last byte
        cut, cut2 = PIECE - MARGIN, 2 * PIECE - MARGIN      # where the first two pieces end
        for at, text in ((cut - 5, ip), (cut + 40, b'artx20417'), (PIECE - 4, ip), (cut2 - 12, b'zq7731'), (cut2, b'zz4821'),
                         (2 * PIECE + 7, ip)):              # across a cut, after it, across a read, before a cut, on a cut
            blob[at - 1:at + len(text) + 1] = b' ' + text + b' '
        blob += b'\n2026-03-02 09:00:00 ' + ip + b'\n'
        with open(os.path.join(d, 'long.log'), 'wb') as fh:
            fh.write(blob)
        scan = Scan(inds)
        scan.run([os.path.join(d, 'long.log')])
        ok('long line: values before, on and after a cut are counted once each',
           by['ip-01'].hits == 4 and [by[k].hits for k in ('mark-01', 'mark-02', 'mark-03')] == [1, 1, 1]
           and [by[k].alone for k in ('mark-01', 'mark-02', 'mark-03')] == [1, 1, 1] and by['ip-01'].last == '2026-03-02 09:00:00')
        # Fixed filler, not os.urandom: random bytes ending in a UTF-16 letter or digit joined onto the address and
        # failed this test about one run in twenty. The NUL pair ends the filler as a string terminator would.
        filler = random.Random(1182).randbytes(3000).replace(b'\n', b' ') + b'\x00\x00'
        raw = filler + by['ip-05'].value.encode('utf-16-le') + b'\x00\x07' + by['dom-01'].value.encode() + b'\x00'
        with open(os.path.join(d, 'events.bin'), 'wb') as fh:
            fh.write(raw)
        extra = Ind(dict(id='sha-test', type='sha256', value=hashlib.sha256(raw).hexdigest(), tier='primary'))
        scan = Scan(inds + [extra])
        scan.run([os.path.join(d, 'events.bin')])
        ok('binary file: UTF-16 and plain strings found, file hash matched', by['ip-05'].hits == 1 and by['dom-01'].hits == 1
           and extra.hashed == ['events.bin'] and scan.binary == 1 and scan.code() == 1)
        try:
            os.symlink(os.path.join(d, 'long.log'), os.path.join(d, 'link.log'))
            scan = Scan(inds)
            scan.run([os.path.join(d, 'link.log')])
            ok('symbolic link: not followed, listed as not read', len(scan.unread) == 1 and not any(i.hits for i in inds))
        except (OSError, NotImplementedError):
            pass
        walk = os.path.join(d, 'walk')
        os.makedirs(os.path.join(walk, 'real'))
        os.makedirs(os.path.join(walk, 'top', 'locked'))
        for sub in ('real', os.path.join('top', 'locked')):
            with open(os.path.join(walk, sub, 'a.log'), 'w') as fh:
                fh.write('2026-03-02 09:00:00 %s\n' % by['ip-01'].value)
        try:
            os.symlink(os.path.join(walk, 'real'), os.path.join(walk, 'top', 'linked'))
            os.symlink(os.path.join(walk, 'real'), os.path.join(walk, 'root-link'))
            linked = True
        except (OSError, NotImplementedError):
            linked = False
        if linked:
            os.chmod(os.path.join(walk, 'top', 'locked'), 0o700)
            scan = Scan(inds)
            scan.run([os.path.join(walk, 'top'), os.path.join(walk, 'root-link'), os.path.join(walk, 'missing')])
            why = sorted(r for n, r in scan.unread)
            ok('a link to a folder, a target that is a link and a missing target are listed as not read, exit code 1 or 3',
               why == ['FileNotFoundError', 'symbolic link given to scan, not followed: give the file or folder it points to',
                       'symbolic link to a folder, not followed'] and by['ip-01'].hits == 1 and scan.code() == 1)
        if hasattr(os, 'geteuid') and os.geteuid() != 0:   # root can read a folder without permission
            os.chmod(os.path.join(walk, 'top', 'locked'), 0)
            try:
                scan = Scan(inds)
                scan.run([os.path.join(walk, 'top')])
                ok('a folder that cannot be entered is listed as not read, exit code 3',
                   ('folder not read: PermissionError' in [r for n, r in scan.unread]) and scan.code() == 3)
            finally:
                os.chmod(os.path.join(walk, 'top', 'locked'), 0o700)
        packed = gzip.compress(b'plain content\n', mtime=0)
        tarred = io.BytesIO()
        with tarfile.open(fileobj=tarred, mode='w') as t:
            ti = tarfile.TarInfo('host/app.log.gz')
            ti.size = len(packed)
            t.addfile(ti, io.BytesIO(packed))
        hashbox = os.path.join(d, 'hashes')
        os.makedirs(hashbox)
        with open(os.path.join(hashbox, 'pack.log.gz'), 'wb') as fh:
            fh.write(packed)
        with zipfile.ZipFile(os.path.join(hashbox, 'logs.zip'), 'w') as z:
            z.writestr('app.log.gz', packed)
        with open(os.path.join(hashbox, 'logs.tar'), 'wb') as fh:
            fh.write(tarred.getvalue())
        with open(os.path.join(hashbox, 'tool.7z'), 'wb') as fh:
            fh.write(b"7z\xbc\xaf'\x1c" + b'\x00' * 40)
        sha = lambda b: hashlib.sha256(b).hexdigest()
        want = {'raw': sha(packed), 'content': sha(b'plain content\n'), 'zip': file_hash(os.path.join(hashbox, 'logs.zip')),
                'tar': sha(tarred.getvalue()), '7z': file_hash(os.path.join(hashbox, 'tool.7z'))}
        hinds = dict((k, Ind(dict(id='sha-' + k, type='sha256', value=v, tier='primary'))) for k, v in want.items())
        scan = Scan(inds + list(hinds.values()))
        scan.run([hashbox])
        h = lambda name: os.path.join('hashes', name)
        ok('files are hashed as they are on disk, compressed ones also as their content, labelled',
           sorted(hinds['raw'].hashed) == sorted([h('logs.tar') + '!host/app.log.gz', h('logs.zip') + '!app.log.gz', h('pack.log.gz')])
           and sorted(hinds['content'].hashed) == sorted([h('logs.tar') + '!host/app.log.gz (decompressed)',
                                                          h('logs.zip') + '!app.log.gz (decompressed)', h('pack.log.gz') + ' (decompressed)'])
           and hinds['zip'].hashed == [h('logs.zip')] and hinds['tar'].hashed == [h('logs.tar')] and hinds['7z'].hashed == [h('tool.7z')])
        scan = Scan(inds)
        scan.run([os.path.dirname(DEFAULT_FEED)])
        ok('own indicator files are skipped', scan.own >= 1 and scan.files == 0 and not any(i.hits for i in inds))

        # 6. first bytes, not names, decide what a file is; a zip inside an archive is read one level down; names are made safe
        box = os.path.join(d, 'box')
        os.makedirs(box)
        line = ('2026-03-02 09:00:00 %s\n' % by['ip-01'].value).encode()

        def tar_of(mode):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode=mode) as t:
                ti = tarfile.TarInfo('host/app.log')
                ti.size = len(line)
                t.addfile(ti, io.BytesIO(line))
            return buf.getvalue()
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, 'w') as z:
            z.writestr('inner.log', line)
        deep = io.BytesIO()
        with zipfile.ZipFile(deep, 'w') as z:
            z.writestr('nested.zip', nested.getvalue())
        with zipfile.ZipFile(os.path.join(box, 'collected.zip'), 'w') as z:
            z.writestr('app.log.1', gzip.compress(line, mtime=0))     # gzip under another name: read
            z.writestr('data.dat', nested.getvalue())                  # a zip under another name: read one level down
            z.writestr('deep.dat', deep.getvalue())                    # a zip in a zip in the zip: the third level refused
            z.writestr('bundle.bin', tar_of('w:gz'))                   # a tar.gz under another name: refused
            z.writestr('notes.gz', line)                               # named as compressed but plain: refused
            z.writestr('twice.bin', gzip.compress(gzip.compress(line, mtime=0), mtime=0))   # gzip inside gzip: refused
            z.writestr('\x1b[2Jtrick.log', line)                       # a name that would drive a terminal
        with open(os.path.join(box, 'export.bin'), 'wb') as fh:
            fh.write(tar_of('w'))                                      # a tar under another name: read as a tar
        with open(os.path.join(box, 'old-logs.1'), 'wb') as fh:
            fh.write(tar_of('w:bz2'))                                  # a tar.bz2 under another name: read as a tar
        with open(os.path.join(box, 'fake.zip'), 'wb') as fh:
            fh.write(line)                                             # named as an archive but plain: refused
        with open(os.path.join(box, 'logs.dat'), 'wb') as fh:
            fh.write(gzip.compress(nested.getvalue(), mtime=0))        # a zip inside gzip: refused
        with open(os.path.join(box, 'twice.log'), 'wb') as fh:
            fh.write(gzip.compress(gzip.compress(line, mtime=0), mtime=0))   # gzip inside gzip: refused
        zipped = Ind(dict(id='sha-nested', type='sha256', value=hashlib.sha256(nested.getvalue()).hexdigest(), tier='primary'))
        scan = Scan(inds + [zipped])
        scan.run([box])
        why = sorted(r for n, r in scan.unread)
        ok('first bytes decide: renamed gzip, tar and zip are read, a zip in an archive one level down; the rest is listed',
           by['ip-01'].hits == 5 and scan.members == 11 and scan.code() == 1 and why == [
               'archive inside an archive (gzip inside gzip): extract it first',
               'archive inside an archive (tar inside gzip): extract it first', 'archive two levels down (zip): extract it first',
               'gzip inside gzip: unpack it and scan again',
               'named as compressed or an archive, but its first bytes are neither',
               'named as compressed, but its first bytes are not gzip, bzip2 or xz',
               'zip inside gzip: unpack it and scan again'])
        ok('a zip inside an archive is hashed, and so is one two levels down whose content is refused',
           sorted(zipped.hashed) == [os.path.join('box', 'collected.zip') + '!data.dat',
                                     os.path.join('box', 'collected.zip') + '!deep.dat!nested.zip'])
        ok('names are printed without control characters, direction marks or undecodable bytes',
           os.path.join('box', 'collected.zip') + '!?[2Jtrick.log' in by['ip-01'].files
           and printable('a\udcffb\x07') == 'a\ufffdb?' and printable('invoice\u202egpj.exe') == 'invoice?gpj.exe')
        saved, NEST_MAX = NEST_MAX, 64
        try:
            scan = Scan(inds)
            scan.run([os.path.join(box, 'collected.zip')])
            capped = [r for n, r in scan.unread if n.endswith('!data.dat')]
        finally:
            NEST_MAX = saved
        with zipfile.ZipFile(os.path.join(d, 'methods.zip'), 'w') as z:
            z.writestr('a.log', line, compress_type=zipfile.ZIP_BZIP2)
            z.writestr('b.log', line, compress_type=zipfile.ZIP_DEFLATED)
        scan = Scan(inds)
        scan.run([os.path.join(d, 'methods.zip')])
        ok('a bzip2 zip member is listed as not read, a deflated one is read', by['ip-01'].hits == 1
           and [n for n, r in scan.unread] == ['methods.zip!a.log'])
        ok('a zip inside an archive larger than the limit is listed as not read', capped == ['zip inside an archive, larger than 64 bytes: extract it first'])
        fake = Ind(dict(id='csv-test', type='sha256', value='0' * 64, tier='context'))
        fake.rows = [('=cmd|calc.log', 1, '@SUM(1)', '', True)]
        fake.named = ['+x.log', '-']
        guard = os.path.join(d, 'guard.csv')
        write_rows(guard, [fake])
        with open(guard, encoding='utf-8', newline='') as fh:
            cells = list(csv.reader(fh))[1:]
        ok('--out: cells a spreadsheet would run get a leading apostrophe, a lone - does not',
           [cells[0][4], cells[0][6], cells[1][4], cells[2][4]] == ["'=cmd|calc.log", "'@SUM(1)", "'+x.log", '-'])

    failed = [name for name, good in checks if not good]
    for name, good in checks:
        print('ok  ' if good else 'FAIL', name)
    print('self-test:', 'passed' if not failed else '%d failed' % len(failed))
    return 1 if failed else 0


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__)
        return 2
    feed_path, out, where, as_json, action, targets = DEFAULT_FEED, None, False, False, None, []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ('--indicators', '--out', '--make-sample'):
            if i + 1 >= len(argv):
                print('%s needs a value' % a)
                return 2
            if a == '--indicators':
                feed_path = argv[i + 1]
            elif a == '--out':
                out = argv[i + 1]
            else:
                action, targets = 'sample', [argv[i + 1]]
            i += 2
            continue
        if a == '--where':
            where = True
        elif a == '--json':
            as_json = True
        elif a in ('--list', '--self-test'):
            action = a[2:]
        elif a.startswith('--'):
            print('unknown option %s' % a)
            return 2
        else:
            targets.append(a)
        i += 1
    try:
        feed, dicts = load_feed(feed_path)
        inds = build(dicts)
    except (OSError, ValueError, KeyError, re.error) as e:
        print('cannot load the indicators from %s: %s' % (feed_path, e))
        return 2
    if action == 'list':
        listing(feed, inds)
        return 0
    if action == 'self-test':
        return self_test(feed, dicts)
    if action == 'sample':
        root = targets[0]
        if os.path.exists(root) and (not os.path.isdir(root) or os.listdir(root)):
            print('%s exists and is not empty: give a new folder' % root)
            return 2
        want = make_sample(root, inds)
        print('Wrote a made-up incident to %s (%d indicators planted). Now run:\n  python3 -I %s %s --where'
              % (root, len(want), os.path.join(HERE, 'ioc_scan.py'), root))
        return 0
    missing = [t for t in targets if not os.path.exists(t)]
    if missing or not targets:
        print('not found: %s' % ', '.join(missing) if missing else 'give a file or folder to search')
        return 2
    scan = Scan(inds, locate=where or bool(out))
    start = time.time()
    scan.run(targets)
    if as_json:
        print(json.dumps(summary(scan, feed), indent=1))
        code = scan.code()
    else:
        code = report(scan, feed, time.time() - start, where)
    if out:
        n = write_rows(out, inds)
        print('%s rows written to %s%s' % (num(n), out, ' (rows are capped at %s per indicator)' % num(MAX_ROWS)
                                           if any(len(i.rows) >= MAX_ROWS for i in inds) else ''), file=sys.stderr if as_json else sys.stdout)
    return code


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
