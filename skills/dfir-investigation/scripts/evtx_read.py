#!/usr/bin/env python3
"""Walk Windows event log files (.evtx) without any external parser: a profile by default, counts per hour for an event
ID or a pattern, a masked table on request. Standard library only.

Usage: python3 -I evtx_read.py <file or folder> [...] [--id 4624,4625] [--grep REGEX] [--out records.csv]
       python3 -I evtx_read.py --self-test

What it is, exactly: a walker of the file's chunks and records. For each record it takes the record number, the time
written (UTC), the event ID where the record has the usual layout, and the runs of four or more plain UTF-16 characters
found in the record. It is NOT a decoder of the binary XML inside a record: values are not tied to their field names,
numbers and binary values are not shown, text that is not plain ASCII is missed, and text that a record takes from a
template stored in an earlier record of the same chunk is not repeated. So use it to count, date and search records,
and confirm anything that matters with the system's own tools (Event Viewer, wevtutil, Get-WinEvent) or a full parser.

Counting unit: one record. Time: the record's own time written, in UTC.

Checks it makes and reports: the record count of each chunk against the numbers in the chunk header, the checksum of
each chunk's records, records that break off, and the chunk count against the file header. A file that holds FEWER
chunks than its header says was cut in copying or download, and what is missing is the newest part of the log. A file
that holds more is normal for a log copied while the system was running (the "in use" flag is then usually set).

What a log cannot show: anything older than its oldest record (the profile prints it: a busy log holds hours, not
weeks), anything the audit policy did not record, and anything after someone cleared it (look for event 1102 or 104).

The profile prints counts only. --id and --grep count matching records per hour and never print them. --out writes
the records (all, or those matching) with their strings joined and masked; the strings hold account names, host names
and command lines, so keep that file with the evidence.

As a library (values are raw: mask before printing):

    from evtx_read import iter_records
    for r in iter_records(path, stats):   # stats: a Counter with chunk and check counts
        r['record_id'], r['time_utc'], r['when'], r['event_id'] (None when not found), r['strings'], r['chunk'], r['offset']

Exit code 0: all files read and all checks passed. 1: a file could not be read or a check failed. 2: usage.
"""
import sys, os, re, csv, io, mmap, struct, zlib, argparse, datetime, tempfile, contextlib
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logio import walk, Cover
from mask import mask, csv_writer

TEXT = re.compile(rb'(?:[\x20-\x7e]\x00){4,}')
EPOCH = datetime.datetime(1601, 1, 1)
CHUNK = 65536


def _event_id(chunk, pos):
    """Event ID of the record at pos, when the record starts with the usual template: the fourth value, a 16-bit number."""
    try:
        b = pos + 24
        if chunk[b] == 0x0f:                                  # fragment header
            b += 4
        if chunk[b] != 0x0c:                                  # template instance
            return None
        tdef = struct.unpack_from('<I', chunk, b + 6)[0]; p = b + 10
        if tdef == p:                                         # the template definition is written right here: step over it
            p = tdef + 24 + struct.unpack_from('<I', chunk, tdef + 20)[0]
        nsub = struct.unpack_from('<I', chunk, p)[0]; p += 4
        if not 4 <= nsub <= 64:
            return None
        d = [struct.unpack_from('<HBB', chunk, p + 4 * i) for i in range(4)]
        if d[3][0] == 2 and d[3][1] == 6:
            return struct.unpack_from('<H', chunk, p + 4 * nsub + d[0][0] + d[1][0] + d[2][0])[0]
    except (struct.error, IndexError):
        pass
    return None


def iter_records(path, stats=None):
    """Yield one dict per record. stats receives the header values and the results of the checks."""
    stats = stats if stats is not None else Counter()
    with open(path, 'rb') as f:
        size = os.fstat(f.fileno()).st_size
        if size < 4096 + 512:
            raise OSError('too short to be an event log file')
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        if mm[:8] != b'ElfFile\x00':
            raise OSError('not an event log file (no ElfFile signature)')
        stats['header_chunks'] = struct.unpack_from('<H', mm, 42)[0]
        stats['header_next_record'] = struct.unpack_from('<Q', mm, 24)[0]
        stats['header_in_use'] = struct.unpack_from('<I', mm, 120)[0] & 1
        stats['slots'] = (size - 4096) // CHUNK
        if stats['slots'] < 65536 and stats['header_chunks'] > stats['slots']:      # the header's count is 16 bits wide
            stats['cut_short'] = stats['header_chunks'] - stats['slots']
        off = 4096; ci = 0
        while off + CHUNK <= size:
            chunk = mm[off:off + CHUNK]; base = off; off += CHUNK; ci += 1
            if chunk[:8] != b'ElfChnk\x00':
                stats['unused_slots' if not chunk[:64].strip(b'\x00') else 'other_slots'] += 1
                continue
            stats['chunks'] += 1
            first_no, last_no = struct.unpack_from('<QQ', chunk, 8)
            free = struct.unpack_from('<I', chunk, 48)[0]; crc = struct.unpack_from('<I', chunk, 52)[0]
            if not 512 <= free <= CHUNK:
                free = CHUNK
            elif zlib.crc32(chunk[512:free]) & 0xffffffff != crc:
                stats['checksum_failed'] += 1
            pos = 512; n = 0
            while pos + 28 <= free and chunk[pos:pos + 4] == b'\x2a\x2a\x00\x00':
                rsize = struct.unpack_from('<I', chunk, pos + 4)[0]
                if rsize < 28 or pos + rsize > CHUNK:
                    stats['broken_records'] += 1
                    break
                rid, ft = struct.unpack_from('<QQ', chunk, pos + 8)
                try:
                    when = EPOCH + datetime.timedelta(microseconds=ft // 10)
                except OverflowError:
                    when = None
                yield dict(record_id=rid, when=when, time_utc=when.strftime('%Y-%m-%d %H:%M:%S') if when else '', event_id=_event_id(chunk, pos),
                           strings=[m.group().decode('utf-16-le') for m in TEXT.finditer(chunk, pos + 24, pos + rsize - 4)], chunk=ci, offset=base + pos)
                pos += rsize; n += 1
            stats['records'] += n
            if last_no >= first_no and n != last_no - first_no + 1:
                stats['count_differs'] += 1
    finally:
        mm.close()


def report(files, a):
    ids = {int(x) for x in a.id.split(',')} if a.id else None
    rx = re.compile(a.grep, re.I) if a.grep else None
    out = open(a.out, 'w', newline='', encoding='utf-8') if a.out else None
    w = csv_writer(out) if out else None
    if w:
        w.writerow(['time_utc', 'file', 'record_id', 'event_id', 'text'])
    unread = []; failed = 0; written = 0; nread = 0
    for f in files:
        st = Counter(); cov = Cover(); eid = Counter(); hits = Counter(); n = 0
        try:
            for r in iter_records(f, st):
                n += 1
                eid[r['event_id']] += 1
                if r['when']:
                    cov.add(r['when'])
                match = (ids is None or r['event_id'] in ids) and (rx is None or rx.search(' | '.join(r['strings'])))
                if (ids or rx) and match:
                    hits[r['time_utc'][:13]] += 1
                if w and match:
                    w.writerow([r['time_utc'], os.path.basename(f), r['record_id'], r['event_id'], mask(' | '.join(r['strings']), 600)])
                    written += 1
        except OSError as e:
            unread.append((f, str(e)))
            continue
        nread += 1
        bad = st['count_differs'] + st['checksum_failed'] + st['broken_records'] + st['other_slots'] + st['cut_short']
        failed += bad
        print('%s: %s bytes, %s records in %d chunks' % (os.path.basename(f), format(os.path.getsize(f), ','), format(n, ','), st['chunks']))
        print('  file header: %d chunks, next record number %s%s' % (st['header_chunks'], format(st['header_next_record'], ','),
              '; marked in use when copied, so the header can be behind the content' if st['header_in_use'] else ''))
        print('  checks: chunks whose record count differs from their header %d | record checksums failed %d | records that break off %d | '
              'chunk slots unused %d | chunk slots with other content %d%s' % (st['count_differs'], st['checksum_failed'], st['broken_records'],
                                                                             st['unused_slots'], st['other_slots'], '' if not bad else '   <-- CHECK FAILED'))
        if st['cut_short']:
            print('  THE FILE IS CUT SHORT: its header says %d chunks and it has room for %d. The newest records are missing: ask for a fresh copy'
                  % (st['header_chunks'], st['slots']))
        print('  times are UTC (time written). The oldest record is the far end of what this log can show')
        for line in cov.lines(what='records'):
            print(line)
        print('  event IDs: ' + ' | '.join('%s x%s' % ('not found' if k is None else k, format(v, ',')) for k, v in eid.most_common(20))
              + ('' if len(eid) <= 20 else ' | and %d more' % (len(eid) - 20)))
        if ids or rx:
            what = ' and '.join(x for x in ('event ID %s' % a.id if ids else '', 'pattern' if rx else '') if x)
            print('  records matching %s: %s' % (what, format(sum(hits.values()), ',')))
            for i, (h, c) in enumerate(sorted(hits.items())):
                if i < 200:
                    print('    %s:00  %s' % (h, format(c, ',')))
            if len(hits) > 200:
                print('    ... %d more hours' % (len(hits) - 200))
    if out:
        out.close()
        print('wrote %s records to %s (account names, host names and command lines inside: keep it with the evidence)' % (format(written, ','), a.out))
    print('not a full decoder: confirm what matters with the system\'s own tools. Read %d of %d files' % (nread, len(files)))
    for f, why in unread:
        print('NOT READ: %s (%s)' % (f, why))
    return 1 if unread or failed else 0


def _build(path, records, damage=False):
    """Write a small event log with one chunk, in the layout this reader assumes. records: (number, filetime, event ID, [strings])."""
    body = b''; pos = 512
    for rid, ft, eid, strings in records:
        xml = (b'\x0f\x01\x01\x00' + b'\x0c\x01' + struct.pack('<II', 7, pos + 38) + struct.pack('<I', 0) + b'\x11' * 16 + struct.pack('<I', 8) + b'\x00' * 8
               + struct.pack('<I', 4) + struct.pack('<HBB', 1, 4, 0) * 2 + struct.pack('<HBB', 2, 6, 0) * 2 + b'\x04\x00\x00\x00' + struct.pack('<H', eid)
               + b''.join(s.encode('utf-16-le') + b'\x00\x00' for s in strings))
        size = 24 + len(xml) + 4
        body += b'\x2a\x2a\x00\x00' + struct.pack('<IQQ', size, rid, ft) + xml + struct.pack('<I', size)
        pos += size
    crc = zlib.crc32(body) & 0xffffffff
    if damage:
        body = body[:60] + b'\x7f' + body[61:]
    head = b'ElfChnk\x00' + struct.pack('<QQQQ', records[0][0], records[-1][0], records[0][0], records[-1][0]) + struct.pack('<IIII', 128, 0, 512 + len(body), crc)
    chunk = (head.ljust(512, b'\x00') + body).ljust(CHUNK, b'\x00')
    fh = (b'ElfFile\x00' + struct.pack('<QQQ', 0, 0, records[-1][0] + 1) + struct.pack('<IHHHH', 128, 1, 3, 4096, 2)).ljust(120, b'\x00') + struct.pack('<II', 1, 0)
    with open(path, 'wb') as f:
        f.write(fh.ljust(4096, b'\x00') + chunk + b'\x00' * CHUNK)


def self_test():
    ft = lambda h, m: int((datetime.datetime(2026, 3, 3, h, m) - EPOCH).total_seconds()) * 10 ** 7
    recs = [(101, ft(10, 0), 4624, ['jane.doe', 'WORKSTATION7']), (102, ft(10, 5), 4625, ['jane.doe']), (103, ft(13, 30), 4688, ['cmd.exe /c whoami', 'svc_app'])]
    with tempfile.TemporaryDirectory() as d:
        good = os.path.join(d, 'Security.evtx'); bad = os.path.join(d, 'Damaged.evtx'); junk = os.path.join(d, 'junk.evtx'); cut = os.path.join(d, 'Cut.evtx')
        _build(good, recs); _build(bad, recs, damage=True); _build(cut, recs)
        with open(cut, 'r+b') as f:
            f.truncate(4096 + CHUNK)                          # the header still says two chunks
        st3 = Counter(); list(iter_records(cut, st3))
        with open(junk, 'wb') as f:
            f.write(b'not an event log' * 400)
        st = Counter(); rs = list(iter_records(good, st)); st2 = Counter(); list(iter_records(bad, st2))
        outp = os.path.join(d, 'o.csv'); buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([good, '--grep', 'WHOAMI', '--out', outp])
        rep = buf.getvalue(); buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = main([d])
        with open(outp, encoding='utf-8') as fh:
            table = fh.read()
        checks = [
            ('three records with number, time and event ID', [(r['record_id'], r['time_utc'], r['event_id']) for r in rs]
             == [(101, '2026-03-03 10:00:00', 4624), (102, '2026-03-03 10:05:00', 4625), (103, '2026-03-03 13:30:00', 4688)]),
            ('strings of each record', rs[0]['strings'] == ['jane.doe', 'WORKSTATION7'] and rs[2]['strings'][0] == 'cmd.exe /c whoami'),
            ('checks pass on a sound file; unused slot and in-use flag noted', st['count_differs'] == st['checksum_failed'] == st['broken_records'] == 0
             and st['unused_slots'] == 1 and st['header_in_use'] == 1 and st['header_chunks'] == 2),
            ('a changed byte fails the checksum', st2['checksum_failed'] == 1),
            ('a file shorter than its header says is reported as cut short', st3['cut_short'] == 1 and st['cut_short'] == 0 and 'CUT SHORT' in buf2.getvalue()),
            ('profile: counts, empty hours, one match in its hour', '3 records in 1 chunks' in rep and '4624 x1' in rep and 'hours with no records inside the period: 2' in rep
             and 'records matching pattern: 1' in rep and '2026-03-03 13:00  1' in rep),
            ('profile holds no string from a record', not re.search(r'jane|WORKSTATION|whoami|svc_app', rep + buf2.getvalue())),
            ('table holds only the matching record', table.count('\n') == 2 and 'whoami' in table and rc == 0),
            ('damaged and unreadable files reported, exit code 1', 'CHECK FAILED' in buf2.getvalue() and 'NOT READ' in buf2.getvalue() and rc2 == 1),
        ]
    bad_names = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print('ok  ' if ok else 'FAIL', name)
    print('self-test:', 'passed' if not bad_names else '%d failed' % len(bad_names))
    return 1 if bad_names else 0


def main(argv):
    ap = argparse.ArgumentParser(description='Walk Windows event log files: a profile by default, counts per hour with --id or --grep.')
    ap.add_argument('targets', nargs='*'); ap.add_argument('--id', help='event IDs, comma separated'); ap.add_argument('--grep', help='pattern, letter case ignored')
    ap.add_argument('--out'); ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.targets:
        ap.print_usage(); return 2
    return report([f for f in walk(a.targets) if len(a.targets) == 1 and os.path.isfile(a.targets[0]) or f.lower().endswith('.evtx')], a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
